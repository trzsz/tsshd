/*
MIT License

Copyright (c) 2024-2027 The Trzsz SSH Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package tsshd

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const kMaxUdpForwardPendingPackets = 1024

const kUdpForwardChannelIdSize = 8

// PacketConn represents a connection capable of sending and receiving packet-based data.
type PacketConn interface {

	// Close closes the connection and releases any associated resources.
	Close() error

	// Write sends a single packet over the connection.
	// The implementation may append an additional 8-byte identifier or metadata to the payload.
	Write([]byte) error

	// WriteWithContext writes a packet to the connection. The context can cancel
	// waits for peer reconnection and limit how long this method waits for the
	// write to complete. Canceling the context does not necessarily stop an
	// in-progress write; the packet may still be sent even if this method returns
	// due to cancellation. Like Write, the implementation may append an additional
	// 8-byte identifier or metadata to the payload.
	WriteWithContext(context.Context, []byte) error

	// Read reads a single packet from the connection into the provided buffer.
	Read([]byte) (int, error)

	// Consume repeatedly reads packets from the connection and passes each packet to the
	// provided consumeFn callback until an error occurs.
	Consume(consumeFn func([]byte) error) error
}

// PacketListener represents a remote UDP listening endpoint.
type PacketListener interface {

	// AcceptUDP waits for and returns the next incoming UDP forwarding session.
	AcceptUDP() (PacketConn, error)

	// LocalAddr returns the local network address, if known.
	LocalAddr() net.Addr

	// Close closes the listener and releases any associated resources.
	Close() error
}

type datagramConn interface {
	GetMaxDatagramSize() uint16
	SendDatagram(data []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
}

type udpForwarder struct {
	conn       datagramConn
	channelMap sync.Map
	workerOnce sync.Once
	closingCh  chan uint64
	ctx        context.Context
	cancel     context.CancelFunc
	closed     atomic.Bool
	closeMutex sync.Mutex
}

func (f *udpForwarder) addChannel(id uint64) chan []byte {
	f.closeMutex.Lock()
	defer f.closeMutex.Unlock()
	if f.closed.Load() {
		return nil
	}

	f.workerOnce.Do(f.startWorker)

	ch := make(chan []byte, 1024)
	f.channelMap.Store(id, ch)
	return ch
}

func (f *udpForwarder) removeChannel(id uint64) {
	f.closeMutex.Lock()
	defer f.closeMutex.Unlock()
	if f.closed.Load() {
		return
	}

	// The worker goroutine is expected to keep processing f.closingCh quickly
	f.workerOnce.Do(f.startWorker)
	f.closingCh <- id
}

func (f *udpForwarder) startWorker() {
	f.ctx, f.cancel = context.WithCancel(context.Background())
	f.closingCh = make(chan uint64, 10)
	incomingBufferChan := make(chan []byte)

	go func() {
		defer close(incomingBufferChan)
		for {
			buf, err := f.conn.ReceiveDatagram(f.ctx)
			if err != nil {
				return
			}

			if len(buf) < kUdpForwardChannelIdSize {
				continue
			}

			select {
			case <-f.ctx.Done():
				return
			case incomingBufferChan <- buf:
			}
		}
	}()

	go func() {
		closeChannel := func(val any) {
			if ch, ok := val.(chan []byte); ok {
				close(ch)
			}
		}
		defer func() {
			// Before exiting, also ensure f.closingCh is processed quickly, until Close() closes f.closingCh
			for id := range f.closingCh {
				if val, ok := f.channelMap.LoadAndDelete(id); ok {
					closeChannel(val)
				}
			}
			f.channelMap.Range(func(key, val any) bool {
				if v, ok := f.channelMap.LoadAndDelete(key); ok {
					closeChannel(v)
				}
				return true
			})
		}()
		for {
			select {
			case buf, ok := <-incomingBufferChan:
				if !ok {
					return
				}

				id := binary.BigEndian.Uint64(buf[len(buf)-kUdpForwardChannelIdSize:])
				val, ok := f.channelMap.Load(id)
				if !ok {
					continue
				}

				if ch, ok := val.(chan []byte); ok {
					select {
					case ch <- buf[:len(buf)-kUdpForwardChannelIdSize]:
					default:
					}
				}

			case id, ok := <-f.closingCh:
				if !ok {
					return
				}
				if val, ok := f.channelMap.LoadAndDelete(id); ok {
					closeChannel(val)
				}
			}
		}
	}()
}

func (f *udpForwarder) sendDatagram(id uint64, buf []byte) bool {
	if f.closed.Load() {
		return false
	}

	if len(buf) > int(f.conn.GetMaxDatagramSize()) {
		return false
	}

	tag := make([]byte, kUdpForwardChannelIdSize)
	binary.BigEndian.PutUint64(tag, id)
	if err := f.conn.SendDatagram(append(buf, tag...)); err != nil {
		return false
	}
	return true
}

func (f *udpForwarder) Close() {
	f.closeMutex.Lock()
	defer f.closeMutex.Unlock()
	if !f.closed.CompareAndSwap(false, true) {
		return
	}

	if f.cancel != nil {
		f.cancel()
	}

	if f.closingCh != nil {
		close(f.closingCh)
	}
}

// packetConn implements PacketConn over either QUIC datagrams (unordered)
// or a reliable stream fallback. Read and Consume are mutually exclusive.
type packetConn struct {
	stream       Stream
	forwarder    *udpForwarder
	peerCheck    *timeoutChecker
	readMutex    sync.Mutex
	readerOnce   sync.Once
	channelID    uint64
	channelCh    chan []byte
	streamCh     chan []byte
	consumeFn    atomic.Pointer[func([]byte) error]
	closed       atomic.Bool
	closeCh      chan struct{}
	datagramOnly bool
}

func newPacketConn(stream Stream, id uint64, forwarder *udpForwarder, peerCheck *timeoutChecker) *packetConn {
	var ch chan []byte
	if forwarder != nil {
		ch = forwarder.addChannel(id)
	}
	return &packetConn{
		stream:    stream,
		forwarder: forwarder,
		peerCheck: peerCheck,
		channelID: id,
		channelCh: ch,
		closeCh:   make(chan struct{}),
	}
}

func (c *packetConn) Consume(consumeFn func([]byte) error) error {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()

	if c.closed.Load() {
		return io.EOF
	}

	c.consumeFn.Store(&consumeFn)
	defer func() { c.consumeFn.Store(nil) }()

	c.readerOnce.Do(c.startStreamReader)

	for {
		select {
		case buf, ok := <-c.channelCh:
			if !ok {
				return io.EOF
			}
			if err := consumeFn(buf); err != nil {
				return err
			}
		case buf, ok := <-c.streamCh:
			if !ok {
				return io.EOF
			}
			if err := consumeFn(buf); err != nil {
				return err
			}
		}
	}
}

func (c *packetConn) Read(buffer []byte) (int, error) {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()

	if c.closed.Load() {
		return 0, io.EOF
	}

	if c.forwarder == nil {
		return recvUdpPacket(c.stream, buffer)
	}

	c.readerOnce.Do(c.startStreamReader)

	select {
	case buf, ok := <-c.channelCh:
		if !ok {
			return 0, io.EOF
		}
		return copy(buffer, buf), nil
	case buf, ok := <-c.streamCh:
		if !ok {
			return 0, io.EOF
		}
		return copy(buffer, buf), nil
	}
}

func (c *packetConn) startStreamReader() {
	c.streamCh = make(chan []byte, 1)
	go func() {
		defer close(c.streamCh)
		buffer := make([]byte, 0xffff)
		for {
			n, err := recvUdpPacket(c.stream, buffer)
			if err != nil {
				return
			}

			if consumeFn := c.consumeFn.Load(); consumeFn != nil {
				if (*consumeFn)(buffer[:n]) != nil {
					return
				}
				continue
			}

			select {
			case c.streamCh <- append([]byte(nil), buffer[:n]...):
			case <-c.closeCh:
				return
			}
		}
	}()
}

func (c *packetConn) Write(buf []byte) error {
	return c.WriteWithContext(context.Background(), buf)
}

func (c *packetConn) WriteWithContext(ctx context.Context, buf []byte) error {
	if c.datagramOnly {
		// Real-UDP semantics: drop instead of blocking on reconnection or
		// falling back to the reliable stream, so the inner protocol's path
		// MTU discovery observes genuine losses and converges below the
		// datagram budget. Only a closed forwarder is a hard error.
		if c.forwarder == nil || c.forwarder.closed.Load() {
			return io.ErrClosedPipe
		}
		if c.peerCheck.isTimeout() {
			return nil
		}
		_ = c.forwarder.sendDatagram(c.channelID, buf)
		return nil
	}

	if c.peerCheck.isTimeout() {
		if err := c.peerCheck.waitReconnect(ctx); err != nil {
			return err
		}
	}

	if c.forwarder != nil {
		if c.forwarder.sendDatagram(c.channelID, buf) {
			return nil
		}
	}

	if ctx.Done() == nil {
		return sendUdpPacket(c.stream, buf)
	}

	buffer := append([]byte(nil), buf...)
	if _, err := doWithContext(ctx, func() (int, error) { return 0, sendUdpPacket(c.stream, buffer) }); err != nil {
		return err
	}
	return nil
}

func (c *packetConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}

	close(c.closeCh)

	if c.forwarder != nil {
		c.forwarder.removeChannel(c.channelID)
	}

	if c.stream == nil {
		return nil
	}
	return c.stream.Close()
}

func (s *sshUdpServer) handleDialUdpEvent(stream Stream) {
	var msg dialUdpMessage
	if err := recvMessage(stream, &msg); err != nil {
		sendError(stream, fmt.Errorf("recv dial udp message failed: %v", err))
		return
	}

	if v := getSshdConfig("AllowTcpForwarding"); strings.EqualFold(v, "no") || strings.EqualFold(v, "remote") {
		sendProhibited(stream, "AllowTcpForwarding")
		return
	}

	if msg.Net == "unixgram" {
		if v := getSshdConfig("AllowStreamLocalForwarding"); strings.EqualFold(v, "no") || strings.EqualFold(v, "remote") {
			sendProhibited(stream, "AllowStreamLocalForwarding")
			return
		}
	}

	if strings.EqualFold(getSshdConfig("DisableForwarding"), "yes") {
		sendProhibited(stream, "DisableForwarding")
		return
	}

	conn, err := dialUDP(&msg)
	if err != nil {
		sendError(stream, err)
		return
	}
	cleanupConn := s.addCleanupFunc(func() { _ = conn.Close() })

	id := s.nextUdpFwdChannelID.Add(1)
	pconn := newPacketConn(stream, id, s.proto.getUdpForwarder(), s.clientChecker)
	defer func() {
		cleanupConn()
		_ = pconn.Close()
	}()

	resp := dialUdpResponse{ID: id}
	if err := sendResponse(stream, &resp); err != nil { // ack ok
		warning("send dial udp response failed: %v", err)
		return
	}

	var ok udpReadyMessage
	if err := recvMessage(stream, &ok); err != nil {
		warning("recv udp ready message failed: %v", err)
		return
	}

	forwardUDP(pconn, conn, &msg)
}

type unixgramConn struct {
	io.ReadWriteCloser
	unlinker func()
}

func (c *unixgramConn) Close() error {
	err := c.ReadWriteCloser.Close()
	c.unlinker()
	return err
}

func dialUDP(msg *dialUdpMessage) (io.ReadWriteCloser, error) {
	ctx := context.Background()
	if msg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, msg.Timeout)
		defer cancel()
	}

	dialer := &net.Dialer{}

	if msg.Net == "unixgram" {
		tmpFile, err := os.CreateTemp("", "tsshd_unixgram_*.sock")
		if err != nil {
			return nil, fmt.Errorf("create temp file failed: %v", err)
		}
		localAddr := tmpFile.Name()
		if err := tmpFile.Close(); err != nil {
			return nil, fmt.Errorf("close temp file failed: %v", err)
		}
		if err := os.Remove(localAddr); err != nil {
			return nil, fmt.Errorf("remove temp file failed: %v", err)
		}
		laddr := &net.UnixAddr{Net: "unixgram", Name: localAddr}
		raddr := &net.UnixAddr{Net: "unixgram", Name: msg.Addr}

		conn, err := dialer.DialUnix(ctx, "unixgram", laddr, raddr)
		if err != nil {
			if _, err := os.Stat(localAddr); err == nil {
				_ = os.Remove(localAddr)
			}
			return nil, err
		}

		return &unixgramConn{conn, newFileUnlinker(localAddr, nil)}, nil
	}

	return dialer.DialContext(ctx, msg.Net, msg.Addr)
}

func forwardUDP(pconn *packetConn, conn io.ReadWriteCloser, msg *dialUdpMessage) {
	clientDone := make(chan struct{})
	serverDone := make(chan struct{})

	go func() {
		defer close(clientDone)
		var warnOnce sync.Once
		_ = pconn.Consume(func(buf []byte) error {
			if _, err := conn.Write(buf); err != nil {
				if IsClosedError(err) {
					debug("udp forwarding write to [%s] [%s] closed: %v", msg.Net, msg.Addr, err)
					return err
				}
				warnOnce.Do(func() {
					warning("udp forwarding write to [%s] [%s] failed: %v", msg.Net, msg.Addr, err)
				})
			}
			return nil
		})
	}()

	go func() {
		defer close(serverDone)
		buffer := make([]byte, 0xffff)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				if IsClosedError(err) {
					select {
					case <-clientDone:
						// The client actively closed the connection. Return silently to reduce log noise.
						// The client can handle its own logging for connection closures if needed.
						return
					default:
						debug("udp forwarding read from [%s] [%s] closed: %v", msg.Net, msg.Addr, err)
						return
					}
				}
				warning("udp forwarding read from [%s] [%s] failed: %v", msg.Net, msg.Addr, err)
				return
			}
			if err := pconn.Write(buffer[:n]); err != nil {
				if IsClosedError(err) {
					debug("udp forwarding [%s] [%s] write closed: %v", msg.Net, msg.Addr, err)
					return
				}
				warning("udp forwarding [%s] [%s] write failed: %v", msg.Net, msg.Addr, err)
				return
			}
		}
	}()

	select {
	case <-clientDone:
	case <-serverDone:
	}
}

type udpForwardSession struct {
	listenerID   uint64
	sessionKey   string
	listenerNet  string
	listenerAddr string
	listenerConn net.PacketConn
	forwardConn  *packetConn
	peerAddr     net.Addr
	warnOnce     sync.Once

	writeMu sync.Mutex
	stateMu sync.Mutex

	pendingBuf  [][]byte
	pendingFlag bool
	closed      bool // protected by stateMu

	writeCtx    context.Context
	cancelWrite context.CancelFunc
}

func (s *udpForwardSession) writePacket(data []byte) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.stateMu.Lock()

	if s.closed {
		s.stateMu.Unlock()
		return
	}

	if s.pendingFlag {
		if len(s.pendingBuf) >= kMaxUdpForwardPendingPackets {
			s.stateMu.Unlock()
			return
		}

		buf := make([]byte, len(data), len(data)+kUdpForwardChannelIdSize)
		copy(buf, data)
		s.pendingBuf = append(s.pendingBuf, buf)

		s.stateMu.Unlock()
		return
	}

	s.stateMu.Unlock()

	s.doWrite(data)
}

func (s *udpForwardSession) doWrite(data []byte) {
	if err := s.forwardConn.WriteWithContext(s.writeCtx, data); err != nil {
		if s.writeCtx.Err() != nil || IsClosedError(err) {
			debug("udp forwarding [%s] [%s] write closed: %v", s.listenerNet, s.listenerAddr, err)
			return
		}
		s.warnOnce.Do(func() {
			warning("udp forwarding [%s] [%s] write failed: %v", s.listenerNet, s.listenerAddr, err)
		})
	}
}

func (s *udpForwardSession) attachStream(stream Stream) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.stateMu.Lock()

	if s.closed {
		s.stateMu.Unlock()
		_ = stream.Close()
		return
	}

	s.forwardConn.stream = stream
	s.pendingFlag = false

	pendingBuf := s.pendingBuf
	s.pendingBuf = nil

	s.stateMu.Unlock()

	// Keep writeMu locked while flushing so that new packets cannot
	// overtake packets buffered before the stream was attached.
	for _, data := range pendingBuf {
		if s.writeCtx.Err() != nil {
			break
		}
		s.doWrite(data)
	}
}

func (s *udpForwardSession) Close() {
	s.stateMu.Lock()

	if s.closed {
		s.stateMu.Unlock()
		return
	}
	s.closed = true

	s.pendingFlag = false
	s.pendingBuf = nil
	forwardConn := s.forwardConn
	cancelWrite := s.cancelWrite

	s.stateMu.Unlock()

	// Cancel writes waiting for peer reconnection.
	if cancelWrite != nil {
		cancelWrite()
	}

	// Close the underlying stream to interrupt any write already in progress.
	if forwardConn != nil {
		_ = forwardConn.Close()
	}
}

func (s *udpForwardSession) getPeerAddr() string {
	if s.peerAddr == nil {
		return "nil"
	}
	return s.peerAddr.String()
}

func (s *sshUdpServer) releaseUdpForwardSessions(listenerID uint64) {
	sessions := make(map[*udpForwardSession]struct{})

	s.udpFwdSessionMutex.Lock()
	for key, session := range s.udpFwdSessionMap {
		if session.listenerID == listenerID {
			delete(s.udpFwdSessionMap, key)
			sessions[session] = struct{}{}
		}
	}
	s.udpFwdSessionMutex.Unlock()

	s.udpFwdPendingMutex.Lock()
	for id, session := range s.udpFwdPendingMap {
		if session.listenerID == listenerID {
			delete(s.udpFwdPendingMap, id)
			sessions[session] = struct{}{}
		}
	}
	s.udpFwdPendingMutex.Unlock()

	for session := range sessions {
		session.Close()
	}
}

func (s *sshUdpServer) acquireUdpForwardSession(listenerCtx context.Context, listenerID uint64, sessionKey,
	listenerNet, listenerAddr string, listenerConn net.PacketConn, peerAddr net.Addr) (*udpForwardSession, bool) {
	s.udpFwdSessionMutex.Lock()
	defer s.udpFwdSessionMutex.Unlock()

	if s.udpFwdSessionMap == nil {
		s.udpFwdSessionMap = make(map[string]*udpForwardSession)
	}

	session, exists := s.udpFwdSessionMap[sessionKey]
	if exists {
		return session, true
	}

	id := s.nextUdpFwdChannelID.Add(1)
	forwardConn := newPacketConn(nil, id, s.proto.getUdpForwarder(), s.clientChecker)
	writeCtx, cancelWrite := context.WithCancel(listenerCtx)
	session = &udpForwardSession{
		listenerID:   listenerID,
		sessionKey:   sessionKey,
		listenerNet:  listenerNet,
		listenerAddr: listenerAddr,
		listenerConn: listenerConn,
		forwardConn:  forwardConn,
		peerAddr:     cloneNetAddr(peerAddr),
		pendingFlag:  true,
		writeCtx:     writeCtx,
		cancelWrite:  cancelWrite,
	}
	s.udpFwdSessionMap[sessionKey] = session

	return session, false
}

func (s *sshUdpServer) releaseUdpForwardSession(session *udpForwardSession) {
	if session == nil {
		return
	}

	s.udpFwdSessionMutex.Lock()
	if s.udpFwdSessionMap[session.sessionKey] == session {
		delete(s.udpFwdSessionMap, session.sessionKey)
	}
	s.udpFwdSessionMutex.Unlock()

	if session.forwardConn != nil {
		id := session.forwardConn.channelID
		s.udpFwdPendingMutex.Lock()
		if s.udpFwdPendingMap[id] == session {
			delete(s.udpFwdPendingMap, id)
		}
		s.udpFwdPendingMutex.Unlock()
	}

	session.Close()
}

func (s *sshUdpServer) addUdpFwdPendingSession(id uint64, session *udpForwardSession) {
	s.udpFwdPendingMutex.Lock()
	defer s.udpFwdPendingMutex.Unlock()

	if s.udpFwdPendingMap == nil {
		s.udpFwdPendingMap = make(map[uint64]*udpForwardSession)
	}

	s.udpFwdPendingMap[id] = session
}

func (s *sshUdpServer) takeUdpFwdPendingSession(id uint64) *udpForwardSession {
	s.udpFwdPendingMutex.Lock()
	defer s.udpFwdPendingMutex.Unlock()

	if session, ok := s.udpFwdPendingMap[id]; ok {
		delete(s.udpFwdPendingMap, id)
		return session
	}

	return nil
}

func (s *sshUdpServer) reapUdpFwdPendingSessionAfterTimeout(id uint64) {
	timeout := kDefaultConnectTimeout
	if s.args != nil && s.args.ConnectTimeout > 0 {
		timeout = s.args.ConnectTimeout
	}

	time.AfterFunc(timeout, func() {
		if session := s.takeUdpFwdPendingSession(id); session != nil {
			warning("UDP forwarding session [%d] was not claimed within %v, closing", id, timeout)
			s.releaseUdpForwardSession(session)
		}
	})
}

func (s *sshUdpServer) handleListenUdpEvent(stream Stream) {
	var msg listenUdpMessage
	if err := recvMessage(stream, &msg); err != nil {
		sendError(stream, fmt.Errorf("recv listen udp message failed: %v", err))
		return
	}

	if v := getSshdConfig("AllowTcpForwarding"); strings.EqualFold(v, "no") || strings.EqualFold(v, "local") {
		sendProhibited(stream, "AllowTcpForwarding")
		return
	}

	if msg.Net == "unixgram" {
		if v := getSshdConfig("AllowStreamLocalForwarding"); strings.EqualFold(v, "no") || strings.EqualFold(v, "local") {
			sendProhibited(stream, "AllowStreamLocalForwarding")
			return
		}
	}

	if strings.EqualFold(getSshdConfig("DisableForwarding"), "yes") {
		sendProhibited(stream, "DisableForwarding")
		return
	}

	if msg.Net == "unixgram" {
		if err := unlinkStaleUnixSocket(msg.Addr); err != nil {
			sendError(stream, err)
			return
		}
	}

	listenerConn, err := net.ListenPacket(msg.Net, msg.Addr)
	if err != nil {
		sendError(stream, err)
		return
	}

	var closeListener func()
	if msg.Net == "unixgram" {
		mode := os.FileMode(0666) &^ os.FileMode(streamLocalBindMask())
		if err := os.Chmod(msg.Addr, mode); err != nil {
			_ = listenerConn.Close()
			_ = os.Remove(msg.Addr)
			sendError(stream, fmt.Errorf("chmod unix socket [%s] to %#o failed: %v", msg.Addr, mode, err))
			return
		}
		closeListener = newFileUnlinker(msg.Addr, listenerConn)
	} else {
		closeListener = func() { _ = listenerConn.Close() }
	}

	listenerCtx, cancelListener := context.WithCancel(context.Background())
	cleanupListener := s.addCleanupFunc(func() {
		cancelListener()
		closeListener()
	})
	defer cleanupListener()

	var resp listenUdpResponse
	laddr := listenerConn.LocalAddr()
	if addr, ok := laddr.(*net.UDPAddr); ok {
		resp.UDPAddr = addr
	} else if addr, ok := laddr.(*net.UnixAddr); ok {
		resp.UnixAddr = addr
	}
	if err := sendResponse(stream, &resp); err != nil { // ack ok
		warning("udp listener [%s] [%s] ack ok failed: %v", msg.Net, msg.Addr, err)
		return
	}

	cleanupListenerOnEOF(stream, cleanupListener)

	listenerID := s.nextUdpFwdListenerID.Add(1)
	defer s.releaseUdpForwardSessions(listenerID)

	buf := make([]byte, 0xffff)
	for {
		n, addr, err := listenerConn.ReadFrom(buf)
		if err != nil {
			if IsClosedError(err) {
				debug("udp listener [%s] [%s] closed: %v", msg.Net, msg.Addr, err)
				break
			}
			warning("udp listener [%s] [%s] read failed: %v", msg.Net, msg.Addr, err)
			break
		}

		var sessionKey string
		if addr != nil {
			sessionKey = fmt.Sprintf("%d_%s", listenerID, addr.String())
		} else {
			sessionKey = fmt.Sprintf("%d_nil", listenerID)
		}

		session, exists := s.acquireUdpForwardSession(listenerCtx, listenerID, sessionKey, msg.Net, msg.Addr, listenerConn, addr)

		session.writePacket(buf[:n])

		if exists {
			continue
		}

		id := session.forwardConn.channelID
		s.addUdpFwdPendingSession(id, session)
		s.reapUdpFwdPendingSessionAfterTimeout(id)

		if err := sendMessage(stream, acceptUdpMessage{id}); err != nil {
			_ = s.takeUdpFwdPendingSession(id)
			s.releaseUdpForwardSession(session)
			if IsClosedError(err) {
				debug("udp listener [%s] [%s] send accept udp message closed: %v", msg.Net, msg.Addr, err)
				return
			}
			warning("udp listener [%s] [%s] send accept udp message failed: %v", msg.Net, msg.Addr, err)
			continue
		}
	}
}

func (s *sshUdpServer) handleAcceptUdpEvent(stream Stream) {
	var msg acceptUdpMessage
	if err := recvMessage(stream, &msg); err != nil {
		sendError(stream, fmt.Errorf("recv accept udp message failed: %v", err))
		return
	}

	session := s.takeUdpFwdPendingSession(msg.ID)

	if session == nil {
		sendError(stream, fmt.Errorf("invalid accept udp id: %d", msg.ID))
		return
	}
	defer s.releaseUdpForwardSession(session)

	if err := sendSuccess(stream); err != nil { // ack ok
		warning("accept udp ack ok failed: %v", err)
		return
	}

	session.attachStream(stream)

	var warnOnce sync.Once
	_ = session.forwardConn.Consume(func(buf []byte) error {
		if _, err := session.listenerConn.WriteTo(buf, session.peerAddr); err != nil {
			if IsClosedError(err) {
				if enableDebugLogging.Load() {
					debug("udp listener [%s] [%s] write to [%s] closed: %v", session.listenerNet, session.listenerAddr, session.getPeerAddr(), err)
				}
				return err
			}
			warnOnce.Do(func() {
				if enableWarningLogging.Load() {
					warning("udp listener [%s] [%s] write to [%s] failed: %v", session.listenerNet, session.listenerAddr, session.getPeerAddr(), err)
				}
			})
		}
		return nil
	})
}

func cloneNetAddr(addr net.Addr) net.Addr {
	switch v := addr.(type) {
	case *net.UDPAddr:
		return &net.UDPAddr{
			IP:   append([]byte(nil), v.IP...),
			Port: v.Port,
			Zone: v.Zone,
		}
	case *net.IPAddr:
		return &net.IPAddr{
			IP:   append([]byte(nil), v.IP...),
			Zone: v.Zone,
		}
	case *net.UnixAddr:
		return &net.UnixAddr{
			Name: v.Name,
			Net:  v.Net,
		}
	default:
		return addr
	}
}
