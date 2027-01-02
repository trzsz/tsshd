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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buildkite/shellwords"
	"github.com/google/shlex"
	"golang.org/x/crypto/ssh"
)

const (
	kX11ChannelType   = "x11"
	kX11RequestName   = "x11-req"
	kAgentChannelType = "auth-agent@openssh.com"
	kAgentRequestName = "auth-agent-req@openssh.com"
)

type x11Request struct {
	SingleConnection bool
	AuthProtocol     string
	AuthCookie       string
	ScreenNumber     uint32
}

type agentRequest struct {
}

// SshUdpClient implements a UDP SSH client
type SshUdpClient struct {
	proxyClient          *SshUdpClient
	protoClient          protocolClient
	protoVersion         int
	compression          string
	clientProxy          *clientProxy
	intervalTime         time.Duration
	connectTimeout       time.Duration
	exitWG               sync.WaitGroup
	closed               atomic.Bool
	quited               atomic.Bool
	detached             atomic.Bool
	busMutex             sync.Mutex
	busStream            Stream
	busClosed            chan struct{}
	sessionMutex         sync.Mutex
	sessionID            atomic.Uint64
	sessionMap           map[uint64]*SshUdpSession
	channelMutex         sync.Mutex
	channelMap           map[string]chan ssh.NewChannel
	rttCallback          func(int64)
	quitCallback         func(string)
	discardCallback      func([]byte, uint64, uint64)
	enableDebugging      bool
	clientDebugFunc      func(int64, string)
	enableWarning        bool
	clientWarningFn      func(string)
	activeChecker        *timeoutChecker
	activeAckChan        chan int64
	reconnectMutex       sync.Mutex
	reconnectError       atomic.Pointer[error]
	maxHeartbeatCnt      atomic.Uint64
	needLogHeartbeat     atomic.Bool
	keepPendingInput     atomic.Bool
	shouldPauseReconnect func() (bool, string)
}

// UdpClientOptions contains all configuration parameters required to create and initialize a new SshUdpClient
type UdpClientOptions struct {
	ProxyClient          *SshUdpClient
	EnableDebugging      bool
	EnableWarning        bool
	IPv4                 bool
	IPv6                 bool
	TsshdAddr            string
	SessionName          string
	ServerInfo           *ServerInfo
	AliveTimeout         time.Duration
	IntervalTime         time.Duration
	ConnectTimeout       time.Duration
	HeartbeatTimeout     time.Duration
	DebugFunc            func(int64, string)
	WarningFunc          func(string)
	RttCallback          func(rtt int64)
	QuitCallback         func(reason string)
	DiscardCallback      func(discardedInput []byte, discardedOutputLines, discardedOutputBytes uint64)
	ProxyCommand         string
	ShouldPauseReconnect func() (pause bool, reason string)

	// Compression specifies the session output compression algorithm.
	// An empty value defaults to zstd when supported by the server; "none" disables compression.
	Compression string
}

// NewSshUdpClient creates a SshUdpClient
func NewSshUdpClient(opts *UdpClientOptions) (udpClient *SshUdpClient, err error) {
	if opts.ConnectTimeout <= 0 {
		// Fall back to the default timeout to avoid unexpected behavior from invalid client options.
		opts.ConnectTimeout = kDefaultConnectTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), opts.ConnectTimeout)
	defer cancel()

	initClientDebugLogging(opts.EnableDebugging, opts.DebugFunc)
	initClientWarningLogging(opts.EnableWarning, opts.WarningFunc)

	if opts.ServerInfo.ProtoVer == 0 {
		ver, err := parseTsshdVersion(opts.ServerInfo.ServerVer)
		if err != nil {
			return nil, fmt.Errorf("tsshd version invalid: %w", err)
		}
		if ver.compare(&tsshdVersion{0, 1, 6}) < 0 {
			return nil, errors.New("please upgrade tsshd to continue")
		}
	}

	protoVersion := min(opts.ServerInfo.ProtoVer, kTsshdProtocol)
	compression, err := selectCompression(protoVersion, opts.Compression)
	if err != nil {
		return nil, err
	}

	udpClient = &SshUdpClient{
		proxyClient:          opts.ProxyClient,
		protoVersion:         protoVersion,
		compression:          compression,
		sessionMap:           make(map[uint64]*SshUdpSession),
		channelMap:           make(map[string]chan ssh.NewChannel),
		intervalTime:         opts.IntervalTime,
		connectTimeout:       opts.ConnectTimeout,
		rttCallback:          opts.RttCallback,
		quitCallback:         opts.QuitCallback,
		discardCallback:      opts.DiscardCallback,
		enableDebugging:      opts.EnableDebugging,
		clientDebugFunc:      opts.DebugFunc,
		enableWarning:        opts.EnableWarning,
		clientWarningFn:      opts.WarningFunc,
		activeChecker:        newTimeoutChecker(opts.HeartbeatTimeout),
		shouldPauseReconnect: opts.ShouldPauseReconnect,
		busClosed:            make(chan struct{}),
		activeAckChan:        make(chan int64, 1),
	}
	defer func() {
		if err != nil {
			_ = udpClient.Close()
			udpClient = nil
		}
	}()

	udpClient.clientProxy, err = startClientProxy(udpClient, opts)
	if err != nil {
		err = fmt.Errorf("start client proxy failed: %w", err)
		return
	}

	beginTime := time.Now()
	err = udpClient.clientProxy.renewTransportPath(ctx, opts.ProxyClient)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) ||
			opts.ConnectTimeout > 2*time.Second && time.Since(beginTime) > (opts.ConnectTimeout-time.Second) {
			err = addTransportHint(err, opts)
		}
		return
	}

	udpClient.protoClient, err = newProtoClient(ctx, opts, udpClient)
	if err != nil {
		err = fmt.Errorf("initialize protocol client failed: %w", err)
		return
	}

	if udpClient.enableDebugging {
		udpClient.activeChecker.onTimeout(func() {
			since := time.Since(time.UnixMilli(udpClient.activeChecker.getAliveTime()))
			udpClient.debug("transport offline: since_last_activity=%v", since)
		})
		udpClient.activeChecker.onReconnected(func() {
			since := time.Since(time.UnixMilli(udpClient.activeChecker.getAliveTime()))
			udpClient.debug("transport resumed: since_last_activity=%v", since)
			time.AfterFunc(10*time.Second, func() {
				if !udpClient.activeChecker.isTimeout() {
					udpClient.clientProxy.udpTraffic.recFlag.Store(false)
				}
			})
		})
	}
	udpClient.activeChecker.onTimeout(udpClient.tryToReconnect)

	if err = udpClient.initBusStream(ctx, opts); err != nil {
		err = fmt.Errorf("initialize bus stream failed: %w", err)
		return
	}

	return
}

func addTransportHint(err error, opts *UdpClientOptions) error {
	net := "UDP"
	if opts.ServerInfo.ProxyMode == kProxyModeTCP {
		net = "TCP"
	}

	port := opts.TsshdAddr
	if pos := strings.LastIndex(opts.TsshdAddr, ":"); pos >= 0 {
		port = opts.TsshdAddr[pos+1:]
	}

	return fmt.Errorf("%w\r\n%s", err, fmt.Sprintf(
		"\033[0;36mHint:\033[0m This may be caused by a firewall blocking the %s port (%s) that tsshd is listening on.", net, port))
}

func (c *SshUdpClient) initBusStream(ctx context.Context, opts *UdpClientOptions) error {
	// Automatic KCP rekey may already be waiting for the bus. Keep the mutex
	// locked until the bus stream is fully initialized and published, so rekey
	// and other bus operations cannot access it prematurely.
	c.busMutex.Lock()
	defer c.busMutex.Unlock()

	stream, err := c.newStream(ctx, "bus", func(stream Stream) error {
		msg := busMessage{
			ClientVer:        kTsshdVersion,
			ProtoVer:         c.protoVersion,
			SessionName:      opts.SessionName,
			AliveTimeout:     opts.AliveTimeout,
			IntervalTime:     opts.IntervalTime,
			HeartbeatTimeout: opts.HeartbeatTimeout,
		}
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send bus message failed: %w", err)
		}

		var resp busResponse
		if err := recvResponse(stream, &resp); err != nil {
			return fmt.Errorf("bus stream init failed: %w", err)
		}

		c.debug("bus response next session id: %d", resp.NextSessionID)
		c.sessionID.Store(resp.NextSessionID)

		return nil
	})

	if err != nil {
		return err
	}

	c.busStream = stream
	go c.handleBusEvent()
	go c.keepAlive(opts.IntervalTime)
	return nil
}

func (c *SshUdpClient) debug(format string, a ...any) {
	if !c.enableDebugging || c.clientDebugFunc == nil {
		return
	}

	msg := fmt.Sprintf(format, a...)
	c.clientDebugFunc(time.Now().UnixMilli(), fmt.Sprintf("[client] %s", msg))
}

func (c *SshUdpClient) warning(format string, a ...any) {
	if !c.enableWarning || c.clientWarningFn == nil {
		return
	}

	msg := fmt.Sprintf(format, a...)
	c.clientWarningFn(msg)
}

// Wait blocks until the client has shut down
func (c *SshUdpClient) Wait() error {
	c.exitWG.Wait()
	return nil
}

// Close terminates the client and releases underlying resources.
//
// Close is a *destructive operation*: it attempts to stop the remote session,
// notify the server to exit, and finally closes the underlying transport stream.
func (c *SshUdpClient) Close() (err error) {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}

	detached := c.detached.Load()
	if detached && c.clientProxy != nil {
		// On detach, close the proxy first to tear down the transport.
		// This prevents the subsequent cleanup from terminating the remote session.
		_ = c.clientProxy.Close()
	}

	if c.busStream != nil && !detached {
		_, err = doWithTimeout(func() (int, error) {
			if err := c.sendBusCommand("close"); err != nil {
				c.debug("send cmd [close] failed: %v", err)
			} else {
				c.debug("send cmd [close] completed")
			}
			_ = c.busStream.CloseWrite()

			select {
			case <-c.busClosed:
				c.debug("close bus stream completed")
			case <-time.After(280 * time.Millisecond):
				c.debug("close bus stream timeout")
			}
			_ = c.busStream.Close()
			return 0, nil
		}, 300*time.Millisecond)
	}

	if c.protoClient != nil {
		_, err = doWithTimeout(func() (int, error) {
			err := c.protoClient.Close()
			if err != nil {
				c.debug("close client failed: %v", err)
			} else {
				c.debug("close client completed")
			}
			return 0, err
		}, 200*time.Millisecond)
	}

	if !detached && c.clientProxy != nil {
		_ = c.clientProxy.Close()
	}

	if c.activeChecker != nil {
		c.activeChecker.Close()
	}

	return
}

// Detach disconnects the client from the server while allowing the remote session
// to continue running in the background.
//
// Detach is a *non-destructive operation*: it indicates that the client no longer
// manages or tracks the remote session lifecycle.
//
// After Detach returns, subsequent calls to Close are safe and will NOT
// terminate or interfere with the remote session.
func (c *SshUdpClient) Detach() {
	if !c.detached.CompareAndSwap(false, true) {
		return
	}
	_ = c.Close()
}

func (c *SshUdpClient) newStream(ctx context.Context, cmd string, initFn func(Stream) error) (stream Stream, err error) {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return nil, errors.New("context deadline is required")
	}

	stream, err = c.protoClient.newStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("new stream [%s] failed: %w", cmd, err)
	}

	defer func() {
		if err != nil && stream != nil {
			_ = stream.Close()
			stream = nil
		}
	}()

	if err = stream.SetDeadline(deadline); err != nil {
		err = fmt.Errorf("stream [%s] set deadline failed: %w", cmd, err)
		return
	}

	if err = sendCommand(stream, cmd); err != nil {
		err = fmt.Errorf("send command [%s] failed: %w", cmd, err)
		return
	}
	if err = recvError(stream); err != nil {
		err = fmt.Errorf("new stream [%s] error: %w", cmd, err)
		return
	}

	if initFn != nil {
		if err = initFn(stream); err != nil {
			return
		}
	}

	if err = stream.SetDeadline(time.Time{}); err != nil {
		err = fmt.Errorf("stream [%s] clear deadline failed: %w", cmd, err)
		return
	}

	return stream, nil
}

// NewSession opens a new Session for this client
func (c *SshUdpClient) NewSession() (*SshUdpSession, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.connectTimeout)
	defer cancel()
	stream, err := c.newStream(ctx, "session", nil)
	if err != nil {
		return nil, err
	}

	c.exitWG.Add(1)
	udpSession := &SshUdpSession{client: c, stream: stream, envs: make(map[string]string), code: -1}
	udpSession.exitWG.Add(1)
	c.sessionMutex.Lock()
	defer c.sessionMutex.Unlock()
	udpSession.id = c.sessionID.Add(1) - 1
	c.sessionMap[udpSession.id] = udpSession
	return udpSession, nil
}

// DialTimeout initiates a connection to the addr from the remote host
func (c *SshUdpClient) DialTimeout(network, addr string, timeout time.Duration) (Stream, error) {
	if timeout <= 0 {
		timeout = c.connectTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return c.dialContext(network, addr, ctx)
}

func (c *SshUdpClient) dialContext(network, addr string, ctx context.Context) (Stream, error) {
	var resp dialResponse

	stream, err := c.newStream(ctx, "dial", func(stream Stream) error {
		var timeout time.Duration
		if deadline, ok := ctx.Deadline(); ok {
			timeout = time.Until(deadline)
			if timeout <= 0 {
				return context.DeadlineExceeded
			}
		}

		msg := dialMessage{
			Net:     network,
			Addr:    addr,
			Timeout: timeout,
		}
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send dial message failed: %w", err)
		}

		return recvResponse(stream, &resp)
	})

	if err != nil {
		return nil, err
	}

	c.exitWG.Add(1)
	return &sshUdpConn{Stream: stream, rAddr: resp.RemoteAddr, client: c}, nil
}

// DialUDP initiates a logical UDP connection to the addr from the remote host
func (c *SshUdpClient) DialUDP(network, addr string, timeout time.Duration) (PacketConn, error) {
	if timeout <= 0 {
		timeout = c.connectTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return c.dialUDP(network, addr, ctx, false)
}

// DialUDPDatagramOnly is DialUDP with real-UDP send semantics: packets that
// don't fit the transport's datagram budget (or arrive while the transport is
// reconnecting) are dropped instead of being delivered over the reliable
// stream fallback. Intended for tunneling protocols that run their own path
// MTU discovery, e.g. QUIC.
func (c *SshUdpClient) DialUDPDatagramOnly(network, addr string, timeout time.Duration) (PacketConn, error) {
	if timeout <= 0 {
		timeout = c.connectTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return c.dialUDP(network, addr, ctx, true)
}

func (c *SshUdpClient) dialUDP(network, addr string, ctx context.Context, datagramOnly bool) (PacketConn, error) {
	var conn *packetConn

	_, err := c.newStream(ctx, "dial-udp", func(stream Stream) error {
		var timeout time.Duration
		if deadline, ok := ctx.Deadline(); ok {
			timeout = time.Until(deadline)
			if timeout <= 0 {
				return context.DeadlineExceeded
			}
		}

		msg := dialUdpMessage{
			Net:     network,
			Addr:    addr,
			Timeout: timeout,
		}
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send dial udp message failed: %w", err)
		}

		var resp dialUdpResponse
		if err := recvResponse(stream, &resp); err != nil {
			return err
		}

		conn = newPacketConn(stream, resp.ID, c.protoClient.getUdpForwarder(), c.clientProxy.serverChecker)
		conn.datagramOnly = datagramOnly

		var ok udpReadyMessage
		if err := sendMessage(stream, &ok); err != nil {
			return fmt.Errorf("send udp ready message failed: %w", err)
		}

		return nil
	})

	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}

	c.exitWG.Add(1)
	return &sshUdpPacketConn{packetConn: conn, client: c}, nil
}

// Listen requests the remote peer to open a listening socket on addr
func (c *SshUdpClient) Listen(network, addr string) (net.Listener, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.connectTimeout)
	defer cancel()

	var resp listenResponse
	stream, err := c.newStream(ctx, "listen", func(stream Stream) error {
		msg := listenMessage{
			Net:  network,
			Addr: addr,
		}
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send listen message failed: %w", err)
		}

		return recvResponse(stream, &resp)
	})

	if err != nil {
		return nil, err
	}

	c.exitWG.Add(1)
	return &sshUdpListener{client: c, stream: stream, tcpAddr: resp.TCPAddr, unixAddr: resp.UnixAddr}, nil
}

// ListenUDP requests the remote peer to open a UDP listening endpoint on addr
func (c *SshUdpClient) ListenUDP(network, addr string) (PacketListener, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.connectTimeout)
	defer cancel()

	var resp listenUdpResponse
	stream, err := c.newStream(ctx, "listen-udp", func(stream Stream) error {
		msg := listenUdpMessage{
			Net:  network,
			Addr: addr,
		}
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send listen udp message failed: %w", err)
		}

		return recvResponse(stream, &resp)
	})

	if err != nil {
		return nil, err
	}

	c.exitWG.Add(1)
	return &sshUdpPacketListener{client: c, stream: stream, udpAddr: resp.UDPAddr, unixAddr: resp.UnixAddr}, nil
}

// HandleChannelOpen returns a channel on which NewChannel requests
func (c *SshUdpClient) HandleChannelOpen(channelType string) <-chan ssh.NewChannel {
	c.channelMutex.Lock()
	defer c.channelMutex.Unlock()
	if _, ok := c.channelMap[channelType]; ok {
		return nil
	}
	switch channelType {
	case kAgentChannelType, kX11ChannelType:
		ch := make(chan ssh.NewChannel)
		c.channelMap[channelType] = ch
		return ch
	default:
		c.warning("channel type [%s] is not supported yet", channelType)
		return nil
	}
}

// SendRequest is not supported yet
func (c *SshUdpClient) SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error) {
	return false, nil, errors.New("ssh udp client SendRequest is not supported yet")
}

// SetKeepPendingInput sets whether to keep the pending input during disconnection.
func (c *SshUdpClient) SetKeepPendingInput(keep bool) error {
	c.keepPendingInput.Store(keep)
	return c.sendBusMessage("setting", settingsMessage{KeepPendingInput: &keep})
}

// SetKeepPendingOutput sets whether to keep the pending output during disconnection.
func (c *SshUdpClient) SetKeepPendingOutput(keep bool) error {
	return c.sendBusMessage("setting", settingsMessage{KeepPendingOutput: &keep})
}

// IsClosed returns whether the client has closed
func (c *SshUdpClient) IsClosed() bool {
	return c.closed.Load()
}

// GetLastActiveTime returns the last confirmed two-way activity time in milliseconds
func (c *SshUdpClient) GetLastActiveTime() int64 {
	return c.activeChecker.getAliveTime()
}

// OnHealthEvent registers callbacks fired when the heartbeat checker
// transitions into the timeout state (no alive ack within the heartbeat
// timeout) or recovers from it. Callbacks run on dedicated goroutines and
// may block briefly. Registration is append-only; register each listener
// at most once per client.
func (c *SshUdpClient) OnHealthEvent(onTimeout, onReconnected func()) {
	if onTimeout != nil {
		c.activeChecker.onTimeout(onTimeout)
	}
	if onReconnected != nil {
		c.activeChecker.onReconnected(onReconnected)
	}
}

// GetLastReconnectError returns the last error encountered during reconnection attempts
func (c *SshUdpClient) GetLastReconnectError() error {
	client := c
	err := client.reconnectError.Load()
	for client.proxyClient != nil {
		client = client.proxyClient
		if e := client.reconnectError.Load(); e != nil {
			err = e
		}
	}
	if err != nil {
		return *err
	}
	return nil
}

// GetMaxDatagramSize returns the maximum payload size (in bytes) that
// can be sent in a single datagram over this SshUdpClient.
func (c *SshUdpClient) GetMaxDatagramSize() uint16 {
	if f := c.protoClient.getUdpForwarder(); f != nil {
		return f.conn.GetMaxDatagramSize()
	}
	return 0
}

// IsConnectionLost returns true if the underlying transport is currently unable to reach the server.
func (c *SshUdpClient) IsConnectionLost() bool {
	return c.activeChecker.isTimeout()
}

// WaitUntilReconnected blocks until the transport layer restores its connection to the server,
// allowing data transmission to resume.
func (c *SshUdpClient) WaitUntilReconnected() error {
	return c.activeChecker.waitUntilReconnected()
}

func (c *SshUdpClient) tryToReconnect() {
	c.reconnectMutex.Lock()
	defer c.reconnectMutex.Unlock()

	// If UDP packets from the server are still being received,
	// the heartbeat timeout may be caused by temporary traffic bursts,
	// network congestion, or packet loss rather than an actual disconnect.
	//
	// Wait until server UDP packets actually time out.
	// If the heartbeat is still timed out by then, initiate a reconnection.
	for !c.clientProxy.serverChecker.isTimeout() {
		if !c.activeChecker.isTimeout() {
			c.debug("heartbeat timeout was transient, reconnect canceled")
			return
		}
		time.Sleep(min(c.intervalTime, 1*time.Second))
	}

	if c.proxyClient != nil {
		// prioritize allowing the proxy to reconnect first
		time.Sleep(min(c.proxyClient.intervalTime, 1*time.Second))

		// wait for the proxy to reconnect first
		if c.proxyClient.activeChecker.isTimeout() {
			if c.proxyClient.activeChecker.waitUntilReconnected() != nil {
				c.debug("proxy server timeout and closed")
				return
			}
		}
	}

	for c.activeChecker.isTimeout() && !c.IsClosed() {
		if c.shouldPauseReconnect != nil {
			if pause, reason := c.shouldPauseReconnect(); pause {
				err := fmt.Errorf("reconnect paused: %s", reason)
				c.debug("%s", err.Error())
				c.reconnectError.Store(&err)
				time.Sleep(3 * time.Second)
				continue
			}
		}

		c.debug("attempting new transport path")

		if c.enableDebugging {
			if !c.clientProxy.udpTraffic.recFlag.Load() {
				c.clientProxy.clearBackendConn(nil)
				c.clientProxy.udpTraffic.resetStats()
				c.clientProxy.udpTraffic.recFlag.Store(true)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), c.connectTimeout)
		err := c.clientProxy.renewTransportPath(ctx, c.proxyClient)
		cancel()
		if err != nil {
			if c.IsClosed() {
				return
			}
			c.debug("reconnect failed: %v", err)
			c.reconnectError.Store(&err)
			time.Sleep(min(c.intervalTime, 10*time.Second)) // don't reconnect too frequently
			continue
		}

		c.debug("new transport path established")
		c.reconnectError.Store(nil)

		// After a successful reconnection, activeChecker.isTimeout() does not immediately become false.
		// We wait here until the heartbeat normalizes (activeChecker.isTimeout() == false).
		for {
			time.Sleep(min(c.intervalTime, 1*time.Second))
			if !c.activeChecker.isTimeout() {
				return
			}
			// If the connection drops again while waiting (serverChecker.isTimeout() == true),
			// we break the loop to trigger another reconnection attempt.
			if c.clientProxy.serverChecker.isTimeout() {
				break
			}
		}
	}
}

func (c *SshUdpClient) keepAlive(intervalTime time.Duration) {
	ticker := time.NewTicker(intervalTime)
	defer ticker.Stop()

	heartbeatCount := kHeartbeatInitCount
	c.maxHeartbeatCnt.Add(kHeartbeatLogLimit)
	client := c.proxyClient
	for client != nil {
		client.maxHeartbeatCnt.Add(kHeartbeatLogLimit / 2)
		client = client.proxyClient
	}

	for range ticker.C {
		if c.IsClosed() {
			return
		}

		aliveTime := time.Now().UnixMilli()
		if c.enableDebugging {
			timeout := c.activeChecker.isTimeout()
			if timeout || heartbeatCount <= c.maxHeartbeatCnt.Load() || c.needLogHeartbeat.Load() {
				c.debug("keep alive [%d] sending: timeout=%v, heartbeat=%d", aliveTime, timeout, heartbeatCount)
			}
		}

		if err := c.sendBusMessage("alive", aliveMessage{aliveTime}); err != nil {
			if !c.IsClosed() && !c.quited.Load() {
				c.warning("keep alive [%d] send failed: %v", aliveTime, err)
			}
		}

		ackTime := <-c.activeAckChan

		if c.rttCallback != nil {
			go c.rttCallback(time.Now().UnixMilli() - ackTime)
		}

		if c.enableDebugging {
			timeout := c.activeChecker.isTimeout()
			rtt := time.Since(time.UnixMilli(ackTime))

			// If the RTT exceeds heartbeatTimeout, it indicates that
			// the client was previously disconnected and has now reconnected.
			if rtt > c.activeChecker.heartbeatTimeout {
				heartbeatCount = 0
				// When the local client requires logging, force all proxies in the chain to log as well.
				client := c.proxyClient
				for client != nil {
					client.needLogHeartbeat.Store(true)
					client = client.proxyClient
				}
			}

			if timeout || heartbeatCount <= c.maxHeartbeatCnt.Load() || rtt > (2*intervalTime) || c.needLogHeartbeat.Load() {
				c.debug("keep alive [%d] confirmed: timeout=%v, heartbeat=%d, rtt=%v", ackTime, timeout, heartbeatCount, rtt)
			} else {
				// The local client no longer needs to log, so disable forced logging for all proxies in the chain.
				client := c.proxyClient
				for client != nil {
					client.needLogHeartbeat.Store(false)
					client = client.proxyClient
				}
			}
			heartbeatCount++
		}

		c.activeChecker.updateTime(ackTime)
	}
}

func (c *SshUdpClient) isBusStreamInited() bool {
	c.busMutex.Lock()
	defer c.busMutex.Unlock()
	return c.busStream != nil
}

func (c *SshUdpClient) sendBusCommand(command string) error {
	if c.detached.Load() {
		return nil
	}
	c.busMutex.Lock()
	defer c.busMutex.Unlock()
	return sendCommand(c.busStream, command)
}

func (c *SshUdpClient) sendBusMessage(command string, msg any) error {
	if c.detached.Load() {
		return nil
	}
	c.busMutex.Lock()
	defer c.busMutex.Unlock()
	return sendCommandAndMessage(c.busStream, command, msg)
}

func (c *SshUdpClient) handleBusEvent() {
	for {
		command, err := recvCommand(c.busStream)
		if err != nil {
			if !c.IsClosed() && !c.quited.Load() {
				c.warning("recv bus command failed: %v", err)
			}
			close(c.busClosed)
			return
		}
		switch command {
		case "quit":
			c.handleQuitEvent()
		case "exit":
			c.handleExitEvent()
		case "debug":
			c.handleDebugEvent()
		case "error":
			c.handleErrorEvent()
		case "channel":
			c.handleChannelEvent()
		case "alive":
			c.handleAliveEvent()
		case "discard":
			c.handleDiscardEvent()
		case "rekey":
			c.handleRekeyEvent()
		default:
			if err := handleUnknownEvent(c.busStream, command); err != nil { // nolint
				c.warning("handle bus command [%s] failed: %v. You may need to upgrade tssh.", command, err)
			}
		}
	}
}

func (c *SshUdpClient) handleQuitEvent() {
	var quitMsg quitMessage
	if err := recvMessage(c.busStream, &quitMsg); err != nil {
		c.warning("recv quit message failed: %v", err)
		return
	}
	c.quited.Store(true)
	c.debug("quit due to %s", quitMsg.Msg)
	if c.quitCallback != nil {
		go c.quitCallback(quitMsg.Msg)
	} else {
		c.warning("quit due to %s", quitMsg.Msg)
	}
}

func (c *SshUdpClient) handleExitEvent() {
	var exitMsg exitMessage
	if err := recvMessage(c.busStream, &exitMsg); err != nil {
		c.warning("recv exit message failed: %v", err)
		return
	}
	c.debug("session [%d] exiting with code: %d", exitMsg.ID, exitMsg.ExitCode)

	c.sessionMutex.Lock()
	defer c.sessionMutex.Unlock()

	udpSession, ok := c.sessionMap[exitMsg.ID]
	if !ok {
		c.warning("invalid or exited session id: %d", exitMsg.ID)
		return
	}
	udpSession.exit(exitMsg.ExitCode)

	delete(c.sessionMap, exitMsg.ID)
	c.exitWG.Done()
}

func (c *SshUdpClient) handleDebugEvent() {
	var dbgMsg debugMessage
	if err := recvMessage(c.busStream, &dbgMsg); err != nil {
		c.warning("recv debug message failed: %v", err)
		return
	}
	if !c.enableDebugging || c.clientDebugFunc == nil {
		return
	}
	if dbgMsg.Time == 0 {
		dbgMsg.Time = time.Now().UnixMilli()
	}
	c.clientDebugFunc(dbgMsg.Time, fmt.Sprintf("[server] %s", dbgMsg.Msg))
}

func (c *SshUdpClient) handleErrorEvent() {
	var errMsg errorMessage
	if err := recvMessage(c.busStream, &errMsg); err != nil {
		c.warning("recv error message failed: %v", err)
		return
	}
	c.warning("%s", errMsg.Msg)
}

func (c *SshUdpClient) handleChannelEvent() {
	var channelMsg channelMessage
	if err := recvMessage(c.busStream, &channelMsg); err != nil {
		c.warning("recv channel message failed: %v", err)
		return
	}
	c.channelMutex.Lock()
	defer c.channelMutex.Unlock()
	if ch, ok := c.channelMap[channelMsg.ChannelType]; ok {
		go func() {
			ch <- &sshUdpNewChannel{
				client:      c,
				channelType: channelMsg.ChannelType,
				id:          channelMsg.ID}
		}()
	} else {
		c.warning("channel [%s] has no handler", channelMsg.ChannelType)
	}
}

func (c *SshUdpClient) handleAliveEvent() {
	var aliveMsg aliveMessage
	if err := recvMessage(c.busStream, &aliveMsg); err != nil {
		c.warning("recv alive message failed: %v", err)
		return
	}

	c.activeAckChan <- aliveMsg.Time
}

func (c *SshUdpClient) handleDiscardEvent() {
	var msg discardMessage
	if err := recvMessage(c.busStream, &msg); err != nil {
		c.warning("recv discard message failed: %v", err)
		return
	}

	if c.discardCallback != nil && (len(msg.DiscardedInput) > 0 || msg.DiscardedOutputLines > 0 || msg.DiscardedOutputBytes > 0) {
		go c.discardCallback(msg.DiscardedInput, msg.DiscardedOutputLines, msg.DiscardedOutputBytes)
	}

	if len(msg.DiscardMarker) > 0 {
		c.sessionMutex.Lock()
		defer c.sessionMutex.Unlock()
		for _, sess := range c.sessionMap {
			sess.inputMarker.Store(&msg.DiscardMarker)
		}
	}
}

func (c *SshUdpClient) handleRekeyEvent() {
	var msg rekeyMessage
	if err := recvMessage(c.busStream, &msg); err != nil {
		c.warning("recv rekey message failed: %v", err)
		return
	}

	if err := c.protoClient.handleClientRekey(&msg); err != nil {
		c.warning("rekey failed: %v", err)
		return
	}
}

// SshUdpSession represents a connection to a remote command or shell
type SshUdpSession struct {
	id           uint64
	exitWG       sync.WaitGroup
	client       *SshUdpClient
	stream       Stream
	pty          bool
	height       int
	width        int
	envs         map[string]string
	started      bool
	closed       atomic.Bool
	stdin        *io.PipeReader
	stdout       *io.PipeWriter
	stderr       *io.PipeWriter
	code         int
	x11          *x11Request
	agent        *agentRequest
	inputMarker  atomic.Pointer[[]byte]
	outForwarder *clientOutputForwarder
	errForwarder *clientOutputForwarder
}

// Wait waits for the remote command to exit
func (s *SshUdpSession) Wait() error {
	s.exitWG.Wait()
	return nil
}

// Close closes the underlying network connection
func (s *SshUdpSession) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}

	if s.client.detached.Load() {
		return nil
	}

	isExited := func(timeout time.Duration) bool {
		done := make(chan struct{})
		go func() {
			s.exitWG.Wait()
			close(done)
		}()

		select {
		case <-done:
			return true
		case <-time.After(timeout):
			return false
		}
	}

	_, err := doWithTimeout(func() (int, error) {

		if isExited(100 * time.Millisecond) {
			err := s.stream.Close()
			return 0, err
		}

		s.client.debug("requesting exit session [%d]", s.id)
		if err := s.client.sendBusMessage("exit", exitMessage{ID: s.id}); err != nil {
			s.client.debug("exit session [%d] failed: %v", s.id, err)
			err := s.stream.Close()
			return 0, err
		}

		if isExited(350 * time.Millisecond) {
			s.client.debug("exit session [%d] wait completed", s.id)
		}

		err := s.stream.Close()
		return 0, err

	}, 500*time.Millisecond)

	if err != nil {
		s.client.debug("close session [%d] failed: %v", s.id, err)
	} else {
		s.client.debug("close session [%d] completed", s.id)
	}
	return err
}

// Shell starts a login shell on the remote host
func (s *SshUdpSession) Shell() error {
	msg := startMessage{
		ID:    s.id,
		Pty:   s.pty,
		Shell: true,
		Cols:  s.width,
		Rows:  s.height,
		Envs:  s.envs,
	}
	return s.startSession(&msg)
}

// Run runs cmd on the remote host
func (s *SshUdpSession) Run(cmd string) error {
	if err := s.Start(cmd); err != nil {
		return err
	}
	return s.Wait()
}

// Start runs cmd on the remote host
func (s *SshUdpSession) Start(cmd string) error {
	if strings.TrimSpace(cmd) == "" {
		return errors.New("start with empty command")
	}

	msg := startMessage{
		ID:    s.id,
		Pty:   s.pty,
		Shell: false,
		Cols:  s.width,
		Rows:  s.height,
		Envs:  s.envs,
	}

	if s.client.protoVersion >= kTsshdProtocolStartCommand {
		msg.Command = cmd
	} else {
		var err error
		var args []string
		if isWinPath(cmd) {
			args, err = shellwords.SplitBatch(cmd)
		} else {
			args, err = shlex.Split(cmd)
		}
		if err != nil {
			return fmt.Errorf("split start command [%s] failed: %w", cmd, err)
		}
		if len(args) == 0 || args[0] == "" {
			return fmt.Errorf("start command [%s] is empty", cmd)
		}
		msg.Name, msg.Args = args[0], args[1:]
	}

	return s.startSession(&msg)
}

func isWinPath(path string) bool {
	path = strings.TrimPrefix(strings.TrimSpace(path), `"`)

	if strings.HasPrefix(path, `\\`) {
		return true
	}

	return len(path) >= 2 && path[1] == ':' &&
		((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z'))
}

func (s *SshUdpSession) startSession(msg *startMessage) error {
	if s.started {
		return errors.New("session already started")
	}
	s.started = true
	if s.x11 != nil {
		msg.X11 = &x11RequestMessage{
			ChannelType:      kX11ChannelType,
			SingleConnection: s.x11.SingleConnection,
			AuthProtocol:     s.x11.AuthProtocol,
			AuthCookie:       s.x11.AuthCookie,
			ScreenNumber:     s.x11.ScreenNumber,
		}
	}
	if s.agent != nil {
		msg.Agent = &agentRequestMessage{
			ChannelType: kAgentChannelType,
		}
	}

	msg.Compression = s.client.compression
	if msg.Compression != "" {
		s.client.debug("session [%d] requested compression with %s", s.id, msg.Compression)
	}

	if err := sendMessage(s.stream, msg); err != nil {
		_ = s.stream.Close()
		return fmt.Errorf("send session message failed: %w", err)
	}
	if err := recvError(s.stream); err != nil {
		_ = s.stream.Close()
		return err
	}

	outStream, err := decompressOutput(msg.Compression, s.stream)
	if err != nil {
		_ = s.stream.Close()
		return fmt.Errorf("decompress stdout failed: %w", err)
	}
	s.stream = outStream

	if s.stdin != nil {
		go s.forwardInput()
	}
	if s.stdout != nil {
		s.outForwarder = s.newOutputForwarder("stdout", s.stream, s.stdout)
		s.exitWG.Go(func() { s.outForwarder.forward() })
	}
	return nil
}

func (s *SshUdpSession) forwardInput() {
	defer func() {
		s.client.debug("session [%d] stdin completed", s.id)
		_ = s.stdin.Close()

		if !s.client.detached.Load() {
			if err := s.stream.CloseWrite(); err != nil {
				s.client.debug("session [%d] close write failed: %v", s.id, err)
			}
		}
	}()

	buffer := make([]byte, 32*1024)
	for {
		n, err := s.stdin.Read(buffer)
		if n > 0 {
			buf := buffer[:n]

			if s.client.clientProxy.serverChecker.isTimeout() {
				if s.client.keepPendingInput.Load() {
					if s.client.clientProxy.serverChecker.waitUntilReconnected() != nil {
						s.client.debug("session [%d] server timeout and closed", s.id)
						return
					}
				} else {
					if enableDebugLogging.Load() {
						s.client.debug("discard input: %s", strconv.QuoteToASCII(string(buf)))
					}
					if s.client.discardCallback != nil {
						// Currently in timeout; no need for asynchronous call,
						// so call the discard callback synchronously without copying the buffer
						s.client.discardCallback(buf, 0, 0)
					}
					continue
				}
			}

			if marker := s.inputMarker.Swap(nil); marker != nil {
				if err := writeAll(s.stream, *marker); err != nil {
					return
				}
			}

			if err := writeAll(s.stream, buf); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *SshUdpSession) newOutputForwarder(name string, reader Stream, writer *io.PipeWriter) *clientOutputForwarder {
	return &clientOutputForwarder{
		name:   name,
		sess:   s,
		client: s.client,
		reader: reader,
		writer: writer,
	}
}

func (s *SshUdpSession) exit(code int) {
	s.code = code
	s.exitWG.Done()
}

// WindowChange informs the remote host about a terminal window dimension
// change to height rows and width columns.
func (s *SshUdpSession) WindowChange(height, width int) error {
	s.client.debug("session [%d] window change to (%d, %d)", s.id, width, height)
	s.height, s.width = height, width
	return s.client.sendBusMessage("resize", resizeMessage{
		ID:   s.id,
		Cols: width,
		Rows: height,
	})
}

// Setenv sets an environment variable that will be applied to any
// command executed by Shell or Run.
func (s *SshUdpSession) Setenv(name, value string) error {
	s.envs[name] = value
	return nil
}

// StdinPipe returns a pipe that will be connected to the
// remote command's standard input when the command starts.
func (s *SshUdpSession) StdinPipe() (io.WriteCloser, error) {
	if s.stdin != nil {
		return nil, errors.New("stdin already set")
	}
	reader, writer := io.Pipe()
	s.stdin = reader
	return writer, nil
}

// StdoutPipe returns a pipe that will be connected to the
// remote command's standard output when the command starts.
func (s *SshUdpSession) StdoutPipe() (io.Reader, error) {
	if s.stdout != nil {
		return nil, errors.New("stdout already set")
	}
	reader, writer := io.Pipe()
	s.stdout = writer
	return reader, nil
}

// StderrPipe returns a pipe that will be connected to the
// remote command's standard error when the command starts.
func (s *SshUdpSession) StderrPipe() (io.Reader, error) {
	if s.stderr != nil {
		return nil, errors.New("stderr already set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.client.connectTimeout)
	defer cancel()

	stream, err := s.client.newStream(ctx, "stderr", func(stream Stream) error {
		if err := sendMessage(stream, stderrMessage{ID: s.id}); err != nil {
			return fmt.Errorf("send stderr message failed: %w", err)
		}
		return recvError(stream)
	})

	if err != nil {
		return nil, err
	}

	errStream, err := decompressOutput(s.client.compression, stream)
	if err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("decompress stderr failed: %w", err)
	}

	reader, writer := io.Pipe()
	s.stderr = writer
	s.errForwarder = s.newOutputForwarder("stderr", errStream, s.stderr)
	s.exitWG.Go(func() { s.errForwarder.forward() })
	return reader, nil
}

// Output runs cmd on the remote host and returns its standard output.
func (s *SshUdpSession) Output(cmd string) ([]byte, error) {
	stdout, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := s.Start(cmd); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = buf.ReadFrom(stdout) })
	if err := s.Wait(); err != nil {
		return nil, err
	}
	wg.Wait()
	return buf.Bytes(), nil
}

// CombinedOutput runs cmd on the remote host and returns its combined
// standard output and standard error.
func (s *SshUdpSession) CombinedOutput(cmd string) ([]byte, error) {
	stdout, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := s.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := s.Start(cmd); err != nil {
		return nil, err
	}
	var outbuf bytes.Buffer
	var errbuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = outbuf.ReadFrom(stdout) })
	wg.Go(func() { _, _ = errbuf.ReadFrom(stderr) })
	if err := s.Wait(); err != nil {
		return nil, err
	}
	wg.Wait()
	outbuf.Write(errbuf.Bytes())
	return outbuf.Bytes(), nil
}

// RequestPty requests the association of a pty with the session on the remote host.
func (s *SshUdpSession) RequestPty(term string, height, width int, termmodes ssh.TerminalModes) error {
	s.pty = true
	s.envs["TERM"] = term
	s.height, s.width = height, width
	s.client.debug("session [%d] request pty size (%d, %d)", s.id, width, height)
	return nil
}

// SendRequest sends an out-of-band channel request on the SSH channel
// underlying the session.
func (s *SshUdpSession) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	switch name {
	case kX11RequestName:
		s.x11 = &x11Request{}
		if payload != nil {
			if err := ssh.Unmarshal(payload, s.x11); err != nil {
				return false, fmt.Errorf("unmarshal x11 request failed: %w", err)
			}
		}
		return true, nil
	case kAgentRequestName:
		s.agent = &agentRequest{}
		if payload != nil {
			if err := ssh.Unmarshal(payload, s.agent); err != nil {
				return false, fmt.Errorf("unmarshal agent request failed: %w", err)
			}
		}
		return true, nil
	default:
		return false, fmt.Errorf("ssh udp session SendRequest [%s] is not supported yet", name)
	}
}

// RequestSubsystem requests the association of a subsystem with the session on the remote host.
// A subsystem is a predefined command that runs in the background when the ssh session is initiated
func (s *SshUdpSession) RequestSubsystem(name string) error {
	msg := startMessage{
		ID:   s.id,
		Pty:  s.pty,
		Subs: name,
		Cols: s.width,
		Rows: s.height,
		Envs: s.envs,
	}
	return s.startSession(&msg)
}

// RedrawScreen forces the terminal application to repaint the screen.
// If discardPreviousOutput is true, any buffered output generated before
// the redraw will be discarded so that only the refreshed screen state
// is sent to the client.
func (s *SshUdpSession) RedrawScreen(discardPreviousOutput bool) error {
	if s.height <= 0 || s.width <= 0 {
		return fmt.Errorf("invalid terminal size: width=%d height=%d", s.width, s.height)
	}

	var marker []byte
	if discardPreviousOutput && s.client.protoVersion >= kTsshdProtocolOutputMarker {
		// The marker should not contain '\n' or '\r'.
		// Otherwise it may be split by the server's output caching logic,
		// causing part of the marker to be sent while the remaining bytes
		// are discarded together with cached output.
		bytes := make([]byte, 30)
		if _, err := rand.Read(bytes); err != nil {
			return fmt.Errorf("generate discard marker failed: %w", err)
		}
		marker = fmt.Appendf(nil, "[TSSHD-MARKER-%s]", base64.StdEncoding.EncodeToString(bytes))
		s.client.debug("discard previous output marker: %s", string(marker))

		if s.outForwarder != nil {
			s.outForwarder.marker.Store(&marker)
		}
		if s.errForwarder != nil {
			s.errForwarder.marker.Store(&marker)
		}
	}

	if err := s.client.sendBusMessage("resize", resizeMessage{
		ID:     s.id,
		Cols:   s.width,
		Rows:   s.height,
		Redraw: true,
		Marker: marker,
	}); err != nil {
		return fmt.Errorf("send redraw message failed: %w", err)
	}

	return nil
}

// GetTerminalWidth returns the width of the terminal
func (s *SshUdpSession) GetTerminalWidth() int {
	return s.width
}

// GetExitCode returns exit code if exists
func (s *SshUdpSession) GetExitCode() int {
	return s.code
}

// GetID returns the unique session ID
func (s *SshUdpSession) GetID() uint64 {
	return s.id
}

// Attach attaches to an existing session with the given ID
func (s *SshUdpSession) Attach(id uint64) error {
	s.client.sessionMutex.Lock()
	s.client.sessionMap[id] = s
	delete(s.client.sessionMap, s.id)
	s.client.sessionMutex.Unlock()

	s.client.debug("session [%d] attach to [%d]", s.id, id)

	msg := startMessage{
		ID:     id,
		ErrID:  s.id,
		Pty:    s.pty,
		Attach: true,
		Cols:   s.width,
		Rows:   s.height,
	}

	s.id = id

	return s.startSession(&msg)
}

type sshUdpListener struct {
	client   *SshUdpClient
	stream   Stream
	closed   atomic.Bool
	tcpAddr  *net.TCPAddr
	unixAddr *net.UnixAddr
}

func (l *sshUdpListener) Accept() (net.Conn, error) {
	var msg acceptMessage
	if err := recvMessage(l.stream, &msg); err != nil {
		return nil, fmt.Errorf("recv accept message failed: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), l.client.connectTimeout)
	defer cancel()

	stream, err := l.client.newStream(ctx, "accept", func(stream Stream) error {
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send accept message failed: %w", err)
		}
		return recvError(stream)
	})

	if err != nil {
		return nil, err
	}

	l.client.exitWG.Add(1)
	return &sshUdpConn{Stream: stream, client: l.client}, nil
}

func (l *sshUdpListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := l.stream.Close()
	l.client.exitWG.Done()
	return err
}

func (l *sshUdpListener) Addr() net.Addr {
	if l.tcpAddr != nil {
		return l.tcpAddr
	}
	if l.unixAddr != nil {
		return l.unixAddr
	}
	return nil
}

type sshUdpConn struct {
	Stream
	rAddr  *net.TCPAddr
	client *SshUdpClient
	closed atomic.Bool
}

func (c *sshUdpConn) Write(buf []byte) (int, error) {
	if c.client.clientProxy.serverChecker.isTimeout() {
		if err := c.client.clientProxy.serverChecker.waitUntilReconnected(); err != nil {
			return 0, fmt.Errorf("server timeout and closed: %w", err)
		}
	}
	return c.Stream.Write(buf)
}

func (c *sshUdpConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := c.Stream.Close()
	c.client.exitWG.Done()
	return err
}

func (c *sshUdpConn) RemoteAddr() net.Addr {
	if c.rAddr != nil {
		return c.rAddr
	}
	return c.Stream.RemoteAddr()
}

type sshUdpNewChannel struct {
	client      *SshUdpClient
	channelType string
	id          uint64
}

func (c *sshUdpNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.client.connectTimeout)
	defer cancel()

	stream, err := c.client.newStream(ctx, "accept", func(stream Stream) error {
		if err := sendMessage(stream, &acceptMessage{ID: c.id}); err != nil {
			return fmt.Errorf("send accept message failed: %w", err)
		}
		return recvError(stream)
	})

	if err != nil {
		return nil, nil, err
	}

	c.client.exitWG.Add(1)
	return &sshUdpChannel{Stream: stream, client: c.client}, nil, nil
}

func (c *sshUdpNewChannel) Reject(reason ssh.RejectionReason, message string) error {
	return errors.New("ssh udp new channel Reject is not supported yet")
}

func (c *sshUdpNewChannel) ChannelType() string {
	return c.channelType
}

func (c *sshUdpNewChannel) ExtraData() []byte {
	return nil
}

type sshUdpChannel struct {
	Stream
	client *SshUdpClient
	closed atomic.Bool
}

func (c *sshUdpChannel) Write(buf []byte) (int, error) {
	if c.client.clientProxy.serverChecker.isTimeout() {
		if err := c.client.clientProxy.serverChecker.waitUntilReconnected(); err != nil {
			return 0, fmt.Errorf("server timeout and closed: %w", err)
		}
	}
	return c.Stream.Write(buf)
}

func (c *sshUdpChannel) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := c.Stream.Close()
	c.client.exitWG.Done()
	return err
}

func (c *sshUdpChannel) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	return false, errors.New("ssh udp channel SendRequest is not supported yet")
}

func (c *sshUdpChannel) Stderr() io.ReadWriter {
	c.client.warning("ssh udp channel Stderr is not supported yet")
	return nil
}

type sshUdpPacketConn struct {
	*packetConn
	client *SshUdpClient
	closed atomic.Bool
}

func (c *sshUdpPacketConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := c.packetConn.Close()
	c.client.exitWG.Done()
	return err
}

type sshUdpPacketListener struct {
	client   *SshUdpClient
	stream   Stream
	closed   atomic.Bool
	udpAddr  *net.UDPAddr
	unixAddr *net.UnixAddr
}

func (l *sshUdpPacketListener) AcceptUDP() (PacketConn, error) {
	var msg acceptUdpMessage
	if err := recvMessage(l.stream, &msg); err != nil {
		return nil, fmt.Errorf("recv accept udp message failed: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), l.client.connectTimeout)
	defer cancel()

	var conn *packetConn

	_, err := l.client.newStream(ctx, "accept-udp", func(stream Stream) error {
		conn = newPacketConn(stream, msg.ID, l.client.protoClient.getUdpForwarder(), l.client.clientProxy.serverChecker)
		if err := sendMessage(stream, &msg); err != nil {
			return fmt.Errorf("send accept udp message failed: %w", err)
		}
		return recvError(stream)
	})

	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}

	l.client.exitWG.Add(1)
	return &sshUdpPacketConn{packetConn: conn, client: l.client}, nil
}

func (l *sshUdpPacketListener) LocalAddr() net.Addr {
	if l.udpAddr != nil {
		return l.udpAddr
	}
	if l.unixAddr != nil {
		return l.unixAddr
	}
	return nil
}

func (l *sshUdpPacketListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := l.stream.Close()
	l.client.exitWG.Done()
	return err
}
