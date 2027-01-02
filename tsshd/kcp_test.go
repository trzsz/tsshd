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
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trzsz/smux"
	"github.com/xtaci/kcp-go/v5"
)

func TestKCP_PassSaltValidation(t *testing.T) {
	opts := &UdpClientOptions{ServerInfo: &ServerInfo{ProtoVer: kTsshdProtocol}}
	svrConn := listenRandomUDP(t)
	defer func() { _ = svrConn.Close() }()

	// Start KCP server
	crypto, err := newKcpServerCrypto(opts.ServerInfo, false)
	if err != nil {
		t.Fatalf("newKcpServerCrypto failed: %v", err)
	}
	setTestClientHello(t, crypto)
	listener, err := listenKCP(svrConn, crypto)
	if err != nil {
		t.Fatalf("listenKCP failed: %v", err)
	}
	defer func() { _ = listener.Close() }()

	serverErrCh := make(chan error, 1)
	clientErrCh := make(chan error, 1)

	go func() {
		defer close(serverErrCh)

		// The server intentionally accepts ONLY ONCE.
		// If an invalid client is accepted here, the valid case must fail later.
		conn, err := listener.AcceptKCP()
		if err != nil {
			serverErrCh <- fmt.Errorf("server accept failed: %w", err)
			return
		}
		defer func() { _ = conn.Close() }()

		// Immediately close any additional accepted connections so that
		// only the intended connection is used in this test.
		go func() {
			for {
				if conn, err := listener.AcceptKCP(); err == nil {
					_ = conn.Close()
				} else {
					return
				}
			}
		}()

		// build smux server
		session, err := smux.Server(conn, &smuxConfig)
		if err != nil {
			serverErrCh <- fmt.Errorf("smux server failed: %w", err)
			return
		}
		defer func() { _ = session.Close() }()

		// accept one stream
		stream, err := session.AcceptStream()
		if err != nil {
			serverErrCh <- fmt.Errorf("accept stream failed: %w", err)
			return
		}
		defer func() { _ = stream.Close() }()

		// stream echo loop
		buf := make([]byte, 1024)
		for {
			n, err := stream.Read(buf)
			if err != nil {
				if IsClosedError(err) {
					return
				}
				serverErrCh <- fmt.Errorf("server read failed: %w", err)
				return
			}
			if _, err := stream.Write(buf[:n]); err != nil {
				serverErrCh <- fmt.Errorf("server write failed: %w", err)
				return
			}
		}
	}()

	go func() {
		defer close(clientErrCh)

		// ---------- Case 1: invalid pass/salt (swap) ----------
		// The client may believe it has connected successfully.
		// We intentionally do NOT assert failure here.
		cliConn1 := listenRandomUDP(t)
		defer func() { _ = cliConn1.Close() }()
		illegalOpts := &UdpClientOptions{ServerInfo: &ServerInfo{
			ProtoVer: kTsshdProtocol, Pass: opts.ServerInfo.Salt, Salt: opts.ServerInfo.Pass}}
		illegalClient, err := newKcpClient(illegalOpts, nil, cliConn1, svrConn.LocalAddr())
		if err == nil {
			defer func() { _ = illegalClient.Close() }()
			// Try to open a smux stream with a short timeout.
			// If this unexpectedly succeeds, it will consume the server's
			// single Accept slot and cause Case 2 to fail, exposing a bug.
			_, _ = doWithTimeout(func() (*smux.Stream, error) {
				return illegalClient.session.OpenStream()
			}, 200*time.Millisecond)
		}

		// ---------- Case 2: valid pass/salt ----------
		cliConn2 := listenRandomUDP(t)
		defer func() { _ = cliConn2.Close() }()
		client, err := newKcpClient(opts, nil, cliConn2, svrConn.LocalAddr())
		if err != nil {
			clientErrCh <- fmt.Errorf("valid pass/salt should succeed: %v", err)
			return
		}
		defer func() { _ = client.Close() }()

		// open stream and verify echo
		stream, err := doWithTimeout(func() (*smux.Stream, error) {
			return client.session.OpenStream()
		}, 200*time.Millisecond)
		if err != nil {
			clientErrCh <- fmt.Errorf("client open stream failed: %v", err)
			return
		}
		defer func() { _ = stream.Close() }()

		data := []byte("hello kcp")
		if _, err := stream.Write(data); err != nil {
			clientErrCh <- fmt.Errorf("client write failed: %v", err)
			return
		}

		echo := make([]byte, len(data))
		if _, err := io.ReadFull(stream, echo); err != nil {
			clientErrCh <- fmt.Errorf("client read failed: %v", err)
			return
		}
		if !bytes.Equal(data, echo) {
			clientErrCh <- errors.New("echo mismatch")
			return
		}
	}()

	// The test should complete cleanly without unexpected errors.
	select {
	case err := <-serverErrCh:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case err := <-clientErrCh:
		if err != nil {
			t.Fatalf("client error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("test timeout")
	}
}

func TestKCP_OOB(t *testing.T) {
	const kMTU = 1400
	opts := &UdpClientOptions{ServerInfo: &ServerInfo{ProtoVer: kTsshdProtocol, MTU: kMTU}}
	svrConn := listenRandomUDP(t)
	defer func() { _ = svrConn.Close() }()

	// Start KCP server
	crypto, err := newKcpServerCrypto(opts.ServerInfo, false)
	if err != nil {
		t.Fatalf("newKcpServerCrypto failed: %v", err)
	}
	setTestClientHello(t, crypto)
	listener, err := listenKCP(svrConn, crypto)
	if err != nil {
		t.Fatalf("listenKCP failed: %v", err)
	}
	defer func() { _ = listener.Close() }()

	var errOnce sync.Once
	var testFailed atomic.Bool
	errCh := make(chan error, 1)
	reportError := func(err error) {
		errOnce.Do(func() {
			errCh <- err
			testFailed.Store(true)
		})
	}

	go func() {
		// accept one connection
		conn, err := listener.AcceptKCP()
		if err != nil {
			reportError(fmt.Errorf("server accept failed: %w", err))
			return
		}
		defer func() { _ = conn.Close() }()

		if !conn.SetMtu(kMTU) {
			reportError(fmt.Errorf("server failed to set MTU to %d", kMTU))
			return
		}

		// register OOB callback, echo back received OOB data immediately
		err = conn.SetOOBHandler(func(buf []byte) {
			if err := conn.SendOOB(buf); err != nil {
				reportError(fmt.Errorf("server failed to echo OOB payload: %w", err))
			}
		})
		if err != nil {
			reportError(fmt.Errorf("set oob handler failed: %w", err))
			return
		}

		// build smux server
		session, err := smux.Server(conn, &smuxConfig)
		if err != nil {
			reportError(fmt.Errorf("smux server failed: %w", err))
			return
		}
		defer func() { _ = session.Close() }()

		// accept one stream
		stream, err := session.AcceptStream()
		if err != nil {
			reportError(fmt.Errorf("accept stream failed: %w", err))
			return
		}
		defer func() { _ = stream.Close() }()

		// stream echo loop
		buf := make([]byte, 32*1024)
		for {
			n, err := stream.Read(buf)
			if err != nil {
				if IsClosedError(err) {
					return
				}
				reportError(fmt.Errorf("server read failed: %w", err))
				return
			}
			if _, err := stream.Write(buf[:n]); err != nil {
				reportError(fmt.Errorf("server write failed: %w", err))
				return
			}
		}
	}()

	var wg sync.WaitGroup
	cliConn := listenRandomUDP(t)
	defer func() { _ = cliConn.Close() }()
	client, err := newKcpClient(opts, nil, cliConn, svrConn.LocalAddr())
	if err != nil {
		t.Fatalf("new kcp client failed: %v", err)
	}

	size := client.conn.GetOOBMaxSize()
	if size < 1000 {
		t.Fatalf("unexpectedly small max OOB size: %d", size)
	}

	sizePlus1 := size + 1
	counts := make([]atomic.Int32, sizePlus1)

	// registers OOB callback to validate echoed OOB data content and length
	err = client.conn.SetOOBHandler(func(buf []byte) {
		for i, b := range buf {
			if b != byte(i) {
				reportError(fmt.Errorf("OOB echo payload mismatch at offset %d: expected %d, got %d", i, byte(i), b))
				return
			}
		}
		if len(buf) >= len(counts) {
			reportError(fmt.Errorf("unexpected OOB payload length: %d", len(buf)))
			return
		}
		counts[len(buf)].Add(1)
	})
	if err != nil {
		t.Fatalf("set oob handler failed: %v", err)
	}

	data := make([]byte, size)
	for i := range len(data) {
		data[i] = byte(i)
	}

	var oobDone atomic.Bool

	wg.Go(func() {
		// stress test for normal data channel to ensure main channel does not affect OOB
		stream, err := client.session.OpenStream()
		if err != nil {
			reportError(fmt.Errorf("client open stream failed: %v", err))
			return
		}
		defer func() { _ = stream.Close() }()

		for !oobDone.Load() && !testFailed.Load() {
			if _, err := stream.Write(data); err != nil {
				reportError(fmt.Errorf("client write failed: %v", err))
				return
			}

			echo := make([]byte, len(data))
			if _, err := io.ReadFull(stream, echo); err != nil {
				reportError(fmt.Errorf("client read failed: %v", err))
				return
			}
			if !bytes.Equal(data, echo) {
				reportError(fmt.Errorf("stream echo mismatch"))
				return
			}
		}
	})

	wg.Go(func() {
		defer oobDone.Store(true)
		for range 1000 {
			if testFailed.Load() {
				return
			}
			// send OOB data of varying lengths in a loop, content is [0,1,2,...]
			for i := range 5 * sizePlus1 {
				if testFailed.Load() {
					return
				}
				j := i % sizePlus1
				if counts[j].Load() > 0 {
					continue
				}
				if err := client.conn.SendOOB(data[:j]); err != nil {
					reportError(fmt.Errorf("client failed to send OOB payload: %v", err))
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
			var missing bool
			for i := range counts {
				if counts[i].Load() == 0 {
					missing = true
					break
				}
			}
			if !missing {
				return
			}
		}
	})

	clientDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(clientDone)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("test error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("test timeout")
	case <-clientDone:
		select {
		case err := <-errCh:
			t.Fatalf("test error: %v", err)
		default:
		}
	}

	// check that all lengths of OOB data are correctly echoed back
	for i := range counts {
		if counts[i].Load() == 0 {
			t.Errorf("missing OOB echo for payload length %d", i)
		}
	}
}

// setTestClientHello stands in for the proxy authentication, which is skipped
// by the tests that connect a KCP client to a KCP listener directly.
func setTestClientHello(t *testing.T, crypto *rotatingCrypto) {
	t.Helper()
	if err := crypto.setClientHello(kTsshdProtocol, 0, nil); err != nil {
		t.Fatalf("setClientHello failed: %v", err)
	}
}

func runKcpEchoTest(t *testing.T, listener *kcp.Listener, client *kcpClient) {
	const kTestSize = 100
	serverErrCh := make(chan error, 1)
	clientErrCh := make(chan error, 1)

	// ---------- server ----------
	go func() {
		defer close(serverErrCh)

		conn, err := listener.AcceptKCP()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer func() { _ = conn.Close() }()

		session, err := smux.Server(conn, &smuxConfig)
		if err != nil {
			serverErrCh <- err
			return
		}
		defer func() { _ = session.Close() }()

		stream, err := session.AcceptStream()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer func() { _ = stream.Close() }()

		buf := make([]byte, 1024)

		for i := 1; i <= kTestSize; i++ {
			n, err := stream.Read(buf)
			if err != nil {
				serverErrCh <- err
				return
			}

			if _, err := stream.Write(buf[:n]); err != nil {
				serverErrCh <- err
				return
			}
		}

		// Keep the connection open until the client has verified the last echo.
		if _, err := stream.Read(buf); err != io.EOF {
			serverErrCh <- fmt.Errorf("expected the client to close the stream, got: %v", err)
		}
	}()

	// ---------- client ----------
	go func() {
		defer close(clientErrCh)

		session := client.session

		stream, err := session.OpenStream()
		if err != nil {
			clientErrCh <- err
			return
		}
		defer func() { _ = stream.Close() }()

		for size := 1; size <= kTestSize; size++ {
			msg := make([]byte, size)
			for i := range msg {
				msg[i] = byte(i % 256)
			}

			if _, err := stream.Write(msg); err != nil {
				clientErrCh <- err
				return
			}

			buf := make([]byte, size)
			if _, err := io.ReadFull(stream, buf); err != nil {
				clientErrCh <- err
				return
			}

			if !bytes.Equal(msg, buf) {
				clientErrCh <- fmt.Errorf("echo mismatch size=%d", size)
				return
			}
		}
	}()

	// Wait for both sides, so that the client has verified every echo.
	timeout := time.After(3 * time.Second)
	for serverErrCh != nil || clientErrCh != nil {
		select {
		case err, ok := <-serverErrCh:
			if ok {
				t.Fatalf("server error: %v", err)
			}
			serverErrCh = nil
		case err, ok := <-clientErrCh:
			if ok {
				t.Fatalf("client error: %v", err)
			}
			clientErrCh = nil
		case <-timeout:
			t.Fatalf("kcp echo test timeout")
		}
	}
}

func TestKCP_EchoBasic(t *testing.T) {
	opts := &UdpClientOptions{ServerInfo: &ServerInfo{ProtoVer: kTsshdProtocol}}

	svrConn := listenRandomUDP(t)
	defer func() { _ = svrConn.Close() }()

	crypto, err := newKcpServerCrypto(opts.ServerInfo, false)
	if err != nil {
		t.Fatalf("newKcpServerCrypto failed: %v", err)
	}
	setTestClientHello(t, crypto)
	listener, err := listenKCP(svrConn, crypto)
	if err != nil {
		t.Fatalf("listenKCP failed: %v", err)
	}
	defer func() { _ = listener.Close() }()

	cliConn := listenRandomUDP(t)
	defer func() { _ = cliConn.Close() }()

	client, err := newKcpClient(opts, nil, cliConn, svrConn.LocalAddr())
	if err != nil {
		t.Fatalf("newKcpClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	runKcpEchoTest(t, listener, client)
}

type proxyWithCrypto struct {
	t      *testing.T
	conn   net.PacketConn
	crypto *rotatingCrypto
}

func (p *proxyWithCrypto) ReadFrom(buf []byte) (n int, addr net.Addr, err error) {
	n, addr, err = p.conn.ReadFrom(buf)
	if err != nil {
		return
	}
	n, err = p.crypto.openPacket(buf[:n])
	return
}

func (p *proxyWithCrypto) WriteTo(buf []byte, addr net.Addr) (n int, err error) {
	buf, err = p.crypto.sealPacket(buf, true)
	if err != nil {
		return 0, err
	}
	return p.conn.WriteTo(buf, addr)
}

func (p *proxyWithCrypto) Close() error                       { return p.conn.Close() }
func (p *proxyWithCrypto) LocalAddr() net.Addr                { return p.conn.LocalAddr() }
func (p *proxyWithCrypto) SetDeadline(t time.Time) error      { return p.conn.SetDeadline(t) }
func (p *proxyWithCrypto) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *proxyWithCrypto) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }

func TestKCP_DelegatedCrypto(t *testing.T) {
	opts := &UdpClientOptions{ServerInfo: &ServerInfo{ProtoVer: kTsshdProtocol}}

	svrConn := listenRandomUDP(t)
	defer func() { _ = svrConn.Close() }()

	proxy := &proxyWithCrypto{t: t, conn: svrConn}
	crypto, err := newKcpServerCrypto(opts.ServerInfo, true)
	if err != nil {
		t.Fatalf("newKcpServerCrypto failed: %v", err)
	}

	proxy.crypto = newServerCrypto(crypto.keyPass, crypto.keySalt, false)
	setTestClientHello(t, proxy.crypto)

	listener, err := listenKCP(proxy, crypto)
	if err != nil {
		t.Fatalf("listenKCP failed: %v", err)
	}
	defer func() { _ = listener.Close() }()

	oriClientDebugFn, oriEnableDebugLogging := clientDebugFn.Load(), enableDebugLogging.Load()
	defer func() {
		clientDebugFn.Store(oriClientDebugFn)
		enableDebugLogging.Store(oriEnableDebugLogging)
	}()

	var debugCalled, kcpMemUnexpected atomic.Bool
	debugFn := func(_ int64, msg string) {
		debugCalled.Store(true)
		if strings.Contains(msg, kcpMemLayoutUnexpected) {
			kcpMemUnexpected.Store(true)
		}
	}
	clientDebugFn.Store(&debugFn)

	enableDebugLogging.Store(true)
	debug("call clientDebugFn")
	if !debugCalled.Load() {
		t.Fatalf("expected clientDebugFn to be called but it was not")
	}

	cliConn := listenRandomUDP(t)
	defer func() { _ = cliConn.Close() }()

	client, err := newKcpClient(opts, nil, cliConn, svrConn.LocalAddr())
	if err != nil {
		t.Fatalf("newKcpClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	runKcpEchoTest(t, listener, client)

	if kcpMemUnexpected.Load() {
		t.Fatalf("unexpected KCP crypto memory layout detected")
	}
}

type reflectedPacket struct {
	buf  []byte
	addr net.Addr
}

// reflectingConn sends every packet written by the server back to the server,
// as if it came from the client address, like someone who can observe the
// traffic and spoof the client address would do.
type reflectingConn struct {
	net.PacketConn
	packets chan reflectedPacket
	// reflecting is true while the server handles a reflected packet. The
	// KCP listener reads and opens the packets one by one in a single loop.
	reflecting atomic.Bool
	reflected  atomic.Int64
	accepted   atomic.Int64
}

func (c *reflectingConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.packets:
		c.reflecting.Store(true)
		c.reflected.Add(1)
		return copy(buf, packet.buf), packet.addr, nil
	default:
		c.reflecting.Store(false)
		return c.PacketConn.ReadFrom(buf)
	}
}

func (c *reflectingConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	select {
	case c.packets <- reflectedPacket{bytes.Clone(buf), addr}:
	default:
	}
	return c.PacketConn.WriteTo(buf, addr)
}

// onPacketAccepted is called by the server crypto for every packet it accepts.
func (c *reflectingConn) onPacketAccepted() {
	if c.reflecting.Load() {
		c.accepted.Add(1)
	}
}

func TestKCP_RejectReflectedPackets(t *testing.T) {
	opts := &UdpClientOptions{ServerInfo: &ServerInfo{ProtoVer: kTsshdProtocol}}

	svrConn := &reflectingConn{PacketConn: listenRandomUDP(t), packets: make(chan reflectedPacket, 1024)}
	defer func() { _ = svrConn.Close() }()

	crypto, err := newKcpServerCrypto(opts.ServerInfo, false)
	if err != nil {
		t.Fatalf("newKcpServerCrypto failed: %v", err)
	}
	setTestClientHello(t, crypto)
	crypto.onPacketAccepted = svrConn.onPacketAccepted

	listener, err := listenKCP(svrConn, crypto)
	if err != nil {
		t.Fatalf("listenKCP failed: %v", err)
	}
	defer func() { _ = listener.Close() }()

	cliConn := listenRandomUDP(t)
	defer func() { _ = cliConn.Close() }()

	client, err := newKcpClient(opts, nil, cliConn, svrConn.LocalAddr())
	if err != nil {
		t.Fatalf("newKcpClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// The echo is corrupted if the server takes its own packets as client input.
	runKcpEchoTest(t, listener, client)

	if svrConn.reflected.Load() == 0 {
		t.Fatal("no packet was reflected to the server")
	}
	if accepted := svrConn.accepted.Load(); accepted != 0 {
		t.Fatalf("server accepted %d of its own %d reflected packets", accepted, svrConn.reflected.Load())
	}
}
