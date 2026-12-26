/*
MIT License

Copyright (c) 2024-2026 The Trzsz SSH Authors.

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
	"crypto/ecdsa"
	"crypto/elliptic"
	crypto_rand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	math_rand "math/rand"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/trzsz/quic-go"
	"github.com/trzsz/smux"
	"github.com/xtaci/kcp-go/v5"
)

const (
	kUdpModeKCP  = "KCP"
	kUdpModeQUIC = "QUIC"
)

const (
	kProxyModeTCP = "TCP"
)

const kDefaultPortRange = "61001-61999"

const (
	kDefaultMTU = 1400

	// 1 /* type byte */ + 20 /* maximum connection ID length */ + 16 /* tag size */
	kQuicShortHeaderSize = 37
)

var quicConfig = quic.Config{
	HandshakeIdleTimeout: 30 * time.Second,
	MaxIdleTimeout:       365 * 24 * time.Hour,
	EnableDatagrams:      true,
}

var smuxConfig = smux.Config{
	Version:           2,
	KeepAliveDisabled: true,
	MaxFrameSize:      48 * 1024,
	MaxReceiveBuffer:  20 * 1024 * 1024,

	// Smaller MaxStreamBuffer may reduce throughput on high-latency networks.
	// Larger MaxStreamBuffer may slow recovery after reconnection when the server has accumulated a large amount of output.
	MaxStreamBuffer: 512 * 1024,
}

type protocolServer interface {
	reset()
	Close() error
	getUdpForwarder() *udpForwarder
}

type kcpServer struct {
	conn      *kcp.UDPSession
	session   *smux.Session
	forwarder *udpForwarder
}

func (s *kcpServer) reset() {
	s.conn.ResetRTO()
}

func (s *kcpServer) Close() error {
	s.forwarder.Close()
	return s.session.Close()
}

func (s *kcpServer) getUdpForwarder() *udpForwarder {
	return s.forwarder
}

type quicServer struct {
	conn      *quic.Conn
	forwarder *udpForwarder
}

func (s *quicServer) reset() {
	s.conn.ResetPTO()
}

func (s *quicServer) Close() error {
	s.forwarder.Close()
	return s.conn.CloseWithError(0, "")
}

func (s *quicServer) getUdpForwarder() *udpForwarder {
	return s.forwarder
}

func initServer(args *tsshdArgs) (*ServerInfo, string, error) {
	conn, port, err := listenOnFreePort(args)
	if err != nil {
		return nil, "", err
	}

	if enableDebugLogging.Load() {
		debug("tsshd listening: pid=%d, port=%d", os.Getpid(), port)
	}

	info := &ServerInfo{
		ServerVer: kTsshdVersion,
		ProtoVer:  kTsshdProtocol,
		Port:      port,
		MTU:       args.MTU,
	}

	proxy, err := startServerProxy(args, info, conn)
	if err != nil {
		return nil, "", err
	}

	if args.KCP {
		listener, err := listenKCP(proxy, proxy.kcpCrypto)
		if err != nil {
			return nil, "", err
		}

		addOnExitFunc(func() { _ = listener.Close() })
		go serveKCP(args, proxy, listener)
	} else {
		listener, initialPacketSize, err := listenQUIC(proxy, info, args.MTU)
		if err != nil {
			return nil, "", err
		}
		addOnExitFunc(func() { _ = listener.Close() })
		go serveQUIC(args, proxy, listener, initialPacketSize)
	}

	infoStr, err := json.Marshal(info)
	if err != nil {
		return nil, "", fmt.Errorf("json marshal failed: %v", err)
	}

	return info, string(infoStr), nil
}

func parsePortRanges(tsshdPort string) [][2]uint16 {
	var ranges [][2]uint16

	addPortRange := func(lowPort string, highPort *string) {
		low, err := strconv.ParseUint(lowPort, 10, 16)
		if err != nil || low == 0 {
			warning("tsshd port [%s] invalid: port [%s] is not a value in [1, 65535]", tsshdPort, lowPort)
			return
		}
		high := low
		if highPort != nil {
			high, err = strconv.ParseUint(*highPort, 10, 16)
			if err != nil || high == 0 {
				warning("tsshd port [%s] invalid: port [%s] is not a value in [1, 65535]", tsshdPort, *highPort)
				return
			}
		}
		if low > high {
			warning("tsshd port [%s] invalid: port range [%d-%d] is invalid (low > high)", tsshdPort, low, high)
			return
		}
		ranges = append(ranges, [2]uint16{uint16(low), uint16(high)})
	}

	for seg := range strings.SplitSeq(tsshdPort, ",") {
		tokens := strings.Fields(seg)
		k := -1
		for i := 0; i < len(tokens); i++ {
			token := tokens[i]
			// Case 1: combined form like "8000-9000"
			if strings.Contains(token, "-") && token != "-" {
				parts := strings.Split(token, "-")
				if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
					warning("tsshd port [%s] invalid: malformed port range [%s]", tsshdPort, token)
					continue
				}
				addPortRange(parts[0], &parts[1])
				continue
			}
			// Case 2: single "-"
			if token == "-" {
				if i == 0 || i+1 >= len(tokens) || i-1 <= k {
					warning("tsshd port [%s] invalid: '-' must appear between two ports", tsshdPort)
					i++
					continue
				}
				addPortRange(tokens[i-1], &tokens[i+1])
				k = i + 1
				i++ // skip high
				continue
			}
			// Case 3: part of a range: skip (handled by '-')
			if i+1 < len(tokens) && tokens[i+1] == "-" {
				continue
			}
			// Case 4: plain number
			if i > 0 && tokens[i-1] == "-" {
				warning("tsshd port [%s] invalid: malformed port range [- %s]", tsshdPort, token)
				continue
			}
			addPortRange(token, nil)
		}
	}

	return ranges
}

// canListenOnIP is a variable for tests.
var canListenOnIP = func(args *tsshdArgs, ip netip.Addr) bool {
	var err error
	var conn io.Closer
	addr := netip.AddrPortFrom(ip, 0)
	if args.TCP {
		conn, err = net.ListenTCP(ipNetwork("tcp", ip), net.TCPAddrFromAddrPort(addr))
	} else {
		conn, err = net.ListenUDP(ipNetwork("udp", ip), net.UDPAddrFromAddrPort(addr))
	}
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// getInterfaceAddrs returns all interface addresses. Only link-local ones get a
// zone, because Windows can't bind ::1 with one. It is a variable for tests.
var getInterfaceAddrs = func() []netip.Addr {
	var ips []netip.Addr

	addAddr := func(addr netip.Addr, zone string) {
		if !addr.IsValid() {
			return
		}
		addr = addr.Unmap()
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			addr = addr.WithZone(zone)
		}
		ips = append(ips, addr)
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}

	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			switch v := addr.(type) {
			case *net.IPNet:
				if ip, ok := netip.AddrFromSlice(v.IP); ok {
					addAddr(ip, iface.Name)
				}
			case *net.IPAddr:
				if ip, ok := netip.AddrFromSlice(v.IP); ok {
					addAddr(ip, iface.Name)
				}
			}
		}
	}

	return ips
}

// ipNetwork returns "udp4", "udp6", "tcp4" or "tcp6".
func ipNetwork(network string, ip netip.Addr) string {
	if ip.Is4() {
		return network + "4"
	}
	return network + "6"
}

type listenAddr struct {
	ip netip.Addr
	// Set for a wildcard UDP socket that replies from the contacted address.
	replySource bool
	// Interface addresses to test on the port before a wildcard TCP listen.
	// On macOS and BSD the wildcard listen succeeds even when another process
	// holds one of them on that port, and that process gets its connections.
	probes []netip.Addr
}

func getListenAddrs(args *tsshdArgs) ([]listenAddr, error) {
	var addrs []listenAddr
	ipv4Only := args.IPv4 && !args.IPv6
	ipv6Only := !args.IPv4 && args.IPv6
	if !ipv6Only {
		addrs = append(addrs, getFamilyListenAddrs(args, netip.IPv4Unspecified())...)
	}
	if !ipv4Only {
		addrs = append(addrs, getFamilyListenAddrs(args, netip.IPv6Unspecified())...)
	}
	if len(addrs) == 0 {
		return nil, errors.New("no address can be listened on")
	}
	return addrs, nil
}

func getFamilyListenAddrs(args *tsshdArgs, wildcard netip.Addr) []listenAddr {
	if !args.TCP && canSelectReplySource(ipNetwork("udp", wildcard)) {
		return []listenAddr{{ip: wildcard, replySource: true}}
	}

	var ips []netip.Addr
	for _, ip := range getInterfaceAddrs() {
		if ip.Is4() == wildcard.Is4() && canListenOnIP(args, ip) {
			ips = append(ips, ip)
		}
	}

	// TCP replies always come from the address the client connected to. UDP
	// replies don't, so without a way to choose the source address, UDP
	// listens on each address.
	if !args.TCP && len(ips) > 0 {
		addrs := make([]listenAddr, 0, len(ips))
		for _, ip := range ips {
			addrs = append(addrs, listenAddr{ip: ip})
		}
		return addrs
	}

	if canListenOnIP(args, wildcard) {
		addr := listenAddr{ip: wildcard}
		if args.TCP {
			addr.probes = ips
		}
		return []listenAddr{addr}
	}
	return nil
}

func listenOnFreePort(args *tsshdArgs) (frontendConnection, int, error) {
	return listenOnFreePortWithRandom(args, math_rand.Intn)
}

func listenOnFreePortWithRandom(args *tsshdArgs, randomIntn func(int) int) (frontendConnection, int, error) {
	tsshdPort := args.Port
	if tsshdPort == "" {
		tsshdPort = kDefaultPortRange
	}
	portRanges := parsePortRanges(tsshdPort)
	if len(portRanges) == 0 {
		return nil, 0, fmt.Errorf("no available port in [%s]", tsshdPort)
	}
	if len(portRanges) > 1 {
		math_rand.Shuffle(len(portRanges), func(i, j int) {
			portRanges[i], portRanges[j] = portRanges[j], portRanges[i]
		})
	}

	addrs, err := getListenAddrs(args)
	if err != nil {
		return nil, 0, fmt.Errorf("get available listen address failed: %v", err)
	}

	var lastErr error
	for _, portRange := range portRanges {
		portRangeLow, portRangeHigh := int(portRange[0]), int(portRange[1])
		size := portRangeHigh - portRangeLow + 1
		port := portRangeLow + randomIntn(size)
		for range size {
			var conn frontendConnection
			if args.TCP {
				conn, err = tcpListenOnPort(addrs, port)
			} else {
				conn, err = udpListenOnPort(addrs, port)
			}
			if err == nil {
				return conn, port, nil
			}
			lastErr = err
			port++
			if port > portRangeHigh {
				port = portRangeLow
			}
		}
	}

	if lastErr != nil {
		return nil, 0, fmt.Errorf("listen on [%s] failed: %v", tsshdPort, lastErr)
	}
	return nil, 0, fmt.Errorf("listen on [%s] failed", tsshdPort)
}

func udpListenOnPort(addrs []listenAddr, port int) (_ frontendConnection, err error) {
	var sockets []udpSocket
	defer func() {
		if err != nil {
			for _, socket := range sockets {
				_ = socket.Close()
			}
		}
	}()
	for _, addr := range addrs {
		var socket udpSocket
		socket, err = listenUdpSocket(addr.ip, port, addr.replySource)
		if err != nil {
			return nil, err
		}
		sockets = append(sockets, socket)
	}
	return &udpFrontendConn{sockets: sockets}, nil
}

func tcpListenOnPort(addrs []listenAddr, port int) (_ frontendConnection, err error) {
	var listenerList []*net.TCPListener
	defer func() {
		if err != nil {
			for _, listener := range listenerList {
				_ = listener.Close()
			}
		}
	}()
	for _, addr := range addrs {
		for _, ip := range addr.probes {
			var probe *net.TCPListener
			probe, err = net.ListenTCP(ipNetwork("tcp", ip), net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))))
			if err != nil {
				return nil, err
			}
			_ = probe.Close()
		}
		var listener *net.TCPListener
		listener, err = net.ListenTCP(ipNetwork("tcp", addr.ip), net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr.ip, uint16(port))))
		if err != nil {
			return nil, err
		}
		listenerList = append(listenerList, listener)
	}
	return &tcpFrontendConn{listenerList: listenerList}, nil
}

func newKcpServerCrypto(info *ServerInfo, delegToProxy bool) (*rotatingCrypto, error) {
	pass := make([]byte, 48)
	if _, err := crypto_rand.Read(pass); err != nil {
		return nil, fmt.Errorf("rand pass failed: %v", err)
	}
	salt := make([]byte, 48)
	if _, err := crypto_rand.Read(salt); err != nil {
		return nil, fmt.Errorf("rand salt failed: %v", err)
	}

	crypto := newServerCrypto(pass, salt, delegToProxy)

	info.Mode = kUdpModeKCP
	info.Pass = fmt.Sprintf("%x", pass)
	info.Salt = fmt.Sprintf("%x", salt)

	return crypto, nil
}

func listenKCP(conn net.PacketConn, crypto *rotatingCrypto) (*kcp.Listener, error) {
	listener, err := kcp.ServeConn(kcp.NewAEADCrypt(crypto), 1, 1, conn)
	if err != nil {
		return nil, fmt.Errorf("kcp serve conn failed: %v", err)
	}
	return listener, nil
}

func listenQUIC(conn net.PacketConn, info *ServerInfo, mtu uint16) (*quic.Listener, uint16, error) {
	serverCertPEM, serverKeyPEM, err := generateCertKeyPair()
	if err != nil {
		return nil, 0, err
	}
	clientCertPEM, clientKeyPEM, err := generateCertKeyPair()
	if err != nil {
		return nil, 0, err
	}

	serverTlsCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, 0, fmt.Errorf("x509 key pair failed: %v", err)
	}

	clientCertPool := x509.NewCertPool()
	clientCertPool.AppendCertsFromPEM(clientCertPEM)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverTlsCert},
		ClientCAs:    clientCertPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	config := quicConfig
	if mtu > 0 {
		config.InitialPacketSize = mtu
		config.DisablePathMTUDiscovery = true
	} else {
		config.InitialPacketSize = kDefaultMTU
	}

	listener, err := (&quic.Transport{Conn: conn}).Listen(tlsConfig, &config)
	if err != nil {
		return nil, 0, fmt.Errorf("quic listen failed: %v", err)
	}

	info.Mode = kUdpModeQUIC
	info.ServerCert = fmt.Sprintf("%x", serverCertPEM)
	info.ClientCert = fmt.Sprintf("%x", clientCertPEM)
	info.ClientKey = fmt.Sprintf("%x", clientKeyPEM)

	return listener, config.InitialPacketSize, nil
}

func generateCertKeyPair() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crypto_rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ecdsa generate key failed: %v", err)
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"tsshd"},
		NotBefore:    now.AddDate(0, 0, -1),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(crypto_rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("x509 create certificate failed: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("x509 marshal ec private key failed: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return certPEM, keyPEM, nil
}

// Stream extends net.Conn by adding support for half-close operations
type Stream interface {
	net.Conn
	// CloseRead shuts down the reading side of the stream gracefully
	CloseRead() error
	// CloseWrite shuts down the writing side of the stream gracefully
	CloseWrite() error
}

type smuxStream struct {
	*smux.Stream
}

type quicStream struct {
	*quic.Stream
	conn *quic.Conn
}

func (s *quicStream) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

func (s *quicStream) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

func (s *quicStream) CloseRead() error {
	s.CancelRead(0)
	return nil
}

func (s *quicStream) CloseWrite() error {
	// CancelWrite aborts sending on this stream.
	// Data already written, but not yet delivered to the peer is not guaranteed to be delivered reliably.

	// Close closes the send-direction of the stream.
	// It does not close the receive-direction of the stream.
	return s.Stream.Close()
}

func (s *quicStream) Close() error {
	s.CancelRead(0)

	// It is CRITICAL to call CancelWrite here.
	// If a Write() is blocked because the client has disappeared, a standard Close()
	// will keep the data in memory, waiting for ACKs that will never arrive.
	// CancelWrite forcefully discards the outbound buffer and prevents a memory leak.
	s.CancelWrite(0)

	// In this context, CancelWrite is sufficient to release stream resources.
	return nil
}

type kcpDatagramConn struct {
	*kcp.UDPSession
	buf chan []byte
	mtu uint16
}

func newKcpDatagramConn(conn *kcp.UDPSession) datagramConn {
	dc := &kcpDatagramConn{
		conn,
		make(chan []byte, 1024),
		uint16(conn.GetOOBMaxSize()) - kUdpForwardChannelIdSize, // Reserve 8 bytes from the MTU for the channel ID
	}
	_ = conn.SetOOBHandler(dc.datagramHandler)
	return dc
}

func (c *kcpDatagramConn) datagramHandler(buf []byte) {
	select {
	case c.buf <- append([]byte(nil), buf...):
	default:
	}
}

func (c *kcpDatagramConn) SendDatagram(data []byte) error {
	return c.SendOOB(data)
}

func (c *kcpDatagramConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case buf, ok := <-c.buf:
		if !ok {
			return nil, io.EOF
		}
		return buf, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *kcpDatagramConn) GetMaxDatagramSize() uint16 {
	return c.mtu
}

type quicDatagramConn struct {
	*quic.Conn
	mtu uint16
}

func newQuicDatagramConn(conn *quic.Conn, initialPacketSize uint16) datagramConn {
	packetSize := initialPacketSize

	// Use the minimum for an unset size as well. quic-go defaults it to 1280,
	// but can fall back to 1200 if the first write returns EMSGSIZE.
	if packetSize < quic.MinInitialPacketSize {
		packetSize = quic.MinInitialPacketSize
	} else if packetSize > quic.MaxPacketBufferSize {
		packetSize = quic.MaxPacketBufferSize
	}

	return &quicDatagramConn{
		conn,
		packetSize - kQuicShortHeaderSize - kUdpForwardChannelIdSize, // Reserve 8 bytes from the MTU for the channel ID
	}
}

func (c *quicDatagramConn) GetMaxDatagramSize() uint16 {
	return c.mtu
}

func serveKCP(args *tsshdArgs, proxy *serverProxy, listener *kcp.Listener) {
	for {
		conn, err := listener.AcceptKCP()
		if err != nil {
			warning("kcp accept failed: %v", err)
			return
		}
		debug("kcp accepted new connection from client [%v]", conn.RemoteAddr())
		go handleKcpConn(args, proxy, conn)
	}
}

func handleKcpConn(args *tsshdArgs, proxy *serverProxy, conn *kcp.UDPSession) {
	defer func() {
		err := conn.Close()
		debug("kcp connection [%v] closed: %v", conn.RemoteAddr(), err)
	}()

	if !args.Attachable {
		if s := activeSshUdpServer.Load(); s != nil && s.serving.Load() {
			return
		}
	}

	conn.SetWindowSize(1024, 1024)
	conn.SetNoDelay(1, 10, 2, 1)
	conn.SetWriteDelay(false)
	if args.MTU > 0 {
		conn.SetMtu(int(args.MTU))
	} else {
		conn.SetMtu(kDefaultMTU)
	}

	session, err := smux.Server(conn, &smuxConfig)
	if err != nil {
		warning("kcp smux server failed: %v", err)
		return
	}

	server := newSshUdpServer(args, proxy, conn.RemoteAddr(), &kcpServer{conn, session, &udpForwarder{conn: newKcpDatagramConn(conn)}})
	if server == nil {
		return
	}

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			if !IsClosedError(err) {
				warning("kcp smux accept stream failed: %v", err)
			}
			return
		}
		go server.handleStream(&smuxStream{stream})
	}
}

func serveQUIC(args *tsshdArgs, proxy *serverProxy, listener *quic.Listener, initialPacketSize uint16) {
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			warning("quic accept conn failed: %v", err)
			return
		}
		debug("quic accepted new connection from client [%v]", conn.RemoteAddr())
		go handleQuicConn(args, proxy, conn, initialPacketSize)
	}
}

func handleQuicConn(args *tsshdArgs, proxy *serverProxy, conn *quic.Conn, initialPacketSize uint16) {
	defer func() {
		err := conn.CloseWithError(0, "")
		debug("quic connection [%v] closed: %v", conn.RemoteAddr(), err)
	}()

	if !args.Attachable {
		if s := activeSshUdpServer.Load(); s != nil && s.serving.Load() {
			return
		}
	}

	server := newSshUdpServer(args, proxy, conn.RemoteAddr(), &quicServer{conn, &udpForwarder{conn: newQuicDatagramConn(conn, initialPacketSize)}})
	if server == nil {
		return
	}

	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			if !IsClosedError(err) {
				warning("quic accept stream failed: %v", err)
			}
			return
		}
		go server.handleStream(&quicStream{stream, conn})
	}
}
