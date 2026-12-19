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
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/shlex"
	"github.com/rcarmo/go-te/pkg/te"
)

var maxSessionID atomic.Uint64
var maxPendingOutputLines = 1000

var discardMarkerCurrentIndex uint32
var discardMarkerIndexMutex sync.Mutex

var outputForwardTimeout = 5 * time.Second

func (s *sshUdpServer) enablePendingInputDiscard() {
	if s.keepPendingInput.Load() {
		return
	}

	// Serialize with attach operations to avoid updating sessions that
	// are being migrated to another server.
	attachMutex.Lock()
	defer attachMutex.Unlock()

	sessions := getAllSessions()

	if len(sessions) == 0 {
		// No need to register and send the marker if there are no active sessions.
		// Otherwise, concurrent session creation by the client might lead to garbled input.
		return
	}

	idx := getNextDiscardMarkerIndex()
	marker := []byte{0xFF, 0xC0, 0xC1, 0xFF,
		byte(idx >> 24), byte(idx >> 16), byte(idx >> 8), byte(idx),
	}

	for _, sess := range sessions {
		if sess.server.Load() != s {
			// Skip sessions that are no longer owned by this server.
			continue
		}
		sess.discardMarker.Store(&marker)
	}

	go func() {
		debug("discard input marker: %X", marker)
		if err := s.sendBusMessage("discard", discardMessage{DiscardMarker: marker}); err != nil {
			warning("send discard marker [%X] failed: %v", marker, err)
		}
	}()
}

func getNextDiscardMarkerIndex() uint32 {
	discardMarkerIndexMutex.Lock()
	defer discardMarkerIndexMutex.Unlock()

	discardMarkerCurrentIndex++
	for i := 3; i >= 0; i-- {
		shift := i * 8
		b := (discardMarkerCurrentIndex >> shift) & 0xFF
		if b == ';' || b == '\r' { // skip ; and \r for tmux
			discardMarkerCurrentIndex = ((discardMarkerCurrentIndex >> shift) + 1) << shift
			return discardMarkerCurrentIndex
		}
	}
	return discardMarkerCurrentIndex
}

type sessionContext struct {
	id             uint64
	cols           int
	rows           int
	cmd            *exec.Cmd
	pty            *tsshdPty
	ptyRequested   bool
	mwSess         *middlewareSession
	outWG          sync.WaitGroup
	stdin          io.WriteCloser
	stdout         io.ReadCloser
	stderr         io.ReadCloser
	started        bool
	closed         atomic.Bool
	waitDone       chan struct{}
	waitCancel     chan struct{}
	waitMutex      sync.Mutex
	startMutex     sync.Mutex
	resizeMutex    sync.Mutex
	server         atomic.Pointer[sshUdpServer]
	ioStream       *replaceableStream
	errStream      *replaceableStream
	clientChecker  *replaceableTimeoutChecker
	discardedInput []byte
	discardMarker  atomic.Pointer[[]byte]
	outForwarder   *serverOutputForwarder
	errForwarder   *serverOutputForwarder
	screenBuf      chan []byte
	screenObj      *te.Screen
	screenMu       sync.Mutex
	screenBufOnce  sync.Once
	cleanupMutex   sync.Mutex
	cleanupFuncs   []func()
}

var sessionMutex sync.Mutex
var sessionMap map[uint64]*sessionContext

func (c *sessionContext) StartMiddleware() error {
	c.startMutex.Lock()
	defer c.startMutex.Unlock()

	if c.closed.Load() {
		return fmt.Errorf("session [%d] is closed", c.id)
	}

	c.resizeMutex.Lock()
	defer c.resizeMutex.Unlock()

	stdinReader, stdinWriter := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()
	stderrReader, stderrWriter := io.Pipe()
	c.stdin, c.stdout, c.stderr = stdinWriter, stdoutReader, stderrReader
	c.mwSess.stdin, c.mwSess.stdout, c.mwSess.stderr = stdinReader, stdoutWriter, stderrWriter

	if sessionHandler == nil {
		return errors.New("no session handler")
	}

	if c.mwSess.pty {
		c.mwSess.ptyState.Window = Window{Width: c.cols, Height: c.rows}
	}

	go func() {
		sessionHandler(c.mwSess)
		_ = c.mwSess.Exit(0)
	}()

	c.started = true
	debug("session [%d] start middleware success", c.id)

	return nil
}

func (c *sessionContext) StartPty() error {
	c.startMutex.Lock()
	defer c.startMutex.Unlock()

	if c.closed.Load() {
		return fmt.Errorf("session [%d] is closed", c.id)
	}

	c.resizeMutex.Lock()
	defer c.resizeMutex.Unlock()

	var err error
	c.pty, err = newTsshdPty(c.cmd, c.cols, c.rows)
	if err != nil {
		return fmt.Errorf("pty (cols=%d, rows=%d) start failed: %v", c.cols, c.rows, err)
	}

	// Closing the PTY master does not always unblock a blocked Read immediately.
	// Use a pipe so the output forwarder can be interrupted by closing the pipe
	// reader instead of depending on the PTY master's Read behavior.
	stdoutReader, stdoutWriter := io.Pipe()

	go func() {
		_, _ = io.Copy(stdoutWriter, c.pty.stdout)
		_ = stdoutWriter.Close()
	}()

	c.stdin = c.pty.stdin
	c.stdout = stdoutReader
	c.started = true
	debug("session [%d] start pty success", c.id)
	return nil
}

func (c *sessionContext) StartCmd() error {
	c.startMutex.Lock()
	defer c.startMutex.Unlock()

	if c.closed.Load() {
		return fmt.Errorf("session [%d] is closed", c.id)
	}

	var err error
	if c.stdin, err = c.cmd.StdinPipe(); err != nil {
		return fmt.Errorf("cmd stdin pipe failed: %v", err)
	}

	// Do not use cmd.StdoutPipe and cmd.StderrPipe here. exec.Cmd.Wait closes
	// the pipes it creates, which can discard output that has not been forwarded
	// yet. Create the pipes ourselves so the remaining output can still be read
	// and forwarded after the child process exits.
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("cmd stdout pipe failed: %v", err)
	}
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		_ = stdoutReader.Close()
		_ = stdoutWriter.Close()
		return fmt.Errorf("cmd stderr pipe failed: %v", err)
	}

	// The write sides are inherited by the child process. Close the copies held
	// by the parent process in all cases; otherwise the read sides won't reach
	// EOF and the file descriptors will leak if the command fails to start.
	defer func() {
		_ = stdoutWriter.Close()
		_ = stderrWriter.Close()
	}()

	c.cmd.Stdout, c.cmd.Stderr = stdoutWriter, stderrWriter

	if err := c.cmd.Start(); err != nil {
		_ = stdoutReader.Close()
		_ = stderrReader.Close()
		return fmt.Errorf("start cmd %v failed: %v", c.cmd.Args, err)
	}

	c.stdout, c.stderr, c.started = stdoutReader, stderrReader, true

	debug("session [%d] start cmd success", c.id)
	return nil
}

func (c *sessionContext) showMotd(stream Stream) {
	printMotd := func(paths []string) {
		for _, path := range paths {
			file, err := os.Open(path)
			if err != nil {
				continue
			}
			defer func() { _ = file.Close() }()
			reader := bufio.NewReader(file)
			for {
				line, err := reader.ReadBytes('\n')
				if err != nil {
					return
				}
				if len(line) <= 1 {
					_, _ = stream.Write([]byte("\r\n"))
					continue
				}
				if line[len(line)-2] != '\r' {
					_, _ = stream.Write(line[:len(line)-1])
					_, _ = stream.Write([]byte("\r\n"))
					continue
				}
				_, _ = stream.Write(line)
			}
		}
	}
	printMotd([]string{"/run/motd.dynamic", "/var/run/motd.dynamic"})
	printMotd([]string{"/etc/motd"}) // always print traditional /etc/motd.
}

func (c *sessionContext) discardPendingInput(server *sshUdpServer, buf []byte, marker *[]byte) error {
	c.discardedInput = append(c.discardedInput, buf...)
	pos := bytes.Index(c.discardedInput, *marker)
	if pos < 0 {
		return nil
	}

	remainingBuffer := c.discardedInput[pos+len(*marker):]
	if len(remainingBuffer) > 0 {
		if err := writeAll(c.stdin, remainingBuffer); err != nil {
			return err
		}
	}

	if pos > 0 {
		if enableDebugLogging.Load() {
			debug("discard input: %s", strconv.QuoteToASCII(string(c.discardedInput[:pos])))
		}
		if err := server.sendBusMessage("discard", discardMessage{DiscardedInput: c.discardedInput[:pos]}); err != nil {
			warning("send discard message failed: %v", err)
		}
	} else if enableDebugLogging.Load() {
		debug("no pending input to discard")
	}

	c.discardedInput = nil
	c.discardMarker.CompareAndSwap(marker, nil)
	return nil
}

func (c *sessionContext) forwardInput(stream Stream) {
	defer func() {
		debug("session [%d] stdin completed", c.id)
		_ = c.stdin.Close()
		_ = stream.CloseRead()
	}()

	buffer := make([]byte, 32*1024)
	for {
		n, err := stream.Read(buffer)
		if n > 0 {
			server := c.server.Load()
			if server == nil {
				// nil indicates the session has been detached, input from the old client should be discarded.
				continue
			}

			if marker := c.discardMarker.Load(); marker != nil {
				if err := c.discardPendingInput(server, buffer[:n], marker); err != nil {
					return
				}
				continue
			}

			if err := writeAll(c.stdin, buffer[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (c *sessionContext) isKeepPendingOutput() bool {
	if server := c.server.Load(); server != nil {
		return server.keepPendingOutput.Load()
	}
	return false
}

func (c *sessionContext) newOutputForwarder(name string, reader io.ReadCloser, stream Stream) *serverOutputForwarder {
	return &serverOutputForwarder{
		name:       name,
		sess:       c,
		reader:     reader,
		stream:     stream,
		done:       make(chan struct{}),
		writeBufCh: make(chan []byte, 1),
		writableCh: make(chan struct{}, 1),
	}
}

func (c *sessionContext) onReconnected() {
	if c.outForwarder != nil {
		go c.outForwarder.onReconnected()
	}
	if c.errForwarder != nil {
		go c.errForwarder.onReconnected()
	}
}

func (c *sessionContext) forwardIO(server *sshUdpServer, ioStream, errStream Stream) {
	c.startMutex.Lock()
	defer c.startMutex.Unlock()

	if c.closed.Load() {
		_ = ioStream.Close()
		_ = errStream.Close()
		if c.stdin != nil {
			_ = c.stdin.Close()
		}
		if c.stdout != nil {
			_ = c.stdout.Close()
		}
		if c.stderr != nil {
			_ = c.stderr.Close()
		}
		return
	}

	if server.args.Attachable {
		c.ioStream = newReplaceableStream(ioStream)
		ioStream = c.ioStream
	}

	if c.stdin != nil {
		go c.forwardInput(ioStream)
	}

	if c.stdout != nil {
		c.outForwarder = c.newOutputForwarder("stdout", c.stdout, ioStream)
		c.outWG.Go(func() { c.outForwarder.forward() })
	}

	if server.args.Attachable {
		c.errStream = newReplaceableStream(errStream)
		errStream = c.errStream
	}

	if c.stderr != nil {
		c.errForwarder = c.newOutputForwarder("stderr", c.stderr, errStream)
		c.outWG.Go(func() {
			c.errForwarder.forward()
			_ = errStream.Close()
		})
	} else {
		_ = errStream.Close()
		debug("session [%d] stderr closed", c.id)
	}
}

func (c *sessionContext) Wait() {
	if c.mwSess != nil {
		_ = c.mwSess.Wait()
	} else if c.pty != nil {
		_ = c.pty.Wait()
	} else {
		_ = c.cmd.Wait()
	}

	debug("session [%d] process wait completed", c.id)

	var warnOnce sync.Once
	if c.outForwarder != nil {
		c.outForwarder.abortIfTimeout(outputForwardTimeout, &warnOnce)
	}
	if c.errForwarder != nil {
		c.errForwarder.abortIfTimeout(outputForwardTimeout, &warnOnce)
	}

	c.outWG.Wait()

	// Close screenBuf only after all output forwarders have finished, because
	// they may still write to it while draining the remaining process output.
	c.closeScreenBuf()

	debug("session [%d] output wait completed", c.id)
}

func (c *sessionContext) closeScreenBuf() {
	if c.screenBuf != nil {
		c.screenBufOnce.Do(func() {
			close(c.screenBuf)
		})
	}
}

func (c *sessionContext) Close() {
	// Keep the lock order consistent with StartMiddleware, StartPty, StartCmd,
	// forwardIO, and attachSession: acquire startMutex first. Operations that
	// also need resizeMutex or attachMutex acquire those locks afterward.
	// Release locks in reverse order. This ensures that startup, attachment,
	// and any in-progress resize finish before the session is marked as closed.
	c.startMutex.Lock()
	c.resizeMutex.Lock()
	closing := c.closed.CompareAndSwap(false, true)
	closeScreenBuf := closing && c.outForwarder == nil && c.errForwarder == nil
	c.resizeMutex.Unlock()
	c.startMutex.Unlock()
	if !closing {
		return
	}

	// If no output forwarders were started, no goroutine can write to screenBuf.
	if closeScreenBuf {
		c.closeScreenBuf()
	}

	sessionMutex.Lock()
	delete(sessionMap, c.id)
	sessionMutex.Unlock()

	c.runCleanupFuncs()

	code := -1
	if c.mwSess != nil {
		if exitCode := c.mwSess.exitCode.Load(); exitCode != nil {
			code = *exitCode
		}
	} else if c.pty != nil {
		code = c.pty.GetExitCode()
	} else if c.cmd != nil && c.cmd.ProcessState != nil {
		code = c.cmd.ProcessState.ExitCode()
	}
	debug("session [%d] exiting with code: %d", c.id, code)

	if server := c.server.Load(); server != nil {
		if err := server.sendBusMessage("exit", exitMessage{c.id, code}); err != nil {
			warning("send exit message failed: %v", err)
		}
	}
	debug("session [%d] exit completed", c.id)

	if c.started {
		if c.mwSess != nil {
			_ = c.mwSess.Close()
			debug("session [%d] middleware closed", c.id)
		} else if c.pty != nil {
			_ = c.pty.Close()
			debug("session [%d] pty closed", c.id)
		} else {
			_ = c.cmd.Process.Kill()
			debug("session [%d] cmd killed", c.id)
		}
	}

	if c.ioStream != nil {
		_ = c.ioStream.Close()
	}
	if c.errStream != nil {
		_ = c.errStream.Close()
	}
}

func (c *sessionContext) SetSize(cols, rows int, redraw bool, discardOutput bool, discardMarker []byte) error {
	c.resizeMutex.Lock()
	defer c.resizeMutex.Unlock()

	if c.closed.Load() {
		// Ignore resize requests that arrive after the session has been closed.
		debug("session [%d] set size (%d, %d) after close", c.id, cols, rows)
		return nil
	}

	if !c.ptyRequested {
		return fmt.Errorf("session [%d] is not a pty session", c.id)
	}

	if !c.started {
		debug("session [%d] set size (%d, %d) before start", c.id, cols, rows)
		if cols == 0 && rows == 0 { // (0,0) means redraw only without changing terminal size.
			return nil
		}
		// The PTY has not been initialized yet. Cache the requested size so StartPty can use it when creating the PTY.
		c.cols, c.rows = cols, rows
		// Keep the screen snapshot dimensions in sync with the PTY size.
		if c.screenObj != nil {
			c.screenMu.Lock()
			c.screenObj.Resize(rows, cols)
			c.screenMu.Unlock()
		}
		return nil
	}

	var resize func(cols, rows int) error
	if c.mwSess != nil {
		resize = c.mwSess.Resize
	} else if c.pty != nil {
		resize = c.pty.Resize
	}
	if resize == nil {
		return fmt.Errorf("session [%d] resize func is nil", c.id)
	}

	if cols == 0 && rows == 0 { // (0,0) means redraw only without changing terminal size.
		cols, rows = c.cols, c.rows
	}

	if cols == c.cols && rows == c.rows {
		// Window size is unchanged.
		if !redraw {
			// Return immediately if a redraw is not required.
			debug("session [%d] resize skipped: size unchanged (%d, %d)", c.id, cols, rows)
			return nil
		}

		// When the size is unchanged, force a redraw by briefly resizing
		// the terminal and then restoring the original dimensions.
		if err := resize(cols+1, rows); err != nil {
			warning("session [%d] temporary resize for redraw failed: %v", c.id, err)
		}

		// fix redraw issue in `screen`
		time.Sleep(10 * time.Millisecond)

		if discardOutput || discardMarker != nil {
			// When discarding output during a redraw, wait briefly after the
			// temporary resize so that any output generated by the first resize
			// is buffered before enabling output discard for the final resize.
			// This helps ensure that only the output from the final redraw is
			// forwarded to the client.
			time.Sleep(50 * time.Millisecond)
		}
	}

	// Discard any output generated before the final resize.
	if discardMarker != nil {
		if c.outForwarder != nil {
			c.outForwarder.discardMarker.Store(&discardMarker)
		}
		if c.errForwarder != nil {
			c.errForwarder.discardMarker.Store(&discardMarker)
		}
	} else if discardOutput {
		if c.outForwarder != nil {
			c.outForwarder.discardOutput.Store(true)
		}
		if c.errForwarder != nil {
			c.errForwarder.discardOutput.Store(true)
		}
	}

	// Apply the requested terminal size to the PTY.
	if err := resize(cols, rows); err != nil {
		return fmt.Errorf("session [%d] resize to (%d, %d) failed: %v", c.id, cols, rows, err)
	}

	// Keep the screen snapshot dimensions in sync with the PTY size.
	if c.screenObj != nil {
		c.screenMu.Lock()
		c.screenObj.Resize(rows, cols)
		c.screenMu.Unlock()
	}

	if enableDebugLogging.Load() {
		verb := "resize"
		if redraw {
			verb = "redraw"
		}
		debug("session [%d] %s from (%d, %d) to (%d, %d)", c.id, verb, c.cols, c.rows, cols, rows)
	}

	c.cols, c.rows = cols, rows
	return nil
}

func (c *sessionContext) cancellableWait() {
	newCancel := make(chan struct{})

	c.waitMutex.Lock()
	if cancel := c.waitCancel; cancel != nil {
		close(cancel)
	}
	c.waitCancel = newCancel
	c.waitMutex.Unlock()

	select {
	case <-newCancel:
		return
	case <-c.waitDone:
		return
	}
}

func (s *sshUdpServer) handleSessionEvent(stream Stream) {
	if enableDebugLogging.Load() {
		debug("session goroutine for client [%x] started", s.client.proxyAddr.clientID)
		defer debug("session goroutine for client [%x] returned", s.client.proxyAddr.clientID)
	}

	var msg startMessage
	if err := recvMessage(stream, &msg); err != nil {
		sendError(stream, fmt.Errorf("recv start message failed: %v", err))
		return
	}

	errID := msg.ID
	if msg.Attach {
		errID = msg.ErrID
	}
	var errStream Stream
	if es := s.takeStderrStream(errID); es != nil {
		var err error
		errStream, err = compressOutput(msg.Compression, es)
		if err != nil {
			_ = es.Close()
			sendError(stream, fmt.Errorf("compress stderr failed: %v", err))
			return
		}
		defer func() { _ = errStream.Close() }()
	} else {
		errStream = &discardStream{}
	}

	if msg.Attach {
		sess, code, err := s.attachSession(stream, errStream, &msg)
		if err != nil {
			sendErrorCode(stream, code, fmt.Sprintf("attach to session [%d] failed: %v", msg.ID, err))
			return
		}

		sess.cancellableWait()
		return
	}

	sess, err := newSessionContext(s, &msg)
	if err != nil {
		sendError(stream, err)
		return
	}

	sess.handleX11Request(&msg)

	sess.handleAgentRequest(&msg)

	if sess.mwSess != nil {
		err = sess.StartMiddleware()
	} else if msg.Pty {
		err = sess.StartPty()
	} else {
		err = sess.StartCmd()
	}
	if err != nil {
		sendError(stream, err)
		sess.Close()
		return
	}

	outStream, err := compressOutput(msg.Compression, stream)
	if err != nil {
		sendError(stream, fmt.Errorf("compress stdout failed: %v", err))
		sess.Close()
		return
	}
	if msg.Compression != "" {
		debug("session [%d] output compressed with %s", msg.ID, msg.Compression)
	}

	if err := sendSuccess(stream); err != nil { // ack ok
		warning("start session ack ok failed: %v", err)
		_ = outStream.Close()
		sess.Close()
		return
	}

	if sess.mwSess == nil && msg.Shell {
		sess.showMotd(outStream)
	}

	sess.forwardIO(s, outStream, errStream)

	if s.args.Attachable {
		// Each session is started only once since duplicate session IDs are rejected,
		// ensuring this block executes a single time without concurrency.
		go func() {
			sess.Wait()
			sess.Close()
			close(sess.waitDone)
		}()
		sess.cancellableWait()
		return
	}

	sess.Wait()
	sess.Close()
}

func newSessionContext(server *sshUdpServer, msg *startMessage) (*sessionContext, error) {
	var err error
	var cmd *exec.Cmd
	var mwSess *middlewareSession
	if sessionHandler != nil {
		mwSess, err = newMiddlewareSession(msg)
		if err != nil {
			return nil, err
		}
	} else {
		cmd, err = getSessionStartCmd(msg)
		if err != nil {
			return nil, fmt.Errorf("build start command failed: %v", err)
		}
		cmd.Env = getEnvironments(msg)
	}

	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	if _, ok := sessionMap[msg.ID]; ok {
		return nil, fmt.Errorf("session id %d existed", msg.ID)
	}

	if msg.ID > maxSessionID.Load() {
		maxSessionID.Store(msg.ID)
	}

	sess := &sessionContext{
		id:            msg.ID,
		cmd:           cmd,
		mwSess:        mwSess,
		cols:          msg.Cols,
		rows:          msg.Rows,
		ptyRequested:  msg.Pty,
		clientChecker: newReplaceableTimeoutChecker(server.clientChecker),
	}
	if server.args.Attachable {
		sess.waitDone = make(chan struct{})
	}
	sess.server.Store(server)

	if server.args.Attachable && server.args.Socket {
		sess.screenBuf = make(chan []byte, 1000)
		sess.screenObj = te.NewScreen(sess.cols, sess.rows)
		go func() {
			stream := te.NewStream(sess.screenObj, false)
			for buf := range sess.screenBuf {
				data := string(buf)
				sess.screenMu.Lock()
				err := stream.Feed(data)
				sess.screenMu.Unlock()
				if err != nil && enableDebugLogging.Load() {
					content := strconv.QuoteToASCII(data)
					if len(content) > 256 {
						content = content[:256] + "..."
					}
					debug("screen feed failed: %v, data=%s", err, content)
				}
			}
		}()
	}

	if sessionMap == nil {
		sessionMap = make(map[uint64]*sessionContext)
	}
	sessionMap[sess.id] = sess
	return sess, nil
}

func getSessionByID(id uint64) *sessionContext {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	return sessionMap[id]
}

func getAllSessions() []*sessionContext {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	var sessions []*sessionContext
	for _, sess := range sessionMap {
		sessions = append(sessions, sess)
	}
	return sessions
}

type stderrStream struct {
	Stream
	id     uint64
	wg     sync.WaitGroup
	server *sshUdpServer
	closed atomic.Bool
}

func (c *stderrStream) Wait() {
	c.wg.Wait()
}

func (c *stderrStream) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}

	// Unblock handleStderrEvent's Wait so it can send EOF with CloseWrite.
	// The enclosing handleStream cleanup will perform the final Close.
	c.wg.Done()
	return nil
}

func (s *sshUdpServer) newStderrStream(id uint64, stream Stream) (*stderrStream, error) {
	s.stderrMutex.Lock()
	defer s.stderrMutex.Unlock()

	if s.closed.Load() {
		return nil, errors.New("server closed")
	}

	if _, ok := s.stderrMap[id]; ok {
		return nil, fmt.Errorf("session %d stderr already set", id)
	}

	errStream := &stderrStream{server: s, id: id, Stream: stream}
	errStream.wg.Add(1)

	if s.stderrMap == nil {
		s.stderrMap = make(map[uint64]*stderrStream)
	}
	s.stderrMap[id] = errStream

	return errStream, nil
}

func (s *sshUdpServer) takeStderrStream(id uint64) *stderrStream {
	s.stderrMutex.Lock()
	defer s.stderrMutex.Unlock()

	if errStream, ok := s.stderrMap[id]; ok {
		delete(s.stderrMap, id)
		return errStream
	}

	return nil
}

func (s *sshUdpServer) closeAllStderrStreams() {
	s.stderrMutex.Lock()

	streams := make([]*stderrStream, 0, len(s.stderrMap))
	for id, stream := range s.stderrMap {
		delete(s.stderrMap, id)
		streams = append(streams, stream)
	}

	s.stderrMutex.Unlock()

	for _, stream := range streams {
		_ = stream.Close()
	}
}

func getSessionStartCmd(msg *startMessage) (*exec.Cmd, error) {
	if msg.Subs != "" {
		return getSubsystemCmd(msg.Subs)
	}

	if !msg.Shell {
		name, args, err := getStartCommandArgs(msg)
		if err != nil {
			// Fall back to the platform shell if splitting fails (e.g., complex shell syntax or quoting).
			if msg.Command != "" {
				return buildWrappedShellCmd(msg.Command, "", nil)
			}
			return nil, err
		}

		if shouldWrapWithShell(msg.Command, name, args) {
			return buildWrappedShellCmd(msg.Command, name, args)
		}

		return exec.Command(name, args...), nil
	}

	shell, err := getUserShell()
	if err != nil {
		return nil, fmt.Errorf("get user shell failed: %v", err)
	}
	cmd := exec.Command(shell)
	if runtime.GOOS != "windows" {
		cmd.Args = []string{"-" + filepath.Base(shell)}
	}
	return cmd, nil
}

func getStartCommandArgs(msg *startMessage) (string, []string, error) {
	if msg.Command != "" {
		args, err := splitCommandLine(msg.Command)
		if err != nil {
			return "", nil, fmt.Errorf("split start command [%s] failed: %v", msg.Command, err)
		}
		if len(args) == 0 || args[0] == "" {
			return "", nil, fmt.Errorf("start command [%s] is empty", msg.Command)
		}
		return args[0], args[1:], nil
	}

	if msg.Name == "" {
		return "", nil, fmt.Errorf("start command is empty")
	}
	return msg.Name, msg.Args, nil
}

func shouldWrapWithShell(command, name string, args []string) bool {
	if name == "cd" || (runtime.GOOS == "windows" && strings.EqualFold(name, "cd")) {
		return true
	}

	// Preserve shell syntax when the original command contains metacharacters.
	if command != "" && hasShellMetachar(command) {
		return true
	}

	path, err := exec.LookPath(name)
	if err != nil {
		return true
	}
	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".bat", ".cmd":
			return true
		}
	}

	// Unix shells expand ~/ at the beginning of a word.
	if runtime.GOOS != "windows" {
		if strings.HasPrefix(name, "~/") {
			return true
		}
		for _, arg := range args {
			if strings.HasPrefix(arg, "~/") {
				return true
			}
		}
	}

	return false
}

func getEnvironments(msg *startMessage) []string {
	var envs []string

	var acceptEnvExpr string
	acceptEnv := getSshdConfig("AcceptEnv")
	if acceptEnv != "" {
		patterns, err := shlex.Split(acceptEnv)
		if err != nil {
			warning("split AcceptEnv [%s] failed: %v", acceptEnv, err)
		} else {
			var buf strings.Builder
			for _, pattern := range patterns {
				if buf.Len() > 0 {
					buf.WriteByte('|')
				}
				buf.WriteByte('(')
				buf.WriteString(wildcardToRegexp(pattern))
				buf.WriteByte(')')
			}
			acceptEnvExpr = buf.String()
			debug("accept env regexp: %s", acceptEnvExpr)
		}
	}

	var acceptEnvRegexp *regexp.Regexp
	if acceptEnvExpr != "" {
		var err error
		acceptEnvRegexp, err = regexp.Compile(acceptEnvExpr)
		if err != nil {
			warning("compile AcceptEnv [%s] regexp [%s] failed: %v", acceptEnv, acceptEnvExpr, err)
		}
	}

	acceptMap := make(map[string]struct{})
	for name, value := range msg.Envs {
		if name == "TERM" { // always allow TERM from pty-req
			acceptMap[name] = struct{}{}
			envs = append(envs, fmt.Sprintf("%s=%s", name, value))
			continue
		}
		if acceptEnvRegexp == nil || !acceptEnvRegexp.MatchString(name) {
			debug("ignore env: %s=%s", name, value)
			continue
		}
		debug("accept env: %s=%s", name, value)
		acceptMap[name] = struct{}{}
		envs = append(envs, fmt.Sprintf("%s=%s", name, value))
	}

	for _, env := range os.Environ() {
		pos := strings.IndexRune(env, '=')
		if pos <= 0 {
			continue
		}
		name := strings.TrimSpace(env[:pos])
		if name == kEnvTsshdBackground {
			continue
		}
		if _, ok := acceptMap[name]; !ok {
			envs = append(envs, env)
		}
	}

	return envs
}

func (s *sshUdpServer) handleStderrEvent(stream Stream) {
	if enableDebugLogging.Load() {
		debug("stderr goroutine for client [%x] started", s.client.proxyAddr.clientID)
		defer debug("stderr goroutine for client [%x] returned", s.client.proxyAddr.clientID)
	}

	var msg stderrMessage
	if err := recvMessage(stream, &msg); err != nil {
		sendError(stream, fmt.Errorf("recv stderr message failed: %v", err))
		return
	}

	errStream, err := s.newStderrStream(msg.ID, stream)
	if err != nil {
		sendError(stream, err)
		return
	}

	if err := sendSuccess(stream); err != nil { // ack ok
		warning("stderr ack ok failed: %v", err)
		return
	}

	errStream.Wait()

	// Send EOF so the client can finish reading stderr and release its resources.
	// Every session start and attach creates a stderr stream that the client
	// waits to read until EOF. For PTY sessions, stderr is merged into stdout,
	// so no stderr forwarder writes to this stream or closes its write side.
	// CloseWrite sends the FIN that signals EOF, whereas Close only releases
	// stream resources and does not guarantee that EOF is sent. The enclosing
	// handleStream cleanup performs the final Close after this handler returns.
	_ = stream.CloseWrite()
}

func (s *sshUdpServer) handleResizeEvent(stream Stream) error {
	var msg resizeMessage
	if err := recvMessage(stream, &msg); err != nil {
		return fmt.Errorf("recv resize message failed: %v", err)
	}
	if msg.Cols <= 0 || msg.Rows <= 0 {
		return fmt.Errorf("resize message invalid: %#v", msg)
	}

	sess := getSessionByID(msg.ID)

	if sess == nil {
		// For short-lived commands (e.g., tssh --kcp xxx 'exit 0'), the session may have already exited.
		debug("resize failed: session [%d] not found", msg.ID)
		return nil
	}

	// Serialize with attach operations to ensure the session is still owned
	// by this server before applying the resize. Otherwise a stale server
	// could update session state after the session has been attached to a
	// different server.
	attachMutex.Lock()
	defer attachMutex.Unlock()

	if sess.server.Load() != s {
		// Session ownership has moved to another server. Ignore stale
		// resize events from the previous server.
		return nil
	}

	return sess.SetSize(msg.Cols, msg.Rows, msg.Redraw, false, msg.Marker)
}

func (c *sessionContext) handleX11Request(msg *startMessage) {
	if msg.X11 == nil {
		return
	}

	if !enableForwardings {
		warning("X11 forwarding is not enabled on the server")
		return
	}

	if !strings.EqualFold(getSshdConfig("X11Forwarding"), "yes") {
		warning("X11Forwarding is not permitted on the server. Check [X11Forwarding] in [%s] on the server.", sshdConfigPath)
		return
	}
	if strings.EqualFold(getSshdConfig("DisableForwarding"), "yes") {
		warning("X11Forwarding is not permitted on the server. Check [DisableForwarding] in [%s] on the server.", sshdConfigPath)
		return
	}

	displayOffset := 10
	if offset := getSshdConfig("X11DisplayOffset"); offset != "" {
		if off, err := strconv.ParseUint(offset, 10, 32); err == nil && off < (65535-6000-1000) {
			displayOffset = int(off)
		}
	}

	useLocalhost := !strings.EqualFold(getSshdConfig("X11UseLocalhost"), "no")
	listeners, port, err := listenTcpOnFreePort(useLocalhost, 6000+displayOffset, min(6000+displayOffset+1000, 65535))
	if err != nil {
		warning("X11 forwarding listen failed: %v", err)
		return
	}

	hostname := getHostnameForX11(useLocalhost)
	displayNumber := port - 6000
	display := fmt.Sprintf("%s:%d.%d", hostname, displayNumber, msg.X11.ScreenNumber)
	authDisplay := display
	if useLocalhost {
		authDisplay = fmt.Sprintf("unix:%d.%d", displayNumber, msg.X11.ScreenNumber)
	}

	xauthPath := getXauthPath()
	xauthInput := fmt.Sprintf("remove %s\nadd %s %s %s\n", authDisplay, authDisplay, msg.X11.AuthProtocol, msg.X11.AuthCookie)
	if err := writeXauthData(xauthPath, xauthInput); err != nil {
		warning("write xauth data failed: %v", err)
	}

	if !c.addCleanupFunc(func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		if err := writeXauthData(xauthPath, fmt.Sprintf("remove %s\n", authDisplay)); err != nil {
			warning("remove xauth data failed: %v", err)
		}
	}) {
		return
	}

	for _, listener := range listeners {
		go c.handleChannelAccept(listener, msg.X11.ChannelType)
	}

	env := fmt.Sprintf("DISPLAY=%s", display)
	if c.mwSess != nil {
		c.mwSess.envs = append(c.mwSess.envs, env)
	} else {
		c.cmd.Env = append(c.cmd.Env, env)
	}
}

func getHostnameForX11(useLocalhost bool) string {
	if useLocalhost {
		return "localhost"
	}

	hostname, err := os.Hostname()
	if err != nil {
		warning("get hostname for X11 forwarding failed: %v", err)
		return "localhost"
	}
	return hostname
}

func listenTcpOnFreePort(useLocalhost bool, low, high int) ([]net.Listener, int, error) {
	var ipv4Host, ipv6Host string
	if useLocalhost {
		ipv4Host, ipv6Host = "127.0.0.1", "::1"
	} else {
		ipv4Host, ipv6Host = "0.0.0.0", "::"
	}

	var netList, hostList []string
	listener4, err4 := net.Listen("tcp4", net.JoinHostPort(ipv4Host, "0"))
	if err4 == nil {
		_ = listener4.Close()
		netList = append(netList, "tcp4")
		hostList = append(hostList, ipv4Host)
	}
	listener6, err6 := net.Listen("tcp6", net.JoinHostPort(ipv6Host, "0"))
	if err6 == nil {
		_ = listener6.Close()
		netList = append(netList, "tcp6")
		hostList = append(hostList, ipv6Host)
	}

	if err4 != nil && err6 != nil {
		return nil, 0, fmt.Errorf("ipv4 and ipv6 both listen failed: %v, %v", err4, err6)
	}

	var lastErr error
	for port := low; port <= high; port++ {
		var listenerList []net.Listener
		portStr := strconv.Itoa(port)
		for i := range len(netList) {
			listener, err := net.Listen(netList[i], net.JoinHostPort(hostList[i], portStr))
			if err != nil {
				lastErr = err
				continue
			}
			listenerList = append(listenerList, listener)
		}
		if len(listenerList) == len(netList) {
			return listenerList, port, nil
		}
		for _, listener := range listenerList {
			_ = listener.Close()
		}
	}
	if lastErr != nil {
		return nil, 0, fmt.Errorf("listen tcp on [%s,%s][%d,%d] failed: %v", ipv4Host, ipv6Host, low, high, lastErr)
	}
	return nil, 0, fmt.Errorf("listen tcp on [%s,%s][%d,%d] failed", ipv4Host, ipv6Host, low, high)
}

func getXauthPath() string {
	xauthPath := getSshdConfig("XAuthLocation")
	if xauthPath != "" {
		if _, err := os.Stat(xauthPath); err != nil {
			warning("XAuthLocation [%s] not found: %v", xauthPath, err)
			return "xauth"
		}
		return xauthPath
	}

	return "xauth"
}

func writeXauthData(xauthPath, xauthInput string) error {
	cmd := exec.Command(xauthPath, "-q", "-")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe failed: %v", err)
	}
	defer func() { _ = stdin.Close() }()

	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	cmd.Stdout = io.Discard

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("xauth start failed: %v", err)
	}

	if _, err := stdin.Write([]byte(xauthInput)); err != nil {
		return fmt.Errorf("stdin write failed: %v", err)
	}
	_ = stdin.Close()

	_, err = doWithTimeout(func() (int, error) {
		if err := cmd.Wait(); err != nil {
			if errBuf.Len() > 0 {
				return 0, fmt.Errorf("%s", strings.TrimSpace(errBuf.String()))
			}
			return 0, fmt.Errorf("xauth wait failed: %v", err)
		}
		return 0, nil
	}, 1000*time.Millisecond)
	return err
}

func (c *sessionContext) handleAgentRequest(msg *startMessage) {
	if msg.Agent == nil {
		return
	}

	if !enableForwardings {
		warning("agent forwarding is not enabled on the server")
		return
	}

	if strings.EqualFold(getSshdConfig("AllowAgentForwarding"), "no") {
		warning("AgentForwarding is not permitted on the server. Check [AllowAgentForwarding] in [%s] on the server.", sshdConfigPath)
		return
	}
	if strings.EqualFold(getSshdConfig("DisableForwarding"), "yes") {
		warning("AgentForwarding is not permitted on the server. Check [DisableForwarding] in [%s] on the server.", sshdConfigPath)
		return
	}

	listener, agentPath, err := listenForAgent(c.id)
	if err != nil {
		warning("listen for agent forwarding failed: %v", err)
		return
	}

	if !c.addCleanupFunc(newFileUnlinker(agentPath, listener)) {
		return
	}

	go c.handleChannelAccept(listener, msg.Agent.ChannelType)

	env := fmt.Sprintf("SSH_AUTH_SOCK=%s", agentPath)
	if c.mwSess != nil {
		c.mwSess.envs = append(c.mwSess.envs, env)
	} else {
		c.cmd.Env = append(c.cmd.Env, env)
	}
}

func (c *sessionContext) handleChannelAccept(listener net.Listener, channelType string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if IsClosedError(err) {
				debug("listen channel closed: %v", err)
				break
			}
			warning("listen channel accept failed: %v", err)
			break
		}
		go func(conn net.Conn) {
			server := c.server.Load()
			if server == nil {
				_ = conn.Close()
				return
			}
			id := server.addAcceptConn(conn)
			server.reapAcceptConnAfterTimeout(id)
			if err := server.sendBusMessage("channel", &channelMessage{ChannelType: channelType, ID: id}); err != nil {
				warning("send channel message failed: %v", err)
			}
		}(conn)
	}
}

func closeSession(id uint64) {
	if sess := getSessionByID(id); sess != nil {
		debug("closing the session [%d]", id)
		sess.Close()
	}
}

func closeAllSessions() {
	debug("closing all the sessions")
	for _, sess := range getAllSessions() {
		sess.Close()
	}
}

// addCleanupFunc registers a cleanup function to be called when the session closes.
// If the session is already closed, the cleanup function is executed immediately.
func (c *sessionContext) addCleanupFunc(fn func()) bool {
	c.cleanupMutex.Lock()

	if c.closed.Load() {
		c.cleanupMutex.Unlock()
		fn()
		return false
	}

	c.cleanupFuncs = append(c.cleanupFuncs, fn)

	c.cleanupMutex.Unlock()
	return true
}

// runCleanupFuncs executes all registered cleanup functions.
func (c *sessionContext) runCleanupFuncs() {
	c.cleanupMutex.Lock()

	funcs := c.cleanupFuncs
	c.cleanupFuncs = nil

	c.cleanupMutex.Unlock()

	// Release resources in reverse registration order, like deferred calls.
	for i := len(funcs) - 1; i >= 0; i-- {
		funcs[i]()
	}
}
