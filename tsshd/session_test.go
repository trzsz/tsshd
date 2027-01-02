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
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pythonInterpreter struct {
	name string
	path string
	args []string
}

func findPythons(t *testing.T) []pythonInterpreter {
	t.Helper()

	type candidate struct {
		path        string
		args        []string
		expectedVer string
	}

	candidates := []candidate{
		{path: "python3", expectedVer: "3"},
		{path: "python2", expectedVer: "2"},
	}

	if runtime.GOOS == "windows" {
		candidates = append(candidates,
			candidate{path: "py", args: []string{"-3"}, expectedVer: "3"},
			candidate{path: "py", args: []string{"-2"}, expectedVer: "2"},
		)
	}

	// Fall back to the default Python interpreter.
	candidates = append(candidates, candidate{path: "python"})
	if runtime.GOOS == "windows" {
		candidates = append(candidates, candidate{path: "py"})
	}

	var interpreters []pythonInterpreter
	found := make(map[string]bool)

	for _, candidate := range candidates {
		if candidate.expectedVer != "" && found[candidate.expectedVer] {
			continue
		}

		path, err := exec.LookPath(candidate.path)
		if err != nil {
			continue
		}

		python := pythonInterpreter{path: path, args: candidate.args}
		output, err := python.command(t, "import sys; sys.stdout.write(str(sys.version_info[0]))").Output()
		if err != nil {
			continue
		}

		version := strings.TrimSpace(string(output))
		if version != "2" && version != "3" {
			continue
		}

		if candidate.expectedVer != "" && version != candidate.expectedVer {
			continue
		}

		if found[version] {
			continue
		}

		found[version] = true
		interpreters = append(interpreters, pythonInterpreter{
			name: "Python" + version,
			path: path,
			args: candidate.args,
		})
	}

	if len(interpreters) == 0 {
		t.Skip("Python 2 or Python 3 is not available")
	}

	return interpreters
}

func (python pythonInterpreter) command(t *testing.T, script string) *exec.Cmd {
	t.Helper()

	args := append([]string(nil), python.args...)

	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(python.path)) {
		case ".bat", ".cmd":
			scriptPath := filepath.Join(t.TempDir(), "script.py")
			require.NoError(t, os.WriteFile(scriptPath, []byte(script), 0o600))

			args = append(args, scriptPath)
			cmd, err := buildWrappedShellCmd("", python.path, args)
			require.NoError(t, err)
			return cmd
		}
	}

	args = append(args, "-c", script)
	return exec.Command(python.path, args...)
}

func newPythonTestSession(t *testing.T, python pythonInterpreter, script string) *sessionContext {
	t.Helper()

	sess, cleanup := newTestSessionContext(false, false, maxPendingOutputLines)
	t.Cleanup(cleanup)

	sess.id = 1
	sess.cmd = python.command(t, script)
	return sess
}

func TestSessionOutputPipesAfterWait(t *testing.T) {
	for _, python := range findPythons(t) {
		t.Run(python.name, func(t *testing.T) {
			sess := newPythonTestSession(t, python, `
import os
import sys

os.write(1, b"stdout-marker")
os.write(2, b"stderr-marker")
sys.exit(7)
`)

			require.NoError(t, sess.StartCmd())

			t.Cleanup(func() {
				if sess.stdout != nil {
					_ = sess.stdout.Close()
				}
				if sess.stderr != nil {
					_ = sess.stderr.Close()
				}
			})

			_ = sess.cmd.Wait()

			stdout, err := io.ReadAll(sess.stdout)
			require.NoError(t, err)
			assert.Equal(t, "stdout-marker", string(stdout))

			stderr, err := io.ReadAll(sess.stderr)
			require.NoError(t, err)
			assert.Equal(t, "stderr-marker", string(stderr))

			assert.Equal(t, 7, sess.cmd.ProcessState.ExitCode())
		})
	}
}

func TestSessionWaitWithDescendant(t *testing.T) {
	for _, python := range findPythons(t) {
		t.Run(python.name, func(t *testing.T) {

			oldTimeout := outputForwardTimeout
			outputForwardTimeout = 300 * time.Millisecond
			defer func() {
				outputForwardTimeout = oldTimeout
			}()

			sess := newPythonTestSession(t, python, `
import subprocess
import sys

child_script = (
    "import os, time; "
    "time.sleep(0.1); "
    "os.write(1, b'stdout-marker'); "
    "time.sleep(10)"
)

subprocess.Popen([sys.executable, "-c", child_script])
`)

			require.NoError(t, sess.StartCmd())

			stream := newMockStream()
			sess.outForwarder = sess.newOutputForwarder("stdout", sess.stdout, stream)
			sess.outWG.Go(sess.outForwarder.forward)

			done := make(chan struct{})
			go func() {
				sess.Wait()
				close(done)
			}()

			select {
			case <-done:
				assert.Equal(t, "stdout-marker", stream.String())
			case <-time.After(5 * time.Second):
				t.Fatal("Wait did not return after the output forward timeout")
			}
		})
	}
}

func TestSessionWaitWithDescendantPTY(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-specific test: only Linux PTYs block when a descendant holds stdout")
	}

	for _, python := range findPythons(t) {
		t.Run(python.name, func(t *testing.T) {
			oldTimeout := outputForwardTimeout
			outputForwardTimeout = 300 * time.Millisecond
			defer func() {
				outputForwardTimeout = oldTimeout
			}()

			sess := newPythonTestSession(t, python, `
import os
import subprocess
import sys

child_script = """
import os
import time

time.sleep(0.1)
os.write(1, b"stdout-marker")
time.sleep(10)
"""

subprocess.Popen(
    [sys.executable, "-c", child_script],
    preexec_fn=os.setsid
)
`)

			require.NoError(t, sess.StartPty())

			stream := newMockStream()
			sess.outForwarder = sess.newOutputForwarder("stdout", sess.stdout, stream)
			sess.outWG.Go(sess.outForwarder.forward)

			done := make(chan struct{})
			go func() {
				sess.Wait()
				close(done)
			}()

			select {
			case <-done:
				assert.Equal(t, "stdout-marker", stream.String())
			case <-time.After(5 * time.Second):
				t.Fatal("Wait did not return after the output forward timeout")
			}
		})
	}
}

func TestSessionCleanupFuncs(t *testing.T) {
	session := &sessionContext{}
	calls := 0

	if !session.addCleanupFunc(func() { calls++ }) {
		t.Fatal("failed to register first cleanup")
	}
	if !session.addCleanupFunc(func() { calls++ }) {
		t.Fatal("failed to register second cleanup")
	}

	if calls != 0 {
		t.Fatalf("cleanup ran before session shutdown: %d", calls)
	}

	// Simulate the session entering shutdown before running its cleanups.
	session.closed.Store(true)
	session.runCleanupFuncs()

	if calls != 2 {
		t.Fatalf("cleanup calls = %d, want 2", calls)
	}

	// Running the cleanup registry again must not repeat cleanups.
	session.runCleanupFuncs()
	if calls != 2 {
		t.Fatalf("cleanup ran more than once: %d", calls)
	}

	// Registering cleanup after shutdown must execute it immediately.
	if session.addCleanupFunc(func() { calls++ }) {
		t.Fatal("cleanup should not be registered after session shutdown")
	}
	if calls != 3 {
		t.Fatalf("cleanup registered after shutdown was not executed: %d", calls)
	}
}
