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
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	kTestArgvHelperEnv = "TSSH_UTILS_ARGV_HELPER"
	kTestArgvOutputEnv = "TSSH_UTILS_ARGV_OUTPUT"
	kTestArgvMarker    = "TSSH_ARGV_MARKER"
)

func TestShouldWrapWithShellBatchFiles(t *testing.T) {
	dir := t.TempDir()

	files := []string{
		"run-bat.BAT",
		"run-cmd.cmd",
		"native.exe",
	}

	for _, name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("PATH", dir)
	t.Setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")

	tests := []struct {
		name string
		want bool
	}{
		{"run-bat", true},
		{"run-cmd", true},
		{"native", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := exec.LookPath(tt.name); err != nil {
				t.Fatalf("LookPath(%q) failed: %v", tt.name, err)
			}

			if got := shouldWrapWithShell("", tt.name, nil); got != tt.want {
				t.Errorf("shouldWrapWithShell() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestWindowsArgvHelper is invoked by TestBuildWrappedShellCmdLegacyArgs.
func TestWindowsArgvHelper(t *testing.T) {
	if os.Getenv(kTestArgvHelperEnv) != "1" {
		return
	}

	outputPath := os.Getenv(kTestArgvOutputEnv)
	if outputPath == "" {
		t.Fatal("missing argv output path")
	}

	markerIndex := -1
	for i, arg := range os.Args {
		if arg == kTestArgvMarker {
			markerIndex = i
			break
		}
	}

	if markerIndex < 0 {
		t.Fatal("argv marker not found")
	}

	data, err := json.Marshal(os.Args[markerIndex+1:])
	if err != nil {
		t.Fatalf("marshal argv failed: %v", err)
	}

	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		t.Fatalf("write argv failed: %v", err)
	}
}

func TestHasShellMetachar(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    bool
	}{
		{"plain command", "echo hello", false},
		{"quoted ampersand", `echo "a&b"`, false},
		{"quoted pipe", `echo "a|b"`, false},
		{"unquoted ampersand", "echo a&b", true},
		{"unquoted pipe", "echo a|b", true},
		{"redirection", "echo a>b", true},
		{"percent variable", "echo %PATH%", true},
		{"quoted percent variable", `echo "%PATH%"`, true},
		{"parentheses", "echo (hello)", true},
		{"caret", "echo a^b", true},
		{"quoted caret", `echo "a^b"`, false},
		{"delayed expansion disabled", "echo !PATH!", false},
		{"newline", "echo one\necho two", true},
		{"carriage return", "echo one\recho two", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasShellMetachar(tt.command); got != tt.want {
				t.Errorf("hasShellMetachar(%q) = %v, want %v",
					tt.command, got, tt.want)
			}
		})
	}
}

func TestQuoteCmdArg(t *testing.T) {
	tests := []struct {
		name    string
		arg     string
		want    string
		wantErr bool
	}{
		{
			name: "plain",
			arg:  "plain",
			want: "plain",
		},
		{
			name: "spaces",
			arg:  "hello world",
			want: `"hello world"`,
		},
		{
			name: "empty",
			arg:  "",
			want: `""`,
		},
		{
			name: "ampersand",
			arg:  "foo&bar",
			want: `"foo&bar"`,
		},
		{
			name: "pipe",
			arg:  "foo|bar",
			want: `"foo|bar"`,
		},
		{
			name: "one trailing backslash",
			arg:  `foo&bar\`,
			want: `"foo&bar\\"`,
		},
		{
			name: "two trailing backslashes",
			arg:  `foo&bar\\`,
			want: `"foo&bar\\\\"`,
		},
		{
			name: "balanced quotes",
			arg:  `a"b"c`,
			want: `a\"b\"c`,
		},
		{
			name:    "unmatched double quote",
			arg:     `foo"bar`,
			wantErr: true,
		},
		{
			name:    "balanced quotes with CMD metacharacter",
			arg:     `foo"bar&baz"`,
			wantErr: true,
		},
		{
			name:    "line feed",
			arg:     "foo\nbar",
			wantErr: true,
		},
		{
			name:    "carriage return",
			arg:     "foo\rbar",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := quoteCmdArg(tt.arg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("quoteCmdArg() error = %v, wantErr %v", err, tt.wantErr)
			}

			if err == nil && got != tt.want {
				t.Errorf("quoteCmdArg(%q) = %q, want %q",
					tt.arg, got, tt.want)
			}
		})
	}
}

func TestBuildWrappedShellCmdRawCommand(t *testing.T) {
	command := `echo "hello & world"`

	cmd, err := buildWrappedShellCmd(command, "", nil)
	if err != nil {
		t.Fatalf("buildWrappedShellCmd() failed: %v", err)
	}

	if len(cmd.Args) != 0 {
		t.Errorf("Args = %#v, want empty", cmd.Args)
	}

	if cmd.SysProcAttr == nil {
		t.Fatal("SysProcAttr is nil")
	}

	want := `"` + cmd.Path + `" /d /v:off /s /c "` + command + `"`
	if got := cmd.SysProcAttr.CmdLine; got != want {
		t.Errorf("CmdLine = %q, want %q", got, want)
	}
}

func TestBuildWrappedShellCmdRejectsUnsafeLegacyArgs(t *testing.T) {
	_, err := buildWrappedShellCmd("", "test.exe", []string{
		`foo"bar&baz"`,
	})
	if err == nil {
		t.Fatal("expected an error for an unsafe legacy argument")
	}
}

func TestBuildWrappedShellCmdLegacyArgs(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() failed: %v", err)
	}

	want := []string{
		"plain",
		"hello world",
		"",
		"foo&bar",
		"foo|bar",
		"foo<bar",
		"foo>bar",
		"foo(bar)",
		"foo^bar",
		`foo&bar\`,
		`foo&bar\\`,
		`C:\Program Files\app\`,
		`C:\path with spaces\`,
		`a"b"c`,
		"!PATH!",
	}

	args := []string{
		"-test.run=^TestWindowsArgvHelper$",
		kTestArgvMarker,
	}
	args = append(args, want...)

	cmd, err := buildWrappedShellCmd("", exe, args)
	if err != nil {
		t.Fatalf("buildWrappedShellCmd() failed: %v", err)
	}

	outputPath := filepath.Join(t.TempDir(), "argv.json")

	cmd.Env = setWindowsTestEnv(os.Environ(), kTestArgvHelperEnv, "1")
	cmd.Env = setWindowsTestEnv(cmd.Env, kTestArgvOutputEnv, outputPath)

	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("wrapped command failed: %v\noutput:\n%s", err, output)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read child argv failed: %v\noutput:\n%s", err, output)
	}

	var got []string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode child argv failed: %v\ncontent: %s", err, data)
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("child argv:\n got: %#v\nwant: %#v", got, want)
	}
}

func setWindowsTestEnv(env []string, key, value string) []string {
	prefix := key + "="
	result := make([]string, 0, len(env)+1)

	for _, item := range env {
		if len(item) >= len(prefix) &&
			strings.EqualFold(item[:len(prefix)], prefix) {
			continue
		}
		result = append(result, item)
	}

	return append(result, prefix+value)
}

func TestNewTsshdPtyWithCustomCmdLine(t *testing.T) {
	cmd, err := buildWrappedShellCmd("echo tsshd-pty-test", "", nil)
	if err != nil {
		t.Fatalf("buildWrappedShellCmd() failed: %v", err)
	}

	pty, err := newTsshdPty(cmd, 80, 24)
	if err != nil {
		t.Fatalf("newTsshdPty() failed: %v", err)
	}
	defer pty.Close()
}
