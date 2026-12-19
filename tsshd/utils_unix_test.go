//go:build !windows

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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShouldWrapWithShellUnix(t *testing.T) {
	dir := t.TempDir()
	name := "tsshd-test-command"
	path := filepath.Join(dir, name)

	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	tests := []struct {
		name        string
		commandName string
		command     string
		args        []string
		want        bool
	}{
		{
			name:        "found command",
			commandName: name,
			want:        false,
		},
		{
			name:        "variable expansion",
			commandName: name,
			command:     name + ` "$HOME"`,
			want:        true,
		},
		{
			name:        "single quoted variable",
			commandName: name,
			command:     name + ` '$HOME'`,
			want:        false,
		},
		{
			name:        "tilde argument",
			commandName: name,
			args:        []string{"~/test"},
			want:        true,
		},
		{
			name:        "missing command",
			commandName: "tsshd-command-not-found",
			want:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shouldWrapWithShell(tt.command, tt.commandName, tt.args)
			if got != tt.want {
				t.Errorf("shouldWrapWithShell() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHasShellMetachar(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    bool
	}{
		{"plain command", "echo hello", false},
		{"single quoted metacharacters", "echo 'a&b'", false},
		{"double quoted metacharacters", `echo "a&b"`, false},
		{"double quoted variable", `echo "$HOME"`, true},
		{"double quoted command substitution", `echo "$(date)"`, true},
		{"single quoted variable", `echo '$HOME'`, false},
		{"single quoted command substitution", "echo '$(date)'", false},
		{"escaped variable", `echo \$HOME`, false},
		{"escaped metacharacter", `echo one\&two`, false},
		{"command separator", "echo one; echo two", true},
		{"pipe", "echo one | cat", true},
		{"redirection", "echo hello > out", true},
		{"comment", "echo hello # comment", true},
		{"hash in word", "echo hello#world", false},
		{"glob star", "echo *.txt", true},
		{"glob question", "echo file?.txt", true},
		{"glob bracket", "echo file[0-9].txt", true},
		{"command substitution", "echo $(date)", true},
		{"backtick substitution", "echo `date`", true},
		{"home tilde", "echo ~/file", true},
		{"username tilde", "echo ~alice/file", true},
		{"escaped tilde", `echo \~/file`, false},
		{"newline", "echo one\necho two", true},
		{"backslash newline", "echo one\\\necho two", true},
		{"subshell", "echo $(echo hello)", true},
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

func TestBuildWrappedShellCmdRawCommand(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home dir")
	t.Setenv("HOME", home)

	command := `printf '%s' "$HOME"`

	cmd, err := buildWrappedShellCmd(command, "", nil)
	if err != nil {
		t.Fatalf("buildWrappedShellCmd() failed: %v", err)
	}

	if len(cmd.Args) != 3 || cmd.Args[2] != command {
		t.Fatalf("Args = %#v, want [sh -c %q]", cmd.Args, command)
	}

	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("command execution failed: %v", err)
	}

	if got := string(output); got != home {
		t.Errorf("output = %q, want %q", got, home)
	}
}

func TestBuildWrappedShellCmdLegacyArgs(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home dir")
	t.Setenv("HOME", home)

	marker := filepath.Join(t.TempDir(), "shell-injection-marker")
	injection := "$(touch " + marker + ")"

	args := []string{
		`%s\n`,
		"plain",
		"hello world",
		"",
		"it's fine",
		"foo&bar",
		injection,
		"~/my dir/file.txt",
		"~/",
	}

	cmd, err := buildWrappedShellCmd("", "printf", args)
	if err != nil {
		t.Fatalf("buildWrappedShellCmd() failed: %v", err)
	}

	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("command execution failed: %v", err)
	}

	want := strings.Join([]string{
		"plain",
		"hello world",
		"",
		"it's fine",
		"foo&bar",
		injection,
		filepath.Join(home, "my dir", "file.txt"),
		home + string(os.PathSeparator),
	}, "\n") + "\n"

	if got := string(output); got != want {
		t.Errorf("output:\n got: %q\nwant: %q", got, want)
	}

	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		if err == nil {
			t.Errorf("shell injection marker was created: %s", marker)
		} else {
			t.Fatalf("stat injection marker failed: %v", err)
		}
	}
}
