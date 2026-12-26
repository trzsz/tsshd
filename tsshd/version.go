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
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	dbg "runtime/debug"
	"strings"
)

const kTsshdVersion = "0.1.12"

const (
	// kTsshdProtocol is the current tsshd protocol version.
	kTsshdProtocol = 4

	// kTsshdProtocolOutputMarker enables marker-based synchronization to discard
	// stale terminal output when redrawing the screen.
	kTsshdProtocolOutputMarker = 1

	// kTsshdProtocolCompressZSTD enables Zstandard compression for session output.
	kTsshdProtocolCompressZSTD = 2

	// kTsshdProtocolSeparateKeys enables separate KCP traffic keys for each direction,
	// bound to the client ID and a fresh client nonce, with replay protection.
	kTsshdProtocolSeparateKeys = 3

	// kTsshdProtocolStartCommand sends the original command string to the remote
	// host for parsing according to its platform-specific command-line rules.
	kTsshdProtocolStartCommand = 4
)

// buildTag stores the version tag injected at build time via -ldflags.
var buildTag = ""

func getTsshdVersion() string {
	var version strings.Builder
	version.WriteString("trzsz sshd ")
	version.WriteString(kTsshdVersion)

	if buildTag != "" {
		version.WriteByte('(')
		version.WriteString(buildTag)
		version.WriteByte(')')
	}

	if info, ok := dbg.ReadBuildInfo(); ok {
		var vcs, revision, modified string
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs":
				vcs = setting.Value
			case "vcs.revision":
				revision = setting.Value
			case "vcs.modified":
				modified = setting.Value
			}
		}

		if vcs == "git" {
			if revision != "" {
				version.WriteByte('-')
				version.WriteString(revision[:min(7, len(revision))])
				if strings.EqualFold(modified, "true") {
					version.WriteString("-m")
				}
			}
		} else {
			_, file, _, _ := runtime.Caller(0)
			if strings.Contains(filepath.ToSlash(file), "/pkg/mod/github.com/trzsz/tsshd@") {
				name := filepath.Base(filepath.Dir(filepath.Dir(file)))
				re := regexp.MustCompile(`^tsshd@[^-]+-[^-]+-([0-9a-f]{12,})$`)
				if match := re.FindStringSubmatch(name); len(match) == 2 {
					hash := match[1]
					version.WriteByte('.')
					version.WriteString(hash[:min(7, len(hash))])
				}
			}
		}
	}

	return version.String()
}

func printVersionShort() int {
	fmt.Println("trzsz sshd " + kTsshdVersion)
	return 0
}

func printVersionDetailed() int {
	fmt.Println(getTsshdVersion())
	return 0
}
