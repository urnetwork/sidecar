// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A launch is written once, as three private files that read back as a launch, and never over another one. A console
// without an answer, and a word this tool doesn't know, print nothing.
func TestLaunchAndRead(t *testing.T) {
	folder := t.TempDir()
	ur := func(arguments ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(arguments, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	root := strings.Repeat("5a", 32)
	if code, _, stderr := ur("launch", "gcp", "2026.12.27-1", root, folder); code != exitOk {
		t.Fatalf("launch: %d %s", code, stderr)
	}
	metadata := map[string]string{}
	for _, name := range launchNames {
		info, err := os.Stat(filepath.Join(folder, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
		value, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			t.Fatal(err)
		}
		metadata[name] = string(value)
	}
	if _, err := sidecar.ParseEnclaveRecordedLaunch("gcp", metadata); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := ur("launch", "gcp", "2026.12.27-1", root, folder); code != exitRefused {
		t.Errorf("a launch was written over another one")
	}
	console := filepath.Join(folder, "console")
	if err := os.WriteFile(console, []byte("[    0.000000] Linux version synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := ur("read", "gcp", folder, console); code != exitRefused || stdout != "" || !strings.Contains(stderr, "no whole answer") {
		t.Errorf("a console without an answer: %d %q %q", code, stdout, stderr)
	}
	for _, arguments := range [][]string{{}, {"launch"}, {"read", "gcp", folder}, {"write", "gcp", "1", root, folder}} {
		if code, _, _ := ur(arguments...); code != exitUsage {
			t.Errorf("%q: %d", arguments, code)
		}
	}
}
