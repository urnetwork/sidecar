package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This repository's own manifest is one that the command reads and writes back byte for byte, but for the platform it pins.
// What it pinned passes its check, and a file that changed since doesn't.
func TestEngineFilesPinsAndChecks(t *testing.T) {
	directory := t.TempDir()
	manifestPath := filepath.Join(directory, "infer_manifest.json")
	original, err := os.ReadFile(filepath.Join("..", "..", "infer_manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	command := func(arguments ...string) (string, error) {
		stdout := &bytes.Buffer{}
		err := run(append([]string{"-manifest", manifestPath, "-dir", filepath.Join(directory, "files")}, arguments...), stdout)
		return stdout.String(), err
	}
	write(manifestPath, string(original))
	library, dawn := filepath.Join(directory, "files", "darwin", "arm64", "liblitert-lm.dylib"), filepath.Join(directory, "files", "darwin", "arm64", "libwebgpu_dawn.dylib")
	write(library, "library")
	write(dawn, "dawn")
	if _, err := command("-platform", "darwin/arm64"); err == nil {
		t.Error("a library off its pin passes")
	}
	commit := strings.Repeat("ab", 20)
	if _, err := command("-pin", "-platform", "darwin/arm64", "-version", "v0.21.0", "-commit", commit, "-gpu"); err != nil {
		t.Fatal(err)
	}
	into := filepath.Join(directory, "into")
	if out, err := command("-platform", "darwin/arm64", "-into", into); err != nil || out != "darwin/arm64/liblitert-lm.dylib\ndarwin/arm64/libwebgpu_dawn.dylib\n" {
		t.Errorf("what was pinned reads %q, %v", out, err)
	}
	for name, want := range map[string]string{"liblitert-lm.dylib": "library", "libwebgpu_dawn.dylib": "dawn"} {
		if content, err := os.ReadFile(filepath.Join(into, "darwin", "arm64", name)); err != nil || string(content) != want {
			t.Errorf("%s was written as %q, %v", name, content, err)
		}
	}
	// every other platform's files are missing here, so the whole release doesn't pass
	if out, err := command(); err == nil || out != "" || !strings.Contains(err.Error(), "windows/arm64") {
		t.Errorf("a release without its other libraries: %q, %v", out, err)
	}
	pinned, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	entry := func(content []byte) (string, string, string) {
		before, rest, _ := strings.Cut(string(content), `      "platform": "darwin/arm64",`)
		own, after, _ := strings.Cut(rest, "\n    },")
		return before, own, after
	}
	wantBefore, _, wantAfter := entry(original)
	before, own, after := entry(pinned)
	if before != wantBefore || after != wantAfter || wantAfter == "" {
		t.Error("a pin changed more than its platform's entry")
	}
	for _, want := range []string{`"commit": "` + commit + `"`, `"gpu": true`, `"dawn": {`} {
		if !strings.Contains(own, want) {
			t.Errorf("no %s in %s", want, own)
		}
	}
	write(library, "Library")
	other := filepath.Join(directory, "other")
	if _, err := command("-platform", "darwin/arm64", "-into", other); err == nil || !strings.Contains(err.Error(), "liblitert-lm.dylib is 7 bytes") {
		t.Errorf("a changed library: %v", err)
	}
	if _, err := os.Stat(other); err == nil {
		t.Error("files were written beside a library off its pin")
	}
	// a third file is none that ur would carry
	write(filepath.Join(filepath.Dir(library), "notes.txt"), "notes")
	if _, err := command("-pin", "-platform", "darwin/arm64", "-version", "v0.21.0"); err == nil {
		t.Error("a folder with another file was pinned")
	}
}
