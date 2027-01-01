//go:build !js && !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"testing"
)

// An append file is cut while it is open, and what is appended next follows the cut. Windows refuses the cut to the file's
// own handle (truncateAppendFile), and there this failed: no network's log could be written, so no set-up ended.
func TestAppendFileIsCutAndAppendsAtTheCut(t *testing.T) {
	backend, directory := newTestOsBackend(t)
	file, created, err := backend.OpenAppend("net/sample/log/1")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if !created {
		t.Error("the first open didn't make the file")
	}
	for _, step := range []struct {
		append string
		cut    int64
	}{{append: "whole torn", cut: 5}, {append: "again", cut: 10}, {append: "", cut: 0}, {append: "last", cut: 4}} {
		if _, err := file.Write([]byte(step.append)); err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(step.cut); err != nil {
			t.Fatalf("the cut to %d bytes: %v", step.cut, err)
		}
		if size, err := file.Size(); err != nil || size != step.cut {
			t.Fatalf("after the cut to %d bytes the file has %d, %v", step.cut, size, err)
		}
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(filepath.Join(directory, "net", "sample", "log", "1")); err != nil || string(content) != "last" {
		t.Fatalf("the file holds %q, %v", content, err)
	}
}

// The support log cuts a torn record off its open segment the same way.
func TestSupportLogSegmentOnDiskIsCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "segment")
	opened, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var segment supportLogFile = supportLogAppendFile{File: opened}
	defer segment.Close()
	if _, err := segment.Write([]byte("record|torn")); err != nil {
		t.Fatal(err)
	}
	if err := segment.Truncate(7); err != nil {
		t.Fatal(err)
	}
	if _, err := segment.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "record|next" {
		t.Fatalf("the segment holds %q, %v", content, err)
	}
}
