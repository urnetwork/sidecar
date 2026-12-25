//go:build darwin && !ios && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A saved attachment carries macOS's mark of a file from outside, and a file that is not there is an error, not a crash.
func TestMailAttachmentIsMarkedAsFromOutside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.pdf")
	if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := markMailAttachment(path); err != nil {
		t.Fatal(err)
	}
	value := make([]byte, 256)
	count, err := unix.Getxattr(path, "com.apple.quarantine", value)
	if err != nil || !strings.HasPrefix(string(value[:count]), "0081;") || !strings.HasSuffix(string(value[:count]), ";URnetwork;") {
		t.Fatalf("the mark is %q: %v", value[:max(count, 0)], err)
	}
	if err := markMailAttachment(path + ".absent"); err == nil {
		t.Error("a file that is not there took the mark")
	}
}
