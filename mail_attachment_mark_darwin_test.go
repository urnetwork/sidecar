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
	requireTestMailAttachmentMark(t, path)
	if err := markMailAttachment(path + ".absent"); err == nil {
		t.Error("a file that is not there took the mark")
	}

	// and so does one a person saves
	pair := newMailRemoteTestPair(t)
	message, _ := testMailAttachmentMessage()
	pair.receiver.ingest.depositMessage(message)
	pair.receiver.ingestAll(pair.mailboxId)
	page, err := pair.receiver.client.List(t.Context(), &MailListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range page.Entries {
		if entry.Entry.GetSubject() != "Files" {
			continue
		}
		saved, err := pair.receiver.client.SaveAttachment(t.Context(), &MailAttachmentArgs{Month: MailYearMonthOf(entry.Entry.GetTime()), Id: mailEntryId(entry.Entry)}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		requireTestMailAttachmentMark(t, saved.Path)
		return
	}
	t.Fatalf("the message is not listed among %d", len(page.Entries))
}

// Fails t unless the file at path is marked as Safari marks a download.
func requireTestMailAttachmentMark(t *testing.T, path string) {
	t.Helper()
	value := make([]byte, 256)
	count, err := unix.Getxattr(path, "com.apple.quarantine", value)
	if err != nil || !strings.HasPrefix(string(value[:count]), "0081;") || !strings.HasSuffix(string(value[:count]), ";URnetwork;") {
		t.Fatalf("the mark is %q: %v", value[:max(count, 0)], err)
	}
}
