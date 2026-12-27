//go:build !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A device's way to evs, which ends at the request numbered at and stops what it was asked for.
type evsTestCutTransport struct {
	http.RoundTripper
	stop  context.CancelFunc
	at    int
	count int
}

func (self *evsTestCutTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.count++
	if self.at <= self.count {
		self.stop()
		return nil, context.Canceled
	}
	return self.RoundTripper.RoundTrip(request)
}

// An export that is cut off at any of its requests leaves nothing at its target, so the next one may go there.
func TestEvsExportCutOffLeavesItsPlaceFree(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.server.know("a.txt", "b.txt")
	for _, label := range []string{"one", "three"} {
		if _, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{
			{Path: "a.txt", Content: strings.NewReader(label)},
			{Path: "b.txt", Content: bytes.NewReader(evsTestContent(label, 64*1024))},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), "export.git")
	export := func(cutAt int) error {
		reader := writer.otherDevice(t, "exporter")
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		reader.test.client.args.Transport = &evsTestCutTransport{RoundTripper: reader.test.client.args.Transport, stop: stop, at: cutAt}
		reader.test.client.http.transport = wrapSidecarApiTransport(reader.test.client.args.Transport)
		_, err := reader.repo.Export(ctx, &EvsExportArgs{Dir: dir})
		return err
	}
	cutAt := 1
	for ; export(cutAt) != nil; cutAt++ {
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("an export cut off at request %d left its target: %v", cutAt, err)
		}
		if cutAt == 1000 {
			t.Fatal("no export ends")
		}
	}
	if cutAt < 4 {
		t.Fatalf("an export of two versions took %d requests, so none was cut off after it wrote", cutAt-1)
	}
	evsTestGit(t, dir, "fsck", "--strict", "--no-dangling")
	if content := evsTestGit(t, dir, "show", "main:a.txt"); content != "three" {
		t.Fatalf("a.txt at the tip %q", content)
	}
}

// What a killed export left is no repository. The next one never takes its objects for its own, one of which may have
// been erased since: it makes them anew where the killed one's file says that they are an export's, and without that file
// it neither takes nor deletes them. What else is in the target stays.
func TestEvsExportKeepsOffWhatAKilledOneLeft(t *testing.T) {
	writer := newEvsTestWriter(t)
	if _, err := writer.write(t, "a.txt", []byte("one")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	killed, err := newEvsGitObjectWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	oid, err := killed.write(evsGitBlobKind, []byte("erased since"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "HEAD")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a killed export looks like a repository: %v", err)
	}
	unfinished := filepath.Join(dir, evsExportUnfinishedName)
	words, err := os.ReadFile(unfinished)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(unfinished); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.repo.Export(t.Context(), &EvsExportArgs{Dir: dir}); !errors.Is(err, ErrEvsExport) {
		t.Errorf("an export over objects that no file says are an export's: %v", err)
	}
	if !killed.has(oid) {
		t.Error("the refused export took away what was there")
	}

	if err := os.WriteFile(unfinished, words, 0o644); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(note, []byte("a person's own"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.repo.Export(t.Context(), &EvsExportArgs{Dir: dir}); err != nil {
		t.Fatalf("an export over what a killed one left: %v", err)
	}
	if killed.has(oid) {
		t.Error("the export made anew holds an object of the killed one")
	}
	if content, err := os.ReadFile(note); err != nil || string(content) != "a person's own" {
		t.Errorf("the person's own file in the target: %q %v", content, err)
	}

	dir = t.TempDir()
	note = filepath.Join(dir, "note.txt")
	if err := os.WriteFile(note, []byte("a person's own"), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, err := newEvsGitObjectWriter(dir); err != nil {
		t.Fatal(err)
	} else {
		again.discard()
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "note.txt" {
		t.Errorf("the target after a discarded export: %v %v", entries, err)
	}
}
