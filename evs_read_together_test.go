//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A mailbox's small messages of one push come in one read of their paths, one of their records and their one key slot,
// and one look at the erasures. A large message, one that is gone, and one past the bound are left to a read of their
// own.
func TestMailEvsStoreReadsSmallFilesTogether(t *testing.T) {
	ctx := context.Background()
	writer := newEvsTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	month := MailYearMonthOf(1793923200000)
	store := newMailEvsStore(writer.repo, nil, nil)
	path := func(n int) string { return MailMessagePath(month, testMailId(uint64(n))) }
	const smallCount, large, gone, over = 40, 41, 42, 43
	content := func(n int) []byte {
		byteCount := 300 + n
		switch n {
		case large:
			byteCount = 100 * 1024
		case over:
			byteCount = 9000
		}
		return bytes.Repeat([]byte(fmt.Sprintf("message %d\r\n", n)), byteCount/10)[:byteCount]
	}
	writes := []*mailStoreWrite{}
	paths := []string{}
	for n := 1; n <= over; n += 1 {
		writer.server.know(path(n))
		paths = append(paths, path(n))
		if n != gone {
			writes = append(writes, &mailStoreWrite{Path: path(n), Content: content(n)})
		}
	}
	if _, err := store.Write(ctx, writes); err != nil {
		t.Fatal(err)
	}

	reader := newMailEvsStore(writer.otherWriter(t, "reader").repo, nil, nil)
	if _, _, err := reader.Read(ctx, path(1), 1<<20); err != nil {
		t.Fatal(err)
	}
	before := writer.world.readCount()
	blobs := reader.readTogether(ctx, paths, 8000)
	if reads := writer.world.readCount() - before; reads != 3 {
		t.Errorf("%d files took %d requests", len(paths), reads)
	}
	for index, blob := range blobs {
		n := index + 1
		if n == large || n == gone || n == over {
			if blob != nil {
				t.Errorf("file %d came with the small ones", n)
			}
			continue
		}
		if blob == nil {
			t.Errorf("file %d did not come", n)
			continue
		}
		got, err := io.ReadAll(blob.Reader())
		blob.Close()
		if err != nil || !bytes.Equal(got, content(n)) {
			t.Errorf("file %d reads %.60q: %v", n, got, err)
		}
	}
	if _, _, err := reader.ReadBlob(ctx, path(gone), 8000); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("the file that is gone: %v", err)
	}
	if _, _, err := reader.ReadBlob(ctx, path(over), 8000); !errors.Is(err, ErrMailStoreTooLarge) {
		t.Errorf("the file past the bound: %v", err)
	}
	blob, _, err := reader.ReadBlob(ctx, path(large), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	if got, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(got, content(large)) {
		t.Errorf("the large file reads %d bytes: %v", len(got), err)
	}
}

// Messages read together are held to the erasures their one look showed.
func TestEvsReadTogetherChecksItsErasures(t *testing.T) {
	ctx := context.Background()
	writer := newEvsTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	month := MailYearMonthOf(1793923200000)
	refId, err := writer.repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	note := mailErasureNote([]mailErasedMessage{{Month: month, MessageId: testMailId(1)}}, nil)
	for n, want := range map[uint64]error{1: ErrEvsErased, 2: nil} {
		verified := &EvsVerifiedPath{}
		one := &evsReadResult{
			refId: refId, paths: []*evsReadPath{{path: MailMessagePath(month, testMailId(n))}}, replies: []*EvsVerifiedPath{verified},
			erasures: func(context.Context, uint64) ([]*EvsErasure, error) {
				return []*EvsErasure{{Version: 1, ErasureId: NewId(), Note: note, Complete: true}}, nil
			},
		}
		if err := writer.repo.checkMailRead(ctx, one, verified, BlobOf([]byte("a message"))); !errors.Is(err, want) || (err != nil) != (want != nil) {
			t.Errorf("message %d: %v, want %v", n, err, want)
		}
	}
}
