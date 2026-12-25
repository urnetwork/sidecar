//go:build !ios_extension

package sidecar

// Files read together, held to the erasures of their one look (evs_read_together.go).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A reader of small files for the world's tests in sidecar_test.
type EvsTogetherForTest struct {
	*evsTogether
}

// A together reader of repo, for tests outside the package.
func NewEvsTogetherForTest(repo *EvsRepo) *EvsTogetherForTest {
	return &EvsTogetherForTest{evsTogether: repo.together(nil)}
}

// What a read of paths releases, nil for one it leaves to a read of its own.
func (self *EvsTogetherForTest) Read(ctx context.Context, paths []string, maxByteCount int64) ([][]byte, error) {
	contents := make([][]byte, len(paths))
	err := self.read(ctx, paths, maxByteCount, func(index int, release func(out io.Writer) (*EvsFileInfo, error)) {
		content := &bytes.Buffer{}
		if info, err := release(content); err == nil && info.Path == paths[index] {
			contents[index] = content.Bytes()
		}
	})
	return contents, err
}

// The segment ranges it holds, each by its place and its blob.
func (self *EvsTogetherForTest) Segments() map[string]*Blob {
	held := map[string]*Blob{}
	for key, blob := range self.segments.objects {
		held[fmt.Sprintf("%d/%s/%d", key.kind, key.id, key.offset)] = blob
	}
	return held
}

// Ends the reader.
func (self *EvsTogetherForTest) Close() {
	self.close()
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
