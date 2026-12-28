//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// RECORD.md section 5's file hashes (CO-74; DESIGN-COMPUTE §37.6, DESIGN §16.7's redact before seal): a change row's
// before_sha256 and after_sha256, a blob's sha256 and an instruction file's sha256 are SHA-256 of a file's bytes as
// sealed, after redaction, so no reader of the record, the team record's among them, can test a guess at a redacted
// value against them. The restore point keeps the bytes' own hashes (restore_ledger.go, restore_point.go), so restore
// still works, and beside each scan's after it notes the hash that after was sealed under, so the path's next change
// states its before as this one stated its after:
//
//	after    a file within Ingest.FileByteCount: its bytes as its blob seals them, redacted by the run's redactor;
//	         a symlink: its target, read again and held to the scan's hash; a file past the cap, or a link that
//	         moved since the scan: empty, unknown, since bytes the device never redacted have no hash after
//	         redaction (the oversize gap says the bytes were cut)
//	before   the hash the path's earlier change sealed that state under (SealedAfterSha256), else, where the
//	         point's base is that state and holds its bytes within the cap (the walk's copy or HEAD's blob), those
//	         bytes redacted; else empty, unknown
//	blob     SHA-256 of BlobBody.content, the after's sealed hash, and its size the content's (QD-1925), which the
//	         writer holds a redacted blob to (record_body.go)
//	event    a file event's after_sha256 is its path's change row's after (ingest_fsevents.go)
//
// The redactor's key changes at each unlock (record_redact.go), so bytes holding a secret hash differently in two
// epochs, while bytes holding none hash as they are in every epoch. A redaction made later (DESIGN-COMPUTE §37.9's
// history rewrite) takes these hashes again in every entry it rewrites: each change row's before_sha256 and
// after_sha256 whose bytes held the value, each rewritten blob's sha256, each file event's after_sha256 and each
// context entry's instruction file sha256, and, on the device, the ledger's SealedAfterSha256 of each state it
// rewrote, so the rows written after it chain from the rewritten ones.

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"

	"github.com/urnetwork/sidecar"
)

// SHA-256 of content as the record seals it: redacted by redactor, with the redacted bytes and their matches.
func ingestSealedSha256(redactor *sidecar.Redactor, content []byte) ([]byte, []byte, []sidecar.RedactMatch) {
	redacted, matches := redactor.Redact(content)
	sum := sha256.Sum256(redacted)
	return sum[:], redacted, matches
}

// The hash of a change's after as sealed, and for a file within the cap its bytes as its blob seals them and what
// was redacted in them: nil hash for an absent or other kind, a file past the cap, or a link that moved since the
// scan. point may be nil, which reads no link.
func ingestSealedAfter(point *RestorePoint, redactor *sidecar.Redactor, change *RestoreChange) ([]byte, []byte, []sidecar.RedactMatch) {
	after := change.After
	if after == nil || len(after.Sha256) == 0 {
		return nil, nil, nil
	}
	switch after.Kind {
	case RestoreKindFile:
		if change.AfterBytes == nil {
			return nil, nil, nil
		}
		return ingestSealedSha256(redactor, change.AfterBytes)
	case RestoreKindSymlink:
		if point == nil {
			return nil, nil, nil
		}
		target, err := os.Readlink(point.absolutePath(change.Path))
		if err != nil {
			return nil, nil, nil
		}
		if sum := sha256.Sum256([]byte(target)); !bytes.Equal(sum[:], after.Sha256) {
			// moved since the scan: these are not the bytes the row's state names
			return nil, nil, nil
		}
		sealed, _, _ := ingestSealedSha256(redactor, []byte(target))
		return sealed, nil, nil
	}
	return nil, nil, nil
}

// The hash of a change's before as sealed: the hash its path's earlier change sealed that state under, else the
// point's base bytes where the base is that state, redacted; nil, unknown, otherwise.
func (self *Ingest) sealedBefore(ctx context.Context, point *RestorePoint, redactor *sidecar.Redactor, change *RestoreChange) []byte {
	before := change.Before
	if point == nil || !change.BeforeKnown || before == nil || len(before.Sha256) == 0 {
		return nil
	}
	if sealed := point.sealedAfterOf(change.Path, before); sealed != nil {
		return sealed
	}
	content := point.baseBytesOf(ctx, change.Path, before, self.settings.FileByteCount)
	if content == nil {
		return nil
	}
	sealed, _, _ := ingestSealedSha256(redactor, content)
	return sealed
}

// The hash path's state was sealed under as an earlier scan's after: the newest scan observation whose after is
// state and that carries one. Nil for none.
func (self *RestorePoint) sealedAfterOf(path string, state *RestoreFileState) []byte {
	path = self.relativePath(path)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	observations := self.ledger.Paths[path]
	for i := len(observations) - 1; 0 <= i; i -= 1 {
		observation := observations[i]
		if observation.Kind == RestoreObservationScan && observation.After.Equal(state) && len(observation.SealedAfterSha256) != 0 {
			return bytes.Clone(observation.SealedAfterSha256)
		}
	}
	return nil
}

// Notes the hash the record sealed a scan's after under, on path's scan observation at seq whose after is state: kept
// in memory at once and written with the ledger's next save, so a restart before that leaves the next change's
// before to the base, or unknown.
func (self *RestorePoint) noteSealedAfter(path string, seq uint64, state *RestoreFileState, sealed []byte) {
	path = self.relativePath(path)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	observations := self.ledger.Paths[path]
	for i := len(observations) - 1; 0 <= i; i -= 1 {
		observation := observations[i]
		if observation.Kind == RestoreObservationScan && observation.Seq == seq && observation.After.Equal(state) {
			observation.SealedAfterSha256 = bytes.Clone(sealed)
			return
		}
	}
}

// The bytes the point's base of path holds where that base is state: the walk's copy or HEAD's blob, exact or not,
// within byteCount and hashing to state's hash. Nil where it holds none: a base that is another state, hash-only, a
// link the walk saw, or one past the cap.
func (self *RestorePoint) baseBytesOf(ctx context.Context, path string, state *RestoreFileState, byteCount int64) []byte {
	base, err := self.BaseOf(ctx, path)
	if err != nil || base == nil || !base.State.Equal(state) || byteCount < base.State.Size {
		return nil
	}
	content := []byte(nil)
	switch {
	case base.Copy != "":
		content, err = self.readCopy(base.Copy)
	case base.Blob != "":
		content, err = self.points.runGit(ctx, self.root, "cat-file", "blob", base.Blob)
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	if sum := sha256.Sum256(content); !bytes.Equal(sum[:], state.Sha256) {
		return nil
	}
	return content
}

// One instruction file's hash after redaction (RECORD.md section 5: InstructionFile.sha256 the same of that file) and
// its size: read within byteCount, its text redacted for the hash and size alone and never kept, the size that of the
// bytes as sealed (QD-1925); past the cap the file's own size, the hash empty, since bytes the device never redacted
// have no hash after redaction (QD-1924), and with no hash there is no redacted length to tell from it. False where it
// can't be read.
func ingestSealedFileHash(redactor *sidecar.Redactor, file io.Reader, byteCount int64) ([]byte, uint64, bool) {
	content, err := io.ReadAll(io.LimitReader(file, byteCount+1))
	if err != nil {
		return nil, 0, false
	}
	if byteCount < int64(len(content)) {
		rest, err := io.Copy(io.Discard, file)
		if err != nil {
			return nil, 0, false
		}
		return nil, uint64(int64(len(content)) + rest), true
	}
	sealed, redacted, _ := ingestSealedSha256(redactor, content)
	return sealed, uint64(len(redacted)), true
}
