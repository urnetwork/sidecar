//go:build !js && !ios && !android && !sdk_mobile_bind

// RECORD.md section 5's file hashes (CO-74; DESIGN-COMPUTE §37.6) on the composed daemon over a real git worktree: a
// change row's before_sha256 and after_sha256, a blob's sha256 and a file event's after_sha256 are SHA-256 of the
// bytes as sealed, after redaction, never of the bytes' own where a rule matched, while the restore point keeps the
// bytes' own hashes and restores byte-exact. INTEGRATION.md's SCRUB-4 and SCRUB-18 build on these.

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// SHA-256 of content as the env's redactor seals it.
func (self *restoreSuiteEnv) sealedSha256(content string) []byte {
	redacted, matches := self.redactor.Redact([]byte(content))
	if len(matches) == 0 {
		self.t.Fatalf("the fixture %q holds no secret", content)
	}
	return sha256Of(redacted)
}

// Every hash a change row, blob or file event the writer holds carries.
func (self *restoreSuiteEnv) sealedFileHashes() [][]byte {
	hashes := [][]byte{}
	for _, entry := range self.writer.of(sidecar.RecordKindChange) {
		for _, row := range entry.Body.(*protocol.ChangeBody).Paths {
			hashes = append(hashes, row.BeforeSha256, row.AfterSha256)
		}
	}
	for _, entry := range self.writer.of(sidecar.RecordKindBlob) {
		hashes = append(hashes, entry.Body.(*protocol.BlobBody).Sha256)
	}
	for _, entry := range self.writer.of(sidecar.RecordKindFileEvent) {
		hashes = append(hashes, entry.Body.(*protocol.FileEventBody).AfterSha256)
	}
	return hashes
}

// The rows of path in the change entries, in order.
func (self *restoreSuiteEnv) changeRows(path string) []*protocol.ChangedPath {
	rows := []*protocol.ChangedPath{}
	for _, entry := range self.writer.of(sidecar.RecordKindChange) {
		for _, row := range entry.Body.(*protocol.ChangeBody).Paths {
			if row.Path == path {
				rows = append(rows, row)
			}
		}
	}
	return rows
}

// A file holding a secret, dirty at the run's start and edited twice: each row's hashes are of the bytes as sealed,
// the first before taken from the point's copy of the base, redacted, and the second before the first row's after; the
// blob's hash is its content's; no sealed hash is a hash of bytes before redaction; the ledger keeps the bytes' own
// hashes beside the sealed ones; and restore from the point is byte-exact.
func TestSealedHashesAreOfTheRedactedBytes(t *testing.T) {
	env := newRestoreSuiteEnv(t, nil)
	original := "token = " + ingestTestSecret + "\nline two\n"
	edited := "token = " + ingestTestSecret + "\nline 2\n"
	cleaned := "token = none\nline 2\n"
	env.repo.write("secret.txt", original)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	env.edit(a, claude, "sA", "secret.txt", "line two", "line 2")
	rows := env.changeRows("secret.txt")
	if len(rows) != 1 {
		t.Fatalf("%d rows of secret.txt", len(rows))
	}
	if !bytes.Equal(rows[0].BeforeSha256, env.sealedSha256(original)) || !bytes.Equal(rows[0].AfterSha256, env.sealedSha256(edited)) {
		t.Errorf("the first row's hashes are not of the bytes as sealed: %x %x", rows[0].BeforeSha256, rows[0].AfterSha256)
	}
	blobs := env.writer.of(sidecar.RecordKindBlob)
	if len(blobs) != 1 {
		t.Fatalf("%d blobs", len(blobs))
	}
	blob := blobs[0].Body.(*protocol.BlobBody)
	if !blob.Redacted || bytes.Contains(blob.Content, []byte(ingestTestSecret)) || !bytes.Equal(blob.Sha256, sha256Of(blob.Content)) ||
		blob.Size != uint64(len(blob.Content)) || blob.Size == uint64(len(edited)) ||
		!bytes.Equal(blob.Sha256, rows[0].AfterSha256) || len(rows[0].BlobEntryId) != 16 {
		t.Errorf("the blob's hash is not its content's as sealed: %+v", blob)
	}

	env.edit(a, claude, "sA", "secret.txt", "token = "+ingestTestSecret, "token = none")
	rows = env.changeRows("secret.txt")
	if len(rows) != 2 {
		t.Fatalf("%d rows of secret.txt", len(rows))
	}
	// the chain reads in the record: the second before is the first after, as sealed
	if !bytes.Equal(rows[1].BeforeSha256, rows[0].AfterSha256) || !bytes.Equal(rows[1].AfterSha256, sha256Of([]byte(cleaned))) {
		t.Errorf("the second row's hashes: %x %x", rows[1].BeforeSha256, rows[1].AfterSha256)
	}
	for _, raw := range []string{original, edited} {
		for _, hash := range env.sealedFileHashes() {
			if bytes.Equal(hash, sha256Of([]byte(raw))) {
				t.Errorf("a sealed hash is of the bytes before redaction: %q", raw)
			}
		}
	}

	point, plan := env.plan(claude, "sA", nil)
	scans := []*RestoreObservation{}
	for _, observation := range point.Observations("secret.txt") {
		if observation.Kind == RestoreObservationScan {
			scans = append(scans, observation)
		}
	}
	if len(scans) != 2 || !bytes.Equal(scans[0].After.Sha256, sha256Of([]byte(edited))) || !bytes.Equal(scans[0].SealedAfterSha256, rows[0].AfterSha256) ||
		!bytes.Equal(scans[1].Before.Sha256, sha256Of([]byte(edited))) || !bytes.Equal(scans[1].After.Sha256, sha256Of([]byte(cleaned))) {
		t.Fatalf("the ledger does not keep the bytes' own hashes beside the sealed ones: %+v", scans)
	}
	if !slices.Equal(plan.Paths(), []string{"secret.txt"}) {
		t.Fatalf("%v %+v", plan.Paths(), plan.Refusals)
	}
	result, err := point.Apply(context.Background(), plan.PreviewId)
	if err != nil || result.RestoredCount() != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	if restored := env.repo.read("secret.txt"); string(restored) != original {
		t.Errorf("not byte-exact: %q", restored)
	}
}

// A file whose base is HEAD's blob holding a secret: its first before is that blob's bytes redacted, never the blob's
// own hash; a file holding none keeps the bytes' own hashes, as sealed and before alike.
func TestSealedBeforeFromHeadsBlob(t *testing.T) {
	env := newRestoreSuiteEnv(t, nil)
	committed := "key = " + ingestTestSecret + "\nversion one\n"
	env.repo.write("head.txt", committed)
	env.repo.git("add", "-A")
	env.repo.git("commit", "-q", "-m", "a secret at HEAD")
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	env.edit(a, claude, "sA", "head.txt", "version one", "version two")
	env.edit(a, claude, "sA", "committed.txt", "two", "2")
	rows := env.changeRows("head.txt")
	if len(rows) != 1 || !bytes.Equal(rows[0].BeforeSha256, env.sealedSha256(committed)) || bytes.Equal(rows[0].BeforeSha256, sha256Of([]byte(committed))) {
		t.Errorf("HEAD's before is not its bytes as sealed: %+v", rows)
	}
	plain := env.changeRows("committed.txt")
	if len(plain) != 1 || !bytes.Equal(plain[0].BeforeSha256, sha256Of([]byte("one\ntwo\nthree\n"))) || !bytes.Equal(plain[0].AfterSha256, sha256Of([]byte("one\n2\nthree\n"))) {
		t.Errorf("an unredacted file's hashes changed: %+v", plain)
	}
	for _, entry := range env.writer.of(sidecar.RecordKindBlob) {
		if blob := entry.Body.(*protocol.BlobBody); blob.Path == "committed.txt" && (blob.Redacted || !bytes.Equal(blob.Sha256, sha256Of([]byte("one\n2\nthree\n")))) {
			t.Errorf("an unredacted blob's hash changed: %+v", blob)
		}
	}
}

// A symlink whose target holds a secret: its after is the target as sealed, never the target's own hash, which the
// ledger keeps.
func TestSealedSymlinkTarget(t *testing.T) {
	env := newRestoreSuiteEnv(t, nil)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	target := "keys/" + ingestTestSecret
	env.toolCall(a, "sA", "Bash", map[string]any{"command": "ln -s"}, func() {
		if err := os.Symlink(target, filepath.Join(env.repo.dir, "link")); err != nil {
			t.Fatal(err)
		}
	})
	rows := env.changeRows("link")
	if len(rows) != 1 || !bytes.Equal(rows[0].AfterSha256, env.sealedSha256(target)) || bytes.Equal(rows[0].AfterSha256, sha256Of([]byte(target))) {
		t.Fatalf("the link's after is not its target as sealed: %+v", rows)
	}
	point, _ := env.plan(claude, "sA", nil)
	if observations := point.Observations("link"); len(observations) == 0 || !bytes.Equal(observations[len(observations)-1].After.Sha256, sha256Of([]byte(target))) {
		t.Errorf("the ledger lost the target's own hash: %+v", observations)
	}
}

// A hand's write of a secret that a file event reports: the file event's after is its change row's, the bytes as
// sealed.
func TestFileEventHashIsTheSealedAfter(t *testing.T) {
	env, watch := newFileEventEnv(t, true)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	env.toolCall(a, "sA", "Bash", map[string]any{"command": "make"}, func() {})
	written := "one\ntwo\nthree\n" + ingestTestSecret + "\n"
	env.repo.write("committed.txt", written)
	watch.change(t, env.repo.dir, "committed.txt", IngestFileWrite)
	events := env.writer.of(sidecar.RecordKindFileEvent)
	rows := env.changeRows("committed.txt")
	if len(events) != 1 || len(rows) != 1 {
		t.Fatalf("%d file events, %d rows", len(events), len(rows))
	}
	body := events[0].Body.(*protocol.FileEventBody)
	if !bytes.Equal(body.AfterSha256, env.sealedSha256(written)) || !bytes.Equal(body.AfterSha256, rows[0].AfterSha256) {
		t.Errorf("the file event's after is not its row's as sealed: %x %x", body.AfterSha256, rows[0].AfterSha256)
	}
}

// A dirty file past FileByteCount at the start, holding a secret, then changed: no hash of it is sealed, before or
// after, since its bytes are never redacted, while the point still holds its own hash for restore's refusal.
func TestOverCapFileSealsNoHash(t *testing.T) {
	env := newRestoreSuiteEnv(t, nil)
	env.server.settings.Ingest.FileByteCount = 32
	large := "token = " + ingestTestSecret + "\nfar past the cap\n"
	env.repo.write("large.txt", large)
	claude := sidecartest.FakeHarnessClaudeCode
	a := env.start(claude, "sA")
	env.edit(a, claude, "sA", "large.txt", "far past the cap", "still past the cap")
	rows := env.changeRows("large.txt")
	if len(rows) != 1 || len(rows[0].BeforeSha256) != 0 || len(rows[0].AfterSha256) != 0 || len(rows[0].BlobEntryId) != 0 {
		t.Errorf("a file past the cap sealed a hash: %+v", rows)
	}
	point, _ := env.plan(claude, "sA", nil)
	if base, err := point.BaseOf(context.Background(), "large.txt"); err != nil || !base.HashOnly || !bytes.Equal(base.State.Sha256, sha256Of([]byte(large))) {
		t.Errorf("the point lost the base's own hash: %+v %v", base, err)
	}
}

// ingestSealedFileHash: within the cap the hash and size of the bytes after redaction (QD-1925), past it the file's
// own size alone (QD-1924).
func TestSealedFileHashWithinAndPastTheCap(t *testing.T) {
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	text := "rules\n" + ingestTestSecret + "\n"
	redacted, _ := redactor.Redact([]byte(text))
	sealed, size, ok := ingestSealedFileHash(redactor, bytes.NewReader([]byte(text)), int64(len(text)))
	if want := sha256.Sum256(redacted); !ok || !bytes.Equal(sealed, want[:]) || size != uint64(len(redacted)) {
		t.Errorf("within the cap: %x %d %t", sealed, size, ok)
	}
	sealed, size, ok = ingestSealedFileHash(redactor, bytes.NewReader([]byte(text)), int64(len(text))-1)
	if !ok || sealed != nil || size != uint64(len(text)) {
		t.Errorf("past the cap: %x %d %t", sealed, size, ok)
	}
	plain := "no secret here\n"
	sealed, _, _ = ingestSealedFileHash(redactor, bytes.NewReader([]byte(plain)), 1024)
	if !bytes.Equal(sealed, sha256Of([]byte(plain))) {
		t.Errorf("bytes holding no secret hash as they are: %x", sealed)
	}
}
