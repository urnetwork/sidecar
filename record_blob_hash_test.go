// RECORD.md section 5's file hashes at the record writer (CO-74): a redacted blob's sha256 is SHA-256 of its content,
// the bytes as sealed, so a draft naming the bytes before redaction is refused, as a message or as stored; an
// unredacted blob, whose own hash is its hash as sealed, and the freeze vectors' synthetic one pass.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A redacted blob whose sha256 is the bytes' own, before redaction, is refused by the writer; with its content's hash
// it seals, as a message or as stored.
func TestRecordWriterRefusesARedactedBlobsUnsealedHash(t *testing.T) {
	raw := []byte("token = ur_sk_0123456789abcdef0123456789abcdef\n")
	sealed := []byte("token = [REDACTED:ur-secret-key:0a1b2c3d]\n")
	rawSum := sha256.Sum256(raw)
	sealedSum := sha256.Sum256(sealed)
	leaking := &protocol.BlobBody{Path: "secret.txt", Content: sealed, Sha256: rawSum[:], Redacted: true, Size: uint64(len(raw))}
	if _, err := (&RecordDraft{Kind: RecordKindBlob, Body: leaking}).bodyBytes(); !errors.Is(err, ErrRecordDraftInvalid) {
		t.Errorf("a redacted blob under the bytes' own hash: %v", err)
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(leaking)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&RecordDraft{Kind: RecordKindBlob, StoredBody: stored}).bodyBytes(); !errors.Is(err, ErrRecordDraftInvalid) {
		t.Errorf("a stored redacted blob under the bytes' own hash: %v", err)
	}
	sealedBlob := &protocol.BlobBody{Path: "secret.txt", Content: sealed, Sha256: sealedSum[:], Redacted: true, Size: uint64(len(raw))}
	if _, err := (&RecordDraft{Kind: RecordKindBlob, Body: sealedBlob}).bodyBytes(); err != nil {
		t.Errorf("a redacted blob under its content's hash: %v", err)
	}
	stored, err = proto.MarshalOptions{Deterministic: true}.Marshal(sealedBlob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&RecordDraft{Kind: RecordKindBlob, StoredBody: stored}).bodyBytes(); err != nil {
		t.Errorf("a stored redacted blob under its content's hash: %v", err)
	}
	// nothing redacted: the bytes' own hash is their hash as sealed, and a synthetic one, as the freeze vectors seal,
	// passes; a redacted blob with no hash names no bytes
	for _, blob := range []*protocol.BlobBody{
		{Path: "plain.txt", Content: []byte("plain\n"), Sha256: sealedSum[:], Size: 6},
		{Path: "secret.txt", Content: sealed, Redacted: true},
	} {
		if _, err := (&RecordDraft{Kind: RecordKindBlob, Body: blob}).bodyBytes(); err != nil {
			t.Errorf("%+v: %v", blob, err)
		}
	}
	// another kind is never read as a blob
	if err := recordBlobRefuseUnsealedHash(RecordKindChange, &protocol.ChangeBody{}, nil); err != nil {
		t.Errorf("a change: %v", err)
	}
}
