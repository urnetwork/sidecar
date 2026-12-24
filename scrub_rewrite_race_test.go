//go:build !ios_extension && !sidecar_http && !js

// The history rewrite where devices stop in it at once (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): whose replacement
// of a piece stands once the original is gone, a part its writer wrote more than once, and when a redaction is done that
// another device left an erasure of. Every value is made up.

package sidecar_test

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One piece of the part that contents are in their order.
func testSharePieceOf(index int, contents ...string) *protocol.SessionBlobBody {
	sum := sha256.Sum256([]byte(strings.Join(contents, "")))
	return &protocol.SessionBlobBody{PartSha256: sum[:], Index: uint32(index), Count: uint32(len(contents)), Content: []byte(contents[index])}
}

// A device that stopped between two pieces, after another replaced them all, takes none of them back, though its
// replacement is the newest and the original it stands for is gone.
func TestRedactionKeepsThePartOfTheDeviceThatReplacedItWhole(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	world.admit(phone.testRecordDevice)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	refs := []*sidecar.RecordEntryRef{}
	for index := range 2 {
		refs = append(refs, laptop.write(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId, Rides: true,
			Body: testSharePieceOf(index, "first", "second"),
		})...)
	}
	replace := func(device *testShareDevice, erasureId sidecar.Id, index int, contents ...string) {
		body, err := proto.Marshal(testSharePieceOf(index, contents...))
		if err != nil {
			t.Fatal(err)
		}
		device.write(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindRedacted, Source: sidecar.RecordSourceApprover, LogId: &world.vaultId, NoSession: true,
			Body: &protocol.RedactedBody{
				Original:     &protocol.ContentRef{RepoId: world.vaultId.Bytes(), ObjectId: refs[index].EntryId.Bytes(), Commitment: refs[index].Commitment[:]},
				OriginalKind: uint32(sidecar.RecordKindSessionBlob), Body: body, ErasureId: erasureId.Bytes(),
			},
		})
		world.clock.Advance(time.Second)
	}
	requireByThePhone := func(when string, reader *sidecar.RecordReader) {
		t.Helper()
		if err := reader.Sync(t.Context(), world.vaultId); err != nil {
			t.Fatal(err)
		}
		for index, ref := range refs {
			entry, ok := reader.Entry(world.vaultId, ref.EntryId)
			if !ok || entry.Redacted == nil || entry.Redacted.WriterSidecarId != phone.sidecarId {
				t.Fatalf("%s: piece %d reads %s, by %+v", when, index, entry.State, entry.Redacted)
			}
		}
	}
	phoneErasureId := sidecar.NewId()
	replace(phone, phoneErasureId, 0, "I", "II")
	replace(phone, phoneErasureId, 1, "I", "II")
	replace(laptop, sidecar.NewId(), 0, "1st", "2nd")
	requireByThePhone("before the erasure", laptop.record.Reader())
	if _, err := phone.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{refs[0].EntryId, refs[1].EntryId}, Reason: sidecar.RecordErasureReasonRedaction,
		ErasureId: &phoneErasureId, Source: sidecar.RecordSourceApprover,
	}); err != nil {
		t.Fatal(err)
	}
	requireByThePhone("after it, on the device that made it", phone.record.Reader())
	requireByThePhone("after it, on the other", laptop.record.Reader())
	requireByThePhone("after it, in another process", laptop.cold().Reader())
}

// A writer that stopped between two pieces wrote its part again from the first, and one that shares a part twice writes
// it twice. A pass that stops anywhere among their replacements leaves each copy whole, as it was or replaced, so the next
// pass takes a value across the cut out of every one of them.
func TestRedactionRewriteStoppedAmongAPartsCopies(t *testing.T) {
	const value = "orchard-7f3a9c-north"
	contents := []string{"it says " + value[:9], value[9:] + " at the end"}
	for _, written := range [][]int{{0, 0, 1}, {0, 1, 0, 1}} {
		for stop := 2; stop <= len(written); stop += 1 {
			world := newTestRecordWorld(t)
			laptop := world.shareDevice(1, nil)
			world.admit(laptop.testRecordDevice)
			if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
				t.Fatal(err)
			}
			runId := sidecar.NewId()
			world.runs.StartRun(runId)
			for _, index := range written {
				laptop.write(&sidecar.RecordDraft{
					Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId, Rides: true,
					Body: testSharePieceOf(index, contents...),
				})
			}
			replacements := 0
			laptop.locks = func(body []byte) bool {
				header, err := sidecar.ParseStoredRecordHeader(body)
				if err != nil || sidecar.RecordKind(header.Header.GetKind()) != sidecar.RecordKindRedacted {
					return false
				}
				replacements += 1
				return replacements == stop
			}
			laptop.redact(value)
			stopped := false
			for range 4 {
				if stopped = errors.Is(laptop.attempt(1), sidecar.ErrRedactionVaultUnavailable); stopped {
					break
				}
			}
			if !stopped || laptop.done() {
				t.Fatalf("pieces %v: no pass stopped at replacement %d", written, stop)
			}
			// the last copy, which a node names, and in the second case the one before it
			copies := func(when string) {
				t.Helper()
				pieces := laptop.pieces()
				for end := len(pieces); 2 <= end; end -= 2 {
					first, second := testSharePiece(t, pieces[end-2]), testSharePiece(t, pieces[end-1])
					sum := sha256.Sum256(append(append([]byte{}, first.GetContent()...), second.GetContent()...))
					if string(first.GetPartSha256()) != string(sum[:]) || string(second.GetPartSha256()) != string(sum[:]) {
						t.Fatalf("pieces %v stopped at %d, %s: the copy that ends at %d reads %q and %q", written, stop, when, end, first.GetContent(), second.GetContent())
					}
				}
			}
			copies("before the next pass")
			if err := laptop.attempt(4); err != nil || !laptop.done() {
				t.Fatalf("pieces %v stopped at %d: the redaction ends as %+v: %v", written, stop, laptop.progress(), err)
			}
			copies("once it is done")
			for _, held := range []string{value, value[:9], value[9:]} {
				world.requireGone(held, laptop)
			}
			testShareAlarms(t, laptop.testRecordDevice)
		}
	}
}
