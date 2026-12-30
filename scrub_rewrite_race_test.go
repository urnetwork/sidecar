//go:build !ios_extension && !sidecar_http && !js

// The history rewrite where devices stop in it at once (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): whose replacement
// of a piece stands once the original is gone, a part its writer wrote more than once, when a redaction is done that
// another device left an erasure of, and what becomes of an entry that one device erases as another redacts a value in it.
// Every value is made up.

package sidecar_test

import (
	"context"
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

// A device stopped between a replacement and its erasure, and another goes on in its place before the first had its time
// to erase. No device says that the value is gone while the entry that holds it still opens, nor once another value was
// redacted there meanwhile, whose replacement took the place of the first one's; and a stopped device whose clock runs
// ahead holds nothing up for longer.
func TestRedactionIsNotDoneWhileAnotherDevicesErasureIsOwed(t *testing.T) {
	for _, c := range []struct {
		again bool
		// how far the laptop's clock runs ahead, and whether the phone decided and the laptop goes on in its place
		ahead time.Duration
		other bool
	}{{}, {again: true}, {ahead: 24 * time.Hour}, {ahead: 24 * time.Hour, other: true}} {
		again := c.again
		world := newTestRecordWorld(t)
		device, tap := world.eraserDevice()
		device.clock = world.clock.WithOffset(c.ahead)
		list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: device.clock})
		if err != nil {
			t.Fatal(err)
		}
		laptop := &testShareDevice{testRecordDevice: device, list: list, record: device.open()}
		laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
		phone := world.shareDevice(2, nil)
		world.admit(phone.testRecordDevice)
		for _, joins := range []*testShareDevice{laptop, phone} {
			if err := joins.list.JoinKeysForTest(list); err != nil {
				t.Fatal(err)
			}
		}
		ref := laptop.write(testRecordNote(nil, "the violet key and the amber lock"))[0]
		// neither can replace anything yet, so both confirm before the laptop does
		laptop.locks = func(body []byte) bool {
			header, err := sidecar.ParseStoredRecordHeader(body)
			return err == nil && sidecar.RecordKind(header.Header.GetKind()) == sidecar.RecordKindRedacted
		}
		if !c.other {
			laptop.redact("violet key")
			laptop.attempt(2)
			phone.step()
		} else {
			// by the laptop's clock the phone had its time
			phone.locks = laptop.locks
			phone.redact("violet key")
			phone.attempt(2)
			laptop.attempt(2)
		}
		takeover := sidecar.DefaultScrubSettings().RewriteTakeoverTimeout
		world.clock.Advance(takeover - time.Minute)
		func() {
			tap.stateLock.Lock()
			defer tap.stateLock.Unlock()
			tap.failDepositRefs = 1
		}()
		laptop.locks = nil
		stopped := false
		for range 4 {
			if _, err := laptop.share.Step(t.Context()); errors.Is(err, errTestEraseKilled) {
				stopped = true
				break
			}
		}
		if !stopped {
			t.Fatal("no erasure met the fault")
		}
		if entry := phone.shown(ref.EntryId); entry.State != sidecar.RecordEntryRedacted {
			t.Fatalf("the entry reads %s after the laptop's replacement", entry.State)
		}
		// whether the vault's entry still opens, and holds what was redacted
		opens := func() bool {
			for _, stored := range world.storedEntries(laptop.sidecarId) {
				if strings.Contains(string(stored.body), "violet key") {
					return true
				}
			}
			return false
		}
		if !opens() {
			t.Fatal("the stopped erasure took the entry's key")
		}
		world.clock.Advance(2 * time.Minute)
		phone.locks = nil
		if again {
			phone.redact("amber lock")
		}
		for range 30 {
			if err := phone.attempt(1); err == nil && phone.done() && opens() {
				t.Fatalf("%+v: the phone says that the value is gone while its entry still opens", c)
			}
			world.clock.Advance(30 * time.Second)
		}
		if opens() {
			t.Fatalf("%+v: the entry still opens a quarter of an hour later: %+v", c, phone.view().Progress)
		}
		// the laptop is back, and says that it dropped what the phone erased
		testShareSettle(6, laptop, phone)
		if !phone.done() || !laptop.done() {
			t.Fatalf("%+v: the redactions end as %+v", c, phone.view().Progress)
		}
		world.requireGone("violet key", laptop, phone)
		if again {
			world.requireGone("amber lock", laptop, phone)
		}
		testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
	}
}

// Does something once, just before the device's next ERASE reaches the store.
type testShareErasingTap struct {
	sidecar.RecordStreams
	erasing func()
}

func (self *testShareErasingTap) Erase(ctx context.Context, repoId sidecar.Id, erase *sidecar.RecordStreamErase) (*sidecar.RecordStreamCommit, error) {
	if erasing := self.erasing; erasing != nil {
		self.erasing = nil
		erasing()
	}
	return self.RecordStreams.Erase(ctx, repoId, erase)
}

// The person erases an entry on their laptop while their phone, which has not read that, redacts a value in it. The erasure
// wins whichever of the two the vault takes first: both devices, and each once it is restarted, read the entry as erased from
// then on, never the phone's replacement, and the replacement's key and body go as well. So it is with an entry whose days
// ran out, and with a part in pieces.
func TestRedactionOfAnEntryThatWasErasedMeanwhile(t *testing.T) {
	const value = "orchard-7f3a9c-north"
	pieces := []string{"by the lake: " + value[:9], value[9:] + " in the boathouse"}
	for _, c := range []struct {
		name string
		// the erasure is through as the phone writes its replacement, else the redaction before the erasure's first ERASE
		erasedFirst bool
		reason      sidecar.RecordErasureReason
		inPieces    bool
	}{
		{name: "erased, then replaced", erasedFirst: true, reason: sidecar.RecordErasureReasonPerson},
		{name: "replaced, then erased", reason: sidecar.RecordErasureReasonPerson},
		{name: "expired, then replaced", erasedFirst: true, reason: sidecar.RecordErasureReasonRetention},
		{name: "replaced, then expired", reason: sidecar.RecordErasureReasonRetention},
		{name: "a part in pieces, erased, then replaced", erasedFirst: true, reason: sidecar.RecordErasureReasonPerson, inPieces: true},
		{name: "a part in pieces, replaced, then erased", reason: sidecar.RecordErasureReasonPerson, inPieces: true},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, c.name)()
			world := newTestRecordWorld(t)
			laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
			tap := &testShareErasingTap{RecordStreams: laptop.tap.RecordStreams}
			laptop.tap.RecordStreams = tap
			for _, device := range []*testShareDevice{laptop, phone} {
				world.admit(device.testRecordDevice)
				if err := device.list.JoinKeysForTest(laptop.list); err != nil {
					t.Fatal(err)
				}
			}
			drafts := []*sidecar.RecordDraft{testRecordNote(nil, strings.Join(pieces, ""))}
			if c.inPieces {
				runId := sidecar.NewId()
				world.runs.StartRun(runId)
				drafts = nil
				for index := range pieces {
					drafts = append(drafts, &sidecar.RecordDraft{
						Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId, Rides: true,
						Body: testSharePieceOf(index, pieces...),
					})
				}
			}
			entryIds := []sidecar.Id{}
			for _, ref := range laptop.write(drafts...) {
				entryIds = append(entryIds, ref.EntryId)
			}
			var eraseErr error
			erase := func() {
				if _, eraseErr = laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
					LogId: world.vaultId, EntryIds: entryIds, Reason: c.reason, Confirmed: c.reason == sidecar.RecordErasureReasonPerson,
				}); eraseErr == nil {
					eraseErr = laptop.record.Flush(t.Context())
				}
			}
			// the phone's replacements, and how many of them still open
			replacements := func() (count int, open int) {
				for _, stored := range world.storedEntries(phone.sidecarId) {
					if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindRedacted {
						count += 1
						if stored.body != nil {
							open += 1
						}
					}
				}
				return count, open
			}
			if c.erasedFirst {
				// the phone has read the entry and found the value, and is about to sign the first replacement
				erased := false
				phone.locks = func(body []byte) bool {
					header, err := sidecar.ParseStoredRecordHeader(body)
					if err == nil && !erased && sidecar.RecordKind(header.Header.GetKind()) == sidecar.RecordKindRedacted {
						erased = true
						erase()
					}
					return false
				}
				phone.redact(value)
				for range 4 {
					phone.attempt(1)
					if erased {
						break
					}
				}
			} else {
				// the laptop has read all that the vault held, and drawn the keys that it is to take
				tap.erasing = func() {
					phone.redact(value)
					phone.attempt(4)
					for _, entryId := range entryIds {
						if entry := phone.shown(entryId); entry.State != sidecar.RecordEntryRedacted {
							t.Fatalf("the entry reads %s after the phone's redaction", entry.State)
						}
					}
				}
				erase()
			}
			if eraseErr != nil {
				t.Fatal(eraseErr)
			}
			if count, open := replacements(); count != len(entryIds) || open != count {
				t.Fatalf("%d replacements, of which %d open, for %d entries", count, open, len(entryIds))
			}
			want := sidecar.RecordEntryErased
			if c.reason == sidecar.RecordErasureReasonRetention {
				want = sidecar.RecordEntryExpired
			}
			requireErased := func(when string) {
				t.Helper()
				for _, reads := range []struct {
					device string
					reader *sidecar.RecordReader
				}{
					{device: "the laptop", reader: laptop.record.Reader()}, {device: "the phone", reader: phone.record.Reader()},
					{device: "the laptop, restarted", reader: laptop.cold().Reader()}, {device: "the phone, restarted", reader: phone.cold().Reader()},
				} {
					if err := reads.reader.Sync(t.Context(), world.vaultId); err != nil {
						t.Fatal(err)
					}
					for _, entryId := range entryIds {
						if entry, ok := reads.reader.Entry(world.vaultId, entryId); !ok || entry.State != want || entry.Redacted != nil || len(entry.BodyBytes()) != 0 {
							t.Fatalf("%s: %s reads the entry as %s, want %s, replaced by %+v", when, reads.device, entry.State, want, entry.Redacted)
						}
					}
				}
			}
			requireErased("while the replacement still opens")
			for range 6 {
				phone.attempt(1)
				laptop.attempt(1)
			}
			requireErased("in the end")
			if count, open := replacements(); count != len(entryIds) || open != 0 {
				t.Fatalf("%d replacements in the end, of which %d open, for %d entries", count, open, len(entryIds))
			}
			for _, gone := range []string{value, value[:9], value[9:], "lake", "boathouse"} {
				world.requireGone(gone, laptop, phone)
			}
			if !laptop.done() || !phone.done() {
				t.Fatalf("the redaction ends as %+v on the laptop, %+v on the phone", laptop.view().Progress, phone.view().Progress)
			}
			testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
		}()
	}
}
