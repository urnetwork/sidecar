//go:build !ios_extension && !sidecar_http && !js

// The rest of a rescan after new rules (DESIGN-COMPUTE §§37.5, 37.9; QD-2051; INTEGRATION.md SCRUB-13): one device looks
// through the runs nobody opened and the person's others take its word, over scrub_share_test.go's world.

package sidecar_test

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Two devices over a vault with a run of the first one's, whose words neither holds, and a note two hours later. A new
// release's rules find a token in the run.
func testRescanWorld(t *testing.T, admins int) (*testRecordWorld, []*testShareDevice, *sidecar.RecordEntryRef) {
	t.Helper()
	world := newTestRecordWorld(t)
	devices := []*testShareDevice{world.shareDevice(1, nil), world.shareDevice(2, nil)}
	for _, device := range devices[:admins] {
		world.admit(device.testRecordDevice)
	}
	runId := sidecar.NewId()
	run := devices[0].write(testSessionDraft(&runId, "the winter panel opens with "+testShareToken(41)))[0]
	world.clock.Advance(2 * time.Hour)
	devices[0].write(testRecordNote(nil, "the summer panel is open"))
	for _, device := range devices {
		if state := device.shown(run.EntryId).State; state != sidecar.RecordEntryDeferred {
			t.Fatalf("a run nobody opened reads %s", state)
		}
		if err := device.share.BeginRescan(); err != nil {
			t.Fatal(err)
		}
	}
	return world, devices, run
}

// The record loop's passes on this device, and whether its rescan waits for more after them.
func (self *testShareDevice) review() bool {
	self.t.Helper()
	pending, err := self.share.Review(self.t.Context(), self.world.vaultId)
	if err != nil {
		self.t.Fatal(err)
	}
	return pending
}

// How often writer said in the vault that it looked the history through.
func (self *testRecordWorld) rescans(writer *testShareDevice) int {
	self.t.Helper()
	count := 0
	for _, entry := range self.storedEntries(writer.sidecarId) {
		body := &protocol.RedactionConfirmBody{}
		if sidecar.RecordKind(entry.header.GetKind()) != sidecar.RecordKindRedactionConfirm {
			continue
		}
		if err := proto.Unmarshal(entry.body, body); err != nil {
			self.t.Fatal(err)
		}
		if body.GetRulesVersion() != 0 {
			count += 1
		}
	}
	return count
}

// The device that holds the whole history ends its rescan by itself and says so once every decision that came of it is
// in the vault, and the other's ends on its word without the run ever fetched there. The word of a device that may not
// rewrite the vault ends nobody's, and it writes none.
func TestRescanIsOfTheHolderWithTheMost(t *testing.T) {
	for name, admins := range map[string]int{"it may rewrite the vault": 2, "it may not": 0} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world, devices, run := testRescanWorld(t, admins)
			most, other := devices[0], devices[1]
			if _, err := most.record.Reader().FetchBodies(t.Context(), world.vaultId, nil); err != nil {
				t.Fatal(err)
			}
			if most.review() || !other.review() {
				t.Fatal("the device with every word waits for more, or the one without them does not")
			}
			// what it asks about is under a key the other does not hold yet
			most.entry(sidecar.RedactionStateAsked)
			testShareSettle(3, most, other)
			if count := world.rescans(most); count != 0 || !other.review() {
				t.Fatalf("%d words on a rescan whose question no other device can take", count)
			}
			if err := other.list.JoinKeysForTest(most.list); err != nil {
				t.Fatal(err)
			}
			testShareSettle(3, most, other)
			taken := 0 < admins
			if pending := other.review(); pending == taken {
				t.Fatalf("the other's rescan waits %t", pending)
			}
			// the question came with the word, and a pass with nothing new writes nothing
			other.entry(sidecar.RedactionStateAsked)
			testShareSettle(3, most, other)
			if count := world.rescans(most); (count == 1) != taken || 1 < count || world.rescans(other) != 0 {
				t.Fatalf("the vault holds %d words of the one and %d of the other", count, world.rescans(other))
			}
			if count := world.streams.BodyReadCount(other.sidecarId); count != 0 || other.shown(run.EntryId).State != sidecar.RecordEntryDeferred {
				t.Fatalf("the other fetched %d bodies", count)
			}
			testShareAlarms(t, most.testRecordDevice, other.testRecordDevice)
		}()
	}
}

// Where no device holds the whole history, the devices take turns by their ids: the first fetches the run's words,
// asks about what the rules find and keeps none of them, and the second takes its word.
func TestRescanFetchesInItsTurn(t *testing.T) {
	world, devices, run := testRescanWorld(t, 2)
	first, second := devices[0], devices[1]
	if 0 < first.sidecarId.Cmp(second.sidecarId) {
		first, second = second, first
	}
	if err := second.list.JoinKeysForTest(first.list); err != nil {
		t.Fatal(err)
	}
	if !first.review() || !second.review() {
		t.Fatal("a rescan ended with a run unread")
	}
	fetched := func() (int, int) {
		return world.streams.BodyReadCount(first.sidecarId), world.streams.BodyReadCount(second.sidecarId)
	}
	testShareSettle(2, second, first)
	if one, two := fetched(); one != 0 || two != 0 {
		t.Fatalf("%d and %d bodies fetched before either's turn", one, two)
	}
	world.clock.Advance(sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	second.step()
	if one, two := fetched(); one != 0 || two != 0 {
		t.Fatalf("%d and %d bodies fetched at the first one's turn", one, two)
	}
	testShareSettle(2, first)
	if first.review() {
		t.Fatal("a device that looked through what was left waits still")
	}
	if entry := first.entry(sidecar.RedactionStateAsked); !strings.HasPrefix(entry.Rule, "github-") {
		t.Fatalf("the run's token is asked about as %+v", entry)
	}
	if state := first.shown(run.EntryId).State; state != sidecar.RecordEntryDeferred {
		t.Fatalf("a fetched run is kept, and reads %s", state)
	}
	testShareSettle(3, first, second)
	if second.review() {
		t.Fatal("the second waits after the first one's word")
	}
	second.entry(sidecar.RedactionStateAsked)
	// long after both turns, nothing is fetched again
	world.clock.Advance(3 * sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	testShareSettle(2, first, second)
	if one, two := fetched(); one != 1 || two != 0 {
		t.Fatalf("the two fetched %d and %d bodies", one, two)
	}
	if one, two := world.rescans(first), world.rescans(second); one != 1 || two != 0 {
		t.Fatalf("the two said it %d and %d times", one, two)
	}
	testShareAlarms(t, first.testRecordDevice, second.testRecordDevice)
}

// The second one's turn comes where the first is away.
func TestRescanPassesToTheNext(t *testing.T) {
	world, devices, _ := testRescanWorld(t, 2)
	second := devices[0]
	if second.sidecarId.Cmp(devices[1].sidecarId) < 0 {
		second = devices[1]
	}
	if !second.review() {
		t.Fatal("a rescan ended with a run unread")
	}
	second.step()
	world.clock.Advance(2 * sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	testShareSettle(2, second)
	if count := world.streams.BodyReadCount(second.sidecarId); count != 1 || second.review() {
		t.Fatalf("%d bodies fetched while the first is away", count)
	}
	second.entry(sidecar.RedactionStateAsked)
}

// A rescan that ends while a pass over the vault is under way: what it asks about at its end is the next pass's to write,
// and so is its word, or the other device would take the word and end its own rescan with the value unasked.
func TestRescanIsSaidAfterItsLastQuestion(t *testing.T) {
	world, devices, _ := testRescanWorld(t, 2)
	most, other := devices[0], devices[1]
	if _, err := most.record.Reader().FetchBodies(t.Context(), world.vaultId, nil); err != nil {
		t.Fatal(err)
	}
	if err := other.list.JoinKeysForTest(most.list); err != nil {
		t.Fatal(err)
	}
	// a value redacted on the other device, which the pass has this one confirm
	other.seal("the deploy key is "+testShareToken(42), sidecar.NewId())
	other.decide(sidecar.RedactionAnswerRedact)
	testShareSettle(1, other)
	ended := false
	most.tap.pushing = func(repoId sidecar.Id) {
		most.tap.pushing = nil
		pending, err := most.share.Review(t.Context(), world.vaultId)
		ended = err == nil && !pending
	}
	most.step()
	if !ended || most.openAsks() != 1 {
		t.Fatalf("the rescan ended in the pass %t, with %d questions", ended, most.openAsks())
	}
	if said, asked := world.rescans(most), len(world.decisions(most.sidecarId)); said != 0 && asked == 0 {
		t.Error("the vault holds the word on a rescan and not the question that came of it")
	}
	testShareSettle(3, most, other)
	if count := world.rescans(most); count != 1 || other.review() || other.openAsks() != 1 {
		t.Errorf("%d words on the rescan, and %d questions on the other device", count, other.openAsks())
	}
	testShareAlarms(t, most.testRecordDevice, other.testRecordDevice)
}

// A part too large for one entry is cut wherever its bytes ran out. A token that stands across the cut between two pieces
// is asked about, whether this device holds the pieces, fetches them in its turn, or holds one and fetches the other.
func TestRescanFindsAValueAcrossTheCutOfAPart(t *testing.T) {
	for _, heldCount := range []int{0, 1, 2} {
		world := newTestRecordWorld(t)
		laptop := world.shareDevice(1, nil)
		world.admit(laptop.testRecordDevice)
		token := testShareToken(43)
		contents := []string{"the winter panel opens with " + token[:20], token[20:] + " and the summer panel is open"}
		sum := sha256.Sum256([]byte(contents[0] + contents[1]))
		runId := sidecar.NewId()
		world.runs.StartRun(runId)
		for index, content := range contents {
			ref := laptop.write(&sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId, Rides: true,
				Body: &protocol.SessionBlobBody{PartSha256: sum[:], Index: uint32(index), Count: uint32(len(contents)), Content: []byte(content)},
			})[0]
			if state := laptop.shown(ref.EntryId).State; state != sidecar.RecordEntryDeferred {
				t.Fatalf("a piece nobody opened reads %s", state)
			}
			if index < heldCount {
				if _, err := laptop.record.Reader().FetchBodies(t.Context(), world.vaultId, func(entry *sidecar.RecordReadEntry) bool {
					return entry.EntryId == ref.EntryId
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
		fetched := world.streams.BodyReadCount(laptop.sidecarId)
		if err := laptop.share.BeginRescan(); err != nil {
			t.Fatal(err)
		}
		if pending := laptop.review(); pending != (heldCount < len(contents)) {
			t.Fatalf("with %d pieces held the rescan waits %t", heldCount, pending)
		}
		laptop.step()
		world.clock.Advance(2 * sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
		testShareSettle(2, laptop)
		if laptop.review() {
			t.Fatalf("with %d pieces held the rescan waits after its turn", heldCount)
		}
		if count := world.streams.BodyReadCount(laptop.sidecarId) - fetched; count != len(contents)-heldCount {
			t.Fatalf("with %d pieces held %d bodies were fetched", heldCount, count)
		}
		if entry := laptop.entry(sidecar.RedactionStateAsked); !strings.HasPrefix(entry.Rule, "github-") {
			t.Fatalf("with %d pieces held the token is asked about as %+v", heldCount, entry)
		}
		testShareAlarms(t, laptop.testRecordDevice)
	}
}
