//go:build !js && !ios_extension

package sidecar

// How often a fetch of a run's bodies, and a sync of its entries, ask evs: a log is walked once, a segment read once,
// and no search tries numbers its path already gives (BOT-7, DUE-18).

import (
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer's stream of three pushes, the first two of two bodies each beside their entries, and a reader of it.
func testRecordBodyStream(t *testing.T) (*evsTestWorld, *RecordEvsStreams) {
	t.Helper()
	world := testRecordWriterHistory(t)
	for push := range 2 {
		changes := []*evsTestChange{}
		for _, n := range []int{2*push + 1, 2*push + 2} {
			changes = append(changes, &evsTestChange{path: fmt.Sprintf("e/0/0/%d", n), content: []byte("entry")},
				&evsTestChange{path: fmt.Sprintf("s/0/0/%d", n), content: []byte(testRecordBodyText(n)), segment: true})
		}
		world.push(changes...)
	}
	world.push(&evsTestChange{path: "e/0/0/5", content: []byte("entry")})
	return world, testRecordHistoryReader(t, world, newEvsTestStore(t), 100)
}

// The text of the nth sealed body.
func testRecordBodyText(n int) string { return fmt.Sprintf("the sealed body of entry %d", n) }

// Reads the nth body, which push version made, and holds it to what was pushed.
func testRecordBodyRead(t *testing.T, world *evsTestWorld, streams RecordStreams, version uint64, n int) {
	t.Helper()
	path, err := RecordBodyPath(uint64(n))
	if err != nil {
		t.Fatal(err)
	}
	content, err := streams.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, version, path)
	if err != nil {
		t.Fatalf("body %d: %v", n, err)
	}
	defer content.Close()
	if text, err := RecordStreamBytes(content); err != nil || string(text) != testRecordBodyText(n) {
		t.Fatalf("body %d reads %q: %v", n, text, err)
	}
}

// A run's bodies cost one walk of their stream: the first body of a fetch reads the log, and no later one does, where
// a ReadBody on its own reads it every time, which over a long run is its bodies times its pushes.
func TestRecordBodyReadsWalkAStreamOnce(t *testing.T) {
	world, streams := testRecordBodyStream(t)
	for n := 1; n <= 4; n += 1 {
		testRecordBodyRead(t, world, streams, uint64(n+1)/2, n)
	}
	if world.logPageCount != 4 {
		t.Fatalf("four bodies read apart took %d reads of the log", world.logPageCount)
	}
	world.logPageCount = 0
	reads := streams.bodyReads()
	defer reads.close()
	pushReads := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) { pushReads += len(read.GetPushes()) }
	for n := 1; n <= 4; n += 1 {
		testRecordBodyRead(t, world, reads, uint64(n+1)/2, n)
	}
	if world.logPageCount != 1 {
		t.Errorf("one fetch of four bodies took %d reads of the log", world.logPageCount)
	}
	if pushReads != 2 {
		t.Errorf("four bodies of two pushes took %d reads of a push", pushReads)
	}
	if _, err := reads.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, 3, "s/0/0/5"); err == nil {
		t.Error("a push that made no body gave one")
	} else if code, ok := RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
		t.Errorf("a body no push made: %v", err)
	}
}

// A push made after a fetch's walk is walked to when one of its bodies is asked for.
func TestRecordBodyReadsWalkToALaterPush(t *testing.T) {
	world, streams := testRecordBodyStream(t)
	reads := streams.bodyReads()
	defer reads.close()
	testRecordBodyRead(t, world, reads, 1, 1)
	world.push(&evsTestChange{path: "e/0/0/6", content: []byte("entry")},
		&evsTestChange{path: "s/0/0/6", content: []byte(testRecordBodyText(6)), segment: true})
	world.logPageCount = 0
	testRecordBodyRead(t, world, reads, 2, 3)
	if world.logPageCount != 0 {
		t.Errorf("a body the walk reaches took %d reads of the log", world.logPageCount)
	}
	testRecordBodyRead(t, world, reads, 4, 6)
	if world.logPageCount != 1 {
		t.Errorf("a later push's body took %d reads of the log", world.logPageCount)
	}
}

// A body the held walk fails to give is asked for again on a fresh one, whose answer stands: the body where the failure
// passed, and the refusal where it did not.
func TestRecordBodyReadsAskAgainOnAFreshWalk(t *testing.T) {
	world, streams := testRecordBodyStream(t)
	reads := streams.bodyReads()
	defer reads.close()
	testRecordBodyRead(t, world, reads, 1, 1)
	missing := func(value bool) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.missingObjects = value
	}
	world.logPageCount = 0
	asked := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		asked += 1
		missing(asked == 1)
	}
	testRecordBodyRead(t, world, reads, 1, 2)
	if world.logPageCount != 1 {
		t.Errorf("the body was read again after %d reads of the log", world.logPageCount)
	}
	world.beforeRead = nil
	missing(true)
	if _, err := reads.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, 1, "s/0/0/1"); !errors.Is(err, ErrEvsObjectMissing) {
		t.Errorf("a body evs does not serve: %v", err)
	}
}

// The bodies of one push lie in one segment, which evs sends whole for any of them, so a fetch asks for it once. Asked
// for once a body, a run of a hundred turns takes another device over half a minute to open (BOT-7). A fetch holds the
// last body's segment alone, and none once it ends.
func TestRecordBodyReadsFetchASegmentOnce(t *testing.T) {
	world := testRecordWriterHistory(t)
	world.wholeSegments = true
	for push := range 2 {
		paths, texts := []string{}, []string{}
		for n := 3*push + 1; n <= 3*push+3; n += 1 {
			paths, texts = append(paths, fmt.Sprintf("s/0/0/%d", n)), append(texts, testRecordBodyText(n))
		}
		world.push(world.segmentRecords(paths, texts...)...)
	}
	streams := testRecordHistoryReader(t, world, newEvsTestStore(t), 100)
	reads := streams.bodyReads().(*recordEvsBodyReads)
	asked := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if 0 < len(read.GetRanges()) {
			asked += 1
		}
	}
	for n := 1; n <= 6; n += 1 {
		testRecordBodyRead(t, world, reads, uint64(n+2)/3, n)
		if count := len(reads.segments.objects); count != 1 {
			t.Errorf("after body %d the fetch holds %d objects", n, count)
		}
	}
	if asked != 2 {
		t.Errorf("six bodies in two segments took %d reads of a segment", asked)
	}
	reads.close()
	if reads.segments != nil || reads.walk != nil {
		t.Error("a fetch that ended holds what it read")
	}
}

// A key an erasure takes between two reads of a fetch opens nothing more, though the fetch still holds the segment.
func TestRecordBodyReadsHoldToAnErasure(t *testing.T) {
	world := testRecordWriterHistory(t)
	slotId := NewEvsSlotId()
	world.push(&evsTestChange{path: "s/0/0/1", content: []byte(testRecordBodyText(1)), slotId: &slotId})
	reads := testRecordHistoryReader(t, world, newEvsTestStore(t), 100).bodyReads()
	defer reads.close()
	testRecordBodyRead(t, world, reads, 1, 1)
	world.eraseSlotKey(t, slotId)
	evsTestEraseJudged(t, EvsErasedKey{SlotId: slotId, KeyIndex: 0})
	_, err := reads.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, 1, "s/0/0/1")
	if code, ok := RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
		t.Errorf("a body whose key was erased: %v", err)
	}
}

// A body's own path gives its tokens, so its read searches for no file's number: the search tries every number up to a
// file's own, two thousand and more tokens a body late in a leaf, and slower with each body of a long run.
func TestRecordBodyReadsSearchForNoNumber(t *testing.T) {
	const n = recordStreamLeafEntryCount - 1
	world := testRecordWriterHistory(t)
	world.push(&evsTestChange{path: fmt.Sprintf("e/0/0/%d", n), content: []byte("entry")},
		&evsTestChange{path: fmt.Sprintf("s/0/0/%d", n), content: []byte(testRecordBodyText(n)), segment: true})
	reads := testRecordHistoryReader(t, world, newEvsTestStore(t), 100).bodyReads()
	defer reads.close()
	testRecordBodyRead(t, world, reads, 1, n)
	// each token takes several allocations, and a search here makes thousands of tokens
	if count := testing.AllocsPerRun(4, func() { testRecordBodyRead(t, world, reads, 1, n) }); 4*recordStreamLeafEntryCount < count {
		t.Errorf("a body on a held walk took %.0f allocations", count)
	}
}

// The entry files of one push share a segment as its bodies do, and a sync asks for it once.
func TestRecordStreamFetchesASegmentOnce(t *testing.T) {
	world := testRecordWriterHistory(t)
	world.wholeSegments = true
	for push := range 2 {
		paths, texts := []string{}, []string{}
		for n := 3*push + 1; n <= 3*push+3; n += 1 {
			paths, texts = append(paths, fmt.Sprintf("e/0/0/%d", n)), append(texts, fmt.Sprintf("entry %d", n))
		}
		world.push(world.segmentRecords(paths, texts...)...)
	}
	streams := testRecordHistoryReader(t, world, newEvsTestStore(t), 100)
	asked := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if 0 < len(read.GetRanges()) {
			asked += 1
		}
	}
	versions, err := streams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, version := range versions {
		for _, entry := range version.Entries {
			n += 1
			if text, err := RecordStreamBytes(entry.Entry); err != nil || string(text) != fmt.Sprintf("entry %d", n) {
				t.Errorf("entry %d reads %q: %v", n, text, err)
			}
			entry.Entry.Close()
		}
	}
	if n != 6 || asked != 2 {
		t.Errorf("a sync of %d entries in two segments took %d reads of a segment", n, asked)
	}
}

// The entry files of one push share its slot and its segment, and a sync asks for both in one round. With the slot asked
// for again for each file, the record of an agent with 500 helpers takes another device a minute to read (DUE-18).
func TestRecordStreamReadsAPushTogether(t *testing.T) {
	const count = 40
	for _, together := range []int{DefaultRecordEvsStreamsSettings().StreamTogetherCount, count / 4, 0} {
		world := testRecordWriterHistory(t)
		paths, texts := []string{}, []string{}
		for n := 1; n <= count; n += 1 {
			paths, texts = append(paths, fmt.Sprintf("e/0/0/%d", n)), append(texts, fmt.Sprintf("entry %d", n))
		}
		world.push(world.segmentRecords(paths, texts...)...)
		streams := testRecordHistoryReader(t, world, newEvsTestStore(t), 100)
		streams.settings.StreamTogetherCount = together
		// each record is asked for as its own range, so none comes along with another's
		streams.client.settings.ReadJoinGapByteCount = 0
		asked := 0
		world.beforeRead = func(read *protocol.EvsReadRequest) {
			if 0 < len(read.GetRanges())+len(read.GetSlotIds()) {
				asked += 1
			}
		}
		versions, err := streams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, 0)
		if err != nil || len(versions) != 1 || len(versions[0].Entries) != count {
			t.Fatalf("%d at a time: %d versions, %v", together, len(versions), err)
		}
		for i, entry := range versions[0].Entries {
			if text, err := RecordStreamBytes(entry.Entry); err != nil || string(text) != texts[i] {
				t.Errorf("%d at a time: entry %d reads %q: %v", together, i+1, text, err)
			}
			entry.Entry.Close()
		}
		// a round's joined ranges may hold entries of the next one, which then asks for nothing
		if most := (count + max(together, 1) - 1) / max(together, 1); asked < 1 || most < asked {
			t.Errorf("%d at a time: %d entries took %d rounds, want at most %d", together, count, asked, most)
		}
	}
}

// A push gives its files in their tokens' order, so a leaf's names are made once each, whatever order its files are
// asked for in and where a push lies in two leaves.
func TestRecordStreamCountersMakeANameOnce(t *testing.T) {
	pathKey := &EvsPathKey{key: make([]byte, 32)}
	counters, err := newRecordStreamCounters(pathKey)
	if err != nil {
		t.Fatal(err)
	}
	const levelCount = 4
	pathOf := func(prefix string, n uint64) EvsTokenPath {
		text, err := recordStreamPrefixPath(prefix, n)
		if err != nil {
			t.Fatal(err)
		}
		names, err := evsPathNames(text)
		if err != nil {
			t.Fatal(err)
		}
		path, err := EvsPathTokens(pathKey, names)
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	for i := uint64(0); i < 64; i += 1 {
		// from the end of one leaf and the start of the next in turn, in no order of the counters
		for _, n := range []uint64{recordStreamLeafEntryCount - 1 - i*7%64, recordStreamLeafEntryCount + i*5%64} {
			for _, prefix := range []string{recordStreamPathPrefix, recordBodyPathPrefix} {
				if found, foundPrefix, ok, err := counters.fileCounter(pathOf(prefix, n), levelCount); err != nil || !ok || found != n || foundPrefix != prefix {
					t.Fatalf("%s%d was found as %s%d, %t, %v", prefix, n, foundPrefix, found, ok, err)
				}
			}
		}
	}
	for _, tree := range counters.trees {
		if len(tree.leafFiles) != 2 || tree.leafFiles[0].tried != recordStreamLeafEntryCount || 64 < tree.leafFiles[1].tried {
			t.Errorf("%s: %d leaves held, %d and %d names tried", tree.prefix, len(tree.leafFiles), tree.leafFiles[0].tried, tree.leafFiles[1].tried)
		}
	}
	if _, _, ok, err := counters.fileCounter(append(pathOf(recordStreamPathPrefix, 1)[:3:3], EvsToken{1}), levelCount); ok || err != nil {
		t.Errorf("a name no counter has: %t, %v", ok, err)
	}
}
