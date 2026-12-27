//go:build !js && !ios_extension && !sidecar_http

// What a device keeps of the chains it did not judge whole (record_unchecked.go's judged/<log_id>): read for the log and
// the device it names alone, and taken for a chain that holds it alone.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer's chain of count entries, all unchecked, its leaves named by name.
func testRecordUncheckedChain(writerId Id, count uint64, name string) (*recordReadChain, []*RecordReadEntry) {
	chain := newRecordReadChain()
	chain.unjudged = map[uint64]*RecordReadEntry{}
	entries := []*RecordReadEntry{}
	prev := [sha256.Size]byte{}
	for seq := uint64(1); seq <= count; seq += 1 {
		leaf := sha256.Sum256(append(prev[:], name...))
		entry := &RecordReadEntry{
			EntryId: Id{byte(seq)}, Leaf: leaf, Right: RecordEntryRightUnchecked,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Seq: seq, WriterSidecarId: writerId.Bytes()}},
		}
		chain.add(seq, prev, leaf)
		chain.unjudged[seq] = entry
		entries, prev = append(entries, entry), leaf
	}
	return chain, entries
}

func testRecordRights(entries []*RecordReadEntry) []RecordEntryRight {
	rights := []RecordEntryRight{}
	for _, entry := range entries {
		rights = append(rights, entry.Right)
	}
	return rights
}

func TestRecordJudgedChainsAreReadForTheirOwnLogMemberAndDevice(t *testing.T) {
	logId, otherLogId, sidecarId, writerId, memberId := Id{1}, Id{2}, Id{3}, Id{4}, Id{6}
	chain := NewRecordChainStore(evsTestDiskStore(t), sidecarId)
	if chains, err := readRecordJudged(chain, logId, memberId, sidecarId); err != nil || len(chains) != 0 {
		t.Fatalf("an absent file read as %d chains, %v", len(chains), err)
	}
	leaf := sha256.Sum256([]byte("leaf"))
	kept := map[Id]*recordJudgedChain{writerId: {WriterId: writerId, Seq: 9, Leaf: leaf[:], UnjudgedFrom: 2, UnjudgedTo: 4, VouchedSeq: 3}}
	if err := writeRecordJudged(chain, logId, memberId, sidecarId, kept); err != nil {
		t.Fatal(err)
	}
	if chains, err := readRecordJudged(chain, logId, memberId, sidecarId); err != nil || !maps.EqualFunc(chains, kept, (*recordJudgedChain).equal) {
		t.Fatalf("read back as %v, %v", chains, err)
	}
	if _, err := readRecordJudged(chain, logId, memberId, Id{5}); !errors.Is(err, ErrRecordChainCorrupt) {
		t.Errorf("another device's: %v", err)
	}
	if _, err := readRecordJudged(chain, logId, Id{5}, sidecarId); !errors.Is(err, ErrRecordChainCorrupt) {
		t.Errorf("another member's: %v", err)
	}
	content, err := chain.readFile("judged/" + recordChainIdText(logId))
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.writeFile("judged/"+recordChainIdText(otherLogId), content); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecordJudged(chain, otherLogId, memberId, sidecarId); !errors.Is(err, ErrRecordChainCorrupt) {
		t.Errorf("another log's: %v", err)
	}
	for _, change := range []func(judged *recordJudgedChain){
		func(judged *recordJudgedChain) { judged.Leaf = judged.Leaf[1:] },
		func(judged *recordJudgedChain) { judged.UnjudgedFrom = 0 },
		func(judged *recordJudgedChain) { judged.UnjudgedFrom = 5 },
		func(judged *recordJudgedChain) { judged.UnjudgedTo = 10 },
		func(judged *recordJudgedChain) { judged.VouchedSeq = 10 },
	} {
		changed := *kept[writerId]
		change(&changed)
		if err := writeRecordJudged(chain, logId, memberId, sidecarId, map[Id]*recordJudgedChain{writerId: &changed}); err != nil {
			t.Fatal(err)
		}
		if _, err := readRecordJudged(chain, logId, memberId, sidecarId); !errors.Is(err, ErrRecordChainCorrupt) {
			t.Errorf("%+v: %v", changed, err)
		}
	}
}

// Over a chain it holds, what is kept judges each entry outside the span and vouches as far as it says, and no further.
func TestRecordReadChainSettlesByWhatIsKept(t *testing.T) {
	writerId := Id{4}
	chain, entries := testRecordUncheckedChain(writerId, 6, "a")
	leaf := entries[4].Leaf
	kept := &recordJudgedChain{WriterId: writerId, Seq: 5, Leaf: leaf[:], UnjudgedFrom: 2, UnjudgedTo: 5, VouchedSeq: 3}
	if !chain.settle(RecordChainHead{}, kept) {
		t.Fatal("nothing changed")
	}
	judged, vouched, unchecked := RecordEntryRightJudged, RecordEntryRightVouched, RecordEntryRightUnchecked
	if rights := testRecordRights(entries); !slices.Equal(rights, []RecordEntryRight{judged, vouched, vouched, unchecked, unchecked, unchecked}) {
		t.Fatalf("the rights are %v", rights)
	}
	if head := chain.judgedHead(); head != (RecordChainHead{Seq: 1, Leaf: entries[0].Leaf}) {
		t.Fatalf("the head to pin is %d", head.Seq)
	}
	next := chain.judgedChain(writerId)
	if next == nil || next.Seq != 6 || next.UnjudgedFrom != 2 || next.UnjudgedTo != 6 || next.VouchedSeq != 3 || !next.valid() {
		t.Fatalf("to keep next: %+v", next)
	}
	if chain.settle(RecordChainHead{Seq: 6, Leaf: entries[4].Leaf}, nil) {
		t.Fatal("a pin the chain does not hold judged something")
	}
	if !chain.settle(RecordChainHead{Seq: 6, Leaf: entries[5].Leaf}, nil) || len(chain.unjudged) != 0 || chain.judgedChain(writerId) != nil {
		t.Fatal("a pin the chain holds did not judge it all")
	}
}

// A sync judges by the pinned head from the pin index too, moves what is judged among the log's entries, and keeps the
// rest. A chain that does not hold what is kept of it gets nothing from it: the alarm is raised once, and it stays kept.
func TestRecordReaderAlarmsAChainThatIsNotTheOneKept(t *testing.T) {
	logId, writerId := Id{21}, Id{4}
	_, reader, _ := testPinSession(t, logId)
	chain, entries := testRecordUncheckedChain(writerId, 3, "a")
	pins := &recordPins{streamVersions: map[Id]uint64{}, writerHeads: map[Id]RecordChainHead{writerId: {Seq: 1, Leaf: entries[0].Leaf}}}
	if err := writeRecordPins(reader.chain, logId, pins); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatal(err)
	}
	alarms := []*RecordAlarm{}
	reader.alarm = func(alarm *RecordAlarm) { alarms = append(alarms, alarm) }
	log := reader.readLog(logId)
	if log.pinIndex == nil {
		t.Fatal("no pin index")
	}
	log.writerChains[writerId], log.apart = chain, slices.Clone(entries)
	if err := reader.settleApart(t.Context(), RecordAuthUnavailable{}, log, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(log.ordered, entries[:1]) || !slices.Equal(log.apart, entries[1:]) || len(alarms) != 0 {
		t.Fatalf("%d entries, %d apart, %d alarms", len(log.ordered), len(log.apart), len(alarms))
	}
	kept, err := readRecordJudged(reader.chain, logId, Id{}, reader.sidecarId)
	if err != nil || len(kept) != 1 || kept[writerId].Seq != 3 || kept[writerId].UnjudgedFrom != 2 || kept[writerId].UnjudgedTo != 3 {
		t.Fatalf("kept %v, %v", kept, err)
	}

	for _, other := range []struct {
		count  uint64
		name   string
		reason SidecarRecordAlarm
	}{{count: 3, name: "b", reason: SidecarRecordAlarmChainFork}, {count: 2, name: "a", reason: SidecarRecordAlarmChainGap}} {
		alarms = nil
		chain, entries := testRecordUncheckedChain(writerId, other.count, other.name)
		log.writerChains[writerId], log.ordered, log.apart, log.judgedChains = chain, nil, slices.Clone(entries), nil
		for range 2 {
			if err := reader.settleApart(t.Context(), RecordAuthUnavailable{}, log, true); err != nil {
				t.Fatal(err)
			}
		}
		if len(alarms) != 1 || alarms[0].Reason != other.reason || *alarms[0].SidecarId != writerId {
			t.Fatalf("a chain of %d %q raised %d alarms", other.count, other.name, len(alarms))
		}
		again, err := readRecordJudged(reader.chain, logId, Id{}, reader.sidecarId)
		if err != nil || !maps.EqualFunc(again, kept, (*recordJudgedChain).equal) {
			t.Fatalf("what was kept is gone: %v, %v", again, err)
		}
	}
}

// What is kept and does not decode says nothing was judged: the sync goes on, with every entry past the pin unchecked,
// and the device's own judgements replace it.
func TestRecordReaderJudgesNothingByAKeptFileItCannotRead(t *testing.T) {
	logId, writerId := Id{21}, Id{4}
	_, reader, _ := testPinSession(t, logId)
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatal(err)
	}
	for _, content := range []string{"", "{", `{"version":2}`} {
		if err := reader.chain.writeFile("judged/"+recordChainIdText(logId), []byte(content)); err != nil {
			t.Fatal(err)
		}
		chain, entries := testRecordUncheckedChain(writerId, 3, "a")
		log := reader.readLog(logId)
		log.writerChains[writerId], log.ordered, log.apart, log.judgedChains = chain, nil, slices.Clone(entries), nil
		if err := reader.settleApart(t.Context(), RecordAuthUnavailable{}, log, true); err != nil {
			t.Fatalf("%q ends the sync: %v", content, err)
		}
		if len(log.ordered) != 0 || len(log.apart) != 3 {
			t.Fatalf("%q judges %d entries", content, len(log.ordered))
		}
		kept, err := readRecordJudged(reader.chain, logId, Id{}, reader.sidecarId)
		if err != nil || len(kept) != 1 || kept[writerId].UnjudgedFrom != 1 || kept[writerId].UnjudgedTo != 3 {
			t.Fatalf("%q is replaced by %v, %v", content, kept, err)
		}
	}
}
