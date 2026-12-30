//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Every reader of a writer's chain that a program, a schedule, a share or a run's finish is written on refuses a chain
// with a fork at or below its pin, in every order its entries can be read, with the entries below it there or removed
// by a BASE, and admits the same chain without the fork in every order.
func TestProgramReadersHoldOnAForkInEveryOrder(t *testing.T) {
	leafOf := func(name string) [sha256.Size]byte { return sha256.Sum256([]byte(name)) }
	one := testChainEntry{seq: 1, leaf: leafOf("one")}
	two := testChainEntry{seq: 2, prev: one.leaf, leaf: leafOf("two")}
	three := testChainEntry{seq: 3, prev: two.leaf, leaf: leafOf("three")}
	four := testChainEntry{seq: 4, prev: three.leaf, leaf: leafOf("four")}
	other := testChainEntry{seq: 3, prev: two.leaf, leaf: leafOf("another three")}
	after := testChainEntry{seq: 5, prev: leafOf("another four"), leaf: leafOf("a five on another four")}
	writer, vault, runId := NewId(), NewId(), NewId()
	for _, c := range []struct {
		name    string
		entries []testChainEntry
		// entries below were removed, so that only the pin can say where the chain stands
		cut   bool
		forks bool
	}{
		{name: "whole", entries: []testChainEntry{one, two, three, four}},
		{name: "cut", entries: []testChainEntry{three, four}, cut: true},
		{name: "cut in the middle", entries: []testChainEntry{one, four}, cut: true},
		{name: "whole, a fork below the pin", entries: []testChainEntry{one, two, three, four, other}, forks: true},
		{name: "the fork alone below the pin", entries: []testChainEntry{one, two, four, other}, cut: true, forks: true},
		{name: "cut, a fork below the pin", entries: []testChainEntry{three, four, other}, cut: true, forks: true},
		{name: "cut, the fork alone", entries: []testChainEntry{four, other}, cut: true, forks: true},
		{name: "a later entry on another pinned one", entries: []testChainEntry{one, two, three, four, after}, forks: true},
	} {
		for _, order := range testChainOrders(c.entries) {
			reader := &RecordReader{logs: map[Id]*recordReadLog{}, auth: func() RecordAuthView { return nil }}
			store := &ProgramStore{record: &SidecarRecord{reader: reader}}
			log := reader.readLog(vault)
			log.complete = true
			log.pins = &recordPins{writerHeads: map[Id]RecordChainHead{writer: {Seq: four.seq, Leaf: four.leaf}}}
			chain := newRecordReadChain()
			log.writerChains[writer] = chain
			for _, read := range order {
				entry := &RecordReadEntry{
					LogId: vault, EntryId: NewId(), Leaf: read.leaf, State: RecordEntryLive,
					Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
						Seq: read.seq, PrevSha256: read.prev[:], WriterSidecarId: writer[:], RunId: runId[:], Kind: uint32(RecordKindSessionEntry),
					}},
					Copies: []*RecordEntryCopy{{StreamSidecarId: writer}},
				}
				if chain.add(read.seq, read.prev, read.leaf).forked {
					entry.State = RecordEntryForked
				}
				log.leafEntries[read.leaf] = entry
				log.ordered = append(log.ordered, entry)
			}
			head := RecordChainHead{Seq: four.seq, Leaf: four.leaf}
			link := programJournalEntry{head: head, previous: four.prev}
			history := &programHistory{}
			run := store.viewProgramWriterOnce(t.Context(), vault, writer, runId, func(*recordReadLog, *RecordReadEntry, []*RecordReadEntry) error { return nil })
			for _, reads := range []struct {
				name    string
				admits  bool
				onlyPin bool
			}{
				{name: "a program's version", admits: history.addJournal(log, writer, &programJournal{head: head})},
				{name: "a program's version after a pending one", admits: (&programHistory{}).addJournal(log, writer, &programJournal{head: head, entries: []programJournalEntry{link}})},
				{name: "a schedule's recovery", admits: len(programScheduleDisputed(log, writer, &programJournal{head: head, entries: []programJournalEntry{link}})) == 0},
				{name: "the definitions", admits: programDefinitionChainsComplete(log, log.pins), onlyPin: true},
				{name: "the schedules", admits: programScheduleChainsComplete(log, log.pins, writer, &programJournal{head: head}), onlyPin: true},
				{name: "a run's root", admits: run == nil, onlyPin: true},
			} {
				// what stands on every entry never stood on the pin alone
				if want := !c.forks && !(c.cut && reads.onlyPin); reads.admits != want {
					t.Errorf("%s, read as %v: %s admitted %t, want %t", c.name, testChainSeqs(order), reads.name, reads.admits, want)
				}
			}
			if history.journalPinned != (c.cut && !c.forks) {
				t.Errorf("%s, read as %v: the pin anchored the journal %t", c.name, testChainSeqs(order), history.journalPinned)
			}
		}
		if t.Failed() {
			t.FailNow()
		}
	}
}
