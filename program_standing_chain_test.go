//go:build !ios_extension && !sidecar_http

// Missing headers and malformed parent digests cannot establish the
// definition, standing schedule or session origin of a program.
package sidecar

import (
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An unreadable first link cannot be ignored while projecting the
// definition or establish a head across a compacted earlier gap.
func TestProgramStandingMissingChainHeaders(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	store := &ProgramStore{record: &SidecarRecord{reader: reader}}
	vault := NewId()
	log := reader.readLog(vault)
	log.complete = true
	leaf := sha256.Sum256([]byte("surviving leaf"))
	direct := newRecordReadChain()
	direct.seqLeafs[1] = leaf
	gap := newRecordReadChain()
	gap.seqLeafs[2] = leaf
	pin := RecordChainHead{Seq: 2, Leaf: leaf}
	linked := func(n int) *RecordReadEntry {
		return &RecordReadEntry{State: RecordEntryLive, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{PrevSha256: make([]byte, n)}}}
	}
	for _, entry := range []*RecordReadEntry{nil, {}, {Header: &StoredRecordHeader{}}, linked(0), linked(sha256.Size - 1), linked(sha256.Size + 1)} {
		log.leafEntries[leaf] = entry
		if programVerifiedHead(log, direct, RecordChainHead{}) != (RecordChainHead{}) || programLivePinAgrees(log, gap, RecordChainHead{}, pin) {
			t.Fatal("unreadable entry established a chain")
		}
		if !programScheduleHasHeader(entry) {
			log.ordered = []*RecordReadEntry{entry}
			history, complete, err := store.readProgramHistory(t.Context(), vault, nil, nil)
			if err != nil || complete || len(history.entries) != 0 || history.journalProved {
				t.Fatal("unreadable entry left a usable definition", err)
			}
		}
	}
	log.leafEntries[leaf] = linked(sha256.Size)
	if programVerifiedHead(log, direct, RecordChainHead{}).Seq != 1 || !programLivePinAgrees(log, gap, RecordChainHead{}, pin) {
		t.Fatal("verified link lost")
	}
}
