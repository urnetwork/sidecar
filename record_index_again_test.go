//go:build !ios_extension

// Which of the runs that lost an entry the again row reads (record_index_again.go): the ones whose erasure the index's set
// lists still, on erasures and sets alone. record_index_world_test.go has the row on a real engine.

package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A log keeps every run that lost an entry. A look reads the runs whose erasure the set lists, whole or in a part, and
// none whose erasures all left it; a run waits while the CUT of any of its erasures is still to come.
func TestRecordIndexAgainReadsOnlyRunsStillListed(t *testing.T) {
	runs := []*recordErasedRun{}
	erasures := []*RecordStreamErasure{}
	// a run that lost one entry to each of erasureIds, complete ones as evs says of them once they ended
	loses := func(label string, complete bool, erasureIds ...Id) Id {
		run := &recordErasedRun{runId: evsTestId("run " + label)}
		for _, erasureId := range erasureIds {
			name := label + " " + erasureId.String()
			entry := &indexRecordEntry{entryId: evsTestId("entry " + name), slotKeys: []RecordSlotKey{{SlotId: evsTestId("slot " + name)}}, keyGone: true}
			run.entries = append(run.entries, entry)
			erasures = append(erasures, testRecordErase(t, erasureId, complete, uint64(len(erasures)+1), entry.slotKeys, entry.entryId))
		}
		runs = append(runs, run)
		return run.runId
	}
	gone, listed, parted, pending := evsTestId("gone"), evsTestId("listed"), evsTestId("parted"), evsTestId("pending")
	loses("long done", true, gone)
	whole := loses("listed", false, listed)
	inPart := loses("in a part", false, parted)
	loses("waits", false, listed, pending)
	set := testRecordErasureSet(listed, indexErasurePartId(parted, 7))

	runIds, settled := recordIndexAgainRuns(runs, erasures, set)
	if want := []Id{whole, inPart}; !slices.Equal(runIds, want) || settled {
		t.Fatalf("a look reads %v, settled %t, want %v and a run that waits", runIds, settled, want)
	}
	// once the CUT of the last landed and every erasure ended, nothing is left to read
	for _, erasure := range erasures {
		erasure.Complete = true
	}
	for _, empty := range []*protocol.IndexErasureSet{nil, {}} {
		if runIds, settled = recordIndexAgainRuns(runs, erasures, empty); len(runIds) != 0 || !settled {
			t.Fatalf("with nothing listed a look reads %v, settled %t", runIds, settled)
		}
	}
}
