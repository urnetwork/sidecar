//go:build !js

// The working set of a merged ref's boundary proof (storage_migrate_boundary.go; §11.13.1's boundary row; §11.15's
// 4 MiB, owner decisions 814 and 815): a reader folds a moved history's whole log to prove its EvsMoved's chain, and
// that history has no bound, so the fold holds one log reply at a time and a bounded set of chains whatever its
// length. Measured in a stopped-world child (evsHeapProbeCaseInChild), over a log made a version at a time and kept
// nowhere (evsMovedTestLongLog), so what the heap grows by is the reader's own:
//
//	fold   the proof of 60,000 versions, several times the bound in statements, and three statements vouched for
//	       under it, grows the heap by less than evsTestWorkingSetByteCount
//	whole  the same log read into memory in one piece grows it past twice that: the measure that fails a fold that
//	       holds the history it reads
//	large-page  the page reader consumes several pages of 4,334-byte wire statements within the same bound
//
// It is beside evs_moved_statement_test.go, whose long log it reads, because the probe builds off js alone.

package sidecar

import (
	"context"
	"crypto/sha256"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestEvsMovedFoldWorkingSet(t *testing.T) {
	caseName, parent := evsHeapProbeCaseInChild(t, []string{"fold", "whole", "large-page"})
	if parent {
		return
	}
	versionCount := uint64(60 * evsMovedTestLogPageCount)
	if caseName == "large-page" {
		versionCount = uint64(16 * DefaultEvsSettings().MovedFoldPageCount)
	}
	log := newEvsMovedTestLongLog(t, versionCount)
	reader, boundary := log.reader(t)
	ctx := context.Background()
	verifier := reader.client.verifier
	statementByteCount := len(log.statement(1))
	if historyByteCount := versionCount * uint64(statementByteCount); caseName != "large-page" &&
		historyByteCount < 4*evsTestWorkingSetByteCount {
		t.Fatalf("a history of %d bytes is no measure of a %d-byte bound", historyByteCount, evsTestWorkingSetByteCount)
	}

	switch caseName {
	case "fold":
		growth := evsHeapGrowthWhile(t, func() {
			if _, _, err := verifier.movedChains(ctx, boundary); err != nil {
				t.Errorf("the fold: %v", err)
				return
			}
			for _, version := range []uint64{1, versionCount / 2, versionCount} {
				if err := verifier.vouchMovedStatement(ctx, boundary, version, sha256.Sum256(log.statement(version))); err != nil {
					t.Errorf("the history's statement at %d: %v", version, err)
					return
				}
			}
		})
		calls, statements := log.served()
		t.Logf("fold: the heap grew %d bytes over %d statements of %d bytes in %d log calls", growth, statements, statementByteCount, calls)
		if evsTestWorkingSetByteCount <= growth {
			t.Errorf("the proof of a %d-version history grew the heap %d bytes, past %d", versionCount, growth, evsTestWorkingSetByteCount)
		}
	case "whole":
		var held []*protocol.EvsReadStatement
		growth := evsHeapGrowthWhile(t, func() {
			statements, err := reader.client.readLog(ctx, log.repoId, log.refId, 1, versionCount)
			if err != nil || uint64(len(statements)) != versionCount {
				t.Errorf("the log read whole: %d statements, %v", len(statements), err)
			}
			held = statements
		})
		runtime.KeepAlive(held)
		t.Logf("whole: the heap grew %d bytes holding %d statements of %d bytes", growth, len(held), statementByteCount)
		if growth < 2*evsTestWorkingSetByteCount {
			t.Errorf("the log held whole grew the heap only %d bytes: the measure would not catch a fold that holds its history", growth)
		}
	case "large-page":
		// Use the double-signature wire size even while the deployed statement codec accepts only the seam signature.
		log.wireStatement = make([]byte, 4334)
		pageCount, replyByteLimit := verifier.movedFoldPageCount(), verifier.movedFoldReplyByteCount()
		growth := evsHeapGrowthWhile(t, func() {
			for since := uint64(1); since <= versionCount; since += pageCount {
				through := min(since+pageCount-1, versionCount)
				statements, err := reader.client.readLogWithin(ctx, log.repoId, log.refId, since, through, replyByteLimit)
				if err != nil || uint64(len(statements)) != through-since+1 {
					t.Errorf("the log page: %d statements, %v", len(statements), err)
					return
				}
			}
		})
		t.Logf("large-page: the heap grew %d bytes reading %d statements of %d bytes", growth, versionCount, len(log.wireStatement))
		if evsTestWorkingSetByteCount <= growth {
			t.Errorf("large log pages grew the heap %d bytes, past %d", growth, evsTestWorkingSetByteCount)
		}
	}
	runtime.KeepAlive(log)
	runtime.KeepAlive(reader)
	runtime.KeepAlive(boundary)
}
