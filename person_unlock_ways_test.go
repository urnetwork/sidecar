//go:build !ios_extension

package sidecar

import (
	"slices"
	"testing"
)

// Whoever can't be asked here has a way on that needs nothing else of theirs, and another device comes first where they
// have one. What the person answered themselves offers nothing.
func TestAComputerThatCantAskLeavesAWay(t *testing.T) {
	cantAsk := []PersonUnlockReason{
		PersonUnlockNoDisplay, PersonUnlockNoAgent, PersonUnlockNotSetUp, PersonUnlockNotInstalled, PersonUnlockNeverAsks, PersonUnlockUnsupported,
		PersonUnlockFailed,
	}
	for _, reason := range cantAsk {
		if !reason.Unavailable() {
			t.Errorf("%s: could ask", reason)
		}
		alone, paired := reason.Ways(false), reason.Ways(true)
		if slices.Contains(alone, PersonUnlockWayDevice) || !slices.Contains(alone, PersonUnlockWayBrowser) || !slices.Contains(alone, PersonUnlockWayKey) {
			t.Errorf("%s alone: %v", reason, alone)
		}
		if len(paired) == 0 || paired[0] != PersonUnlockWayDevice || !slices.Equal(paired[1:], alone) {
			t.Errorf("%s with another device: %v", reason, paired)
		}
	}
	for reason, first := range map[PersonUnlockReason]PersonUnlockWay{
		PersonUnlockNotInstalled: PersonUnlockWayPackage, PersonUnlockNotSetUp: PersonUnlockWayPassword,
		PersonUnlockNoAgent: PersonUnlockWayTerminal, PersonUnlockNoDisplay: PersonUnlockWayHere,
		PersonUnlockNeverAsks: PersonUnlockWayKey, ApprovalsUnlockNotSingle: PersonUnlockWayKey, ApprovalsUnlockPolicy: PersonUnlockWayKey,
	} {
		if ways := reason.Ways(false); ways[0] != first {
			t.Errorf("%s: %v", reason, ways)
		}
	}
	for _, reason := range []PersonUnlockReason{
		PersonUnlockDeclined, PersonUnlockTimedOut, PersonUnlockOtherAsked, PersonUnlockStillOpen, PersonUnlockTooMany, PersonUnlockEnded,
		PersonUnlockChanged, PersonUnlockKeysLost, ApprovalsUnlockGone, ApprovalsUnlockNotOwn,
	} {
		if ways := reason.Ways(true); len(ways) != 0 {
			t.Errorf("%s: %v", reason, ways)
		}
	}
}
