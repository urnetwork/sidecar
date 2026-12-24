//go:build !ios_extension

// An entry version evs withheld in a push's record (§11.9's serve row; D-EVS-63, FS-89, FS-94; DESIGN-DETAILS 10.2.9's
// records row): from a drop's not_before_ms on, evs sends a listed version whose chain holds an inline record as zeros
// of the same length, since the record would carry its content. The change stays, signed with its path, its base and its
// entry hash, so a reader that replays a ref goes on past it by the drop alone:
//
//	version  the change's base + 1, as H3 takes a withheld entry's (evs_drop_verify.go). A creation's is not signed but
//	         inside the entry: it is taken as the push's base version + 1, the least it can be. Every version of a
//	         path below a DROP is below that DROP's through_version, so the least lists as the real one does
//	listed   a DROP of the same ref, committed after the change, whose lineage holds the change's epoch and token path
//	proof    the caller's: that the DROP is executed, that its signer might sign it, and that its lists are exactly the
//	         history replayed (EvsCheckDropExact), which counts the withheld version by its signed entry hash
//
// An entry served as zeros that no such DROP lists fails the replay, as any record that is not its statement's.
//
// On every leg but ios_extension. Package-level functions are safe for concurrent use.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The version an elided change of push wrote at its path: see the file header.
func (self *EvsCheckedChange) elidedVersion(push *protocol.EvsPush) uint64 {
	if base := self.Change.GetBaseEntryVersion(); base != 0 {
		return base + 1
	}
	return push.GetBaseVersion() + 1
}

// Whether an entry version's chain holds an inline record, so that evs withholds the entry once a drop takes it.
func evsEntryHoldsInline(entry *protocol.EvsEntryVersion) bool {
	return slices.ContainsFunc(entry.GetChain(), func(locator *protocol.EvsLocator) bool {
		return protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_INLINE
	})
}

// Whether the DROP committed at dropVersion lists the elided change of the push committed at version.
func (self *EvsDropLists) listsElided(push *protocol.EvsPush, version uint64, change *EvsCheckedChange, dropVersion uint64) bool {
	_, listed := self.Lists(max(1, push.GetPathEpoch()), change.TokenPath, change.elidedVersion(push), false)
	return listed && version < dropVersion
}
