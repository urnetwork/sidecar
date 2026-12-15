// The EVS checks visible without opening an inventory name (DESIGN-COMPUTE §26.6). The signed reader checks
// the exact name and owner. Neither the clear name nor its path key is needed here.

package evsservice

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Checks one inventory change and its parent directory writes. A path-epoch push has no ordinary changes.
func checkListenersRepoChanges(view *PushView) *EvsCheckRefusal {
	refuse := func(reason string) *EvsCheckRefusal {
		return newEvsCheckRefusal(EvsCheckReasonChangeShape, reason)
	}
	if view.Payload == nil {
		return newEvsCheckRefusal(EvsCheckReasonUnchecked, "no listeners payload")
	}
	if view.has(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) {
		if len(view.Payload.Changes) != 0 {
			return refuse("a listeners path epoch push changes a file")
		}
		return nil
	}
	if view.Payload.Base != nil {
		return refuse("an overlay in the listeners repo")
	}

	var slot *sidecar.EvsCheckedChange
	for _, change := range view.Payload.Changes {
		if change == nil || len(change.TokenPath) > 2 {
			return refuse("a listeners change outside the slot depth")
		}
		if len(change.TokenPath) == 2 {
			if slot != nil {
				return refuse("a listeners push changes more than one slot")
			}
			slot = change
		}
	}
	if slot == nil {
		return refuse("a listeners push changes no slot")
	}
	for _, change := range view.Payload.Changes {
		if change == slot {
			if !change.WritesEntry() {
				if !view.Rights.Has(sidecar.AclEvsAdmin) {
					return newEvsCheckRefusal(EvsCheckReasonScope, "a listeners slot removal requires admin")
				}
				continue
			}
			entry, err := parseEvsEntryVersion(change.EntryVersion)
			if err != nil || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) ||
				entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
				return refuse("a listeners slot is not a versionless file")
			}
			continue
		}
		if !change.WritesEntry() || !slot.TokenPath[:len(change.TokenPath)].Equal(change.TokenPath) {
			return refuse("a listeners push changes a directory outside its slot's parents")
		}
		entry, err := parseEvsEntryVersion(change.EntryVersion)
		if err != nil || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			return refuse("a listeners slot parent is not a directory")
		}
	}
	return nil
}
