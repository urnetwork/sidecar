//go:build !sidecar_http && !ios_extension

// What a takeout asks of the network beside reading (takeout_run.go): whether it can only be read, and the note of the copy
// in the person's own record, as every export that carries what was said has one (RECORD.md section 11). The note waits in
// this device's journal while the network takes no writes, and the copy goes on (owner decision 1501).

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether the network's plan has ended or isn't paid, so that what is with us can only be read.
func (self *Sidecar) takeoutReadOnly() bool {
	limits, _ := self.StorageLimits()
	return takeoutPlanEnded(limits)
}

// A grace after a plan, or no plan and more with us than is included: our servers take no more files of it than its credit
// pays, and none where nothing pays, which includes nothing (DESIGN-SECOND-PASS.md section 48.11).
func takeoutPlanEnded(limits *QuotaLimits) bool {
	if _, _, ended := storageGraceOf(limits); ended {
		return true
	}
	return limits != nil && limits.Tier == storageTierCommunity && limits.StorageHosted != nil && *limits.StorageHosted &&
		0 <= limits.StorageIncluded && limits.StorageIncluded < limits.StoredByteCount
}

// Notes a takeout in the person's record. The record's writer keeps it on this device until it can be filed, so an error
// is one of this device alone.
func (self *Sidecar) noteTakeout(ctx context.Context) error {
	memberId, ok := self.OwnMemberId()
	if !ok {
		return ErrSidecarNoIdentity
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	vaultId, ok := NewRecordAuthView(state).Vault(memberId)
	if !ok {
		return errRecordUnrouted
	}
	record, err := self.Record()
	if err != nil {
		return err
	}
	_, err = record.Writer().Append(&RecordDraft{
		Kind: RecordKindDisclosure, Source: RecordSourceApprover, NoSession: true, LogId: &vaultId,
		Body: &protocol.DisclosureBody{Act: RecordDisclosureActExport, Format: uint32(RecordExportFormatJsonl), Bodies: true},
	})
	return err
}

// Has the copy that runs noted once. One that can't be noted now is tried again by the next run of it.
func (self *Takeout) noteOnce(ctx context.Context) {
	state, err := self.kept()
	if err != nil || state.Noted {
		return
	}
	if err := self.note(ctx); err != nil {
		if !errors.Is(err, context.Canceled) {
			self.sidecar.log.Warningf("[takeout]the copy isn't noted in the record yet: %v", err)
		}
		return
	}
	self.change(func(state *takeoutState) { state.Noted = true })
}
