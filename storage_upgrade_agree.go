//go:build !sidecar_http && !ios_extension

// The person's yes to a move to the hosted store (storage_upgrade.go):
//
//	ended      a designation that an earlier try left, once api says that nothing of the log is there and never will be by
//	           that try (75). Where the hosted store has begun to write the log, or has it, nothing is ended
//	designated this device, as the one the network's storage comes from: one entry, in this device's own log
//	checked    api's first look at the log. A refusal ends the designation again, and everything is as before
//	let in     each paired device that the person read by its name, and no other: its full admission, then its own
//	           designation, since its storage follows. A full admission never turns back into a pairing, so it comes last
//	recorded   what the run goes on from
//
// Every statement is signed under the ctx of the person's yes, whose hold carries their presence check where the log asks
// for one. A cut before the record leaves the page as it was: the next yes ends the designations and signs its own, and a
// device that was let in stays let in. An admission that is still on its way then finds its designation gone, and the log
// refuses it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long a refused yes has to take its designation back, whatever became of the caller.
const storageUpgradeEndTimeout = 20 * time.Second

// What the record of a move to the hosted store holds beside every migration's.
type SidecarMigrationToHosted struct {
	// The id that the log moves by at api. A reservation that ended spends its id, and the next one takes a new one.
	LogMoveId Id `json:"log_move_id"`
	// The paired devices that the yes lets in.
	LetIn []SidecarMigrationLetIn `json:"let_in,omitempty"`
	// The config repo, which moves with the log and is counted by no page.
	Config *SidecarMigrationRepo `json:"config,omitempty"`
	// The store here takes no new repo any more.
	Closed bool `json:"closed,omitempty"`
	// The directory of the store that this device leaves, once its designation ended (storage_upgrade_clean.go).
	LeftStore string `json:"left_store,omitempty"`
	// It ended before the log stopped, with nothing moved, and the next yes takes its record away.
	Ended bool `json:"ended,omitempty"`
	// The log went home from the hosted store, which takes it back only for a plan that keeps the storage there
	// (storage_upgrade_again.go). It goes on here until then, and the person can still call the move off.
	WaitsForPlan bool `json:"waits_for_plan,omitempty"`
}

// A paired device that a yes lets in.
type SidecarMigrationLetIn struct {
	SidecarId Id `json:"sidecar_id"`
	ClientId  Id `json:"client_id"`
	// Another admin has to sign its admission too.
	Proposed bool `json:"proposed,omitempty"`
}

// A copy that shares nothing with this one, nil for nil.
func (self *SidecarMigrationToHosted) clone() *SidecarMigrationToHosted {
	if self == nil {
		return nil
	}
	copied := *self
	copied.LetIn = slices.Clone(self.LetIn)
	if self.Config != nil {
		copied.Config = self.Config.clone()
	}
	return &copied
}

// See StorageTeamMover.
func (self *storageTeamMover) Agree(ctx context.Context, look *StorageTeamLook, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil, ErrStorageMoveAway
	}
	source, err := self.source()
	if err != nil {
		return nil, err
	}
	if source == nil || look == nil || look.Blocked != "" {
		return nil, ErrStorageMigrationUnknown
	}
	hosted, err := hostedLogStand(ctx, source.api)
	if err != nil {
		return nil, err
	}
	// a move whose record is lost goes on where it is: its log takes no entry here any more, and nobody is let in
	goesOn := hosted.State == ConfigLogMoveWriting || hosted.State == ConfigLogMoveAdopted
	returningId, returning, err := source.returning(ctx, hosted)
	if err != nil {
		return nil, err
	}
	if returning {
		goesOn, hosted.MoveId = true, returningId
	}
	var current *StorageTeamLook
	if goesOn {
		if !bytes.Equal(hosted.GenesisSha256, source.ref.GenesisSha256) {
			return nil, ErrStorageMigrationUnknown
		}
		current, err = self.lookOn(ctx, source)
	} else {
		current, err = self.lookAt(ctx, source)
	}
	if err != nil {
		return nil, err
	}
	if current.Blocked != "" || !storageTeamDevicesEqual(current.LetIn, look.LetIn) || !storageStaysEqual(current.Stays, look.Stays) ||
		current.JoinsAdmins() && !look.JoinsAdmins() {
		// the page looks again, and says what stands in the way now
		return nil, ErrStorageMigrationUnknown
	}
	destination := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(source.ref.GenesisSha256)}
	migration := &SidecarMigration{
		MigrationId: look.MigrationId, Reason: SidecarMigrationUpgrade, State: SidecarMigrationRunning, Stage: StorageMoveStageLog,
		Whole: true, Detected: true, Source: source.ref.clone(), Destinations: []StorageStoreRef{destination}, Destination: &destination,
		RoomByteCount: -1, Repos: current.Repos, ByteCount: current.ByteCount, Estimate: current.Estimate,
		Upgrade: &SidecarMigrationToHosted{LogMoveId: NewId()},
	}
	if goesOn {
		migration.Upgrade.LogMoveId = hosted.MoveId
		return migration.clone(), engine.save(migration)
	}
	if err := self.release(ctx, source, hosted); err != nil {
		return nil, err
	}
	joined, err := self.joinAdmins(ctx, source, current.Repos, origin)
	if err != nil {
		return nil, err
	}
	if joined {
		// their sizes too, which an admin alone may list
		if _, err := self.count(ctx, source, current, self.sidecar.clock.Now()); err != nil {
			return nil, err
		}
		migration.Repos, migration.ByteCount, migration.Estimate = current.Repos, current.ByteCount, current.Estimate
	}
	known, err := self.designate(ctx, source, look, origin)
	if err != nil {
		return nil, errors.Join(err, self.endDesignations(ctx, source))
	}
	if migration.Upgrade.LetIn, err = self.letIn(ctx, source, look, known, origin); err != nil {
		return nil, errors.Join(err, self.endDesignations(ctx, source))
	}
	if err := engine.save(migration); err != nil {
		return nil, errors.Join(err, self.endDesignations(ctx, source))
	}
	if earlier, err := engine.List(); err == nil {
		for _, ended := range earlier {
			if ended.endedBeforeStop() {
				// one that is left is read once more and stands in nobody's way
				engine.forget(ended.MigrationId)
			}
		}
	}
	return migration.clone(), nil
}

// Gives up what an earlier try left at api, and lets the store's log go on where that try had stopped it.
func (self *storageTeamMover) release(ctx context.Context, source *storageUpgradeSource, hosted *ConfigLogMove) error {
	moveId, stopped, err := source.service.HostedLogMove(ctx)
	if err != nil {
		return err
	}
	if hosted.State == ConfigLogMoveReserved {
		if err := source.api.CancelConfigLogMove(ctx, &hosted.MoveId); err != nil {
			return err
		}
	}
	if stopped && (hosted.MoveId != moveId || hosted.State != ConfigLogMoveReserved && hosted.State != ConfigLogMoveEnded) {
		// it stopped for a move that api doesn't show: api ends that very id before anybody appends again
		if err := source.api.CancelConfigLogMove(ctx, &moveId); err != nil {
			return err
		}
	}
	if !stopped {
		return nil
	}
	return source.service.TakeBackLog(ctx, moveId)
}

// Ends the designations that stand, has the log name this device as the one the storage comes from, and asks api for its
// look at that log. Answers the devices that api knows.
func (self *storageTeamMover) designate(ctx context.Context, source *storageUpgradeSource, look *StorageTeamLook, origin SidecarActOrigin) ([]*ConfigLogMoveDevice, error) {
	act, err := self.sidecar.newAct(origin)
	if err != nil {
		return nil, err
	}
	if err := addHostedDesignationEnds(act, source.state); err != nil {
		return nil, err
	}
	if err := addHostedDesignation(act, source.identity.SidecarId, false); err != nil {
		return nil, err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return nil, err
	}
	if source.state, err = self.awaitLog(ctx, pins[len(pins)-1]); err != nil {
		return nil, err
	}
	upload, _, err := self.readLog(ctx, source)
	if err != nil {
		return nil, err
	}
	check, err := source.api.CheckConfigLogMove(ctx, upload, look.ByteCount, 0)
	if err != nil {
		return nil, err
	}
	for _, clientId := range check.Missing {
		if !slices.ContainsFunc(look.LetIn, func(device StorageTeamDevice) bool { return device.ClientId == clientId }) {
			// a device that came since the look
			return nil, ErrStorageMigrationUnknown
		}
	}
	return check.Devices, nil
}

// Signs the full admission of each device that the yes names, and its designation right after it.
func (self *storageTeamMover) letIn(ctx context.Context, source *storageUpgradeSource, look *StorageTeamLook, known []*ConfigLogMoveDevice,
	origin SidecarActOrigin) ([]SidecarMigrationLetIn, error) {
	if len(look.LetIn) == 0 {
		return nil, nil
	}
	// its statements' pin lies after this device's designation, under which alone a paired device is let in
	act, err := self.sidecar.newAct(origin)
	if err != nil {
		return nil, err
	}
	letIn := []SidecarMigrationLetIn{}
	for _, device := range look.LetIn {
		sidecarId, ok := storageUpgradeSidecarId(known, device.ClientId)
		if !ok || sidecarId != device.SidecarId {
			// api names another key for it than the one that the look saw, which the person was asked about
			return nil, ErrStorageMigrationUnknown
		}
		row := source.state.SidecarRow(sidecarId)
		memberId, member := configRowMember(row)
		if !member || !configRowPaired(row) || row.GetRevokedAt() != 0 || row.GetAdmittedTimeMs() != device.PairedMillis {
			// paired anew since the person read its name
			return nil, ErrStorageMigrationUnknown
		}
		signing := source.state.AdmissionSigning(source.identity.SidecarId, sidecarId, memberId)
		if !signing.Counts {
			return nil, fmt.Errorf("%w: this device may not let the paired one in", ErrStorageRefused)
		}
		admit := &protocol.SidecarAdmit{
			NetworkId:         source.identity.NetworkId.Bytes(),
			SidecarId:         sidecarId.Bytes(),
			IdentityPublicKey: bytes.Clone(source.state.IdentityKey(sidecarId)),
			IdentityAlg:       configIdentityAlgDouble,
			MemberId:          memberId.Bytes(),
			// a paired row carries bit 5 alone, since no browser pairs with an island
			Capabilities: row.GetCapabilities() & configCapabilityBrowser,
		}
		proposed := 1 < signing.SignaturesNeeded
		if proposed {
			// its designation waits for the other signatures (storage_upgrade_run.go)
			err = act.addProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, nil)
		} else if err = act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); err == nil {
			err = addHostedDesignation(act, sidecarId, false)
		}
		if err != nil {
			return nil, err
		}
		letIn = append(letIn, SidecarMigrationLetIn{SidecarId: sidecarId, ClientId: device.ClientId, Proposed: proposed})
	}
	if _, err := act.Run(ctx, nil); err != nil && !errors.Is(err, ErrSidecarActPending) {
		return nil, err
	}
	// a post without an answer goes again by itself, and the run waits for it
	return letIn, nil
}

// Adds the hosted designation of sidecarId to act, or its end.
func addHostedDesignation(act *sidecarAct, sidecarId Id, retire bool) error {
	return act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		SidecarId: sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED, Retire: retire,
	})
}

// The end of sidecarId's hosted designation at state, by its merge entry where it filed one.
func hostedDesignationEnd(state *ConfigState, sidecarId Id) *protocol.IndexerSet {
	end := &protocol.IndexerSet{SidecarId: sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED, Retire: true}
	if entry, given := state.HostedStoreMerge(sidecarId); given {
		end.Merge = &protocol.HostedMerge{MigrationId: entry.MigrationId.Bytes()}
	}
	return end
}

// Adds the end of every hosted designation that stands at state, the one the log comes from last: a cut in between never
// makes a later device the first.
func addHostedDesignationEnds(act *sidecarAct, state *ConfigState) error {
	for _, designation := range slices.Backward(state.HostedStorageSources()) {
		if err := addHostedDesignation(act, designation.SidecarId, true); err != nil {
			return err
		}
	}
	return nil
}

// Ends every hosted designation that stands in the log of a yes that came to nothing. Only while nothing is reserved. It
// doesn't end with ctx, which may be what ended the yes. One that is left stands in nobody's way, and the next yes ends
// it.
func (self *storageTeamMover) endDesignations(ctx context.Context, source *storageUpgradeSource) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storageUpgradeEndTimeout)
	defer cancel()
	state, err := source.service.sequencer.State(ctx, source.service.networkId)
	if err != nil || state == nil || len(state.HostedStorageSources()) == 0 {
		return err
	}
	if _, err := self.awaitLog(ctx, state.Pin()); err != nil {
		return err
	}
	act, err := self.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := addHostedDesignationEnds(act, state); err != nil {
		return err
	}
	_, err = act.Run(ctx, nil)
	return err
}
