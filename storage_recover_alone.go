//go:build !sidecar_http && !ios_extension

// A store restored from an export by a person who has no other device left (D-EVS-81, D-TEAM-39; §7.9's Recovery): the
// export, and the member's recovery code as its log binds it, on a new device that holds the store from now on. Nobody
// is left to carry the log past the copy, so the log goes on from the export's tip, with the code's own statement next.
//
// What an old export can do is the danger. A device removed since then, or stolen, is a member again in it, an objection
// to a code's proposal is missing, and what was deleted is back; and the new device itself waits out Recovery's window.
// So the store locks down, from its first opening until its log holds nobody else:
//
//	serves     this device alone, in process: every other device, paired and unadmitted ones among them, is refused
//	           every route (StorageService.classify)
//	activates  this device's own proposal alone (StorageLogTicks): one the export held open, whose window has long run,
//	           is not let in behind the person's back
//	ends       at the entry after which this device stands and nothing the export brought does: every other admission
//	           revoked or expired, no other proposal open, every Delegation ended (storageAloneEnds), and no new code left
//	           to make
//	new code   what is left where the export held a recovery open by a code of the person's: somebody else may know the
//	           words, so they are replaced on this device before the store serves anybody else
//	           (StorageAloneStatus.NeedsNewCode). In a network with team_roles this device's admission has closed that
//	           recovery (configVoidOwnerRecoveries), so the record says that there was one (CodeShared). In one without
//	           it stays open: such a code let this device in too, so its veto doesn't end that one
//	           (config_recovery_owner.go's contest row). The new code does, and from then on this device has the whole veto
//
// The lock is the recovery's record (storage_recover.go), written before the first object and read as the store opens,
// before anything is served, so it holds across a restart; a record that does not read fails the open.
//
// The code's keys do not come here: the caller derives their hash (RecoveryKeys.KeySha256), and signs the statement as
// any recovering device does (Sidecar.RecoverWithCode), whose anchor holds the log to the genesis the code signed.
//
// An export says which devices it knows and when it was made (StorageImportOffer.AloneSummary), never that it is whole:
// nothing here can know what came after it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The export's network has other members, one of whose devices may be left: one of them carries the log.
	ErrStorageRecoverMembers = errors.New("storage: the export's network has other members, so one of their devices carries its log")
	// The export is of a store that an enclave holds, whose disk may open again: it goes on there, or from what is left on the
	// person's devices.
	ErrStorageRecoverIndexer = errors.New("storage: the export is of a store held by an enclave")
	// The store holds something already, be it a network's first record alone. Nothing was written.
	ErrStorageRecoverInUse = errors.New("storage: the store is in use, and an export is restored into an empty one")
	// The export's log knows this device, which carries the log with what it holds of it.
	ErrStorageRecoverKnown = errors.New("storage: the export's log knows this device, which carries it")
	// The export's log binds no recovery code of the member's.
	ErrStorageRecoverNoCode = errors.New("storage: the export holds no recovery code")
	// The member's code, replaced by another before the export was made.
	ErrStorageRecoverCodeReplaced = errors.New("storage: the recovery code was replaced before the export was made")
	// A code the export's log does not know: another person's, or one the member got after the export was made. Nothing
	// in the export tells the two apart.
	ErrStorageRecoverCodeUnknown = errors.New("storage: the export's log does not know the recovery code")
)

// ErrStorageRecoveryUnfinished of a restore alone, which whatever device comes next on this disk goes on with or gives up.
var errStorageRecoveryAloneUnfinished = fmt.Errorf("%w: a device alone began it", ErrStorageRecoveryUnfinished)

// Who restores a store alone (StorageRecoverRestoreArgs.Alone), as its record keeps it.
type StorageRecoverAlone struct {
	// This device, which holds the store from now on.
	SidecarId Id `json:"sidecar_id"`
	// Its member, and the hash of the signing key the member's recovery code derives.
	MemberId  Id     `json:"member_id"`
	KeySha256 []byte `json:"key_sha256"`
}

// Whether both name the same device, member and code.
func (self *StorageRecoverAlone) equal(other *StorageRecoverAlone) bool {
	if self == nil || other == nil {
		return self == other
	}
	return self.SidecarId == other.SidecarId && self.sameWords(other)
}

// Whether both name the same member and code.
func (self *StorageRecoverAlone) sameWords(other *StorageRecoverAlone) bool {
	return self != nil && other != nil && self.MemberId == other.MemberId && bytes.Equal(self.KeySha256, other.KeySha256)
}

// What an export's log says of itself, for the person to read before the restore.
type StorageImportAloneSummary struct {
	// When the export was made. What came later is not in it.
	Time time.Time
	// The devices that stand in its log, in id order: members again until the lock-down ends them.
	Devices []*StorageImportAloneDevice
	// How many members its log holds. More than one is no restore alone (ErrStorageRecoverMembers).
	MemberCount int
	// Whether it binds a recovery code at all.
	HasCode bool
}

// One device an export's log admits. Its name is sealed in the config, which only a device that is let in opens.
type StorageImportAloneDevice struct {
	SidecarId Id
	// When its admission landed, or for the device that started the network, whose row names no time, when it did.
	AdmittedTime time.Time
	// Admitted for a while only, or by a tag: an agent's or a server's.
	Ephemeral bool
	Tagged    bool
}

// See StorageImportAloneSummary. Nil for an export not checked whole.
func (self *StorageImportOffer) AloneSummary() *StorageImportAloneSummary {
	if self.Reader == nil || self.Reader.state == nil {
		return nil
	}
	state := self.Reader.state
	exportTime := self.Reader.Time()
	summary := &StorageImportAloneSummary{Time: exportTime, MemberCount: len(state.MemberIds())}
	for _, memberId := range state.MemberIds() {
		summary.HasCode = summary.HasCode || state.CurrentBinding(memberId) != nil
	}
	for _, sidecarId := range state.SidecarIds() {
		if row, standing := state.standingSidecar(sidecarId, exportTime.UnixMilli()); standing {
			admittedMs := row.GetAdmittedTimeMs()
			if admittedMs == 0 && bytes.Equal(state.genesis.GetOwnerSidecarId(), sidecarId[:]) {
				admittedMs = state.genesis.GetTimeMs()
			}
			summary.Devices = append(summary.Devices, &StorageImportAloneDevice{
				SidecarId: sidecarId, AdmittedTime: time.UnixMilli(admittedMs),
				Ephemeral: row.GetEphemeral(), Tagged: 0 < len(row.GetTagIds()),
			})
		}
	}
	return summary
}

// Whether alone may restore the export: a network of its one member, whose code in effect at the export's tip is the one
// given, on a device the log does not know. The holder that the log named last may be any of the member's devices, removed
// or not, but no enclave. Nothing is written.
func (self *StorageImportOffer) CheckAlone(alone *StorageRecoverAlone) error {
	if alone == nil || alone.SidecarId == (Id{}) || alone.MemberId == (Id{}) || len(alone.KeySha256) != sha256.Size {
		return fmt.Errorf("%w: a restore alone names its device, member and code", errInvalidSettings)
	}
	if self.Reader == nil || self.Reader.state == nil {
		return fmt.Errorf("%w: an export not checked whole is not restored", ErrStorageExportInvalid)
	}
	state := self.Reader.state
	if state.SidecarRow(alone.SidecarId) != nil {
		return ErrStorageRecoverKnown
	}
	if holder, named := state.lastStoreIndexer(); named {
		if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(holder.SidecarId)); enclave {
			return ErrStorageRecoverIndexer
		}
	}
	memberIds := state.MemberIds()
	if 1 < len(memberIds) {
		return ErrStorageRecoverMembers
	}
	if len(memberIds) == 0 || memberIds[0] != alone.MemberId {
		// the sign-in is another person's than the export's
		return ErrStorageRecoverCodeUnknown
	}
	if binding := state.CurrentBinding(alone.MemberId); binding != nil && bytes.Equal(binding.GetKeySha256(), alone.KeySha256) {
		return nil
	}
	bindings := state.members[alone.MemberId].GetBindings()
	for _, binding := range bindings {
		if bytes.Equal(binding.GetKeySha256(), alone.KeySha256) {
			return ErrStorageRecoverCodeReplaced
		}
	}
	if len(bindings) == 0 {
		return ErrStorageRecoverNoCode
	}
	return ErrStorageRecoverCodeUnknown
}

// Whether the store holds nothing at all, so that a restore's record locks no store in use.
func checkStorageRecoverEmpty(ctx context.Context, backend *StorageBackend) error {
	objects, _, err := backend.ListObjects(ctx, "", 1)
	if err != nil {
		return err
	}
	if 0 < len(objects) {
		return ErrStorageRecoverInUse
	}
	return nil
}

// Whether the export held a recovery open, when it was made, by a code of its one member's, so that somebody else may know
// the words. The log closes it later, or it lapses, and that changes nothing about who knows them. The person's own, begun
// on another device or on this one before, reads the same.
func (self *StorageImportOffer) codeShared() bool {
	if self.Reader == nil || self.Reader.state == nil {
		return false
	}
	state, exportMs := self.Reader.state, self.Reader.Time().UnixMilli()
	return slices.ContainsFunc(state.proposalIds(), func(proposalId [sha256.Size]byte) bool {
		proposal := state.proposals[proposalId]
		return proposal.windowed() && proposal.open(exportMs)
	})
}

// The lock-down of a store its holder restored alone. See the file header. Safe for concurrent use.
type storageAloneLock struct {
	control   storageRecoveryControl
	networkId Id
	alone     StorageRecoverAlone
	// the record's CodeShared: the words of alone are to be replaced
	codeShared bool
	clock      Clock
	log        Logger
	// told once the lock-down ended, nil for nobody. It answers at once: the log still holds the entry that ended it
	ended func()

	stateLock sync.Mutex
	on        bool
}

// The lock-down the store's record asks for, nil for none. ErrStorageRecoveryUnfinished for a restore that did not
// finish, which no store serves.
func openStorageAloneLock(ctx context.Context, control storageRecoveryControl, networkId Id, clock Clock, log Logger) (*storageAloneLock, error) {
	record, err := readStorageRecovery(ctx, control, networkId)
	switch {
	case errors.Is(err, ErrStorageRecoveryAbsent):
		return nil, nil
	case err != nil:
		return nil, err
	case record.Phase != StorageRecoveryRestored && record.Alone != nil:
		return nil, errStorageRecoveryAloneUnfinished
	case record.Phase != StorageRecoveryRestored:
		return nil, ErrStorageRecoveryUnfinished
	case record.Alone == nil:
		return nil, nil
	}
	return &storageAloneLock{
		control: control, networkId: networkId, alone: *record.Alone, codeShared: record.CodeShared,
		clock: clock, log: loggerOrDefault(log), on: true,
	}, nil
}

// Whether the lock-down stands. A nil lock never does.
func (self *storageAloneLock) isOn() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.on
}

// Whom the lock-down waits for, nil where none stands.
func (self *storageAloneLock) waitsFor() *StorageRecoverAlone {
	if !self.isOn() {
		return nil
	}
	alone := self.alone
	return &alone
}

// Whether the store serves peer: any, once no lock-down stands, else this device alone, in process.
func (self *storageAloneLock) serves(peer *StoragePeer) bool {
	return !self.isOn() || peer != nil && peer.InProcess && peer.SidecarId == self.alone.SidecarId
}

// Whether the holder's tick may activate a proposal: any, once no lock-down stands, else this device's own admission.
func (self *storageAloneLock) activates(state *ConfigState, proposalId []byte) bool {
	if !self.isOn() {
		return true
	}
	window, held := state.RecoveryWindow(proposalId)
	return held && window.SidecarId != nil && *window.SidecarId == self.alone.SidecarId && window.MemberId == self.alone.MemberId
}

// Whether the words that somebody else may know are still to be replaced: the member's code in effect is the one that
// restored the store, or none is.
func (self *storageAloneLock) replacesCode(state *ConfigState) bool {
	if !self.codeShared || state == nil {
		return self.codeShared
	}
	binding := state.CurrentBinding(self.alone.MemberId)
	return binding == nil || bytes.Equal(binding.GetKeySha256(), self.alone.KeySha256)
}

// Whether a new code made on this device is what is left: nobody else stands in state, and the export held a recovery
// open by a code of the person's, or one is open that this device's veto doesn't end.
func (self *storageAloneLock) needsNewCode(state *ConfigState, nowMs int64) bool {
	sidecarId := self.alone.SidecarId
	return storageAloneStands(state, sidecarId, nowMs) &&
		(self.replacesCode(state) || slices.ContainsFunc(state.proposalIds(), func(proposalId [sha256.Size]byte) bool {
			return state.proposals[proposalId].open(nowMs) && storageAloneContests(state, proposalId, sidecarId)
		}))
}

// Ends the lock-down once state holds nobody else and no new code is left to make: the record goes first, so a kill
// between leaves the next opening to find it ended. A record that does not go keeps the lock.
func (self *storageAloneLock) settle(ctx context.Context, state *ConfigState) {
	if !self.isOn() || !storageAloneEnds(state, self.alone.SidecarId, self.clock.Now()) || self.replacesCode(state) {
		return
	}
	if err := self.control.DeleteControl(ctx, storageRecoveryControlName(self.networkId)); err != nil && !errors.Is(err, ErrBlobNotFound) {
		self.log.Warningf("[storage]the restored store stays locked, its record not removed: %s", err)
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.on = false
	}()
	if self.ended != nil {
		self.ended()
	}
}

// Whether this device stands in state and nothing else an export brought does: no other admission that is neither revoked
// nor expired, a parked or suspended one included, since an entry could bring it back; no proposal open; no Delegation
// that still admits or forwards.
func storageAloneEnds(state *ConfigState, sidecarId Id, now time.Time) bool {
	nowMs := now.UnixMilli()
	return storageAloneStands(state, sidecarId, nowMs) && !slices.ContainsFunc(state.proposalIds(), func(proposalId [sha256.Size]byte) bool {
		return state.proposals[proposalId].open(nowMs)
	})
}

// Whether this device stands in state, and no other admission and no Delegation does: storageAloneEnds but for the
// proposals.
func storageAloneStands(state *ConfigState, sidecarId Id, nowMs int64) bool {
	if state == nil || state.Suspended(sidecarId) {
		return false
	}
	if row, standing := state.standingSidecar(sidecarId, nowMs); !standing || configRowPaired(row) {
		return false
	}
	for _, otherId := range state.SidecarIds() {
		if otherId != sidecarId && storageAloneAdmissionStands(state.SidecarRow(otherId), nowMs) {
			return false
		}
	}
	return !slices.ContainsFunc(state.Delegations(), func(row *bridge.DelegationRow) bool {
		return storageAloneDelegationStands(row, nowMs)
	})
}

// Whether the proposal is a recovery that this device's veto doesn't end, since a code of the same person's let it in too.
func storageAloneContests(state *ConfigState, proposalId [sha256.Size]byte, sidecarId Id) bool {
	return state.contests(state.proposals[proposalId], []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}})
}

// Whether an admission may still act, or act again: neither revoked nor expired.
func storageAloneAdmissionStands(row *bridge.SidecarRow, nowMs int64) bool {
	return row.GetRevokedAt() == 0 && (row.GetNotAfter() == 0 || nowMs < row.GetNotAfter())
}

// Whether a Delegation may still admit or forward.
func storageAloneDelegationStands(row *bridge.DelegationRow, nowMs int64) bool {
	return row.GetEndedAt() == 0 && row.GetSupersededAt() == 0 && (row.GetNotAfter() == 0 || nowMs < row.GetNotAfter())
}

// Whether the store still waits to be this device's alone, and when that device's admission takes effect and lapses, for
// a status and the page.
type StorageAloneStatus struct {
	// The lock-down stands.
	Locked bool
	// Nil before the code's statement landed, and once this device is admitted: when it takes effect at the soonest,
	// and the time it lapses unless the store was open in between.
	AdmitsAt *time.Time
	LapsesAt *time.Time
	// The statement lapsed before the store was open in its days: the words file another, with a wait of its own.
	Lapsed bool
	// This device is admitted. While Locked, the others are still to be removed, or NeedsNewCode says what else is left.
	Admitted bool
	// With Admitted: every other device is removed, and the export held a recovery open by a code of the person's, so
	// somebody else may know the words, whether that one is still open or not. The lock-down ends with a new code made on
	// this device (Sidecar.RotateRecovery).
	NeedsNewCode bool
}

// See StorageAloneStatus. The zero status for a store with no lock-down.
func (self *StorageService) AloneStatus(ctx context.Context) (*StorageAloneStatus, error) {
	status := &StorageAloneStatus{}
	if !self.alone.isOn() {
		return status, nil
	}
	status.Locked = true
	err := self.sequencer.WithNetwork(ctx, self.networkId, func(log *ConfigLog) error {
		if log == nil {
			return nil
		}
		state := log.State()
		now := self.clock.Now()
		if _, status.Admitted = state.standingSidecar(self.alone.alone.SidecarId, now.UnixMilli()); status.Admitted {
			status.NeedsNewCode = self.alone.needsNewCode(state, now.UnixMilli())
			return nil
		}
		for _, row := range state.PendingProposals() {
			if !self.alone.activates(state, row.GetProposalId()) {
				continue
			}
			if row.GetNotAfterMs() < now.UnixMilli() {
				status.Lapsed = true
				continue
			}
			admitsAt := time.UnixMilli(row.GetWindowTimeMs()).Add(log.RecoverySettings().Window)
			lapsesAt := time.UnixMilli(row.GetNotAfterMs())
			status.AdmitsAt, status.LapsesAt = &admitsAt, &lapsesAt
		}
		status.Lapsed = status.Lapsed && status.AdmitsAt == nil
		return nil
	})
	if err != nil {
		return nil, err
	}
	return status, nil
}
