// What the person hears of a recovery this device refuses, holding a veto (§7.9's precedence row): recovery_unseen, whose
// answer revokes the recovered device for compromise from where the recovery took effect, which is what lets every
// refusing device go on. A device that applied the recovery before a peer brought a valid veto raises the same. And
// whether a veto this device signs comes too late to refuse by. Every leg.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ConfigClientArgs.RecoveryAlarm's: opens the item and emits once a recovery, and closes the window's own item, which a
// veto answers no more. Not on a device that is no member's, which revokes nothing.
func (self *Sidecar) raiseRecoveryAlarm(alarm *ConfigRecoveryAlarm) {
	identity := self.currentIdentity()
	if identity == nil || alarm.state == nil {
		return
	}
	// the client's own state, since a device that starts meets the activation before its authority is installed
	facts := sidecarReadAlarmFacts(&ConfigAuthority{past: alarm.state}, identity, &SidecarAuthorityEntry{})
	if !facts.memberDevice {
		return
	}
	proposalId := hex.EncodeToString(alarm.ProposalId)
	raised := false
	err := func() error {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return err
		}
		record.closeItems(SidecarApprovalRecoveryWindow, proposalId)
		for _, item := range record.Items {
			if item.Kind == SidecarApprovalRecoveryUnseen && item.ProposalId == proposalId {
				// told already, before a restart or at the activation itself
				return self.persistAlarmRecord(record)
			}
		}
		memberId := alarm.MemberId
		record.open(&sidecarApprovalRecord{
			ItemId: sidecarApprovalItemId(SidecarApprovalRecoveryUnseen, alarm.ProposalId, alarm.Position), Kind: SidecarApprovalRecoveryUnseen,
			SidecarId: alarm.SidecarId, MemberId: &memberId, ProposalId: proposalId, Position: alarm.Position,
			RaisedAtMs: self.clock.Now().UnixMilli(), Refused: alarm.Refused,
		})
		raised = true
		return self.persistAlarmRecord(record)
	}()
	if err != nil {
		self.log.Warningf("[identity]a recovery's alarm was not recorded: %s", err)
	}
	if raised {
		self.emitEvent(SidecarEvent{Kind: SidecarEventRecoveryUnseen, SidecarId: alarm.SidecarId})
	}
}

// Closes the items of recoveries this device refused, which the log reversed.
func (self *Sidecar) closeRecoveryAlarms(proposalIds [][]byte) {
	err := func() error {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return err
		}
		for _, proposalId := range proposalIds {
			record.closeItems(SidecarApprovalRecoveryUnseen, hex.EncodeToString(proposalId))
		}
		return self.persistAlarmRecord(record)
	}()
	if err != nil && !errors.Is(err, ErrSidecarNoIdentity) {
		self.log.Warningf("[identity]a reversed recovery's alarm was not closed: %s", err)
	}
}

// Whether this device's person has a recovery_unseen item of a device another member's recovery admitted, which every
// device of the AdminSet's members offers to revoke (§7.9's time row).
func (self *Sidecar) offersRecoveredRevoke(authority SidecarAuthority, ownMemberId Id, sidecarId Id) bool {
	if role, ok := sidecarMemberRole(authority, ownMemberId); !ok || !configRoleInAdminSet(role) {
		return false
	}
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	return err == nil && slices.ContainsFunc(record.Items, func(item *sidecarApprovalRecord) bool {
		return item.Kind == SidecarApprovalRecoveryUnseen && !item.Decided && item.SidecarId != nil && *item.SidecarId == sidecarId
	})
}

// The records of this device's own vetoes among the core's secrets, one a log by its genesis chain, its document as
// ConfigClient writes it.
const sidecarOwnVetoesPrefix = "own_vetoes/"

// ConfigClientArgs.OwnVetoes over the core's secrets, which a store lost or put back from an older copy leaves alone.
type sidecarVetoRecord struct {
	sidecar *Sidecar
	// an island's log and the network store's go by one network id
	genesisChain [sha256.Size]byte
}

// The secret's name, by the log's genesis.
func (self *sidecarVetoRecord) name() string {
	return sidecarOwnVetoesPrefix + hex.EncodeToString(self.genesisChain[:])
}

// The vetoes kept, nil for none.
func (self *sidecarVetoRecord) ReadOwnVetoes() ([]byte, error) {
	secrets := self.sidecar.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	encoded, err := secrets.Get(self.name())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	return encoded, err
}

// Keeps encoded in place of what was kept, nil to keep none.
func (self *sidecarVetoRecord) WriteOwnVetoes(encoded []byte) error {
	secrets := self.sidecar.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	if encoded == nil {
		return secrets.Delete(self.name())
	}
	return secrets.Put(self.name(), encoded)
}

// Holds a RecoveryVeto this device signed, before anything posts it, so its own log refuses the recovery whatever
// becomes of the post (§7.9's precedence row). A log that takes no veto here, as one past the activation, still leaves
// the post to be judged.
func (self *Sidecar) holdSignedVeto(signedBytes []byte) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_RECOVERY_VETO {
		return
	}
	veto := &protocol.RecoveryVeto{}
	authority := self.authority()
	holds, ok := authority.(SidecarVetoAuthority)
	if !ok || proto.Unmarshal(signed.GetBody(), veto) != nil {
		return
	}
	if err := holds.HoldOwnVeto(signedBytes, self.vetoCameLate(authority, veto.GetProposalId())); err != nil {
		self.log.Warningf("[identity]this device's veto is not held against the recovery: %v", err)
	}
}

// Whether a veto of proposalId signed now is one this device had its whole window to sign before: by this device's own
// clock, which nobody else sets, the window has run both since the device applied the last recovery signature and since
// that signature's time in the log. Such a veto refuses nothing here, so an honest recovery no one vetoed in time stops
// no device (§7.9's precedence row). A device that learned of the recovery late, or whose clock runs behind, is not late.
func (self *Sidecar) vetoCameLate(authority SidecarAuthority, proposalId []byte) bool {
	proposals, ok := authority.(SidecarAuthorityProposals)
	if !ok {
		return false
	}
	row := proposals.PendingProposal(proposalId)
	if row == nil || row.GetWindowEntry() == 0 {
		return false
	}
	window := func() *sidecarAlarmWindow {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return nil
		}
		return record.Windows[hex.EncodeToString(proposalId)]
	}()
	if window == nil || window.Start != row.GetWindowEntry() || window.AppliedAtMs == 0 {
		return false
	}
	tolerance := self.settings.alarmSettings().RecoveryUnseenTolerance
	needed := sidecarAuthorityRecoverySettings(authority).Window - tolerance
	nowMs := self.clock.Now().UnixMilli()
	since := func(startMs int64) time.Duration { return time.Duration(nowMs-startMs) * time.Millisecond }
	return needed <= since(window.AppliedAtMs) && needed <= since(row.GetWindowTimeMs())
}
