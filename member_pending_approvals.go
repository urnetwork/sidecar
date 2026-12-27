//go:build !ios_extension && !sidecar_http && !js

// Pending approval presentation under one verified, approval-capable member enrollment. Each source says whether
// it was read completely. The read does not open a cleanup preview or prepare a decision.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether one source can account for all its pending items in the captured scope.
type MemberPendingApprovalStatus string

const (
	MemberPendingApprovalComplete      MemberPendingApprovalStatus = "complete"
	MemberPendingApprovalUnavailable   MemberPendingApprovalStatus = "unavailable"
	MemberPendingApprovalNotApplicable MemberPendingApprovalStatus = "not_applicable"
)

// The authority cards and their native provenance, held by one app review. The other sources have independent
// availability, because their legacy readers cannot prove the provenance of an already verified copy.
type MemberPendingApprovals struct {
	Authority       []*SidecarApprovalItem
	AuthorityStatus MemberPendingApprovalStatus
	RecordStatus    MemberPendingApprovalStatus
	DirectoryStatus MemberPendingApprovalStatus

	scope            *MemberTeamScope
	alarmStamp       *memberPendingAlarmStamp
	authorityRecords []*sidecarApprovalRecord
}

// Reads authority cards and classifies the remaining sources under one approval-capable enrollment. The SDK guard
// pins the same opening app sign-in before and after the read.
func (self *MemberTeamScope) ReadPendingApprovals(ctx context.Context, currentActor func() bool) (*MemberPendingApprovals, error) {
	if currentActor == nil || !currentActor() || !self.Current() {
		return nil, ErrMemberTeamScopeRefused
	}
	acl, err := self.state.Acl()
	if err != nil || !acl.ApprovalCapable(self.owner.identity.SidecarId) {
		return nil, ErrSidecarApprovalNotEligible
	}
	pending := &MemberPendingApprovals{
		scope:           self,
		AuthorityStatus: MemberPendingApprovalUnavailable,
		RecordStatus:    MemberPendingApprovalUnavailable,
		DirectoryStatus: MemberPendingApprovalUnavailable,
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !currentActor() || !pending.Current() {
			return ErrMemberTeamScopeRefused
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	pending.readAuthority()
	if err := check(); err != nil {
		return nil, err
	}
	// A verified absence of a live directory is distinct from a directory whose request copy and limits
	// the app cannot establish. The record needs publisher provenance for its stream cache.
	if _, exists := directoryOfState(self.state); !exists {
		pending.DirectoryStatus = MemberPendingApprovalNotApplicable
	}
	if err := check(); err != nil {
		return nil, err
	}
	return pending, nil
}

// Checks the enrollment and captured alarm data without waiting on a busy owner.
func (self *MemberPendingApprovals) Current() bool {
	return self != nil && self.scope.Current() &&
		(self.alarmStamp == nil || self.alarmStamp.current(self.scope.keychain)) && self.scope.Current()
}

// The two enrolled keychain records used to build the authority cards, including a verified absence.
type memberPendingAlarmStamp struct {
	alarms, anchor       [sha256.Size]byte
	hasAlarms, hasAnchor bool
}

const (
	memberPendingAlarmRecordName  = sidecarCoreSecretsNamespace + "/" + sidecarAlarmRecordName
	memberPendingAnchorRecordName = sidecarCoreSecretsNamespace + "/" + sidecarAnchorRecordName
)

// Checks both record presence and contents.
func (self *memberPendingAlarmStamp) current(opened *keychain) bool {
	if !opened.stateLock.TryLock() {
		return false
	}
	defer opened.stateLock.Unlock()
	alarms, hasAlarms := opened.records[memberPendingAlarmRecordName]
	anchor, hasAnchor := opened.records[memberPendingAnchorRecordName]
	return !opened.closed && self.hasAlarms == hasAlarms && self.hasAnchor == hasAnchor &&
		sha256.Sum256(alarms) == self.alarms && sha256.Sum256(anchor) == self.anchor
}

// Reads the alarm record and anchor directly from this enrollment's already open keychain.
func (self *MemberPendingApprovals) readAuthority() {
	scope := self.scope
	opened := scope.keychain
	if !opened.stateLock.TryLock() {
		return
	}
	alarms, hasAlarms := opened.records[memberPendingAlarmRecordName]
	anchor, hasAnchor := opened.records[memberPendingAnchorRecordName]
	alarms, anchor = bytes.Clone(alarms), bytes.Clone(anchor)
	closed := opened.closed
	opened.stateLock.Unlock()
	if closed {
		return
	}
	self.alarmStamp = &memberPendingAlarmStamp{
		alarms: sha256.Sum256(alarms), anchor: sha256.Sum256(anchor),
		hasAlarms: hasAlarms, hasAnchor: hasAnchor,
	}
	record := &sidecarAlarmRecord{Version: 1}
	if hasAlarms && (json.Unmarshal(alarms, record) != nil || record.Version != 1) {
		return
	}
	if record.AppliedThrough != scope.state.Pin().GetVersion() {
		return
	}
	var checkedAnchor *SidecarAnchor
	if hasAnchor {
		var err error
		checkedAnchor, err = decodeSidecarAnchor(anchor)
		if err != nil || checkedAnchor.Check(scope.state.genesisChain[:], scope.state.Pin()) != nil {
			return
		}
	}
	rows := make([]*SidecarApprovalItem, 0, len(record.Items))
	var records []*sidecarApprovalRecord
	itemIds := map[Id]bool{}
	identity := scope.owner.identity
	actor := scope.state.Sidecar(identity.SidecarId)
	if slices.Contains(record.Items, nil) {
		return
	}
	for _, item := range scope.host.openApprovals(scope.authority, record) {
		kind := sidecarApprovalKinds[item.Kind]
		if kind == nil || item.ItemId == (Id{}) || itemIds[item.ItemId] {
			return
		}
		itemIds[item.ItemId] = true
		switch item.Kind {
		case SidecarApprovalAdmission, SidecarApprovalAdmissionAlarm, SidecarApprovalRecoveryRebind:
			if item.MemberId == nil {
				return
			}
			// another member's new device is this one's to decide only where its signature counts (owner decision 110)
			if *item.MemberId != actor.MemberId && !(item.Kind == SidecarApprovalAdmission &&
				(item.signed || scope.host.admissionSigning(scope.authority, item).Counts)) {
				continue
			}
		}
		proposalId, err := hex.DecodeString(item.ProposalId)
		if err != nil || (item.ProposalId != "" && len(proposalId) != sha256.Size) {
			return
		}
		row := &SidecarApprovalItem{
			ApprovalId: item.ItemId,
			Kind:       item.Kind,
			SidecarId:  item.SidecarId,
			MemberId:   item.MemberId,
			ProposalId: proposalId,
			Position:   item.Position,
			Refused:    item.Refused,
			RaisedAt:   time.UnixMilli(item.RaisedAtMs),
			Proposal:   scope.host.proposalStanding(scope.authority, item),
		}
		switch item.Kind {
		case SidecarApprovalCleanup:
			// Dismissal has no preview. A revoke would need its own immutable list of affected Workers.
			row.Decisions = []string{SidecarDecisionDeny}
		case SidecarApprovalRecoveryWindow:
			// The stock eligibility reads this same alarm record again. Use its captured AdminSet here.
			row.Decisions = []string{SidecarDecisionApprove}
			if (item.SidecarId == nil || *item.SidecarId != identity.SidecarId) && slices.Contains(record.AdminMemberIds, actor.MemberId) {
				if takes, _ := scope.host.recoveryVeto(item.ProposalId); takes {
					row.Decisions = append(row.Decisions, SidecarDecisionDeny)
				}
			}
		default:
			row.Decisions = kind.eligible(scope.host, scope.authority, item)
		}
		if slices.Contains(row.Decisions, SidecarDecisionRevoke) {
			canReview := item.SidecarId != nil && *item.SidecarId != identity.SidecarId &&
				item.Position > 0 && item.Position <= record.AppliedThrough
			if canReview {
				target := scope.state.Sidecar(*item.SidecarId)
				canReview = target != nil && target.Row != nil && len(target.TagIds) == 0 && target.MemberId == actor.MemberId
			}
			if !canReview {
				row.Decisions = slices.DeleteFunc(row.Decisions, func(decision string) bool { return decision == SidecarDecisionRevoke })
			}
		}
		scope.host.setApprovalRecovery(scope.authority, item, row)
		if item.Kind == SidecarApprovalAdmission {
			row.SignatureCount = item.signatureCount
			row.SignaturesNeeded = scope.host.admissionSigning(scope.authority, item).SignaturesNeeded
		}
		if item.Kind == SidecarApprovalAdmission || item.Kind == SidecarApprovalAdmissionAlarm {
			if checkedAnchor != nil {
				var identityKeySha256 [bridge.SigningKeyHashSize]byte
				known := false
				switch {
				case isSigningKeyLength(item.IdentityPublicKey):
					identityKeySha256, known = bridge.SigningKeyHash(item.IdentityPublicKey), true
				case len(item.IdentityPublicKey) == 0 && item.SidecarId != nil:
					identityKeySha256, known = admissionIdentityKeySha256(scope.state.admissionForKeyHash(*item.SidecarId))
				}
				if known {
					row.SafetyNumber, _ = SafetyNumber(checkedAnchor.GenesisSha256, identityKeySha256)
				}
			}
			if row.SafetyNumber == "" {
				row.Decisions = slices.DeleteFunc(row.Decisions, func(decision string) bool { return decision == SidecarDecisionApprove })
			}
		}
		rows = append(rows, row)
		records = append(records, item)
	}
	self.authorityRecords = records
	self.Authority, self.AuthorityStatus = rows, MemberPendingApprovalComplete
}
