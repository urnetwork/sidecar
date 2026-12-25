// Authority approvals (CORE-M2-04, R-CORE-17, D-CORE-13): the core behind §18.5's GetPending and Decide and `ur
// approve <id>`, for the kinds §5.6's alarms and admissions open, dispatched by kind in one table that §16's track
// (the request kind, MCP-M3-07) and CORE-M6-04 (cleanup, identity_cleanup.go) join:
//
//	admission         approve signs the new device's SidecarAdmit, after the safety number: its member's consented
//	                  device for the member's own, an admin's device for another member's; deny dismisses
//	admission_alarm   approve signs OwnerConfirm{sidecar_id}, after the safety number; revoke signs the device's
//	                  compromise revocation from the alarm's entry through RevokeDevice
//	                  (identity_revoke_device.go); deny dismisses it, and a parked device stays parked
//	recovery_window   deny signs RecoveryVeto{proposal_id} on an AdminSet member's device; approve dismisses it, the
//	                  window running its course
//	recovery_rebind   revoke signs a compromise revocation of the rebind's signer through RevokeDevice; deny
//	                  dismisses it
//	recovery_unseen   revoke signs the recovered device's revocation through RevokeDevice; deny dismisses it
//	cleanup           admissions_near_cap's list on an admin device: revoke signs SidecarRevoke{removed} of each
//	                  listed page Worker, the list a person was shown (PreviewCleanup); deny dismisses it until the
//	                  count rises
//
// Every decision runs as a sidecarAct of the person's confirmation, on /dev/tty or in an app's UI, never MCP, a hook
// or an unconfirmed control call (D-CORE-13), and a covered act takes its one presence check (identity_act.go).
// Whether this device may sign is read from the verified state, never decided here: a read_only, ephemeral or tagged
// device signs none of these (§7.9), only the member's consented device signs its OwnerConfirm and scoped admission
// (§8.5), an Owner's, Admin's or IT admin's device admits another member's where its one signature does (owner
// decision 110), and only an AdminSet member's device vetoes. What needs k of n, a new device of an AdminSet member's
// at k > 1 or a cosign, refuses here.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The decisions an item takes.
const (
	SidecarDecisionApprove = "approve"
	SidecarDecisionDeny    = "deny"
	SidecarDecisionRevoke  = "revoke"
)

var (
	// No open item has that id, or it was decided.
	ErrSidecarApprovalUnknown = errors.New("no such approval is pending")
	// This device's person answered it, and the answer is signed and kept, not yet with whoever asked (RECORD.md section
	// 5.3): the first answer stands, so no second is signed.
	ErrSidecarApprovalAnswered = errors.New("this device answered the request already, and the answer goes out once the network takes it")
	// The decision is not one the item's kind takes.
	ErrSidecarApprovalDecision = errors.New("the item does not take that decision")
	// This device may not sign it: read_only, ephemeral or tagged, not consented for the member, or not an AdminSet
	// member's device.
	ErrSidecarApprovalNotEligible = errors.New("this device may not sign it")
	// The signature needs k of n, which this device does not gather.
	ErrSidecarApprovalAuthority = errors.New("this needs more than one counted signer, which this device cannot gather yet")
	// The network's self_admit is off, so a member's own device lets in none of that member's others. An
	// ErrSidecarApprovalAuthority too.
	ErrSidecarAdmissionAdmin error = &sidecarAdmissionAdminError{}
	// The decision's effect is another task's, not built yet. No kind of this file answers it now: a track whose
	// kind's effect waits on another task does.
	ErrSidecarApprovalUnbuilt = errors.New("that decision's effect is not built yet")
)

// One item a person decides (§18.5's SidecarApprovalItem).
type SidecarApprovalItem struct {
	ApprovalId Id
	// admission, admission_alarm, recovery_window, recovery_rebind, recovery_unseen, proposal; §16's track adds request.
	Kind string
	// The device it is about: the admitted, the alarmed, the rebind's signer or the recovered device. Nil for none.
	SidecarId *Id
	// The member it is about.
	MemberId *Id
	// A window's or a proposal's 32-byte id.
	ProposalId []byte
	// recovery_unseen: this device refuses the recovery, holding a veto, and its log goes no further until the recovered
	// device is revoked for compromise. False where the recovery stands on this device.
	Refused bool
	// The entry that opened it, where a compromise revocation's since_n starts.
	Position uint64
	RaisedAt time.Time
	// The safety number the person compares before approving an admission or an OwnerConfirm (§5.6's genesis row),
	// 60 digits; empty where none applies or none is known.
	SafetyNumber string
	// The role an approval also signs the device's person in at, as POST /network/member-invite names it, by this
	// device's invite (§7.5): member, billing_admin or auditor. Empty for a device of one who is a member already.
	JoinsAs string
	// proposal: how the act this device's person signed stands with the others who sign it, nil for any other kind.
	Proposal *SidecarProposalStanding
	// What this device may answer it: approve, deny, revoke.
	Decisions []string
}

// The browser mode and mailbox grant carried in a sealed admission approval.
type BrowserAdmissionTerms struct {
	Mode       string `json:"mode"`
	MailboxId  Id     `json:"mailbox_id"`
	NotAfterMs int64  `json:"not_after_ms"`
}

// A request to admit a new device of this device's member, which the device's enrollment surfaced (a `ur login`
// device's safety number shown beside it, or an invite's): opened with OpenAdmission.
type SidecarAdmissionRequest struct {
	browser           *BrowserAdmissionTerms
	SidecarId         Id
	MemberId          Id
	IdentityPublicKey []byte
	// SidecarCapability bits the admission carries: read_only for a page Worker, invited for an invite's first device.
	Capabilities uint32
	// The invite this device issued that the device's join verified under (member_invite_join.go), nil for none.
	inviteId *Id
	// The role its approval signs the device's member in at, by that invite; 0 for a member the log holds.
	joinsAs bridge.MemberRole
}

// What one kind does.
type sidecarApprovalKind struct {
	// the decisions the kind takes
	decisions []string
	// the decisions this device may make on item now, from the verified state: a subset of decisions
	eligible func(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string
	// runs decision, which eligible allowed: signs what it signs as an act of origin's
	decide func(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error
	// optional: what the kind does at each applied entry after §5.6's alarms, on the follower's goroutine, which it
	// must not block: the cleanup's read of its cap when due (identity_cleanup.go)
	entryApplied func(self *Sidecar, authority SidecarAuthority, entry *SidecarAuthorityEntry)
}

// The kinds, by name. A track adds its kind with registerSidecarApprovalKind, at init.
var sidecarApprovalKinds = map[string]*sidecarApprovalKind{}

// Adds a kind. A second kind of one name is a programming error, found at start.
func registerSidecarApprovalKind(name string, kind *sidecarApprovalKind) {
	if kind == nil || kind.eligible == nil || kind.decide == nil || sidecarApprovalKinds[name] != nil {
		panic(fmt.Sprintf("approval kind %q registered twice or incomplete", name))
	}
	sidecarApprovalKinds[name] = kind
}

// The kinds §5.6's alarms and admissions open.
func init() {
	registerSidecarApprovalKind(SidecarApprovalAdmission, &sidecarApprovalKind{
		decisions: []string{SidecarDecisionApprove, SidecarDecisionDeny},
		eligible:  sidecarAdmissionEligible,
		decide:    sidecarDecideAdmission,
	})
	registerSidecarApprovalKind(SidecarApprovalAdmissionAlarm, &sidecarApprovalKind{
		decisions: []string{SidecarDecisionApprove, SidecarDecisionRevoke, SidecarDecisionDeny},
		eligible:  sidecarAdmissionAlarmEligible,
		decide:    sidecarDecideAdmissionAlarm,
	})
	registerSidecarApprovalKind(SidecarApprovalRecoveryWindow, &sidecarApprovalKind{
		decisions: []string{SidecarDecisionApprove, SidecarDecisionDeny},
		eligible:  sidecarRecoveryWindowEligible,
		decide:    sidecarDecideRecoveryWindow,
	})
	for _, kind := range []string{SidecarApprovalRecoveryRebind, SidecarApprovalRecoveryUnseen} {
		registerSidecarApprovalKind(kind, &sidecarApprovalKind{
			decisions: []string{SidecarDecisionRevoke, SidecarDecisionDeny},
			eligible:  sidecarRevokeOfferEligible,
			decide:    sidecarDecideRevokeOffer,
		})
	}
}

// This device's admission, if it may sign authority approvals for its member at all: admitted and not revoked,
// untagged, not ephemeral, not read_only (§7.9's signers row, §16.6's approval-capable).
func (self *Sidecar) approvalCapableAdmission(authority SidecarAuthority) (*AclSidecar, bool) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, false
	}
	own := authority.Admission(identity.SidecarId)
	if !sidecarAdmissionApprovalCapable(own) {
		return nil, false
	}
	return own, true
}

// Whether a sidecar admitted as admission may sign approvals at all: approvalCapableAdmission's rule, of any device.
func sidecarAdmissionApprovalCapable(admission *AclSidecar) bool {
	return admission != nil && admission.Row != nil && admission.Row.GetRevokedAt() == 0 && len(admission.TagIds) == 0 && !admission.Ephemeral &&
		admission.Row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) == 0
}

// Whether this device is its member's consented, approval-capable device, the one that signs that member's
// OwnerConfirm and scoped admission (§8.5).
func (self *Sidecar) consentedFor(authority SidecarAuthority, memberId Id) bool {
	own, ok := self.approvalCapableAdmission(authority)
	if !ok || own.MemberId != memberId {
		return false
	}
	identity := self.currentIdentity()
	return identity != nil && authority.Consented(identity.SidecarId, memberId)
}

// Whether each member's own device lets in that member's others: the network's self_admit, on where the authority names
// no settings.
func sidecarSelfAdmits(authority SidecarAuthority) bool {
	proposals, ok := authority.(SidecarAuthorityProposals)
	return !ok || proposals.Settings().GetSelfAdmit() != uint32(protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF)
}

// ErrSidecarAdmissionAdmin, which its caller also reads as the ErrSidecarApprovalAuthority it is a case of.
type sidecarAdmissionAdminError struct{}

// What the person reads: who can approve the device, and how.
func (self *sidecarAdmissionAdminError) Error() string {
	return "this network lets in a new device only with an Owner's or an Admin's approval: ask one of them to approve it on their device, by the same number"
}

// Reads as the plain refusal of authority too.
func (self *sidecarAdmissionAdminError) Is(target error) bool {
	return target == ErrSidecarApprovalAuthority
}

// Whether this device may sign the admission of memberId's new device sidecarId: the member's consented device, whose
// signature the log takes alone while self_admit is on, or for another member's an approval-capable device whose one
// signature the log takes, an admin's (§7.9's SidecarAdmit row). With self_admit off a member's own device admits only
// where it is an admin's too. A browser's admission is its own member's alone.
func (self *Sidecar) admitsFor(authority SidecarAuthority, sidecarId Id, memberId Id, browser *BrowserAdmissionTerms) bool {
	identity := self.currentIdentity()
	admissions, judges := authority.(SidecarAdmissionAuthority)
	if self.consentedFor(authority, memberId) {
		return sidecarSelfAdmits(authority) || !judges || admissions.AdmitsAlone(identity.SidecarId, sidecarId, memberId)
	}
	if browser != nil {
		return false
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok || own.MemberId == memberId {
		return false
	}
	return judges && admissions.AdmitsAlone(identity.SidecarId, sidecarId, memberId)
}

// Why admitsFor says no for memberId's device.
func (self *Sidecar) admissionRefusal(authority SidecarAuthority, memberId Id) error {
	if self.consentedFor(authority, memberId) && !sidecarSelfAdmits(authority) {
		return ErrSidecarAdmissionAdmin
	}
	return ErrSidecarApprovalAuthority
}

// Whether this device signs a member's admission (§7.9's MemberAdmit row): an Owner's or Admin's approval-capable one.
func (self *Sidecar) admitsMembers(authority SidecarAuthority) bool {
	own, ok := self.approvalCapableAdmission(authority)
	if !ok {
		return false
	}
	role, known := sidecarMemberRole(authority, own.MemberId)
	return known && configRoleAdmitsMembers(role)
}

// Whether this device may let in the first device of a member the log does not hold yet, by an invite of its own: it
// signs the member's admission and then the device's (member_invite_join.go).
func (self *Sidecar) admitsInvitee(authority SidecarAuthority, memberId Id) bool {
	_, known := sidecarMemberRole(authority, memberId)
	return !known && self.admitsMembers(authority)
}

// An admission: the member's consented device approves it, or an admin's for another member; anyone may dismiss.
func sidecarAdmissionEligible(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string {
	if item.MemberId == nil || item.SidecarId == nil || !self.admitsFor(authority, *item.SidecarId, *item.MemberId, item.Browser) &&
		(item.InviteId == nil || !self.admitsInvitee(authority, *item.MemberId)) {
		return []string{SidecarDecisionDeny}
	}
	return []string{SidecarDecisionApprove, SidecarDecisionDeny}
}

// An admission alarm: the member's consented device approves or revokes; anyone may dismiss.
func sidecarAdmissionAlarmEligible(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string {
	decisions := []string{SidecarDecisionDeny}
	if item.MemberId != nil && self.consentedFor(authority, *item.MemberId) {
		decisions = append([]string{SidecarDecisionApprove, SidecarDecisionRevoke}, decisions...)
	}
	return decisions
}

// A recovery window: an AdminSet member's approval-capable device vetoes, never the proposed device; anyone lets it
// run.
func sidecarRecoveryWindowEligible(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string {
	own, ok := self.approvalCapableAdmission(authority)
	identity := self.currentIdentity()
	adminSet := false
	if record, err := self.loadAlarmRecord(); err == nil && ok {
		adminSet = slices.Contains(record.AdminMemberIds, own.MemberId)
	}
	// never the proposed device itself
	proposed := item.SidecarId != nil && identity != nil && *item.SidecarId == identity.SidecarId
	if !ok || !adminSet || proposed {
		return []string{SidecarDecisionApprove}
	}
	return []string{SidecarDecisionApprove, SidecarDecisionDeny}
}

// A rebind or an unseen recovery: an approval-capable device revokes; anyone may dismiss.
func sidecarRevokeOfferEligible(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string {
	if _, ok := self.approvalCapableAdmission(authority); !ok {
		return []string{SidecarDecisionDeny}
	}
	return []string{SidecarDecisionRevoke, SidecarDecisionDeny}
}

// The admission request an item carries, from its record.
func (self *sidecarApprovalRecord) admissionRequest() (*SidecarAdmissionRequest, error) {
	if self.SidecarId == nil || self.MemberId == nil || len(self.IdentityPublicKey) == 0 {
		return nil, ErrSidecarApprovalUnknown
	}
	return &SidecarAdmissionRequest{
		browser:           self.Browser,
		SidecarId:         *self.SidecarId,
		MemberId:          *self.MemberId,
		IdentityPublicKey: bytes.Clone(self.IdentityPublicKey),
		Capabilities:      self.Capabilities,
		inviteId:          self.InviteId,
		joinsAs:           self.JoinsAs,
	}, nil
}

// Signs an admission's or an OwnerConfirm's statement as an act of origin's, the presence check where the log covers it.
// When it admits or confirms a page Worker, workerId, the act also carries §7.10's stale revocations of that member's
// other Workers this device sees as stale, posted first (identity_act_stale.go). A group view that cannot answer
// revokes nothing, and the admission goes on: no revocation is signed without the evidence.
func (self *Sidecar) runAdmissionAct(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck, memberId Id,
	workerId *Id, signedType bridge.SignedType, statement proto.Message, confirm *protocol.OwnerConfirm) error {
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if err := act.Add(signedType, statement); err != nil {
		return err
	}
	if confirm != nil {
		act.browserTarget = workerId
		if err := act.Add(bridge.SignedType_SIGNED_OWNER_CONFIRM, confirm); err != nil {
			return err
		}
	}
	if workerId != nil {
		revocations, err := act.AddStaleRevocations(ctx, memberId, workerId)
		switch {
		case err != nil:
			self.log.Infof("[identity]no stale Worker revoked with this admission: %s", err)
		case self.log.V(1).Enabled():
			self.log.Infof("[identity]%d stale Workers revoked with this admission, %d offered", len(revocations.Revoked), len(revocations.Offered))
		}
	}
	_, err = act.Run(ctx, check)
	return err
}

// Whether the device is a page Worker: admitted, or to be admitted, read_only (§18.8).
func sidecarIsPageWorker(capabilities uint32) bool {
	return capabilities&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0
}

// Signs one statement as an act of origin's, the presence check where the log covers it.
func (self *Sidecar) runOneStatement(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck, signedType bridge.SignedType, statement proto.Message) error {
	_, err := self.runOneStatementPins(ctx, origin, check, signedType, statement)
	return err
}

// runOneStatement, answering where the log holds the statement, for a caller that reads its effect next (followAct).
func (self *Sidecar) runOneStatementPins(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck, signedType bridge.SignedType, statement proto.Message) ([]*bridge.AuthPin, error) {
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	if err := act.Add(signedType, statement); err != nil {
		return nil, err
	}
	return act.Run(ctx, check)
}

// approve signs OwnerConfirm{sidecar_id}; revoke is RevokeDevice's, from the alarm's entry; deny dismisses, signing
// nothing, so a parked device stays parked.
func sidecarDecideAdmissionAlarm(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	switch decision {
	case SidecarDecisionApprove:
		if item.SidecarId == nil {
			return ErrSidecarApprovalUnknown
		}
		// the member's OwnerConfirm of an admin-admitted page Worker carries §7.10's stale revocations its groups show
		var workerId *Id
		if admission := authority.Admission(*item.SidecarId); item.MemberId != nil && admission != nil && admission.Row != nil &&
			sidecarIsPageWorker(admission.Row.GetCapabilities()) {
			workerId = item.SidecarId
		}
		memberId := Id{}
		if item.MemberId != nil {
			memberId = *item.MemberId
		}
		return self.runAdmissionAct(ctx, origin, check, memberId, workerId, bridge.SignedType_SIGNED_OWNER_CONFIRM,
			&protocol.OwnerConfirm{SidecarId: item.SidecarId.Bytes()}, nil)
	case SidecarDecisionRevoke:
		return self.decideApprovalRevoke(ctx, authority, item, origin, check)
	}
	return nil
}

// deny signs RecoveryVeto{proposal_id}; approve dismisses, the window running its course.
func sidecarDecideRecoveryWindow(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if decision != SidecarDecisionDeny {
		return nil
	}
	proposalId, err := hex.DecodeString(item.ProposalId)
	if err != nil || len(proposalId) != 32 {
		return ErrSidecarApprovalUnknown
	}
	return self.runOneStatement(ctx, origin, check, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{ProposalId: proposalId})
}

// revoke signs a compromise revocation from the alarm's entry, RevokeDevice's; deny dismisses.
func sidecarDecideRevokeOffer(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if decision == SidecarDecisionRevoke {
		return self.decideApprovalRevoke(ctx, authority, item, origin, check)
	}
	return nil
}

// The safety number of item's device, over the genesis of the log its admission would join (LogAnchor), as that device
// shows it, and the device's identity key's hash:
// the hash of the key an admission request carries, or, for an admission already in the log, the hash its row holds
// (admissionIdentityKeySha256), so no key store is asked. Empty where either is unknown.
func (self *Sidecar) itemSafetyNumber(authority SidecarAuthority, item *sidecarApprovalRecord) string {
	if item.Kind != SidecarApprovalAdmission && item.Kind != SidecarApprovalAdmissionAlarm {
		return ""
	}
	anchor, err := self.LogAnchor()
	if err != nil {
		return ""
	}
	var identityKeySha256 [bridge.SigningKeyHashSize]byte
	known := false
	switch {
	case 0 < len(item.IdentityPublicKey):
		identityKeySha256, known = bridge.SigningKeyHash(item.IdentityPublicKey), isSigningKeyLength(item.IdentityPublicKey)
	case item.SidecarId != nil:
		identityKeySha256, known = admissionIdentityKeySha256(admissionForKeyHash(authority, *item.SidecarId))
	}
	if !known {
		return ""
	}
	number, err := SafetyNumber(anchor.GenesisSha256, identityKeySha256)
	if err != nil {
		return ""
	}
	return number
}

// The hash of the identity key admission names (§6.9's key hash): the identity_key_sha256 its row holds in place of
// the key (D-TEAM-44), or, for a Genesis owner's row, which may hold none, the hash of the key the Genesis names (the
// key ConfigState.IdentityKey answers for it). false for no admission, or one that names no key.
func admissionIdentityKeySha256(admission *AclSidecar) ([bridge.SigningKeyHashSize]byte, bool) {
	if admission == nil || admission.Row == nil {
		return [bridge.SigningKeyHashSize]byte{}, false
	}
	if keySha256 := admission.Row.GetIdentityKeySha256(); 0 < len(keySha256) {
		if len(keySha256) != bridge.SigningKeyHashSize {
			return [bridge.SigningKeyHashSize]byte{}, false
		}
		return [bridge.SigningKeyHashSize]byte(keySha256), true
	}
	if !isSigningKeyLength(admission.IdentityKey) {
		return [bridge.SigningKeyHashSize]byte{}, false
	}
	return bridge.SigningKeyHash(admission.IdentityKey), true
}

// role as POST /network/member-invite names it, "" for none.
func memberInviteRoleWord(role bridge.MemberRole) string {
	if role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(role.String(), "MEMBER_ROLE_"))
}

// What waits for this device's decision: every open item, with the decisions this device may make on it now, the
// safety number where an approval needs it. ErrSidecarActNoAuthority with no verified state installed.
func (self *Sidecar) PendingApprovals() ([]*SidecarApprovalItem, error) {
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	record, err := func() (*sidecarAlarmRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		return self.loadAlarmRecord()
	}()
	if err != nil {
		return nil, err
	}
	items := []*SidecarApprovalItem{}
	for _, item := range record.Items {
		kind := sidecarApprovalKinds[item.Kind]
		if item.Decided || kind == nil {
			continue
		}
		approvalItem := &SidecarApprovalItem{
			ApprovalId:   item.ItemId,
			Kind:         item.Kind,
			SidecarId:    item.SidecarId,
			MemberId:     item.MemberId,
			Position:     item.Position,
			Refused:      item.Refused,
			RaisedAt:     time.UnixMilli(item.RaisedAtMs),
			SafetyNumber: self.itemSafetyNumber(authority, item),
			JoinsAs:      memberInviteRoleWord(item.JoinsAs),
			Proposal:     self.proposalStanding(authority, item),
			Decisions:    kind.eligible(self, authority, item),
		}
		if item.ProposalId != "" {
			approvalItem.ProposalId, _ = hex.DecodeString(item.ProposalId)
		}
		items = append(items, approvalItem)
	}
	return items, nil
}

// What a signed statement answers: the items it closes once it lands, and which a person is asked again where it is
// dropped before (askAgainAfter).
type sidecarSignedAnswer struct {
	decision string
	kinds    []string
	// the device the statement is about, nil for a veto and for a cleanup's revocation, whose item names none
	sidecarId *Id
	// an admission's: the identity key it admits
	identityPublicKey []byte
	// a veto's proposal, hex
	proposalId string
}

// The answer a statement of signedType carries in body: nil for a type or a revocation's reason that answers no item.
func sidecarSignedAnswerOf(signedType bridge.SignedType, body []byte) *sidecarSignedAnswer {
	answerOf := func(decision string, sidecarIdBytes []byte, kinds ...string) *sidecarSignedAnswer {
		sidecarId, err := IdFromBytes(sidecarIdBytes)
		if err != nil {
			return nil
		}
		return &sidecarSignedAnswer{decision: decision, kinds: kinds, sidecarId: &sidecarId}
	}
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
		admit := &protocol.SidecarAdmit{}
		if proto.Unmarshal(body, admit) != nil {
			return nil
		}
		answer := answerOf(SidecarDecisionApprove, admit.GetSidecarId(), SidecarApprovalAdmission)
		if answer != nil {
			answer.identityPublicKey = admit.GetIdentityPublicKey()
		}
		return answer
	case bridge.SignedType_SIGNED_OWNER_CONFIRM:
		confirm := &protocol.OwnerConfirm{}
		if proto.Unmarshal(body, confirm) != nil {
			return nil
		}
		return answerOf(SidecarDecisionApprove, confirm.GetSidecarId(), SidecarApprovalAdmissionAlarm)
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		revoke := &bridge.SidecarRevoke{}
		if proto.Unmarshal(body, revoke) != nil {
			return nil
		}
		switch revoke.GetReason() {
		case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
			return answerOf(SidecarDecisionRevoke, revoke.GetSidecarId(), SidecarApprovalAdmissionAlarm, SidecarApprovalRecoveryRebind, SidecarApprovalRecoveryUnseen)
		case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED:
			return &sidecarSignedAnswer{decision: SidecarDecisionRevoke, kinds: []string{SidecarApprovalCleanup}}
		}
	case bridge.SignedType_SIGNED_RECOVERY_VETO:
		veto := &protocol.RecoveryVeto{}
		if proto.Unmarshal(body, veto) != nil {
			return nil
		}
		return &sidecarSignedAnswer{decision: SidecarDecisionDeny, kinds: []string{SidecarApprovalRecoveryWindow}, proposalId: hex.EncodeToString(veto.GetProposalId())}
	}
	return nil
}

// Whether the statement admits sidecarId.
func (self *sidecarSignedAnswer) admits(sidecarId Id) bool {
	return slices.Contains(self.kinds, SidecarApprovalAdmission) && *self.sidecarId == sidecarId
}

// The newest item a dropped statement answered, or may be answering now: one decided as the statement says, or one still
// open. Nil for none.
func (self *sidecarAlarmRecord) answered(answer *sidecarSignedAnswer) *sidecarApprovalRecord {
	for _, item := range slices.Backward(self.Items) {
		if slices.Contains(answer.kinds, item.Kind) && (!item.Decided || item.Decision == answer.decision) &&
			(answer.sidecarId == nil || item.SidecarId != nil && *item.SidecarId == *answer.sidecarId) &&
			(answer.proposalId == "" || item.ProposalId == answer.proposalId) && bytes.Equal(item.IdentityPublicKey, answer.identityPublicKey) {
			return item
		}
	}
	return nil
}

// Whether what item asks still stands, by this record alone: no other open item asks the same, a window is pending, and
// a cleanup's cap is still near.
func (self *sidecarAlarmRecord) stillAsks(item *sidecarApprovalRecord) bool {
	for _, other := range self.Items {
		if other != item && !other.Decided && other.Kind == item.Kind && other.ProposalId == item.ProposalId &&
			(other.SidecarId == nil) == (item.SidecarId == nil) && (item.SidecarId == nil || *other.SidecarId == *item.SidecarId) {
			return false
		}
	}
	switch item.Kind {
	case SidecarApprovalRecoveryWindow:
		window := self.Windows[item.ProposalId]
		return window != nil && !window.Closed && window.ActivatedAtMs == 0
	case SidecarApprovalCleanup:
		return 0 < self.NearCapRaisedCount
	}
	return true
}

// Whether the item is open because the statement of an earlier answer to it was dropped.
func (self *sidecarApprovalRecord) asksAgain() bool {
	return !self.Decided && 0 < self.DropCount
}

// Opens a decided item anew, under another id: an app decides an id once, and goes on hiding one it decided.
func (self *sidecarApprovalRecord) askAgain() {
	if self.FirstItemId == nil {
		firstItemId := self.ItemId
		self.FirstItemId = &firstItemId
	}
	self.ItemId = sidecarApprovalItemId(self.Kind, self.FirstItemId.Bytes(), uint64(self.DropCount))
	self.Decided = false
	self.Decision = ""
}

// Whether authority's state holds what the item's dropped answer was to bring, or what makes it moot, whoever signed it:
// the device admitted, consented or revoked. Never for a window or a cleanup, which the alarm record closes.
func (self *sidecarApprovalRecord) settledBy(authority SidecarAuthority) bool {
	if self.SidecarId == nil || self.Kind == SidecarApprovalRecoveryWindow {
		return false
	}
	admission := authority.Admission(*self.SidecarId)
	if admission == nil || admission.Row == nil {
		return false
	}
	if self.Kind == SidecarApprovalAdmission {
		return !configRowPaired(admission.Row)
	}
	return admission.Row.GetRevokedAt() != 0 ||
		self.DroppedDecision == SidecarDecisionApprove && self.MemberId != nil && authority.Consented(*self.SidecarId, *self.MemberId)
}

// Asks a person again what pending, a statement about to be dropped, answered: their item opens again and the approvals
// event goes out, since no entry will come of what they signed and nobody waits on the post that says so. A veto weighs
// the most: without it the recovery the person refused takes effect. Nothing for a statement that answers no item, for
// one whose effect the log holds already, for a window that ended, whose activation alarms by itself
// (identity_alarms.go), and for an item still open, whose decision answers the refusal itself (DecideApproval).
func (self *Sidecar) askAgainAfter(pending *sidecarPendingStatement) (bool, error) {
	return self.askAgain(pending.answer())
}

// Asks a person again what answer, a statement that will not take effect, was to settle. See askAgainAfter; a proposal
// in the log that ended without the signatures it needed comes here too (identity_own_proposals.go). Answers whether an
// item was theirs to answer again.
func (self *Sidecar) askAgain(answer *sidecarSignedAnswer) (bool, error) {
	if answer == nil {
		return false, nil
	}
	asked, err := func() (*sidecarApprovalRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return nil, err
		}
		item := record.answered(answer)
		if item == nil {
			return nil, nil
		}
		item.DropCount += 1
		item.DroppedDecision = answer.decision
		var asked *sidecarApprovalRecord
		if item.Decided && record.stillAsks(item) {
			item.askAgain()
			copied := *item
			asked = &copied
		}
		return asked, self.persistAlarmRecord(record)
	}()
	if err != nil || asked == nil {
		return false, err
	}
	// the verified state is read outside the record's lock, as an entry's alarms read it (applyAlarmEntry)
	if authority := self.authority(); authority != nil && asked.settledBy(authority) {
		self.closeSettledItems(authority)
		return true, nil
	}
	self.askedAgain(asked)
	return true, nil
}

// Tells the apps that item waits for a decision again. A browser's admission is asked for where the browser shows its
// number, not from the approvals.
func (self *Sidecar) askedAgain(item *sidecarApprovalRecord) {
	self.log.Infof("[identity]an answer to an approval of kind %s was refused or lapsed before it took effect, and the person is asked again", item.Kind)
	if item.Browser == nil {
		self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: item.SidecarId, ApprovalId: &item.ItemId})
	}
}

// Closes the items asked again whose question authority's state answers by now: a statement taken for lapsed may have
// landed in an entry this device had not read, and another device may have signed the same.
func (self *Sidecar) closeSettledItems(authority SidecarAuthority) {
	open, err := func() ([]*sidecarApprovalRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return nil, err
		}
		return slices.DeleteFunc(record.Items, func(item *sidecarApprovalRecord) bool { return !item.asksAgain() }), nil
	}()
	settled := map[Id]bool{}
	for _, item := range open {
		if item.settledBy(authority) {
			settled[item.ItemId] = true
		}
	}
	if err == nil && 0 < len(settled) {
		err = func() error {
			self.alarms.stateLock.Lock()
			defer self.alarms.stateLock.Unlock()
			record, err := self.loadAlarmRecord()
			if err != nil {
				return err
			}
			for _, item := range record.Items {
				if settled[item.ItemId] && !item.Decided {
					item.Decided = true
					item.Decision = "closed"
				}
			}
			return self.persistAlarmRecord(record)
		}()
	}
	if err != nil && !errors.Is(err, ErrSidecarNoIdentity) {
		self.log.Warningf("[identity]an approval asked again was not compared with the log: %s", err)
	}
}

// Closes item with the decision a person made on it. Where its statement waits to be posted again (waits) and was dropped
// before the item closed, the person is asked again at once.
func (self *Sidecar) closeApprovalItem(item *sidecarApprovalRecord, decision string, waits bool) error {
	asked, err := func() (*sidecarApprovalRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return nil, err
		}
		var asked *sidecarApprovalRecord
		for _, held := range record.Items {
			if held.ItemId != item.ItemId {
				continue
			}
			held.Decided = true
			held.Decision = decision
			if waits && item.DropCount < held.DropCount && record.stillAsks(held) {
				held.askAgain()
				copied := *held
				asked = &copied
			}
		}
		return asked, self.persistAlarmRecord(record)
	}()
	if err == nil && asked != nil {
		self.askedAgain(asked)
	}
	return err
}

// Decides one open item: decision is one the item's kind takes and this device may make, origin a person's
// confirmation, never MCP, a hook or an unconfirmed control call (D-CORE-13), and check the presence check a covered
// act runs. The item closes once its decision's statement is signed and kept, or at once for a dismissal; a post whose
// answer was lost answers ErrSidecarActPending, its statement going again with the same bytes (identity_pending.go).
// Where that statement is then refused or lapses, the person is asked again (askAgainAfter).
func (self *Sidecar) DecideApproval(ctx context.Context, approvalId Id, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	authority := self.authority()
	if authority == nil {
		return ErrSidecarActNoAuthority
	}
	item, err := func() (*sidecarApprovalRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return nil, err
		}
		for _, item := range record.Items {
			if item.ItemId == approvalId && !item.Decided {
				copied := *item
				return &copied, nil
			}
		}
		return nil, ErrSidecarApprovalUnknown
	}()
	if err != nil {
		return err
	}
	kind := sidecarApprovalKinds[item.Kind]
	if kind == nil || !slices.Contains(kind.decisions, decision) {
		return ErrSidecarApprovalDecision
	}
	if !slices.Contains(kind.eligible(self, authority, item), decision) {
		return ErrSidecarApprovalNotEligible
	}
	// a statement signed and pending is a decision made: the item closes, and its post goes again on its own
	decideErr := kind.decide(ctx, self, authority, item, decision, origin, check)
	if decideErr != nil && !errors.Is(decideErr, ErrSidecarActPending) {
		return decideErr
	}
	if err := self.closeApprovalItem(item, decision, decideErr != nil); err != nil {
		return err
	}
	return decideErr
}
