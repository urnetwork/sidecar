// Authority approvals (CORE-M2-04, R-CORE-17, D-CORE-13): the core behind §18.5's GetPending and Decide and `ur
// approve <id>`, for the kinds §5.6's alarms and admissions open, dispatched by kind in one table that §16's track
// (the request kind, MCP-M3-07) and CORE-M6-04 (cleanup, identity_cleanup.go) join:
//
//	admission         approve signs a new device's SidecarAdmit, after the safety number: for this device's own member,
//	                  or on an Owner's, Admin's or IT admin's device for any member outside the AdminSet, one
//	                  signature admits it (owner decision 110); for an AdminSet member's it proposes or cosigns
//	                  the k of n (identity_approve_admission.go); deny dismisses. An invited person's first device
//	                  is approved on the inviting device alone, with the person, and deny ends the invite
//	                  (identity_member_invite.go)
//	admission_alarm   approve signs OwnerConfirm{sidecar_id}, after the safety number; revoke signs the device's
//	                  compromise revocation from the alarm's entry through RevokeDevice
//	                  (identity_revoke_device.go); deny dismisses it, and a parked device stays parked
//	recovery_window   deny signs RecoveryVeto{proposal_id} on an AdminSet member's device, and for an Owner's own
//	                  recovery on an Owner's or that person's alone (config_recovery_owner.go); approve dismisses it,
//	                  the window running its course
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
// device signs none of these (§7.9), only the member's consented device signs its OwnerConfirm (§8.5), who admits is
// the signers row's answer (SidecarAdmissionAuthority), and only an AdminSet member's device vetoes. An admin's
// admission makes no device its member's reader: the member's owner-bound repos wait for the OwnerConfirm that the
// alarm on the member's own devices asks for (owner decision 126).
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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
	// The decision is not one the item's kind takes.
	ErrSidecarApprovalDecision = errors.New("the item does not take that decision")
	// This device may not sign it: read_only, ephemeral or tagged, not consented for the member, or not an AdminSet
	// member's device.
	ErrSidecarApprovalNotEligible = errors.New("this device may not sign it")
	// This device's signature does not count for it at the newest verified state.
	ErrSidecarApprovalAuthority = errors.New("this device's signature does not count for it")
	// The decision's effect is another task's, not built yet. No kind of this file answers it now: a track whose
	// kind's effect waits on another task does.
	ErrSidecarApprovalUnbuilt = errors.New("that decision's effect is not built yet")
)

// One item a person decides (§18.5's SidecarApprovalItem).
type SidecarApprovalItem struct {
	ApprovalId Id
	// admission, admission_alarm, recovery_window, recovery_rebind, recovery_unseen; §16's track adds request.
	Kind string
	// The device it is about: the admitted, the alarmed, the rebind's signer or the recovered device. Nil for none.
	SidecarId *Id
	// The member it is about.
	MemberId *Id
	// A window's or a proposal's 32-byte id.
	ProposalId []byte
	// The entry that opened it, where a compromise revocation's since_n starts.
	Position uint64
	RaisedAt time.Time
	// The safety number the person compares before approving an admission or an OwnerConfirm (§5.6's genesis row),
	// 60 digits; empty where none applies or none is known.
	SafetyNumber string
	// What this device may answer it: approve, deny, revoke. Empty for an admission this device's member has signed
	// that waits for others.
	Decisions []string
	// A recovery_window's: who may stop it, SidecarStopByOwner or SidecarStopByAdmin, whether or not this device is one of
	// them, and whether nobody else has to sign it. Zero for any other kind.
	StopBy string
	Alone  bool
	// A recovery_window's: denying here doesn't stop it, since a code of the same person's let this device in
	// (config_recovery_owner.go). It then takes the signatures of the network's admins, where nobody else had to sign
	// before.
	DenyAsksSignature bool
	// When the 72 h are over that a recovery waits out: a recovery_window's, and an admission's that a recovery key
	// began, whose device gets in then at the earliest, once it has its signatures. The zero time for any other.
	ActivatesAfter time.Time
	// An admission's signatures: how many count so far and how many it needs, 1 or the k of an AdminSet member's
	// device (§7.9). Both 0 for any other kind.
	SignatureCount   int
	SignaturesNeeded int
	// An admission's and its alarm's: the device is a browser that acts for its member, by the mark that approving signs or
	// that its admission has. What asks for the yes says ApprovalBrowserMeaning first.
	Browser bool
	// An invited person's first device: the invite this device made, whose proof the device showed, and whom approving
	// lets in. Nil for any other item.
	Invite *SidecarApprovalInvite
	// Why this device offers no approval of an admission, where the reason is the person's devices or invite and not who
	// this device is (identity_first_device.go, identity_member_invite.go). Nil where it offers one or its own right is
	// what lacks.
	Refusal error
}

// An invite this device made and may still let a device in from.
type SidecarMemberInvite struct {
	InviteId Id
	// As the inviting person typed it: whose word the item's name is.
	Email string
	// The role the invite names. Approving gives AdmitRole.
	Role      bridge.MemberRole
	AdmitRole bridge.MemberRole
	MadeAt    time.Time
	ExpireAt  time.Time
}

// What approving an invited person's first device does.
type SidecarApprovalInvite struct {
	SidecarMemberInvite
	// The person is in the network already: approving lets the device in and changes no role.
	MemberStands bool
}

// The browser mode and mailbox grant carried in a sealed admission approval.
type BrowserAdmissionTerms struct {
	Mode       string `json:"mode"`
	MailboxId  Id     `json:"mailbox_id"`
	NotAfterMs int64  `json:"not_after_ms"`
}

// A request to admit a member's new device, which the device's enrollment surfaced (a `ur login` device's safety number
// shown beside it, or an invite's): opened with OpenAdmission, or from the device's id with OpenDeviceAdmission.
type SidecarAdmissionRequest struct {
	browser           *BrowserAdmissionTerms
	SidecarId         Id
	MemberId          Id
	IdentityPublicKey []byte
	// SidecarCapability bits the admission carries: read_only for a page Worker, invited for an invite's first device,
	// browser for a full device that runs in a browser.
	Capabilities uint32
}

// What one kind does.
type sidecarApprovalKind struct {
	// the decisions the kind takes
	decisions []string
	// the decisions this device may make on item now, from the verified state: a subset of decisions
	eligible func(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string
	// runs decision, which eligible allowed: signs what it signs as an act of origin's
	decide func(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error
	// whether approving lets in the item's device, which a computer asks its person's unlock for (identity_device_unlock.go)
	letsIn bool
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
		letsIn:    true,

		entryApplied: sidecarAdmissionEntryApplied,
	})
	registerSidecarApprovalKind(SidecarApprovalAdmissionAlarm, &sidecarApprovalKind{
		decisions: []string{SidecarDecisionApprove, SidecarDecisionRevoke, SidecarDecisionDeny},
		eligible:  sidecarAdmissionAlarmEligible,
		decide:    sidecarDecideAdmissionAlarm,
		letsIn:    true,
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
	if own == nil || own.Row == nil || own.Row.GetRevokedAt() != 0 || 0 < len(own.TagIds) || own.Ephemeral ||
		own.Row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0 {
		return nil, false
	}
	return own, true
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

// An admission: a device whose signature counts for it approves; anyone may dismiss, but one whose member signed
// already decides nothing more.
func sidecarAdmissionEligible(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string {
	if item.signed {
		return []string{}
	}
	if !self.admissionSigning(authority, item).Counts {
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

// A recovery window: an AdminSet member's approval-capable device vetoes, never the proposed device, and an Owner's own
// recovery only an Owner's; anyone lets it run.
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
	if takes, _ := self.recoveryVeto(item.ProposalId); !takes {
		return []string{SidecarDecisionApprove}
	}
	return []string{SidecarDecisionApprove, SidecarDecisionDeny}
}

// Whether the waiting recovery takes this device's veto beside what §7.9 asks of any, and whether that would only make
// it take its signatures. An Owner's own recovery alone asks more; with no verified state held nothing is known to.
func (self *Sidecar) recoveryVeto(proposalIdHex string) (takes bool, asksSignature bool) {
	proposalId, err := hex.DecodeString(proposalIdHex)
	if err != nil || len(proposalId) != sha256.Size {
		return false, false
	}
	state, err := self.memberRevokeState()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return true, false
	}
	proposal := state.proposals[[sha256.Size]byte(proposalId)]
	body, err := proto.Marshal(&protocol.RecoveryVeto{ProposalId: proposalId})
	if err != nil || self.checkOwnerSign(bridge.SignedType_SIGNED_RECOVERY_VETO, body) != nil {
		return false, false
	}
	if !state.contests(proposal, []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId}}) {
		return true, false
	}
	return proposal.row.GetAlone(), true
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
	return self.runWorkerAct(ctx, act, check, memberId, workerId, confirm)
}

// Runs act, which admits or confirms a device of memberId's: with confirm joined to it, nil for none, and, for a page
// Worker, the stale revocations runAdmissionAct says.
func (self *Sidecar) runWorkerAct(ctx context.Context, act *sidecarAct, check SidecarPresenceCheck, memberId Id, workerId *Id, confirm *protocol.OwnerConfirm) error {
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
	_, err := act.Run(ctx, check)
	return err
}

// Whether the device is a page Worker: admitted, or to be admitted, read_only (§18.8).
func sidecarIsPageWorker(capabilities uint32) bool {
	return capabilities&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0
}

// Signs one statement as an act of origin's, the presence check where the log covers it.
func (self *Sidecar) runOneStatement(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck, signedType bridge.SignedType, statement proto.Message) error {
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if err := act.Add(signedType, statement); err != nil {
		return err
	}
	_, err = act.Run(ctx, check)
	return err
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

// The safety number of item's device, over this sidecar's anchored genesis and the device's identity key's hash:
// the hash of the key an admission request carries, or, for an admission already in the log, the hash its row holds
// (admissionIdentityKeySha256), so no key store is asked. Empty where either is unknown.
func (self *Sidecar) itemSafetyNumber(authority SidecarAuthority, item *sidecarApprovalRecord) string {
	if item.Kind != SidecarApprovalAdmission && item.Kind != SidecarApprovalAdmissionAlarm {
		return ""
	}
	genesisSha256, err := self.followedGenesis()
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
	number, err := SafetyNumber(genesisSha256, identityKeySha256)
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
	for _, item := range self.openApprovals(authority, record) {
		kind := sidecarApprovalKinds[item.Kind]
		if kind == nil {
			continue
		}
		approvalItem := &SidecarApprovalItem{
			ApprovalId:   item.ItemId,
			Kind:         item.Kind,
			SidecarId:    item.SidecarId,
			MemberId:     item.MemberId,
			Position:     item.Position,
			RaisedAt:     time.UnixMilli(item.RaisedAtMs),
			SafetyNumber: self.itemSafetyNumber(authority, item),
			Decisions:    kind.eligible(self, authority, item),
			Browser:      kind.letsIn && item.browserDevice(authority),
		}
		if item.ProposalId != "" {
			approvalItem.ProposalId, _ = hex.DecodeString(item.ProposalId)
		}
		self.setApprovalRecovery(authority, item, approvalItem)
		if item.Kind == SidecarApprovalAdmission {
			approvalItem.SignatureCount = item.signatureCount
			approvalItem.SignaturesNeeded = self.admissionSigning(authority, item).SignaturesNeeded
			approvalItem.Invite = self.approvalInvite(authority, item)
			if !item.signed && item.Browser == nil {
				approvalItem.Refusal = self.firstDeviceRefusal(authority, item)
			}
		}
		items = append(items, approvalItem)
	}
	return items, nil
}

// Whether the item's device is a browser that acts for its member: by the admission that the item asks for, or by the one
// that the log has. A page that only reads acts for nobody.
func (self *sidecarApprovalRecord) browserDevice(authority SidecarAuthority) bool {
	capabilities := self.Capabilities
	if self.SidecarId != nil {
		if admission := authority.Admission(*self.SidecarId); admission != nil && admission.Row != nil {
			capabilities |= admission.Row.GetCapabilities()
		}
	}
	return capabilities&configCapabilityBrowser != 0 && !sidecarIsPageWorker(capabilities)
}

// Fills what a waiting recovery's item says of it: a recovery_window's rule, and the end of the window for one of its
// kind and for an admission that a recovery key began.
func (self *Sidecar) setApprovalRecovery(authority SidecarAuthority, item *sidecarApprovalRecord, approvalItem *SidecarApprovalItem) {
	windowTimeMs := item.windowTimeMs
	if item.Kind == SidecarApprovalRecoveryWindow {
		rule := sidecarAuthorityRecoveryRule(authority, approvalItem.ProposalId)
		approvalItem.StopBy, approvalItem.Alone, windowTimeMs = rule.StopBy, rule.Alone, rule.WindowTimeMs
		if slices.Contains(approvalItem.Decisions, SidecarDecisionDeny) {
			_, approvalItem.DenyAsksSignature = self.recoveryVeto(item.ProposalId)
		}
	}
	approvalItem.ActivatesAfter = sidecarAuthorityWindowEnd(authority, windowTimeMs)
}

// Decides one open item: decision is one the item's kind takes and this device may make, origin a person's
// confirmation, never MCP, a hook or an unconfirmed control call (D-CORE-13), and check the presence check a covered
// act runs. The item closes once its decision's statement is signed and kept, or at once for a dismissal; a post whose
// answer was lost answers ErrSidecarActPending, its statement going again with the same bytes (identity_pending.go).
func (self *Sidecar) DecideApproval(ctx context.Context, approvalId Id, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed || SidecarProgramCalls(ctx) {
		return ErrSidecarActMode
	}
	kind, item, authority, err := self.decidableApproval(approvalId, decision)
	if err != nil {
		return err
	}
	if kind.letsIn && decision == SidecarDecisionApprove && item.SidecarId != nil {
		ctx = self.letsInDevice(ctx, sidecarLetIn{deviceId: *item.SidecarId, number: self.itemSafetyNumber(authority, item)}, func() error {
			_, _, _, err := self.decidableApproval(approvalId, decision)
			return err
		})
	}
	// a statement signed and pending is a decision made: the item closes, and its post goes again on its own
	decideErr := kind.decide(ctx, self, authority, item, decision, origin, check)
	if decideErr != nil && !errors.Is(decideErr, ErrSidecarActPending) {
		return decideErr
	}
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return err
	}
	// an admission proposal's item comes from the log, so the record first holds it once it is decided
	record.open(item)
	for _, held := range record.Items {
		if held.ItemId == approvalId {
			held.Decided = true
			held.Decision = decision
		}
	}
	if err := self.persistAlarmRecord(record); err != nil {
		return err
	}
	return decideErr
}

// The open item of approvalId that this device may answer with decision now, its kind and the state that says so.
func (self *Sidecar) decidableApproval(approvalId Id, decision string) (*sidecarApprovalKind, *sidecarApprovalRecord, SidecarAuthority, error) {
	authority := self.authority()
	if authority == nil {
		return nil, nil, nil, ErrSidecarActNoAuthority
	}
	record, err := func() (*sidecarAlarmRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		return self.loadAlarmRecord()
	}()
	if err != nil {
		return nil, nil, nil, err
	}
	var item *sidecarApprovalRecord
	for _, open := range self.openApprovals(authority, record) {
		if open.ItemId == approvalId {
			item = open
		}
	}
	if item == nil {
		return nil, nil, nil, ErrSidecarApprovalUnknown
	}
	kind := sidecarApprovalKinds[item.Kind]
	if kind == nil || !slices.Contains(kind.decisions, decision) {
		return nil, nil, nil, ErrSidecarApprovalDecision
	}
	if !slices.Contains(kind.eligible(self, authority, item), decision) {
		return nil, nil, nil, ErrSidecarApprovalNotEligible
	}
	return kind, item, authority, nil
}

// Marks an item decided, as DecideApproval does once its decision's statement is signed.
func (self *Sidecar) closeApprovalItem(approvalId Id, decision string) error {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return err
	}
	for _, held := range record.Items {
		if held.ItemId == approvalId {
			held.Decided = true
			held.Decision = decision
		}
	}
	return self.persistAlarmRecord(record)
}
