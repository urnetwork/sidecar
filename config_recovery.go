// §7.9's Recovery in the verifier (owner decisions 3, 62, 112, 126-128; D-TEAM-21; QD-1034): a member's recovery key, its
// bindings, the proposals it signs and the window that holds them, judged alike at api and every reader. A member M's
// recovery key admits M's new untagged device:
//
//	outside the AdminSet, self_admit on   a plain SidecarAdmit by the key, at its position (scoped)
//	outside the AdminSet, self_admit off  an AuthorityProposal by the key, completing at one cosign by an Owner's,
//	                                        Admin's or IT admin's device (PROPOSAL_KIND_RECOVERY_SCOPED)
//	in the AdminSet                       an AuthorityProposal plus k-1 cosigns, the key counting as one of k,
//	                                        activating at an ApiTick 72 h after the entry of its newest recovery-key
//	                                        signature (PROPOSAL_KIND_AUTHORITY, windowed)
//	an Owner's own, team_roles on         the same proposal and window, with no cosign (config_recovery_owner.go)
//
// A member whose binding a compromise cascade voided has no binding (QD-1034): nothing earlier is restored, so no key
// of M's signs until one of M's devices outside the cascade binds a fresh code (a RecoveryBind, `ur keychain
// recovery-rotate`), and meanwhile M's new device comes in only by an admin's admission, which stays parked for
// owner-bound repos (owner decision 126).
//
// Any authority statement a recovery key signs, in its proposal or a cosign, is pending until such an activation, a
// later recovery cosign restarting the window; a RecoveryVeto between the proposal and the activation closes it
// (config_recovery_veto.go), and so do, as voids, a RecoveryRebind of its subject or of a member whose key signed it,
// an AdminSet change, its subject's removal and a compromise cascade that voids the binding of a key that signed it.
// Rows carry every open proposal with its signers, window and kind (DESIGN-DETAILS 5.2.2), so all of this holds across
// a fold at every reader. The kind is fixed at the proposal's entry, and an activation reads nothing but the row. A
// proposal a base leaves in its tail takes its kind again on that base's rebuilt rows (configReapplyProposalKind),
// alike at every reader.
//
// RecoveryBind and RecoveryRebind show in the log only member_id, reason, prev_sha256 and the signing key's hash (§6.9);
// the rest is sealed (plan-TEAM-sealed-field-format), so api and readers match bindings by hash, and the anchor that
// opens the sealed genesis_sig is CORE-M2-06's. A recovery key signs as §6.9's Signers fix it: signer_id its member_id,
// key_id its key's hash, which must be the member's binding in effect, and public_key the 1,984-byte double key, which
// must hash to it; both halves must verify. Its statements need no presence countersignature.
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §7.9's Recovery values, which api and every reader must hold alike, since each judges an activation by them: a
// verifier that held another window would refuse a tick the rest take, or take one they refuse, and fork.
type ConfigRecoverySettings struct {
	// How long after the entry of a proposal's newest recovery-key signature its activation's tick must come, by
	// entry times: 72 h (D-TEAM-21), the time admins have to veto the last recovery signature.
	Window time.Duration
}

// §7.9's values.
func DefaultConfigRecoverySettings() *ConfigRecoverySettings {
	return &ConfigRecoverySettings{
		Window: 72 * time.Hour,
	}
}

// The log's Recovery values, the defaults for settings that set none.
func (self *ConfigLogSettings) recovery() *ConfigRecoverySettings {
	if self == nil || self.Recovery == nil {
		return DefaultConfigRecoverySettings()
	}
	return self.Recovery
}

// Whether the recovery key's signature counts at this state: it is its member's in effect, and from team_roles on that
// person isn't suspended, whose devices' signatures don't count then either (signingSidecar).
func (self *ConfigState) recoveryKeySigns(signer ConfigSigner) bool {
	return self.recoveryKeyCurrent(signer) && !(self.recordedFeatureOn(AuthFeatureTeamRoles) && aclRowsSuspends(self.aclRows, signer.MemberId))
}

// The Recovery values this log judges activations by. api's activation task waits out their window before it ticks
// (server's config_log_tick.go).
func (self *ConfigLog) RecoverySettings() *ConfigRecoverySettings {
	return self.settings.recovery()
}

// What a tick's content comes to at the next position, sequenced at timeMs, judged on the current state as every reader
// judges it there (configCheckTick, then its effect): nil when the tick takes effect, else the refusal each reader
// gives it. api appends only a tick this takes (§7.9's tick row), so an activation is judged from its proposal's row at
// api as at every reader. Nothing is kept and no state changes. A reader's held veto is not asked: api holds none. For
// the goroutine that applies, as Apply is.
func (self *ConfigLog) CheckTick(tick *bridge.ApiTick, timeMs int64) error {
	if self.fork != nil {
		return fmt.Errorf("%w: the log stopped at a fork", ErrConfigRefused)
	}
	state := self.state.Load()
	n := state.n + 1
	activations, err := configCheckTick(state, tick, n, timeMs, self.settings.recovery())
	if err != nil {
		return err
	}
	for _, activation := range activations {
		// readers take it in a network without the team_roles feature, so whoever appends doesn't
		if state.lacksOwner(activation.statement) {
			return fmt.Errorf("%w: an activation of %s", ErrConfigNeedsOwner, activation.statement.signedType)
		}
		// from the feature on such a key doesn't count (recoveryKeySigns)
		if !state.recordedFeatureOn(AuthFeatureTeamRoles) && slices.ContainsFunc(activation.statement.signers, func(signer ConfigSigner) bool {
			return signer.Kind == ConfigSignerRecovery && aclRowsSuspends(state.aclRows, signer.MemberId)
		}) {
			return fmt.Errorf("%w: an activation that a suspended person's recovery key signed", ErrConfigAuthority)
		}
	}
	// the effect too: an activation's own effect can close a proposal the same tick activates after it, which
	// refuses the whole tick at every reader
	return configApplyTick(newConfigStateBuilder(state, n, [sha256.Size]byte{}, timeMs), tick, activations)
}

// Why a proposal closed.
type ConfigProposalClose int

const (
	// its k-th counted signature, or for a recovery-scoped admission its one admission signer's cosign
	ConfigProposalCompleted ConfigProposalClose = iota + 1
	// an ApiTick's activation once Recovery's window ran
	ConfigProposalActivated
	// a RecoveryVeto
	ConfigProposalVetoed
	// a RecoveryRebind of its subject or of a member whose key signed it, an AdminSet change, its subject's removal,
	// a cascade that voided the binding of a key that signed it, or an Owner's newer recovery that let its device in; and
	// what ends a recovery code that waits (config_recovery_ask.go)
	ConfigProposalVoided
)

// Registers RecoveryBind's and RecoveryRebind's rules.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_RECOVERY_BIND,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckRecoveryBinding,
		apply:      configApplyRecoveryBinding,
		targets:    configRecoveryBindingTargets,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_RECOVERY_REBIND,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckRecoveryBinding,
		apply:      configApplyRecoveryBinding,
		targets:    configRecoveryBindingTargets,
	})
}

// Verifies a statement a member's recovery key signed: signer_id names a member whose binding in effect is key_id, the
// hash of the double key public_key carries (bridge.VerifyRecoverySigned). A recovery key signs only a SidecarAdmit, an
// AuthorityProposal and an AuthorityCosign; what each may do is its rule's.
func (self *ConfigState) verifyRecoverySigner(signed *bridge.Signed, purpose string, signedType bridge.SignedType) (ConfigSigner, error) {
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
	default:
		return ConfigSigner{}, fmt.Errorf("%w: a recovery key signs no %s", ErrConfigSigner, signedType)
	}
	memberId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return ConfigSigner{}, fmt.Errorf("%w: a recovery signer_id of %d bytes", ErrConfigSigner, len(signed.GetSignerId()))
	}
	member := self.members[memberId]
	if member == nil || len(member.GetRecoveryKeySha256()) != sha256.Size {
		return ConfigSigner{}, fmt.Errorf("%w: no member with a recovery binding", ErrConfigSigner)
	}
	if err := bridge.VerifyRecoverySigned(signed, purpose, signedType, member.GetRecoveryKeySha256()); err != nil {
		return ConfigSigner{}, fmt.Errorf("%w: %w", ErrConfigSigner, err)
	}
	return ConfigSigner{Kind: ConfigSignerRecovery, MemberId: memberId, RecoveryKeySha256: bytes.Clone(member.GetRecoveryKeySha256())}, nil
}

// The member a recovery key's hash is bound to, false when no member's bindings hold it, or more than one's, which
// RecoveryBind refuses: a signer rows name by its key's hash alone.
func (self *ConfigState) recoveryKeyMember(keySha256 []byte) (Id, bool) {
	found, memberId := false, Id{}
	for _, candidateId := range self.MemberIds() {
		for _, binding := range self.members[candidateId].GetBindings() {
			if bytes.Equal(binding.GetKeySha256(), keySha256) {
				if found && memberId != candidateId {
					return Id{}, false
				}
				found, memberId = true, candidateId
				break
			}
		}
	}
	return memberId, found
}

// The member's binding in effect (§7.9's MemberRow.recovery_key_sha256), nil for none: its newest binding, unless a
// cascade voided that one, which leaves the member none until a fresh one is bound (QD-1034). The caller must not
// change it.
func (self *ConfigState) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	member := self.members[memberId]
	if member == nil || len(member.GetRecoveryKeySha256()) == 0 {
		return nil
	}
	for _, binding := range member.GetBindings() {
		if bytes.Equal(binding.GetKeySha256(), member.GetRecoveryKeySha256()) {
			return binding
		}
	}
	return nil
}

// Whether a recovery signer's key counts as its member at this state: the member's binding in effect, which a cascade's
// void of it ends.
func (self *ConfigState) recoveryKeyCurrent(signer ConfigSigner) bool {
	member := self.members[signer.MemberId]
	return member != nil && len(signer.RecoveryKeySha256) == sha256.Size &&
		bytes.Equal(member.GetRecoveryKeySha256(), signer.RecoveryKeySha256)
}

// A binding's member, never counted out: the member's own consented device signs its binding.
func configRecoveryBindingTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	return ConfigTargets{}
}

// A RecoveryBind or RecoveryRebind's fields: the member, the new key's hash, the replaced binding's hash and, for a
// rebind, its reason.
func configRecoveryBindingFields(body proto.Message) (memberBytes []byte, prevSha256 []byte, keySha256 []byte, reason bridge.RecoveryRebindReason, rebind bool) {
	switch binding := body.(type) {
	case *protocol.RecoveryBind:
		return binding.GetMemberId(), binding.GetPrevSha256(), binding.GetSigningKeySha256(), bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_UNSPECIFIED, false
	case *protocol.RecoveryRebind:
		return binding.GetMemberId(), binding.GetPrevSha256(), binding.GetSigningKeySha256(), binding.GetReason(), true
	}
	return nil, nil, nil, 0, false
}

// A RecoveryBind or RecoveryRebind: a member of this state; a 32-byte key hash no other member ever bound; prev_sha256
// the binding in effect, empty for a first binding and for the one that follows a cascade's void, which left none
// (QD-1034); for a rebind a binding to replace and a reason; signed by the member's consented device (§8.5), with
// authority for an AdminSet member and for one who holds a right by an own role. Of these, whoever is no Owner or Admin asks
// for it first (config_recovery_ask.go).
func configCheckRecoveryBinding(state *ConfigState, statement *configStatement) error {
	memberId, signer, err := state.checkBinding(statement)
	if err != nil {
		return err
	}
	if state.memberProtected(memberId) && !state.authorityAt(statement.signers, ConfigTargets{}, statement.timeMs) {
		return fmt.Errorf("%w: the recovery binding of an AdminSet member, or of one who holds rights, without authority", ErrConfigAuthority)
	}
	statement.rowSigner = signer
	return nil
}

// A RecoveryBind or RecoveryRebind but the authority it takes: whose it is, and which of its signers is the member's
// consented device.
func (self *ConfigState) checkBinding(statement *configStatement) (Id, ConfigSigner, error) {
	refused := func(reason error, format string, args ...any) (Id, ConfigSigner, error) {
		return Id{}, ConfigSigner{}, fmt.Errorf("%w: "+format, append([]any{reason}, args...)...)
	}
	memberBytes, prevSha256, keySha256, reason, rebind := configRecoveryBindingFields(statement.body)
	memberId, err := IdFromBytes(memberBytes)
	if err != nil {
		return refused(ErrConfigRule, "a member_id of %d bytes", len(memberBytes))
	}
	member := self.members[memberId]
	switch {
	case member == nil:
		return refused(ErrConfigRule, "no such member")
	case len(keySha256) != sha256.Size:
		return refused(ErrConfigRule, "a key hash of %d bytes", len(keySha256))
	case !bytes.Equal(prevSha256, member.GetRecoveryKeySha256()):
		return refused(ErrConfigRule, "prev_sha256 is not the binding in effect")
	case rebind && len(member.GetRecoveryKeySha256()) == 0:
		return refused(ErrConfigRule, "a rebind with no binding to replace")
	case rebind && (reason < bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE || bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE < reason):
		return refused(ErrConfigRule, "a rebind's reason %d", reason)
	}
	if boundTo, bound := self.recoveryKeyMember(keySha256); bound && boundTo != memberId {
		return refused(ErrConfigRule, "another member's recovery key")
	}
	acl, err := self.aclOf(statement.signers)
	if err != nil {
		return refused(ErrConfigRule, "%w", err)
	}
	signer, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, signerMemberId Id, role bridge.MemberRole) bool {
		return signerMemberId == memberId && acl.ConsentedFor(signerId, memberId)
	})
	if !ok {
		return refused(ErrConfigAuthority, "a recovery binding needs its member's consented device")
	}
	return memberId, signer, nil
}

// A RecoveryBind or RecoveryRebind's effect: the binding, newest first, with its signer and position, in effect from
// here; and each recovery window a rebind voids closes: those of proposals whose subject is the member or that the
// member's key signed.
func configApplyRecoveryBinding(next *configStateBuilder, statement *configStatement) error {
	memberBytes, _, keySha256, reason, _ := configRecoveryBindingFields(statement.body)
	memberId, err := IdFromBytes(memberBytes)
	if err != nil {
		return err
	}
	member := next.memberForWrite(memberId)
	if member == nil {
		return fmt.Errorf("%w: no such member", ErrConfigRule)
	}
	signer := statement.rowSigner
	if signer.Kind == 0 && 0 < len(statement.signers) {
		signer = statement.signers[0]
	}
	binding := &bridge.RecoveryBindingRow{KeySha256: bytes.Clone(keySha256), Signer: signer.RowsSigner(), At: statement.n, Reason: reason}
	if next.state.recordedFeatureOn(AuthFeatureTeamRoles) {
		binding.TimeMs = statement.timeMs
	}
	// Keep the encrypted statement that actually took effect, including a completed proposal. Its hash alone
	// does not authenticate the X-Wing public key held inside the sealed body.
	next.state.recoveryBodies = configCloneMap(next.state.recoveryBodies)
	next.state.recoveryBodies[memberId] = &configRecoveryBody{at: statement.n, kind: statement.signedType, body: bytes.Clone(statement.bodyBytes)}
	member.Bindings = append([]*bridge.RecoveryBindingRow{binding}, member.Bindings...)
	member.RecoveryKeySha256 = bytes.Clone(keySha256)
	configVoidProposals(next, statement.n, func(proposal *configProposal) bool {
		if slices.Contains(configProposalSubjects(next.state, proposal), memberId) {
			return true
		}
		return slices.ContainsFunc(proposal.statement.signers, func(signer ConfigSigner) bool {
			return signer.Kind == ConfigSignerRecovery && signer.MemberId == memberId
		})
	})
	return nil
}

// The members a proposal concerns, whose rebind or removal voids its window: an admission's member, a member record's
// member, and the members an AdminSet changes.
func configProposalSubjects(state *ConfigState, proposal *configProposal) []Id {
	switch body := proposal.statement.body.(type) {
	case *protocol.SidecarAdmit:
		if memberId, err := IdFromBytes(body.GetMemberId()); err == nil {
			return []Id{memberId}
		}
	case *protocol.MemberAdmit:
		if memberId, err := IdFromBytes(body.GetMemberId()); err == nil {
			return []Id{memberId}
		}
	case *bridge.MemberRevoke:
		if memberId, err := IdFromBytes(body.GetMemberId()); err == nil {
			return []Id{memberId}
		}
	}
	targets, _ := configStatementTargets(state, proposal.statement)
	subjects := slices.Clone(targets.MemberIds)
	if targets.HasSidecarMember {
		subjects = append(subjects, targets.SidecarMemberId)
	}
	return subjects
}

// Closes, as voided at n, each open proposal Recovery's window holds that void says.
func configVoidProposals(next *configStateBuilder, n uint64, void func(proposal *configProposal) bool) {
	for _, proposalId := range next.state.proposalIds() {
		proposal := next.proposal(proposalId)
		if proposal.closedAt == 0 && proposal.windowed() && void(proposal) {
			next.closeProposal(proposalId, n, ConfigProposalVoided)
		}
	}
}

// The kind a recovery key's AuthorityProposal takes (§7.9's Recovery table), fixed at its entry: an AdminSet member's
// key, its binding current, proposes as one of k under the window; outside the AdminSet a key proposes only its own
// member's untagged device, recovery-scoped, and only while self_admit is off, since with it on the key admits plainly.
func (self *ConfigState) recoveryProposalKind(signer ConfigSigner, proposed *configStatement) (bridge.ProposalKind, error) {
	member := self.members[signer.MemberId]
	if member == nil {
		return 0, fmt.Errorf("%w: no such member", ErrConfigSigner)
	}
	if self.memberProtected(signer.MemberId) {
		return bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY, nil
	}
	admit, ok := proposed.body.(*protocol.SidecarAdmit)
	if !ok {
		return 0, fmt.Errorf("%w: a recovery key outside the AdminSet proposes only its member's device", ErrConfigAuthority)
	}
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return 0, err
	}
	if admission.tagged || admission.ephemeral || admission.memberId != signer.MemberId {
		return 0, fmt.Errorf("%w: a recovery key proposes only its member's untagged device", ErrConfigAuthority)
	}
	if self.selfAdmitOff() {
		return bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED, nil
	}
	return 0, fmt.Errorf("%w: with self_admit on the key admits by a plain SidecarAdmit", ErrConfigRule)
}

// §7.9's Recovery row for a SidecarAdmit a recovery key signs or helps sign: the admission names the key's member and an
// untagged member device. Outside the AdminSet, a plain one takes effect while self_admit is on; one completing a
// recovery-scoped proposal needs an admission signer's device among its signers. In the AdminSet only an activation
// admits, with k counted, the key one of them, or with an Owner's own key alone (recoversAlone, which the activation
// asked); an activation of any other member's admission is refused, since no window holds one (QD-1034).
func (self *ConfigState) checkRecoveryAdmission(statement *configStatement, admission *configAdmission) (ConfigSigner, error) {
	var recovery ConfigSigner
	for _, signer := range statement.signers {
		if signer.Kind == ConfigSignerRecovery {
			recovery = signer
			break
		}
	}
	if admission.tagged || admission.ephemeral || admission.memberId != recovery.MemberId {
		return ConfigSigner{}, fmt.Errorf("%w: a recovery key admits only its member's untagged device", ErrConfigAuthority)
	}
	member := self.members[recovery.MemberId]
	if member == nil {
		return ConfigSigner{}, fmt.Errorf("%w: no such member", ErrConfigRule)
	}
	if self.memberProtected(recovery.MemberId) {
		if !statement.activated {
			return ConfigSigner{}, fmt.Errorf("%w: an AdminSet member's recovery admission waits on Recovery's window", ErrConfigAuthority)
		}
		if !statement.alone && !self.authorityAt(statement.signers, admission.targets(), statement.timeMs) {
			return ConfigSigner{}, fmt.Errorf("%w: an AdminSet member's recovery admission without authority", ErrConfigAuthority)
		}
		return recovery, nil
	}
	switch {
	case statement.activated:
		return ConfigSigner{}, fmt.Errorf("%w: no window activates a recovery admission outside the AdminSet", ErrConfigAuthority)
	case statement.signed != nil:
		if !self.SelfAdmit() {
			return ConfigSigner{}, fmt.Errorf("%w: self_admit is off", ErrConfigAuthority)
		}
		return recovery, nil
	}
	signer, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return signerId != admission.sidecarId && self.Rights(memberId).Has(MemberRightDevices)
	})
	if !ok {
		return ConfigSigner{}, fmt.Errorf("%w: a recovery-scoped admission needs an admission signer's cosign", ErrConfigAuthority)
	}
	return signer, nil
}

// An open proposal Recovery's window holds, as a device's recovery_window alarm and veto read it.
type ConfigRecoveryWindow struct {
	// The proposal's row: its kind, signers and window (window_entry, p, and window_time_ms, T_p).
	Row *bridge.ProposalRow
	// The member whose recovery key signed it.
	MemberId Id
	// The device it admits, nil for another authority statement.
	SidecarId *Id
	// The position it closed at, 0 while open, and why.
	ClosedAt uint64
	Closed   ConfigProposalClose
	// Whether it passed its not_after unactivated, by this state's time.
	Expired bool
}

// The recovery window of a proposal this state holds, open or closed, false for one it does not hold or that no window
// holds. Closed ones leave at the next base, which carries only open proposals.
func (self *ConfigState) RecoveryWindow(proposalId []byte) (*ConfigRecoveryWindow, bool) {
	if len(proposalId) != sha256.Size {
		return nil, false
	}
	return self.recoveryWindowOf(self.proposals[[sha256.Size]byte(proposalId)])
}

// See RecoveryWindow, of a proposal this state or one before it holds.
func (self *ConfigState) recoveryWindowOf(proposal *configProposal) (*ConfigRecoveryWindow, bool) {
	if proposal == nil || !proposal.windowed() {
		return nil, false
	}
	window := &ConfigRecoveryWindow{
		Row:      proposal.row,
		ClosedAt: proposal.closedAt,
		Closed:   proposal.closed,
		Expired:  proposal.closedAt == 0 && proposal.row.GetNotAfterMs() < self.timeMs,
	}
	for _, signer := range proposal.statement.signers {
		if signer.Kind == ConfigSignerRecovery {
			window.MemberId = signer.MemberId
			break
		}
	}
	if admit, ok := proposal.statement.body.(*protocol.SidecarAdmit); ok {
		if admission, err := configSidecarAdmission(admit); err == nil {
			sidecarId := admission.sidecarId
			window.SidecarId = &sidecarId
			if window.MemberId == (Id{}) {
				window.MemberId = admission.memberId
			}
		}
	}
	return window, true
}

// Every open proposal Recovery's window holds at this state, by proposal_id: what admins' devices show as
// recovery_window and may veto. The caller must not change them.
func (self *ConfigState) PendingProposals() []*bridge.ProposalRow {
	pending := []*bridge.ProposalRow{}
	for _, proposalId := range self.proposalIds() {
		proposal := self.proposals[proposalId]
		if proposal.open(self.timeMs) && proposal.windowed() {
			pending = append(pending, proposal.row)
		}
	}
	return pending
}

// An ApiTick's activation of a proposal (§7.9's activation row) at the tick's state: open and unexpired at the tick's
// time, held by Recovery's window, the tick at least 72 h after its newest recovery-key signature, its row's kind
// authority with k counted, or an Owner's own key alone, the only kind a window activates (a recovery-scoped admission
// completes at its cosign, and the reserved restored kinds, 3 and 4, are refused: QD-1034); and its statement's rule
// holding at the tick, by the threshold and the roles of then. No setting is read here. recovery is the log's Recovery
// values. Returns the statement as it takes effect there.
func (self *ConfigState) checkActivation(proposalId []byte, n uint64, timeMs int64, recovery *ConfigRecoverySettings) (*configStatement, error) {
	if len(proposalId) != sha256.Size {
		return nil, fmt.Errorf("%w: an activated id of %d bytes", ErrConfigRule, len(proposalId))
	}
	proposal := self.proposals[[sha256.Size]byte(proposalId)]
	switch {
	case proposal == nil || !proposal.open(timeMs):
		return nil, fmt.Errorf("%w: an activation of no open proposal", ErrConfigRule)
	case !proposal.windowed():
		return nil, fmt.Errorf("%w: an activation of a proposal no window holds", ErrConfigRule)
	case timeMs < proposal.row.GetWindowTimeMs()+recovery.Window.Milliseconds():
		return nil, fmt.Errorf("%w: an activation before the window ran", ErrConfigRule)
	}
	statement := *proposal.statement
	statement.n, statement.timeMs, statement.activated = n, timeMs, true
	targets, _ := configStatementTargets(self, &statement)
	switch bridge.ProposalKind(proposal.row.GetKind()) {
	case bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY:
		statement.alone = self.recoversAlone(proposal)
		if !statement.alone && !self.recoverySigned(proposal, statement.signers, targets, timeMs) {
			return nil, fmt.Errorf("%w: an activation short of k", ErrConfigAuthority)
		}
	default:
		return nil, fmt.Errorf("%w: an activation of kind %d", ErrConfigRule, proposal.row.GetKind())
	}
	if err := configCheckStatement(self, &statement); err != nil {
		return nil, err
	}
	return &statement, nil
}

// Keeps the recovery binding's statement type and body with the log position where it took effect.
type configRecoveryBody struct {
	at   uint64
	kind bridge.SignedType
	body []byte
}

// The verified base rows identify the effective position. A cosign or activating tick names its exact proposal.
// Index proposals by the digest computed over their bytes, including for old head records preceding retention.
func configFoldedRecoveryBodies(members []*bridge.MemberRow, records []*protocol.ConfigRecord) map[Id]*configRecoveryBody {
	walk := newConfigRecoveryWalk(members)
	for _, record := range records {
		walk.add(record)
	}
	return walk.bodies()
}

// configFoldedRecoveryBodies over records taken one at a time, so a walk of a head's folds keeps only what the bodies
// need (owner decision 815): the recovery proposals by id, and the record at each place a member's binding names, the
// place in the run counted from 1 and held to the record's position as bodies reads it.
type configRecoveryWalk struct {
	members []*bridge.MemberRow
	// whether any member holds a recovery key: none reads nothing
	any       bool
	wanted    map[uint64]*protocol.ConfigRecord
	proposals map[[sha256.Size]byte]*protocol.ConfigRecord
	count     uint64
}

// A walk for members' bodies: each one's first binding of its recovery key names the place it reads.
func newConfigRecoveryWalk(members []*bridge.MemberRow) *configRecoveryWalk {
	walk := &configRecoveryWalk{
		members:   members,
		wanted:    map[uint64]*protocol.ConfigRecord{},
		proposals: map[[sha256.Size]byte]*protocol.ConfigRecord{},
	}
	walk.any = slices.ContainsFunc(members, func(member *bridge.MemberRow) bool {
		return len(member.GetRecoveryKeySha256()) == sha256.Size
	})
	for _, member := range members {
		if _, err := IdFromBytes(member.GetMemberId()); err != nil || len(member.GetRecoveryKeySha256()) != sha256.Size {
			continue
		}
		for _, binding := range member.GetBindings() {
			if !bytes.Equal(binding.GetKeySha256(), member.GetRecoveryKeySha256()) {
				continue
			}
			if at := binding.GetAt(); at != 0 {
				walk.wanted[at] = nil
			}
			break
		}
	}
	return walk
}

// Takes the run's next record: kept where a binding names its place, or as a recovery proposal.
func (self *configRecoveryWalk) add(record *protocol.ConfigRecord) {
	if !self.any {
		return
	}
	self.count += 1
	if _, wanted := self.wanted[self.count]; wanted {
		self.wanted[self.count] = record
	}
	if record.GetKind() != bridge.AuthEntryKindStatement {
		return
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(record.GetBody(), signed) == nil && bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(signed.GetBody(), proposal) != nil {
			return
		}
		switch bridge.SignedType(proposal.GetStatementType()) {
		case bridge.SignedType_SIGNED_RECOVERY_BIND, bridge.SignedType_SIGNED_RECOVERY_REBIND:
		default:
			return
		}
		id := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, signed.GetBody())
		self.proposals[id] = record
	}
}

// Each member's body, from the records taken.
func (self *configRecoveryWalk) bodies() map[Id]*configRecoveryBody {
	result := map[Id]*configRecoveryBody{}
	if !self.any {
		return result
	}
	for _, member := range self.members {
		memberId, err := IdFromBytes(member.GetMemberId())
		if err != nil || len(member.GetRecoveryKeySha256()) != sha256.Size {
			continue
		}
		for _, binding := range member.GetBindings() {
			if !bytes.Equal(binding.GetKeySha256(), member.GetRecoveryKeySha256()) {
				continue
			}
			at := binding.GetAt()
			record := self.wanted[at]
			if at == 0 || self.count < at || record == nil || record.GetN() != at {
				break
			}
			candidates := []*protocol.ConfigRecord{record}
			var proposalIds [][]byte
			if record.GetKind() == bridge.AuthEntryKindTick {
				tick := &bridge.ApiTick{}
				if proto.Unmarshal(record.GetBody(), tick) == nil {
					proposalIds = tick.GetActivatedProposalIds()
				}
			} else if record.GetKind() == bridge.AuthEntryKindStatement {
				signed := &bridge.Signed{}
				cosign := &protocol.AuthorityCosign{}
				if proto.Unmarshal(record.GetBody(), signed) == nil && bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_AUTHORITY_COSIGN && proto.Unmarshal(signed.GetBody(), cosign) == nil {
					proposalIds = [][]byte{cosign.GetProposalId()}
				}
			}
			for _, id := range proposalIds {
				if len(id) == sha256.Size {
					if proposal := self.proposals[[sha256.Size]byte(id)]; proposal != nil && proposal.GetN() < at {
						candidates = append(candidates, proposal)
					}
				}
			}
			for _, candidate := range candidates {
				if kind, statement, ok := recoveryBindingOfRecord(candidate.GetKind(), candidate.GetBody(), memberId, binding.GetKeySha256()); ok {
					result[memberId] = &configRecoveryBody{at: at, kind: kind, body: statement}
					break
				}
			}
			break
		}
	}
	return result
}

// Opens only the effective binding, under its config generation and this state's trusted genesis.
func (self *ConfigState) recoveryKey(memberId Id, keyAt func(uint64) *EvsRepoKey) (*GkmRecoveryKey, error) {
	binding, statement := self.CurrentBinding(memberId), self.recoveryBodies[memberId]
	if binding == nil || statement == nil || statement.at != binding.GetAt() {
		return nil, fmt.Errorf("%w: no verified statement of the current recovery binding", ErrGkmKeyMissing)
	}
	member, digest, body, err := openRecoveryBindBody(statement.kind, statement.body, &recoveryAnchorKeys{keyAt: keyAt}, self.networkId, self.genesisChain[:])
	if err != nil {
		return nil, err
	}
	if member != memberId || !bytes.Equal(digest, binding.GetKeySha256()) {
		return nil, ErrGkmKeyMissing
	}
	return &GkmRecoveryKey{BindingKeySha256: bytes.Clone(digest), XwingPublicKey: bytes.Clone(body.GetXwingPublicKey())}, nil
}
