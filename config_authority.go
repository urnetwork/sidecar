// §7.9's authority: k distinct counted signers among the newest AdminSet's n Owners and Admins, and the proposals
// that gather them (§7.9's several, proposal, counted, completion and k = 1 rows; D-TEAM-12, D-TEAM-21).
//
// k is the AdminSet's threshold, 2 by default when n >= 3, and 1 whenever n <= 2, so no lone signer mints or removes
// a config-signing key but where a network has two or fewer such members (7.18). A signer counts as its member: a
// member's devices count once; read_only devices never count, nor does an agents' enclave's incarnation, capability
// bit 3 (DESIGN-COMPUTE §16.6's config_signer, configRowSigner); neither the device a statement acts on nor a member an
// AdminSet change or MemberRevoke acts on counts; but an AdminSet member's existing device counts as one for its own
// new device and for revoking another of its own devices (owner decision 112, §5.6).
//
// A statement that needs more than one signer is an AuthorityProposal by the first counted signer, then an
// AuthorityCosign from each further one, each under its own header. What makes or removes an Owner, or concerns billing,
// also needs an Owner's among them, however many there are (config_owner.go). Signatures count at the completing entry's
// state, and the proposed statement takes effect at the entry holding the k-th, its causal identity. A recovery key's
// key counts as its member under Recovery's window (config_recovery.go), a Delegation never counts, and presence is
// TEAM-M2-06's.
//
// Rows carry every open proposal as a ProposalRow, with its signers, its window and its kind fixed at its entry
// (DESIGN-DETAILS 5.2.2), so a cosign, veto, void or activation after a fold finds it at every reader alike.
//
// An agents' enclave's admission, a SidecarAdmit carrying capability bit 3, is never a k of n (DESIGN-COMPUTE §11.4):
// where self_admit is off its sponsor's signature and an Owner's or Admin's travel as a proposal of its own kind,
// PROPOSAL_KIND_ENCLAVE (QD-1533), under the enclaves feature alone. A config_signer device of the member the
// admission names proposes it; one cosign by an Owner's, Admin's or IT admin's device (configRoleAdmits, no
// incarnation, never a device that signed it already) completes it, and the enclave rule (config_enclave.go) then
// judges both signatures at the cosign's state. The kind reads no setting and comes from the proposed statement alone,
// so a base's re-application gives it again, and no window, veto or activation reaches it.
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a statement acts on, which never counts toward its own authority (§7.9's counted row).
type ConfigTargets struct {
	// The device a SidecarAdmit, SidecarRevoke or AdmissionConfirm acts on, which never counts.
	SidecarId  Id
	HasSidecar bool
	// The member an untagged target device names, whose other devices count as one for it, though that member be
	// a network or IT admin (owner decision 112).
	SidecarMemberId  Id
	HasSidecarMember bool
	// The members a MemberAdmit, a MemberRevoke or an AdminSet change acts on: none of their devices count.
	MemberIds []Id
}

// The effective threshold k and the number n of Owners and Admins in the newest AdminSet (§7.9's authority row).
func (self *ConfigState) Threshold() (k int, n int) {
	for _, member := range self.members {
		switch member.GetRole() {
		case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN:
			n += 1
		}
	}
	return configThreshold(n, self.threshold), n
}

// The k an AdminSet's threshold gives for n Owners and Admins: 1 where n forces it, else its own, or 2 for none set.
func configThreshold(n int, threshold uint32) int {
	switch {
	case n <= 2:
		return 1
	case threshold == 0:
		return 2
	}
	return int(threshold)
}

// The distinct members signers count as for a statement acting on targets, judged at this state's time (§7.9's
// counted row).
func (self *ConfigState) Counted(signers []ConfigSigner, targets ConfigTargets) []Id {
	return self.countedAt(signers, targets, self.timeMs)
}

// Whether signers hold authority for a statement acting on targets at this state: at least k counted.
func (self *ConfigState) Authority(signers []ConfigSigner, targets ConfigTargets) bool {
	return self.authorityAt(signers, targets, self.timeMs)
}

// Counted, judging each signer's standing at timeMs, the carrying entry's time.
func (self *ConfigState) countedAt(signers []ConfigSigner, targets ConfigTargets, timeMs int64) []Id {
	memberIds := []Id{}
	for _, signer := range signers {
		memberId, ok := self.countedMember(signer, targets, timeMs)
		if ok && !slices.Contains(memberIds, memberId) {
			memberIds = append(memberIds, memberId)
		}
	}
	return memberIds
}

// Authority, judging standing at timeMs.
func (self *ConfigState) authorityAt(signers []ConfigSigner, targets ConfigTargets, timeMs int64) bool {
	k, _ := self.Threshold()
	return k <= len(self.countedAt(signers, targets, timeMs))
}

// The member one signer counts as, false when it counts for none: a standing member device that passes config_signer's
// row half (configRowSigner: not read_only, no bit 3), or a recovery key under its member's binding in effect
// (config_recovery.go), of an Owner or Admin, or of the target device's own member where they are in the AdminSet or hold
// a right by an own role (memberProtected); never the target device or
// a target member. A Delegation never counts, and neither does an agents' enclave (DESIGN-COMPUTE §16.6).
func (self *ConfigState) countedMember(signer ConfigSigner, targets ConfigTargets, timeMs int64) (Id, bool) {
	var memberId Id
	switch signer.Kind {
	case ConfigSignerSidecar:
		if targets.HasSidecar && signer.SidecarId == targets.SidecarId {
			return Id{}, false
		}
		row, signs := self.signingSidecar(signer.SidecarId, timeMs)
		if !signs || !configRowSigner(row) {
			return Id{}, false
		}
		memberId, _ = configRowMember(row)
	case ConfigSignerRecovery:
		if !self.recoveryKeySigns(signer) {
			return Id{}, false
		}
		memberId = signer.MemberId
	default:
		return Id{}, false
	}
	if slices.Contains(targets.MemberIds, memberId) {
		return Id{}, false
	}
	role := self.members[memberId].GetRole()
	switch {
	case role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_ADMIN:
		return memberId, true
	case targets.HasSidecarMember && memberId == targets.SidecarMemberId && self.memberProtected(memberId):
		return memberId, true
	}
	return Id{}, false
}

// The row of a sidecar whose signature counts at timeMs: one that stands (standingSidecar) and, from the team_roles
// feature on, isn't suspended, nor its person. Before it older readers count a suspended one, and whoever keeps the log
// takes nothing that it signs (checkSignerSuspended). A device's own removal asks neither.
func (self *ConfigState) signingSidecar(sidecarId Id, timeMs int64) (*bridge.SidecarRow, bool) {
	row, standing := self.standingSidecar(sidecarId, timeMs)
	if !standing || self.recordedFeatureOn(AuthFeatureTeamRoles) && self.suspendedSidecar(sidecarId, row) {
		return nil, false
	}
	return row, true
}

// Whether an active Suspend names the sidecar or its member, read from the rows, which a replay holds too.
func (self *ConfigState) suspendedSidecar(sidecarId Id, row *bridge.SidecarRow) bool {
	itself, person := configRowSuspended(sidecarId, row, func(subjectId Id) bool { return aclRowsSuspends(self.aclRows, subjectId) })
	return itself || person
}

// A statement's targets, by its type's rule, or for an acl statement by ACL's rules.
func configStatementTargets(state *ConfigState, statement *configStatement) (ConfigTargets, bool) {
	if statement.signedType>>8 == 0x11 {
		return configAcl.targets(state, statement)
	}
	rule := configStatementRules[statement.signedType]
	if rule == nil || rule.targets == nil {
		return ConfigTargets{}, false
	}
	return rule.targets(state, statement), true
}

// Registers AuthorityProposal's and AuthorityCosign's rules.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckProposal,
		apply:      configApplyProposal,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckCosign,
		apply:      configApplyCosign,
	})
}

// The statement an AuthorityProposal carries, signed by signers so far: its type's body as signed (QD-498), whose
// own header §7.9 does not judge, only the proposal's.
func configProposedStatement(proposal *protocol.AuthorityProposal, signers []ConfigSigner, n uint64, timeMs int64) (*configStatement, error) {
	proposedType := bridge.SignedType(proposal.GetStatementType())
	var purpose string
	var body proto.Message
	var err error
	if proposedType>>8 == 0x11 {
		// an acl statement, which ACL's rules take; they name the targets of the types a proposal may carry
		var ok bool
		if purpose, ok = ConfigStatementPurpose(proposedType); !ok {
			return nil, fmt.Errorf("%w: a proposal of %s, which no proposal carries yet", ErrConfigRuleMissing, proposedType)
		}
		body, err = ParseConfigStatement(purpose, proposedType, proposal.GetStatement())
	} else {
		rule := configStatementRules[proposedType]
		if rule == nil || rule.targets == nil {
			return nil, fmt.Errorf("%w: a proposal of %s, which no proposal carries yet", ErrConfigRuleMissing, proposedType)
		}
		purpose = rule.purpose
		body, err = rule.decode(proposal.GetStatement())
	}
	if err != nil {
		return nil, fmt.Errorf("%w: the proposed statement: %w", ErrConfigRule, err)
	}
	proposed := &configStatement{
		signedType: proposedType,
		purpose:    purpose,
		body:       body,
		bodyBytes:  proposal.GetStatement(),
		id:         bridge.SignedBytesSha256(purpose, proposedType, proposal.GetStatement()),
		signers:    slices.Clone(signers),
		n:          n,
		timeMs:     timeMs,
	}
	if headerMessage, ok := body.(configHeaderMessage); ok {
		proposed.header = headerMessage.GetHeader()
	}
	if proposedType>>8 == 0x11 {
		if _, ok := configAcl.targets(nil, proposed); !ok {
			return nil, fmt.Errorf("%w: a proposal of %s, which no proposal carries yet", ErrConfigRuleMissing, proposedType)
		}
	}
	return proposed, nil
}

// The statement a ProposalRow proposes, as rows carry it to a reader that holds no entry of it: its signers rebuilt
// from the row, a 16-byte one a sidecar and a 32-byte one a recovery key, whose member is the one whose bindings hold
// it, or none, so that it counts for none, where that is not one member. features are the rows' own settings' bits:
// an enclave proposal's row stands only where they carry the enclaves feature, as its sponsor's device's open
// proposal of an agents' enclave's admission with no window, so every reader refuses one before the feature alike.
func (self *ConfigState) proposalRowStatement(row *bridge.ProposalRow, features AuthFeature) (*configStatement, error) {
	signers := make([]ConfigSigner, 0, len(row.GetSigners()))
	for _, signer := range row.GetSigners() {
		switch len(signer.GetSigner()) {
		case len(Id{}):
			signers = append(signers, ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: Id(signer.GetSigner())})
		case sha256.Size:
			memberId, _ := self.recoveryKeyMember(signer.GetSigner())
			signers = append(signers, ConfigSigner{Kind: ConfigSignerRecovery, MemberId: memberId, RecoveryKeySha256: bytes.Clone(signer.GetSigner())})
		default:
			return nil, fmt.Errorf("a signer of %d bytes", len(signer.GetSigner()))
		}
	}
	kind := bridge.ProposalKind(row.GetKind())
	switch {
	case len(signers) == 0:
		return nil, fmt.Errorf("no signer")
	case kind == bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE:
		if features&AuthFeatureEnclaves == 0 {
			return nil, fmt.Errorf("kind %d where the enclaves feature is not on", kind)
		}
		// open, so its proposer's signature alone, and a device's, which no window holds
		if len(signers) != 1 || signers[0].Kind != ConfigSignerSidecar || row.GetWindowEntry() != 0 || row.GetWindowTimeMs() != 0 {
			return nil, fmt.Errorf("kind %d with signers or a window it never holds", kind)
		}
	case kind != bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY && kind != bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED:
		// the reserved restored kinds, 3 and 4, among them (QD-1034)
		return nil, fmt.Errorf("kind %d", kind)
	}
	last := row.GetSigners()[len(row.GetSigners())-1].GetAt()
	proposed, err := configProposedStatement(&protocol.AuthorityProposal{StatementType: row.GetStatementType(), Statement: row.GetStatement()}, signers, last, 0)
	if err != nil {
		return nil, err
	}
	// the kind of an enclave admission's proposal alone (configEnclaveProposal)
	if kind == bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE && !configEnclaveProposal(proposed) {
		return nil, fmt.Errorf("kind %d proposing %s", kind, proposed.signedType)
	}
	return proposed, nil
}

// Whether a proposed statement is an agents' enclave's admission, a SidecarAdmit carrying capability bit 3, which
// takes PROPOSAL_KIND_ENCLAVE whoever proposes it (QD-1533) and is never a k of n (DESIGN-COMPUTE §11.4). It reads the
// statement alone, so the kind is fixed at the proposal's entry and a base's re-application gives the same
// (configReapplyProposalKind).
func configEnclaveProposal(proposed *configStatement) bool {
	admit, ok := proposed.body.(*protocol.SidecarAdmit)
	return ok && proposed.signedType == bridge.SignedType_SIGNED_SIDECAR_ADMIT && configAdmitEnclave(admit)
}

// An enclave proposal at state (QD-1533): under the enclaves feature at its entry, an agents' enclave's admission
// naming a member who is one, proposed by a config_signer device of that member (§16.6) that is not the incarnation it
// admits; never a recovery key's or a Delegation's, since devices alone admit an enclave. It reads no setting and never
// completes at its own entry, self_admit on or off, so it is judged alike at every reader and across a base; the
// enclave rule judges the admission whole, both signatures, at the cosign (configCheckCosign).
func (self *ConfigState) checkEnclaveProposal(statement *configStatement, proposed *configStatement) error {
	if err := self.RequireAuthFeature(AuthFeatureEnclaves, statement.n); err != nil {
		return err
	}
	if len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar {
		return fmt.Errorf("%w: an enclave's admission is proposed by a device alone, never a Delegation or a recovery key", ErrConfigAuthority)
	}
	admit := proposed.body.(*protocol.SidecarAdmit)
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return err
	}
	enclave, ok, err := configEnclaveAdmission(admission, admit.GetCapabilities())
	switch {
	case err != nil:
		return err
	case !ok || !enclave.Agents:
		return fmt.Errorf("%w: an enclave proposal admits an agents' enclave", ErrConfigRule)
	case self.members[enclave.MemberId] == nil:
		return fmt.Errorf("%w: an enclave admission naming one who is no member", ErrConfigRule)
	}
	acl, err := self.Acl()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if _, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return signerId != admission.sidecarId && memberId == enclave.MemberId && acl.logSigner(signerId, enclave.MemberId)
	}); !ok {
		return fmt.Errorf("%w: an enclave's admission is proposed by a config_signer device of the member it names", ErrConfigAuthority)
	}
	return nil
}

// An AuthorityProposal at state: a device proposer counts for the proposed statement, and at k = 1 the proposal
// completes at its own entry, where the proposed statement's rule must hold. One that doesn't count proposes its own
// person's recovery code alone, which never completes there (checkCodeAsk). A recovery key's proposal takes the kind
// §7.9's Recovery table gives it and never completes at its own entry: Recovery's window holds it, or for a
// recovery-scoped admission one admission signer's cosign completes it. An agents' enclave's admission takes the
// enclave kind whoever proposes it, never a k of n, and opens only by checkEnclaveProposal's rule.
func configCheckProposal(state *ConfigState, statement *configStatement) error {
	proposal := statement.body.(*protocol.AuthorityProposal)
	proposed, err := configProposedStatement(proposal, statement.signers, statement.n, statement.timeMs)
	if err != nil {
		return err
	}
	if configEnclaveProposal(proposed) {
		if err := state.checkEnclaveProposal(statement, proposed); err != nil {
			return err
		}
		statement.proposalKind = bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE
		statement.proposed = proposed
		return nil
	}
	targets, _ := configStatementTargets(state, proposed)
	proposer := statement.signers[0]
	if err := configCheckRoleRightsSigner(proposed, proposer); err != nil {
		return err
	}
	statement.proposalKind = bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY
	if proposer.Kind == ConfigSignerRecovery {
		kind, err := state.recoveryProposalKind(proposer, proposed)
		if err != nil {
			return err
		}
		if kind == bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY && len(state.countedAt(statement.signers, targets, statement.timeMs)) != 1 {
			return fmt.Errorf("%w: the recovery key counts for no k of %s", ErrConfigAuthority, proposed.signedType)
		}
		statement.proposalKind = kind
		statement.proposed = proposed
		return nil
	}
	if len(state.countedAt(statement.signers, targets, statement.timeMs)) != 1 {
		// their own recovery code alone, which waits for all k (config_recovery_ask.go)
		if err := state.checkCodeAsk(proposed); err != nil {
			return err
		}
		statement.proposed = proposed
		return nil
	}
	if state.completesAt(proposed, targets) {
		if err := configCheckStatement(state, proposed); err != nil {
			return err
		}
		statement.completes = proposed
		return nil
	}
	statement.proposed = proposed
	return nil
}

// An AuthorityProposal's effect: the proposed statement's at completion, else an open proposal, its row holding its
// kind and, for a recovery key's, its window from this entry.
func configApplyProposal(next *configStateBuilder, statement *configStatement) error {
	if statement.completes != nil {
		return configApplyStatement(next, statement.completes, false)
	}
	if statement.proposed == nil {
		return fmt.Errorf("%w: a proposal neither complete nor open", ErrConfigRule)
	}
	proposal := statement.body.(*protocol.AuthorityProposal)
	proposer := statement.signers[0]
	kind := statement.proposalKind
	if kind == bridge.ProposalKind_PROPOSAL_KIND_UNSPECIFIED {
		kind = bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY
	}
	row := &bridge.ProposalRow{
		ProposalId:    bytes.Clone(statement.id[:]),
		StatementType: proposal.GetStatementType(),
		Statement:     bytes.Clone(proposal.GetStatement()),
		ProposedAt:    statement.n,
		NotAfterMs:    statement.header.GetNotAfterMs(),
		Signers:       []*bridge.ProposalSigner{{Signer: proposer.RowsSigner(), At: statement.n}},
		Kind:          uint32(kind),
	}
	if proposer.Kind == ConfigSignerRecovery {
		row.WindowEntry, row.WindowTimeMs = statement.n, statement.timeMs
	}
	next.putProposal(&configProposal{id: statement.id, row: row, statement: statement.proposed})
	configBeginOwnerRecovery(next, statement.id)
	return nil
}

// An AuthorityCosign at state: its proposal open and unexpired, and by kind: for k of n a further counted signer, the
// k-th completing it unless Recovery's window holds it, where the proposed statement's rule must hold at this state; for
// a recovery-scoped admission one admission signer's device, which completes it; for an enclave's admission, under the
// enclaves feature, one admission signer's device that has not signed it, which completes it where the enclave rule
// takes the sponsor's and the cosigner's signatures together.
func configCheckCosign(state *ConfigState, statement *configStatement) error {
	cosign := statement.body.(*protocol.AuthorityCosign)
	if len(cosign.GetProposalId()) != sha256.Size {
		return fmt.Errorf("%w: a proposal_id of %d bytes", ErrConfigRule, len(cosign.GetProposalId()))
	}
	proposal := state.proposals[[sha256.Size]byte(cosign.GetProposalId())]
	if proposal == nil || !proposal.open(statement.timeMs) {
		return fmt.Errorf("%w: no open proposal with this id", ErrConfigRule)
	}
	cosigner := statement.signers[0]
	if state.recordedFeatureOn(AuthFeatureTeamRoles) && state.cosignsOwnerRecovery(proposal, cosigner) {
		return fmt.Errorf("%w: a recovery key's cosign of an Owner's recovery", ErrConfigAuthority)
	}
	targets, _ := configStatementTargets(state, proposal.statement)
	proposed := *proposal.statement
	proposed.signers = append(slices.Clone(proposal.statement.signers), cosigner)
	proposed.n, proposed.timeMs = statement.n, statement.timeMs
	admissionSigner := func() bool {
		_, ok := state.anyMemberDevice([]ConfigSigner{cosigner}, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
			return !(targets.HasSidecar && signerId == targets.SidecarId) && state.Rights(memberId).Has(MemberRightDevices)
		})
		return ok
	}
	switch bridge.ProposalKind(proposal.row.GetKind()) {
	case bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED:
		if !admissionSigner() {
			return fmt.Errorf("%w: a recovery-scoped admission takes an admission signer's cosign", ErrConfigAuthority)
		}
		if err := configCheckStatement(state, &proposed); err != nil {
			return err
		}
		statement.completes = &proposed
		return nil
	case bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE:
		if err := state.RequireAuthFeature(AuthFeatureEnclaves, statement.n); err != nil {
			return err
		}
		signed := slices.ContainsFunc(proposal.statement.signers, func(signer ConfigSigner) bool {
			return signer.Kind == ConfigSignerSidecar && cosigner.Kind == ConfigSignerSidecar && signer.SidecarId == cosigner.SidecarId
		})
		if signed || !admissionSigner() {
			return fmt.Errorf("%w: an enclave's admission takes an Owner's, Admin's or IT admin's device's cosign", ErrConfigAuthority)
		}
		// the enclave rule judges both signatures at this state: the sponsor's config_signer device, and with self_admit
		// off an Owner's or Admin's device beside it (config_enclave.go)
		if err := configCheckStatement(state, &proposed); err != nil {
			return err
		}
		statement.completes = &proposed
		return nil
	case bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY:
	default:
		// a kind this verifier judges no cosign of: the reserved restored kinds, 3 and 4 (QD-1034), which no row a
		// verifier opens holds
		return fmt.Errorf("%w: a cosign of a proposal of kind %d", ErrConfigRule, proposal.row.GetKind())
	}
	if err := configCheckRoleRightsSigner(proposal.statement, cosigner); err != nil {
		return err
	}
	member, counted := state.countedMember(cosigner, targets, statement.timeMs)
	if !counted {
		return fmt.Errorf("%w: the cosigner is no counted signer for %s", ErrConfigAuthority, proposal.statement.signedType)
	}
	if slices.Contains(state.countedAt(proposal.statement.signers, targets, statement.timeMs), member) {
		// their count once, but an Owner whose other device signed without being theirs yet still signs as Owner
		before := *proposal.statement
		before.timeMs = statement.timeMs
		if !state.recordedFeatureOn(AuthFeatureTeamRoles) || !state.lacksOwner(&before) || state.lacksOwner(&proposed) {
			return fmt.Errorf("%w: the cosigner's member already counts", ErrConfigAuthority)
		}
	}
	if !proposal.windowed() && cosigner.Kind != ConfigSignerRecovery && state.completesAt(&proposed, targets) {
		if err := configCheckStatement(state, &proposed); err != nil {
			return err
		}
		statement.completes = &proposed
		return nil
	}
	statement.proposed = &proposed
	return nil
}

// An AuthorityCosign's effect: one more signer in its proposal's row, a recovery key's restarting its window; at
// completion the proposal closes and the proposed statement takes effect here. A proposal not open on the state being
// built, as a base's new rows may leave it, takes no cosign and the effect ends there.
func configApplyCosign(next *configStateBuilder, statement *configStatement) error {
	proposalId := [sha256.Size]byte(statement.body.(*protocol.AuthorityCosign).GetProposalId())
	proposal := next.proposal(proposalId)
	if proposal == nil || proposal.closedAt != 0 {
		return fmt.Errorf("%w: the proposal is not open here", ErrConfigRule)
	}
	proposed := statement.proposed
	if statement.completes != nil {
		proposed = statement.completes
	}
	if proposed == nil {
		return fmt.Errorf("%w: a cosign neither complete nor open", ErrConfigRule)
	}
	cosigner := statement.signers[0]
	row := proto.Clone(proposal.row).(*bridge.ProposalRow)
	row.Signers = append(row.Signers, &bridge.ProposalSigner{Signer: cosigner.RowsSigner(), At: statement.n})
	if cosigner.Kind == ConfigSignerRecovery {
		row.WindowEntry, row.WindowTimeMs = statement.n, statement.timeMs
	}
	updated := &configProposal{id: proposalId, row: row, statement: proposed}
	if statement.completes != nil {
		updated.closedAt, updated.closed = statement.n, ConfigProposalCompleted
		next.putProposal(updated)
		return configApplyStatement(next, statement.completes, false)
	}
	next.putProposal(updated)
	return nil
}

// Whether any signer is a standing member device that passes config_signer's row half (configRowSigner: not read_only,
// no bit 3), at timeMs, and also passes accept, which sees its row, member and role. The first such signer comes back
// for the rows that keep one. Every admission signer and every other one-signature right of §7.9's reads it, so an
// agents' enclave signs none of them (DESIGN-COMPUTE §16.6).
func (self *ConfigState) anyMemberDevice(signers []ConfigSigner, timeMs int64, accept func(signerId Id, memberId Id, role bridge.MemberRole) bool) (ConfigSigner, bool) {
	for _, signer := range signers {
		if signer.Kind != ConfigSignerSidecar {
			continue
		}
		row, signs := self.signingSidecar(signer.SidecarId, timeMs)
		if !signs || !configRowSigner(row) {
			continue
		}
		memberId, _ := configRowMember(row)
		if accept(signer.SidecarId, memberId, self.members[memberId].GetRole()) {
			return signer, true
		}
	}
	return ConfigSigner{}, false
}

// DESIGN-COMPUTE §16.6's config_signer, the half §7.9's rows show: a member device (untagged, not ephemeral, and no
// paired device, bit 5, which signs and counts toward k of n for nothing: §7.9's pair row), not read_only, and no agents'
// enclave's incarnation (bit 3). Consent, which these rows do not carry, the AclState's checks
// read where they read it (acl_compute_predicates.go).
func configRowSigner(row *bridge.SidecarRow) bool {
	return configRowMemberDevice(row) && !configRowReadOnly(row) && !configRowEnclave(row)
}

// Whether a role may admit and revoke devices with one signature: an Owner's, Admin's or IT admin's (§7.5).
func configRoleAdmits(role bridge.MemberRole) bool {
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
		return true
	}
	return false
}

// Whether a role signs MemberAdmit and MemberRevoke alone: an Owner's or an Admin's (§7.9's records).
func configRoleAdmitsMembers(role bridge.MemberRole) bool {
	return role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_ADMIN
}
