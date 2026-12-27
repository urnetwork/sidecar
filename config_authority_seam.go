// The real SidecarAuthority (CORE-M2-01's seam, C-10): §5's device acts read §7.9's verified state through it, and
// TEAM-M2-10's ConfigClient supplies it, replacing sidecartest.FakeAuthority with no CORE code changed. Each answer is
// ConfigState's own, the one definition: an admission is its row; a member's devices its untagged admissions; consent
// §8.5's one predicate (AclState.ConsentedFor); a binding, the presence rule, live keys and the cascade the state's;
// and each applied entry reaches AddEntryCallback once, from the client's one follower.
//
// It also answers SidecarAuthorityCatchUp (a follow now), SidecarIndexerAuthority (§7.9's IndexerSet) and
// SidecarAuthorityProposals, DESIGN-DETAILS 5.7's PendingProposal and Settings, which CORE-M3-03's acts watch a k-of-n
// proposal and read self_admit by. The last is an interface beside SidecarAuthority rather than two more methods on it,
// so CORE's other implementers, its tests' fakes, keep compiling; an authority without it holds no proposal. So is
// SidecarAdmissionAuthority, which says who may admit a new device (owner decision 110).
//
// Every answer is a copy the caller may keep. Before the client reads its first state, every answer is empty and the
// pin is (0, A_0). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an authority answers of §7.9's open proposals and the settings a verifier judges by (DESIGN-DETAILS 5.7's
// SidecarAuthority line). Optional beside SidecarAuthority.
type SidecarAuthorityProposals interface {
	// The row of a proposal open at the newest state, as ProjectionRows carries it; nil for one closed, expired or
	// unknown.
	PendingProposal(proposalId []byte) *bridge.ProposalRow
	// The ServiceSettings values every verifier judges by (ProjectionRows.settings): self_admit and scim_signer.
	Settings() *bridge.ProjectionSettings
}

// What an authority says of a recovery code that others still have to sign (config_recovery_ask.go). Optional beside
// SidecarAuthority: without it none is known to wait.
type SidecarAuthorityCodes interface {
	// The hash of its signing key, nil for none: the newest that a device of the member's own proposed.
	WaitingRecoveryKey(memberId Id) []byte
	// Whether the member can't ask for one before the team's own roles are turned on.
	CodeNeedsTeamRoles(memberId Id) bool
}

// Whether an authority's log carried one statement at an entry, for who has to know that what the state shows is that
// statement's doing and no other's. Optional beside SidecarAuthority; one without it can't say so.
type SidecarAuthorityEntries interface {
	// Whether entry n is the statement of that id (bridge.SignedBytesSha256 of its purpose, type and body), or a cosign or
	// the activation of the proposal of that id. False for an entry this device no longer holds, unless the state still
	// names the statement's position.
	EntryCarries(n uint64, statementId []byte) bool
}

// An authority's role for memberId, false where it names none.
func sidecarMemberRole(authority SidecarAuthority, memberId Id) (bridge.MemberRole, bool) {
	members, ok := authority.(interface {
		MemberRole(memberId Id) (bridge.MemberRole, bool)
	})
	if !ok {
		return 0, false
	}
	return members.MemberRole(memberId)
}

// The Recovery values an authority's verifier judges activations by (ConfigRecoverySettings), which a device shows a
// pending recovery's window from. Optional beside SidecarAuthority; one without it is read at the defaults.
type SidecarAuthorityRecovery interface {
	RecoverySettings() *ConfigRecoverySettings
}

// Cascade by who signs the revocation, since one that no Owner signs leaves an Owner's recovery code in effect. Optional
// beside SidecarAuthority; one without it is read as if an Owner signed.
type SidecarAuthorityCascadeBy interface {
	CascadeBy(signerIds []Id, targetId Id, sinceN uint64) ([]DeviceRevokeItem, error)
}

// CascadeBy of an authority, or its Cascade where it knows no signers.
func sidecarAuthorityCascadeBy(authority SidecarAuthority, signerIds []Id, targetId Id, sinceN uint64) ([]DeviceRevokeItem, error) {
	if by, ok := authority.(SidecarAuthorityCascadeBy); ok {
		return by.CascadeBy(signerIds, targetId, sinceN)
	}
	return authority.Cascade(targetId, sinceN)
}

// Who may stop a waiting recovery and whether it needs nobody else (ConfigState.RecoveryRule). Optional beside
// SidecarAuthority; one without it can't say so.
type SidecarAuthorityRecoveryRule interface {
	RecoveryRule(proposalId []byte) SidecarRecoveryRule
}

// RecoveryRule of an authority, zero where it can't say.
func sidecarAuthorityRecoveryRule(authority SidecarAuthority, proposalId []byte) SidecarRecoveryRule {
	if rule, ok := authority.(SidecarAuthorityRecoveryRule); ok {
		return rule.RecoveryRule(proposalId)
	}
	return SidecarRecoveryRule{}
}

// When the window that began at windowTimeMs is over by the authority's Recovery values; the zero time for none.
func sidecarAuthorityWindowEnd(authority SidecarAuthority, windowTimeMs int64) time.Time {
	if windowTimeMs == 0 {
		return time.Time{}
	}
	return time.UnixMilli(windowTimeMs).Add(sidecarAuthorityRecoverySettings(authority).Window)
}

// The Recovery values of an authority: its own, or the defaults where it names none.
func sidecarAuthorityRecoverySettings(authority SidecarAuthority) *ConfigRecoverySettings {
	if recovery, ok := authority.(SidecarAuthorityRecovery); ok {
		if settings := recovery.RecoverySettings(); settings != nil {
			return settings
		}
	}
	return DefaultConfigRecoverySettings()
}

// The authority a ConfigClient's verified state gives.
type ConfigAuthority struct {
	client *ConfigClient
	// the state it answers from in place of the client's, past an activation the client refused (PastRefusal)
	past *ConfigState
}

// A veto this device signed itself, held against the activation it was to prevent (ConfigClient.HoldOwnVeto). Optional
// beside SidecarAuthority.
type SidecarVetoAuthority interface {
	HoldOwnVeto(signedVeto []byte, late bool) error
}

// What an authority that refuses a recovery knows past it: the revocation of the recovered device, which reverses it, is
// derived there, since the state before names no such device (§7.9's precedence row). Optional beside SidecarAuthority.
type SidecarRefusalAuthority interface {
	// Nil while nothing is refused.
	PastRefusal() SidecarAuthority
}

// What the authority judges by: the state it was made at where it has one, else the client's newest.
func (self *ConfigAuthority) state() *ConfigState {
	if self.past != nil {
		return self.past
	}
	return self.client.State()
}

// Hands this device's own signed veto to the config client, which holds it.
func (self *ConfigAuthority) HoldOwnVeto(signedVeto []byte, late bool) error {
	return self.client.HoldOwnVeto(signedVeto, late)
}

// See SidecarRefusalAuthority.
func (self *ConfigAuthority) PastRefusal() SidecarAuthority {
	past := self.client.refusedState()
	if past == nil {
		return nil
	}
	return &ConfigAuthority{client: self.client, past: past}
}

// SidecarAuthorityCatchUp is declared on the legs that run §6's RPC alone, so it is not named here; CatchUp below
// meets it there.
var (
	_ SidecarAuthority          = (*ConfigAuthority)(nil)
	_ SidecarIndexerAuthority   = (*ConfigAuthority)(nil)
	_ SidecarAuthorityProposals = (*ConfigAuthority)(nil)
	_ SidecarAuthorityRecovery  = (*ConfigAuthority)(nil)
	_ SidecarAuthorityEntries   = (*ConfigAuthority)(nil)
	_ SidecarAdmissionAuthority = (*ConfigAuthority)(nil)

	_ SidecarAuthorityRecoveryRule = (*ConfigAuthority)(nil)
	_ SidecarAuthorityCascadeBy    = (*ConfigAuthority)(nil)
	_ SidecarAuthorityMerges       = (*ConfigAuthority)(nil)
	_ SidecarRemovalAuthority      = (*ConfigAuthority)(nil)
	_ SidecarVetoAuthority         = (*ConfigAuthority)(nil)
	_ SidecarRefusalAuthority      = (*ConfigAuthority)(nil)
)

// The authority over this client's verified state, which a host installs with Sidecar.InstallAuthority.
func (self *ConfigClient) Authority() *ConfigAuthority {
	return &ConfigAuthority{client: self}
}

// The newest verified (n, A_n); (0, A_0) before the first read.
func (self *ConfigAuthority) Pin() *bridge.AuthPin {
	if self.past != nil {
		return self.past.Pin()
	}
	if pin := self.client.Pin(); pin != nil {
		return pin
	}
	genesisChain := self.client.args.GenesisChain
	return &bridge.AuthPin{Version: 0, Chain: genesisChain[:]}
}

// The sidecar's admission row, revoked tombstones included; nil for one no SidecarAdmit names.
func (self *ConfigAuthority) Admission(sidecarId Id) *AclSidecar {
	state := self.state()
	if state == nil {
		return nil
	}
	return configCloneAclSidecar(state.Sidecar(sidecarId))
}

// Reads the published admission for a hash comparison.
func (self *ConfigAuthority) admissionForKeyHash(sidecarId Id) *AclSidecar {
	return self.state().admissionForKeyHash(sidecarId)
}

// Whether sidecarId's signed removal verified here: ConfigClient.Removed.
func (self *ConfigAuthority) Removed(sidecarId Id) bool {
	return self.client.Removed(sidecarId)
}

// Verifies and keeps the removal a refusal carried: ConfigClient.TakeRemoval.
func (self *ConfigAuthority) TakeRemoval(ctx context.Context, sidecarId Id, entryBytes []byte) error {
	return self.client.TakeRemoval(ctx, sidecarId, entryBytes)
}

// Copies the verified row for a hash comparison. The Genesis supplies the owner's key if its row has no hash.
func (self *ConfigState) admissionForKeyHash(sidecarId Id) *AclSidecar {
	if self == nil {
		return nil
	}
	admission := self.sidecarAdmission(sidecarId)
	if admission != nil && len(admission.Row.GetIdentityKeySha256()) == 0 {
		admission.IdentityKey = self.IdentityKey(sidecarId)
	}
	return configCloneAclSidecar(admission)
}

// Reads only the admission row where the authority offers that view. Other authorities supply their existing view.
// An adapter that selects a different log for Admission also selects it in this view.
func admissionForKeyHash(authority SidecarAuthority, sidecarId Id) *AclSidecar {
	if reader, ok := authority.(interface{ admissionForKeyHash(Id) *AclSidecar }); ok {
		return reader.admissionForKeyHash(sidecarId)
	}
	return authority.Admission(sidecarId)
}

// Whether sidecarId started the log and is alone in it: the Genesis names it first, and no entry admitted another
// person's device or one more of its member's, a paired one included. Each device of a Community network starts with such
// a log (storage_island.go), so being in it says nothing of anybody having let the device in.
func (self *ConfigAuthority) foundedAlone(sidecarId Id) bool {
	return self.client.State().foundedAlone(sidecarId)
}

// ConfigAuthority.foundedAlone at this state, false for none.
func (self *ConfigState) foundedAlone(sidecarId Id) bool {
	if !self.founded(sidecarId) {
		return false
	}
	for otherId, row := range self.sidecars {
		if _, untagged := configRowMember(row); otherId != sidecarId && untagged && !row.GetEphemeral() {
			return false
		}
	}
	return true
}

// Whether sidecarId started the log, whoever is in it by now. false for no state.
func (self *ConfigState) founded(sidecarId Id) bool {
	return self != nil && bytes.Equal(self.genesis.GetOwnerSidecarId(), sidecarId.Bytes())
}

// Asks an authority whether the sidecar founded alone. One that can't say reads no log of its own device's.
func foundedAlone(authority SidecarAuthority, sidecarId Id) bool {
	reader, ok := authority.(interface{ foundedAlone(Id) bool })
	return ok && reader.foundedAlone(sidecarId)
}

// Every sidecar whose untagged admission names memberId, revoked ones included, in id order.
func (self *ConfigAuthority) MemberDevices(memberId Id) []*AclSidecar {
	devices := []*AclSidecar{}
	state := self.state()
	if state == nil {
		return devices
	}
	for _, sidecarId := range state.SidecarIds() {
		if rowMemberId, untagged := configRowMember(state.SidecarRow(sidecarId)); untagged && rowMemberId == memberId {
			if admission := state.Sidecar(sidecarId); admission != nil {
				devices = append(devices, configCloneAclSidecar(admission))
			}
		}
	}
	return devices
}

// §8.5's consented(d, M), ACL's one predicate.
func (self *ConfigAuthority) Consented(sidecarId Id, memberId Id) bool {
	state := self.state()
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.ConsentedFor(sidecarId, memberId)
}

// The member's recovery binding in effect; nil for none.
func (self *ConfigAuthority) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	state := self.state()
	if state == nil {
		return nil
	}
	binding := state.CurrentBinding(memberId)
	if binding == nil {
		return nil
	}
	return proto.Clone(binding).(*bridge.RecoveryBindingRow)
}

// Whether §7.9's presence row covers the statement as signed by its signer, from the log.
func (self *ConfigAuthority) PresenceRequired(statement *SidecarStatement) bool {
	state := self.state()
	return state != nil && state.PresenceRequired(statement)
}

// The presence keys the sidecar registered that are live at the newest state.
func (self *ConfigAuthority) LiveKeys(sidecarId Id) []*bridge.KeyRow {
	keys := []*bridge.KeyRow{}
	state := self.state()
	if state == nil {
		return keys
	}
	for _, key := range state.LiveKeys(sidecarId) {
		keys = append(keys, proto.Clone(key).(*bridge.KeyRow))
	}
	return keys
}

// The member's keys of purpose live at the newest state, by key_id: the state's LiveMemberKeys.
func (self *ConfigAuthority) LiveMemberKeys(memberId Id, purpose bridge.KeyPurpose) []*bridge.KeyRow {
	keys := []*bridge.KeyRow{}
	state := self.state()
	if state == nil {
		return keys
	}
	for _, key := range state.LiveMemberKeys(memberId, purpose) {
		keys = append(keys, proto.Clone(key).(*bridge.KeyRow))
	}
	return keys
}

// The state's RecoveryRule.
func (self *ConfigAuthority) RecoveryRule(proposalId []byte) SidecarRecoveryRule {
	state := self.state()
	if state == nil {
		return SidecarRecoveryRule{}
	}
	return state.RecoveryRule(proposalId)
}

// What a compromise revocation of targetId from sinceN parks and voids, and what stands, where an Owner signs it: the
// state's CascadePlan.
func (self *ConfigAuthority) Cascade(targetId Id, sinceN uint64) ([]DeviceRevokeItem, error) {
	state := self.state()
	if state == nil {
		return nil, ErrConfigClientClosed
	}
	plan, err := state.CascadePlan(targetId, sinceN)
	if err != nil {
		return nil, err
	}
	return plan.Items(), nil
}

// Cascade where these devices sign it: the state's CascadePlanBy.
func (self *ConfigAuthority) CascadeBy(signerIds []Id, targetId Id, sinceN uint64) ([]DeviceRevokeItem, error) {
	state := self.state()
	if state == nil {
		return nil, ErrConfigClientClosed
	}
	plan, err := state.CascadePlanBy(signerIds, targetId, sinceN)
	if err != nil {
		return nil, err
	}
	return plan.Items(), nil
}

// See SidecarAuthorityMerges.
func (self *ConfigAuthority) HostedStoreMerges() []ConfigHostedMerge {
	state := self.state()
	if state == nil {
		return nil
	}
	return state.HostedStoreMerges()
}

// See SidecarAuthorityMerges.
func (self *ConfigAuthority) RepoStands(repoId Id) (protocol.RepoKind, bool) {
	state := self.state()
	if state == nil {
		return protocol.RepoKind_REPO_KIND_UNSPECIFIED, false
	}
	acl, err := state.Acl()
	if err != nil {
		// counted, by no kind of its own, rather than left out
		return protocol.RepoKind_REPO_KIND_UNSPECIFIED, true
	}
	row := acl.Repo(repoId)
	deletion := row.GetDeletion()
	return row.GetKind(), row != nil && (deletion == nil || deletion.GetRestoredAt() != 0)
}

// The first entry timed at or after lostAt, and its time; false when none is. A log keeps its entries from its retention
// point on, days at most, so a loss from before them has the position after the newest entry this device knows to be
// older, with no time: a since_n later than the loss would leave standing whatever a thief signed in between. It waits
// for no follow: a person reports a stolen device while the log's holder is away too.
func (self *ConfigAuthority) ProposedSince(lostAt time.Time) (uint64, time.Time, bool) {
	log := self.client.configLog.Load()
	if log == nil {
		return 0, time.Time{}, false
	}
	return log.proposedSince(lostAt.UnixMilli())
}

// Calls callback with each entry applied from now on; the answer removes it.
func (self *ConfigAuthority) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	return self.client.AddEntryCallback(callback)
}

// A follow now, answering once it ran.
func (self *ConfigAuthority) CatchUp(ctx context.Context) error {
	return self.client.CatchUp(ctx)
}

// The verified state at the log's end, see ConfigClient.newestState.
func (self *ConfigAuthority) newestState(ctx context.Context) (*ConfigState, error) {
	return self.client.newestState(ctx)
}

// The IndexerSet designations naming sidecarId that stand.
func (self *ConfigAuthority) IndexerDesignations(sidecarId Id) []SidecarIndexerDesignation {
	state := self.state()
	if state == nil {
		return nil
	}
	return state.IndexerDesignations(sidecarId)
}

// The row of a proposal open at the newest state; nil for one closed, expired or unknown.
func (self *ConfigAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	state := self.state()
	if state == nil || len(proposalId) != sha256.Size {
		return nil
	}
	proposal := state.proposals[[sha256.Size]byte(proposalId)]
	if proposal == nil || !proposal.open(state.timeMs) {
		return nil
	}
	return proto.Clone(proposal.row).(*bridge.ProposalRow)
}

// See SidecarAuthorityCodes; none before the first read.
func (self *ConfigAuthority) WaitingRecoveryKey(memberId Id) []byte {
	state := self.state()
	if state == nil {
		return nil
	}
	return state.WaitingRecoveryKey(memberId)
}

// See SidecarAuthorityCodes; false before the first read.
func (self *ConfigAuthority) CodeNeedsTeamRoles(memberId Id) bool {
	state := self.state()
	return state != nil && state.codeNeedsTeamRoles(memberId)
}

// What signerId's signature is worth on an admission of sidecarId under memberId; nothing before the first read.
func (self *ConfigAuthority) AdmissionSigning(signerId Id, sidecarId Id, memberId Id) SidecarAdmissionSigning {
	state := self.state()
	if state == nil {
		return SidecarAdmissionSigning{}
	}
	return state.AdmissionSigning(signerId, sidecarId, memberId)
}

// The member's role at the newest state, false for one it does not hold and before the first read.
func (self *ConfigAuthority) MemberRole(memberId Id) (bridge.MemberRole, bool) {
	state := self.state()
	if state == nil {
		return bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED, false
	}
	member := state.Member(memberId)
	return member.GetRole(), member != nil
}

// What signerId's signature is worth on a MemberAdmit that gives memberId role; nothing before the first read.
func (self *ConfigAuthority) MemberAdmitSigning(signerId Id, memberId Id, role bridge.MemberRole) SidecarAdmissionSigning {
	state := self.state()
	if state == nil {
		return SidecarAdmissionSigning{}
	}
	return state.MemberAdmitSigning(signerId, memberId, role)
}

// The admissions that wait for further signers, oldest first.
func (self *ConfigAuthority) AdmissionProposals() []*SidecarAdmissionProposal {
	state := self.state()
	if state == nil {
		return nil
	}
	return state.AdmissionProposals()
}

// The Recovery values this client's log judges activations by.
func (self *ConfigAuthority) RecoverySettings() *ConfigRecoverySettings {
	return self.client.logSettings.recovery()
}

// The ServiceSettings values every verifier judges by.
func (self *ConfigAuthority) Settings() *bridge.ProjectionSettings {
	state := self.state()
	if state == nil {
		return &bridge.ProjectionSettings{}
	}
	return proto.Clone(state.Settings()).(*bridge.ProjectionSettings)
}

// A copy of an admission sharing nothing with the state, nil for nil.
func configCloneAclSidecar(admission *AclSidecar) *AclSidecar {
	if admission == nil {
		return nil
	}
	clone := *admission
	clone.IdentityKey = bytes.Clone(admission.IdentityKey)
	clone.TagIds = append([]Id(nil), admission.TagIds...)
	if admission.Row != nil {
		clone.Row = proto.Clone(admission.Row).(*bridge.SidecarRow)
	}
	return &clone
}
