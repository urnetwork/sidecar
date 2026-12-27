// §7.9's RecoveryVeto and the precedence of a veto a device holds off the log (D-TEAM-21):
//
//	valid veto  a RecoveryVeto whose entry lies between the proposal's entry o and its activation a, or one a device
//	              holds (signed, or verified in HeadCheck) whose at.version is >= o and < a, either signed by an
//	              AdminSet member's admitted device, never the proposed device or a read_only one, and countersigned
//	              as the presence row asks. An Owner's own recovery takes an Owner's device, the person's own among
//	              them, that its person agreed to (owner decision 1343; config_recovery_owner.go): an Admin is told of
//	              it and can't stop it. By a device that a code of the person's let in it is valid and closes nothing: the
//	              recovery then takes its signatures (owner decision 1376). It counts on the log alone, and no device
//	              holds it
//	precedence  a device that held a valid veto before it applied a refuses the activation: its log forks at a; one
//	              that first verifies the veto after a only alarms
//	late        a veto this device signed once it had the whole window to sign one, by its own clock, came too late:
//	              its log applies a, and the device alarms
//	reversal    a log that refused a goes on once the log past a undid what a changed: configHeldVeto.undone
//	nothing to reverse
//	            an activation that changes nothing a later entry could undo is applied, and the device alarms: nobody
//	              could ever end its refusal, so whoever holds a recovery key could stop a device for good
//
// A veto on the log closes the proposal at its position, at every reader alike. HoldVeto is the device's side: the
// device's own signed vetoes and the ones PROTO's HeadCheck gossips are each verified and held here, so the log that
// applies the activation is the one that forks. The follower keeps them over a restart, looks past a for the reversal
// and lets go of each once it is settled (config_client_veto.go).
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A veto a device holds names a proposal the log already activated: it only alarms (§7.9's precedence row).
var ErrConfigVetoLate = errors.New("config veto after its proposal's activation")

// A peer's veto past the count this reader holds of its signer's (ConfigClientSettings.MaxHeldVetoCount).
var ErrConfigVetoesFull = errors.New("config vetoes held at their count")

// Registers RecoveryVeto's rule.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_RECOVERY_VETO,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckRecoveryVeto,
		apply:      configApplyRecoveryVeto,
	})
}

// The open proposal a veto names, held by Recovery's window, and the device it would admit, if it admits one.
func (self *ConfigState) vetoedProposal(veto *protocol.RecoveryVeto, timeMs int64) (*configProposal, *Id, error) {
	if len(veto.GetProposalId()) != sha256.Size {
		return nil, nil, fmt.Errorf("%w: a proposal_id of %d bytes", ErrConfigRule, len(veto.GetProposalId()))
	}
	proposal := self.proposals[[sha256.Size]byte(veto.GetProposalId())]
	if proposal == nil || !proposal.open(timeMs) || !proposal.windowed() {
		return nil, nil, fmt.Errorf("%w: a veto of no proposal a window holds open", ErrConfigRule)
	}
	if admit, ok := proposal.statement.body.(*protocol.SidecarAdmit); ok {
		if admission, err := configSidecarAdmission(admit); err == nil {
			return proposal, &admission.sidecarId, nil
		}
	}
	return proposal, nil, nil
}

// A RecoveryVeto: of an open proposal Recovery's window holds, by one standing member device of an AdminSet member, or of
// the person whose recovery it is where a right by an own role holds it there (memberProtected), not read_only, the
// subject's other devices included, never the device the proposal admits. An Owner's own recovery takes an Owner's
// device (ownerVetoes); a veto that stands in a log from before that rule stays one.
func configCheckRecoveryVeto(state *ConfigState, statement *configStatement) error {
	veto := statement.body.(*protocol.RecoveryVeto)
	proposal, proposedId, err := state.vetoedProposal(veto, statement.timeMs)
	if err != nil {
		return err
	}
	if len(statement.signers) != 1 {
		return fmt.Errorf("%w: a veto takes one device's signature", ErrConfigSigner)
	}
	if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		own := slices.ContainsFunc(proposal.statement.signers, func(signer ConfigSigner) bool {
			return signer.Kind == ConfigSignerRecovery && signer.MemberId == memberId
		})
		return (configRoleInAdminSet(role) || own && state.GivenRights(memberId) != 0) && (proposedId == nil || signerId != *proposedId)
	}); !ok {
		return fmt.Errorf("%w: a veto needs an AdminSet member's admitted device", ErrConfigAuthority)
	}
	if state.recordedFeatureOn(AuthFeatureTeamRoles) && !state.ownerVetoes(proposal, statement.signers, statement.timeMs) {
		return fmt.Errorf("%w: a veto of an Owner's recovery", ErrConfigNeedsOwner)
	}
	if state.recordedFeatureOn(AuthFeatureTeamRoles) {
		if state.vetoesOwnRemoval(proposal, statement.signers, statement.timeMs) {
			return fmt.Errorf("%w: a veto by the device to remove, which an Owner's other device signed", ErrConfigAuthority)
		}
		if state.contests(proposal, statement.signers) && !proposal.row.GetAlone() {
			return fmt.Errorf("%w: the recovery takes its signatures already", ErrConfigRule)
		}
	}
	return nil
}

// A RecoveryVeto's effect: the proposal closes, vetoed, here, or goes in by its signatures from here where the veto only
// contests it.
func configApplyRecoveryVeto(next *configStateBuilder, statement *configStatement) error {
	proposalId := statement.body.(*protocol.RecoveryVeto).GetProposalId()
	if len(proposalId) != sha256.Size || next.proposal([sha256.Size]byte(proposalId)) == nil {
		return fmt.Errorf("%w: no such proposal", ErrConfigRule)
	}
	proposal := next.proposal([sha256.Size]byte(proposalId))
	if next.state.recordedFeatureOn(AuthFeatureTeamRoles) && next.state.contests(proposal, statement.signers) {
		next.setAlone(proposal, false)
		return nil
	}
	next.closeProposal([sha256.Size]byte(proposalId), statement.n, ConfigProposalVetoed)
	return nil
}

// One thing an activation changes of who holds what authority, by name (ConfigState.authorityFacts): what it was before
// the activation and what it is after, each empty where a state holds none.
type configAuthorityChange struct {
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// A valid veto this device holds off the log, with what its follower needs to know the activation, and the activation
// undone, in any later state, the proposal's own row gone from it.
type configHeldVeto struct {
	proposalId [sha256.Size]byte
	// the Signed RecoveryVeto as received, which HeadCheck gossips
	signed []byte
	// its at.version
	at uint64
	// signed by this device, not verified in HeadCheck
	own bool
	// the device that signed it, which signed names
	signerId Id
	// signed by this device once its window had run: it lets the activation by
	late bool
	// the member whose recovery key signed the proposal, and the device it would admit, nil for another statement
	memberId  Id
	sidecarId *Id
	// the recovery keys' hashes among the proposal's signers, which the row of a device it admitted names
	recoverySigners [][]byte
	// what its activation changes, judged when the veto was held and again where a log refuses the activation; none where
	// it takes no effect there
	changes []configAuthorityChange
	// the newest position this reader saw the activation reversed by, 0 for none: it refuses none at or before it. Under
	// configHeldVetoes' stateLock.
	passed uint64
}

// How much a held veto counts for against another of the same proposal: one in time, this device's own before a peer's,
// before a late one.
func (self *configHeldVeto) weight() int {
	switch {
	case self.late:
		return 0
	case self.own:
		return 2
	}
	return 1
}

// The vetoes a reader holds, one for each proposal, newest last. Every log a follower builds shares its follower's. Safe
// for concurrent use: a person's veto is held while the follower applies.
type configHeldVetoes struct {
	stateLock sync.Mutex
	held      []*configHeldVeto
}

// Holds veto, unless one that counts for as much is held for its proposal. A peer's past maxPeerCount of its signer's,
// where that is not 0, is refused, this device's own never: counted by signer, since one device's vetoes would else
// crowd out every other's. Answers whether anything changed.
func (self *configHeldVetoes) add(veto *configHeldVeto, maxPeerCount int) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	signerCount := 0
	for i, held := range self.held {
		if !held.own && held.signerId == veto.signerId {
			signerCount += 1
		}
		if held.proposalId != veto.proposalId {
			continue
		}
		if veto.weight() <= held.weight() {
			return false, nil
		}
		self.held = append(slices.Delete(slices.Clone(self.held), i, i+1), veto)
		return true, nil
	}
	if !veto.own && 0 < maxPeerCount && maxPeerCount <= signerCount {
		return false, ErrConfigVetoesFull
	}
	self.held = append(slices.Clone(self.held), veto)
	return true, nil
}

// Lets go of the vetoes drop says. Answers those it let go of.
func (self *configHeldVetoes) drop(drop func(veto *configHeldVeto) bool) []*configHeldVeto {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dropped, kept := []*configHeldVeto{}, []*configHeldVeto{}
	for _, held := range self.held {
		if drop(held) {
			dropped = append(dropped, held)
		} else {
			kept = append(kept, held)
		}
	}
	self.held = kept
	return dropped
}

// The held vetoes, newest last. The caller must not change them.
func (self *configHeldVetoes) all() []*configHeldVeto {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held
}

// The veto held of a proposal, nil for none.
func (self *configHeldVetoes) of(proposalId []byte) *configHeldVeto {
	for _, held := range self.all() {
		if bytes.Equal(held.proposalId[:], proposalId) {
			return held
		}
	}
	return nil
}

// Notes that by state every activation held against here and closed there is reversed, so none is refused up to it.
// Answers the proposals.
func (self *configHeldVetoes) pass(state *ConfigState) [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	proposalIds := [][]byte{}
	for _, held := range self.held {
		if held.settled(state) {
			held.passed = max(held.passed, state.n)
			if !held.late {
				proposalIds = append(proposalIds, bytes.Clone(held.proposalId[:]))
			}
		}
	}
	return proposalIds
}

// Whether the proposal's activation at n is one this reader refused and saw reversed.
func (self *configHeldVetoes) reversed(proposalId []byte, n uint64) bool {
	held := self.of(proposalId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return held != nil && !held.late && held.reversible() && n <= held.passed
}

// Judges what the proposal's activation changes again, at the state it takes effect on: the one a reversal goes back to.
// Answers the veto as held from here on, nil for one no longer held.
func (self *configHeldVetoes) judge(proposalId []byte, changes []configAuthorityChange) *configHeldVeto {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, held := range self.held {
		if bytes.Equal(held.proposalId[:], proposalId) {
			judged := *held
			judged.changes = changes
			self.held = slices.Clone(self.held)
			self.held[i] = &judged
			return &judged
		}
	}
	return nil
}

// A recovery held against here whose activation stands, and where it took effect.
type configStandingRecovery struct {
	veto *configHeldVeto
	at   uint64
}

// The recoveries held against here whose activation stands in state, one past it, oldest veto first: until none does, a
// reader that refused one goes on through none.
func (self *configHeldVetoes) standing(state *ConfigState) []configStandingRecovery {
	recoveries := []configStandingRecovery{}
	for _, held := range self.all() {
		if held.late {
			continue
		}
		if proposal := state.proposals[held.proposalId]; proposal != nil {
			if proposal.closed == ConfigProposalActivated && !held.undone(state, proposal.closedAt) {
				recoveries = append(recoveries, configStandingRecovery{veto: held, at: proposal.closedAt})
			}
		} else if held.inForce(state) {
			recoveries = append(recoveries, configStandingRecovery{veto: held, at: held.foldedAt(state)})
		}
	}
	return recoveries
}

// The veto by which this reader refuses the proposal's activation at n, nil for none: held, in time, its at before n,
// and n past where it was seen reversed.
func (self *configHeldVetoes) refuses(proposalId []byte, n uint64) *configHeldVeto {
	held := self.of(proposalId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held == nil || held.late || n <= held.at || n <= held.passed {
		return nil
	}
	return held
}

// The veto by which this reader refuses state, a start's at a base past an activation it holds a veto of, whose
// proposal the rows name no more: nil for none.
func (self *configHeldVetoes) refusesState(state *ConfigState) *configHeldVeto {
	for _, held := range self.all() {
		if state.proposals[held.proposalId] == nil && self.refuses(held.proposalId[:], state.n) != nil && held.inForce(state) {
			return held
		}
	}
	return nil
}

// What a device, a key and a Delegation is among a state's authorityFacts.
const (
	configFactStanding = "standing"
	configFactEnded    = "ended"
)

// The names of a member's role and of their recovery binding among a state's authorityFacts start so.
const (
	configFactMemberPrefix  = "member/"
	configFactBindingPrefix = "binding/"
)

// Who holds what authority in the state, by name, as an activation can change it: the threshold, each member's role and
// recovery binding in effect, whether each device, key and Delegation stands, who is suspended, and the audit's readers.
func (self *ConfigState) authorityFacts() map[string]string {
	facts := map[string]string{"threshold": fmt.Sprint(self.threshold)}
	standing := func(ended uint64) string {
		if ended != 0 {
			return configFactEnded
		}
		return configFactStanding
	}
	for memberId, row := range self.members {
		facts[configFactMemberPrefix+memberId.String()] = row.GetRole().String()
		facts[configFactBindingPrefix+memberId.String()] = hex.EncodeToString(row.GetRecoveryKeySha256())
	}
	for sidecarId, row := range self.sidecars {
		facts[configSidecarFactName(sidecarId)] = standing(max(row.GetRevokedAt(), row.GetParkedAt()))
	}
	for keyId, row := range self.keys {
		facts["key/"+hex.EncodeToString([]byte(keyId))] = standing(row.GetRevokedAt())
	}
	for delegationId, row := range self.delegations {
		facts["delegation/"+hex.EncodeToString([]byte(delegationId))] = standing(row.GetEndedAt())
	}
	for _, suspension := range self.aclRows.GetSuspensions() {
		facts["suspension/"+hex.EncodeToString(suspension.GetSubject())] = configFactStanding
	}
	if optIn := self.aclRows.GetAudit().GetAuditOptIn(); 0 < len(optIn) {
		optInSha256 := sha256.Sum256(optIn)
		facts["audit"] = hex.EncodeToString(optInSha256[:])
	}
	return facts
}

// A device's name among a state's authorityFacts.
func configSidecarFactName(sidecarId Id) string {
	return "sidecar/" + sidecarId.String()
}

// What an activation of proposal at this state would change of its authorityFacts, by name; none where it would take no
// effect. Nothing is kept and no state changes. Safe beside the goroutine that applies.
func (self *ConfigState) activationChanges(proposal *configProposal) []configAuthorityChange {
	// a copy whose shared arrays end where its own do, so the build never writes into those the log appends to
	start := configCopyState(self)
	start.chains = slices.Clip(start.chains)
	start.ring = slices.Clip(start.ring)
	next := newConfigStateBuilder(start, self.n+1, self.chain, self.timeMs)
	next.closeProposal(proposal.id, self.n+1, ConfigProposalActivated)
	statement := *proposal.statement
	statement.n, statement.timeMs, statement.activated = self.n+1, self.timeMs, true
	if err := configApplyStatement(next, &statement, false); err != nil {
		return nil
	}
	before, after := self.authorityFacts(), next.finish().authorityFacts()
	changes := []configAuthorityChange{}
	for name, value := range after {
		if before[name] != value {
			changes = append(changes, configAuthorityChange{Name: name, Before: before[name], After: value})
		}
	}
	for name, value := range before {
		if _, stands := after[name]; !stands {
			changes = append(changes, configAuthorityChange{Name: name, Before: value})
		}
	}
	slices.SortFunc(changes, func(a configAuthorityChange, b configAuthorityChange) int {
		return strings.Compare(a.Name, b.Name)
	})
	return changes
}

// Whether the row is of a device revoked for compromise from a since_n at or before a, so that nothing it signed since
// stands (§7.9's precedence row).
func configRowCompromisedSince(row *bridge.SidecarRow, a uint64) bool {
	return row.GetRevokedAt() != 0 && row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE &&
		slices.ContainsFunc(row.GetCascades(), func(span *bridge.CascadeSpanRow) bool { return span.GetFrom() <= a })
}

// Whether a refusal waits for the change to be undone: not for the end of a device, a key or a Delegation, which no
// entry lifts, nor for a binding's, which its member replaces or not as they like, so nobody could end it. The end of
// the veto's own signer counts all the same: this device goes on past no recovery that ends it.
func (self *configHeldVeto) reversibleChange(change configAuthorityChange) bool {
	switch {
	case change.After == configFactEnded:
		return self.own && change.Name == configSidecarFactName(self.signerId)
	case strings.HasPrefix(change.Name, configFactBindingPrefix):
		return change.After != ""
	}
	return true
}

// Whether the proposal's activation is one the log can reverse: it admits a device, or changes anything else that a later
// entry can undo. One that is not is applied, since nobody could end its refusal.
func (self *configHeldVeto) reversible() bool {
	return self.sidecarId != nil || slices.ContainsFunc(self.changes, self.reversibleChange)
}

// Whether state, one past the proposal's activation at a, reversed it (§7.9's precedence row): the device it admitted is
// revoked for compromise from a since_n at or before a, or its row is gone; and nothing else it changed is as it left
// it, which only authority brings about, since another statement a recovery key signs waits out a window of its own. A
// member's role is back to what it was, or the member is gone; a recovery binding is any other, never again the one
// whose key signed the proposal.
func (self *configHeldVeto) undone(state *ConfigState, a uint64) bool {
	if self.sidecarId != nil {
		// by its row alone: an activation that finds the device paired already changes no fact of it
		if row := state.sidecars[*self.sidecarId]; row != nil && !configRowCompromisedSince(row, a) {
			return false
		}
	}
	var facts map[string]string
	for _, change := range self.changes {
		if self.sidecarId != nil && change.Name == configSidecarFactName(*self.sidecarId) || !self.reversibleChange(change) {
			continue
		}
		if facts == nil {
			facts = state.authorityFacts()
		}
		now := facts[change.Name]
		switch {
		case now == change.After:
			return false
		case strings.HasPrefix(change.Name, configFactMemberPrefix) && now != change.Before && now != "":
			return false
		}
	}
	return true
}

// Whether the proposal's activation holds in state, whose rows no longer name the proposal: the device it admitted
// stands there on a recovery key's signature, not revoked for compromise from its admission on; or, for another
// statement, whose entry no row names, all it changes that can be reversed is as it would leave it. False where the
// window closed with no activation, and where the log reversed one.
func (self *configHeldVeto) inForce(state *ConfigState) bool {
	if self.sidecarId != nil {
		row := state.sidecars[*self.sidecarId]
		return row != nil && !configRowCompromisedSince(row, row.GetAdmittedAt()) &&
			slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool {
				return slices.ContainsFunc(self.recoverySigners, func(key []byte) bool { return bytes.Equal(key, signer) })
			})
	}
	if !self.reversible() {
		return false
	}
	facts := state.authorityFacts()
	return !slices.ContainsFunc(self.changes, func(change configAuthorityChange) bool {
		return self.reversibleChange(change) && facts[change.Name] != change.After
	})
}

// Whether state has settled the veto's window: the proposal closed there or past its not_after, or its row gone. Never a
// state before the veto's at, as of a log kept from before the proposal, which names it not yet.
func (self *configHeldVeto) settled(state *ConfigState) bool {
	if state.n < self.at {
		return false
	}
	proposal := state.proposals[self.proposalId]
	return proposal == nil || !proposal.open(state.timeMs)
}

// The proposal as state holds it, or where state's base folded it closed, as the last state before that base did, while
// this reader retains that one. Nil for none.
func (self *ConfigState) retainedProposal(proposalId []byte) *configProposal {
	if len(proposalId) != sha256.Size {
		return nil
	}
	id := [sha256.Size]byte(proposalId)
	if proposal := self.proposals[id]; proposal != nil || self.base == nil || self.base.n == 0 || self.history == nil {
		return proposal
	}
	if before, retained := self.history.stateAt(self.base.n - 1); retained {
		return before.proposals[id]
	}
	return nil
}

// Where an activation in force in state, whose rows no longer name the proposal, took effect: its device's row names it,
// and for another statement no row does, so the newest position it can be.
func (self *configHeldVeto) foldedAt(state *ConfigState) uint64 {
	if self.sidecarId != nil {
		return state.sidecars[*self.sidecarId].GetAdmittedAt()
	}
	return state.n
}

// Whether state holds the proposal's activation applied though this device held the veto in time, and where: one that
// nothing it changed could reverse, or one the log was applying as the veto came to be held, or applied while the veto
// did not read, a base that has folded it since among them. Not one this reader refused and saw reversed, nor one state
// holds reversed, as of a veto an older store brought back. Under configHeldVetoes' stateLock.
func (self *configHeldVeto) appliedAgainst(state *ConfigState) (uint64, bool) {
	if self.late {
		return 0, false
	}
	proposal := state.proposals[self.proposalId]
	if proposal == nil {
		if self.passed != 0 || !self.inForce(state) {
			return 0, false
		}
		return self.foldedAt(state), true
	}
	if proposal.closed != ConfigProposalActivated {
		return 0, false
	}
	return proposal.closedAt, !self.reversible() || self.passed < proposal.closedAt && !self.undone(state, proposal.closedAt)
}

// Verifies a Signed RecoveryVeto at state: of an open proposal a window holds there, signed by whom its rule allows,
// with any countersignature the presence row asks, and its at at or after the proposal's entry, on this chain. One that
// only contests an Owner's recovery is refused: whoever got a device in by a stolen code could otherwise pass it around,
// never log it, and stop the logs of all who heard of it when the Owner comes back, until the Owner's new device is
// revoked.
func (self *ConfigState) verifyVeto(signedVeto []byte, signed *bridge.Signed, veto *protocol.RecoveryVeto) (*configHeldVeto, error) {
	statement := &configStatement{
		signedType: bridge.SignedType_SIGNED_RECOVERY_VETO,
		purpose:    bridge.SignedPurposeAuthority,
		body:       veto,
		bodyBytes:  signed.GetBody(),
		header:     veto.GetHeader(),
		id:         bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_RECOVERY_VETO, signed.GetBody()),
		n:          self.n + 1,
		timeMs:     self.timeMs,
		signed:     signed,
	}
	signer, err := self.verifySigner(signed, statement.purpose, statement.signedType, self.timeMs)
	if err != nil {
		return nil, err
	}
	statement.signers = []ConfigSigner{signer}
	if err := configCheckRecoveryVeto(self, statement); err != nil {
		return nil, err
	}
	if err := configPresenceCheck(self, statement); err != nil {
		return nil, err
	}
	proposal := self.proposals[[sha256.Size]byte(veto.GetProposalId())]
	at := veto.GetHeader().GetAt()
	if at == nil || at.GetVersion() < proposal.row.GetProposedAt() || !self.OnChain(at) {
		return nil, fmt.Errorf("%w: a held veto's at before its proposal or off this chain", ErrConfigReplay)
	}
	if self.recordedFeatureOn(AuthFeatureTeamRoles) && self.contests(proposal, statement.signers) {
		return nil, fmt.Errorf("%w: a veto that only contests a recovery counts on the log alone", ErrConfigRule)
	}
	held := &configHeldVeto{
		proposalId: proposal.id, signed: bytes.Clone(signedVeto), signerId: signer.SidecarId, at: at.GetVersion(), changes: self.activationChanges(proposal),
	}
	if window, ok := self.RecoveryWindow(proposal.id[:]); ok {
		held.memberId, held.sidecarId = window.MemberId, window.SidecarId
	}
	for _, signer := range proposal.statement.signers {
		if signer.Kind == ConfigSignerRecovery {
			held.recoverySigners = append(held.recoverySigners, bytes.Clone(signer.RecoveryKeySha256))
		}
	}
	return held, nil
}

// Holds a veto verified in HeadCheck, its Signed as received, so this log forks at an activation of its proposal rather
// than apply it (§7.9's precedence row). The veto must be valid at the current state: a RecoveryVeto of an open proposal
// a window holds, signed by whom its rule allows, with any countersignature the presence row asks, and its at at or
// after the proposal's entry. ErrConfigVetoLate for one valid so when the proposal activated, which this log applied
// already and the caller alarms on; any other error leaves nothing held.
func (self *ConfigLog) HoldVeto(signedVeto []byte) error {
	_, err := self.holdVeto(signedVeto, false, false, 0)
	return err
}

// HoldVeto, for a veto this device signed itself where own is set, late where its window had run by then. Answers
// whether anything changed. Safe beside the goroutine that applies: a veto held while the activation applies came after
// it.
func (self *ConfigLog) holdVeto(signedVeto []byte, own bool, late bool, maxPeerCount int) (bool, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedVeto, signed); err != nil {
		return false, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_RECOVERY_VETO {
		return false, fmt.Errorf("%w: a held veto of type %d", ErrConfigRule, signed.GetType())
	}
	message, err := ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_RECOVERY_VETO, signed.GetBody())
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	veto := message.(*protocol.RecoveryVeto)
	activated := func(state *ConfigState) *configProposal {
		if proposal := state.retainedProposal(veto.GetProposalId()); proposal != nil && proposal.closed == ConfigProposalActivated {
			return proposal
		}
		return nil
	}
	state := self.state.Load()
	if proposal := activated(state); proposal != nil {
		// judged where its window still held it, so that nobody's word alone raises an alarm
		open, retained := self.history.stateAt(proposal.closedAt - 1)
		if !retained {
			return false, fmt.Errorf("%w: a veto of a proposal activated at %d, before what this reader keeps", ErrConfigRule, proposal.closedAt)
		}
		held, err := open.verifyVeto(signedVeto, signed, veto)
		if err != nil {
			return false, err
		}
		if held.reversible() && held.undone(state, proposal.closedAt) {
			// a peer that has not read the reversal yet, or a veto brought back since: nothing is left to revoke
			return false, fmt.Errorf("%w: a veto of an activation at %d, which the log reversed", ErrConfigRule, proposal.closedAt)
		}
		return false, fmt.Errorf("%w at %d", ErrConfigVetoLate, proposal.closedAt)
	}
	held, err := state.verifyVeto(signedVeto, signed, veto)
	if err != nil {
		return false, err
	}
	held.own, held.late = own, late
	changed, err := self.vetoes.add(held, maxPeerCount)
	if err != nil {
		return false, err
	}
	if proposal := activated(self.state.Load()); proposal != nil {
		self.vetoes.drop(func(other *configHeldVeto) bool { return other == held })
		return false, fmt.Errorf("%w at %d", ErrConfigVetoLate, proposal.closedAt)
	}
	return changed, nil
}

// The fork a tick that takes effect at n on state makes when this log holds a valid veto of a proposal it activates, nil
// when it holds none, or none of an activation the log could reverse.
func (self *ConfigLog) heldVetoFork(state *ConfigState, kept *configKeptEntry, tick *bridge.ApiTick) error {
	for _, proposalId := range tick.GetActivatedProposalIds() {
		if self.vetoes.refuses(proposalId, kept.n) == nil {
			continue
		}
		if judged := self.vetoes.judge(proposalId, state.activationChanges(state.proposals[[sha256.Size]byte(proposalId)])); judged == nil || !judged.reversible() {
			continue
		}
		return self.stopAtFork(&ConfigForkError{
			N: kept.n, RemoteChain: kept.chain, Entry: kept.entryBytes, Refused: bytes.Clone(proposalId),
			Reason: "a recovery this device holds a valid veto of took effect",
		})
	}
	return nil
}

// A log that refused an activation and applies it now, with the log after it, to the pin its reversal was seen at.
type configVetoPassing struct {
	fork    *ConfigForkError
	through *bridge.AuthPin
	// every recovery held against that the log reversed by through, fork's among them
	proposalIds [][]byte
}

// Ends fork, this log's refusal of an activation, the log having reversed it by through: the log applies on, held to
// through's chain, and answers the fork until it stands there, so nothing acts on a state between. For the goroutine
// that applies.
func (self *ConfigLog) passRefused(fork *ConfigForkError, through *bridge.AuthPin) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fork != fork {
		return
	}
	self.fork = nil
	self.passing = &configVetoPassing{fork: fork, through: through}
}

// The activation this log refused and has applied, or applies, since the log reversed it, whose states before through's
// nothing acts on; nil for none.
func (self *ConfigLog) passingRefused() *configVetoPassing {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.passing
}

// Whether this log stands between an activation it refused and the reversal it goes on to. Safe for concurrent use.
func (self *ConfigLog) beforeReversal() bool {
	passing := self.passingRefused()
	return passing != nil && self.state.Load().n < passing.through.GetVersion()
}

// A rows-only copy of this log at its state, which goes on by itself: what a reader that refused an activation looks
// past it with (config_client_veto.go). It holds no veto. For the goroutine that applies.
func (self *ConfigLog) copyRowsOnly() *ConfigLog {
	state := configCopyState(self.state.Load())
	state.chains = slices.Clip(state.chains)
	state.ring = slices.Clip(state.ring)
	log := newConfigLog(self.settings, state.genesis, state.genesisChain, self.signedGenesis)
	log.rowsOnly, log.authFeatures = true, self.authFeatures
	log.kept, log.keptFrom = slices.Clone(self.kept), self.keptFrom
	for rowsSha256, rows := range self.baseRows {
		log.baseRows[rowsSha256] = rows
	}
	state.history = log.history
	log.history.reset(state, self.keptEntry(state.n))
	log.state.Store(state)
	return log
}
