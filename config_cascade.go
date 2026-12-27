// §7.9's compromise cascade (D-TEAM-26): a SidecarRevoke{reason: compromise, since_n} parks a closure P, voids what
// P signed, ends the Delegations P signed and the one that admitted the revoked sidecar, and is lifted device by device
// by a confirmation from outside P. Rows keep what every reader needs to build P alike (DESIGN-DETAILS 5.2.3): each
// admission's signers and position, every confirmation with whether it lifted a park, each recovery binding's and
// Delegation's signer and position, and each sidecar's spans in earlier cascades' P (question
// team-m2-04-cascade-spans), so api, evs, gkm, a new device and a long-running reader reach one P from rows alone.
//
// P, in position order from since_n, each record counting from the entry that carried it, never its signer's at:
//
//	revoked     the revoked sidecar, from since_n
//	admitted    a sidecar whose admission, at or after since_n, a sidecar then in P signed
//	recovery    one a recovery key admitted, alone or in a proposal, under a binding a sidecar then in P signed
//	delegation  one admitted under a Delegation a sidecar then in P signed, which is void; and where a Delegation
//	              admitted the revoked sidecar, each sidecar that Delegation admitted from since_n on
//	lifted      one whose park a sidecar then in P lifted, by an AdmissionConfirm or OwnerConfirm
//	consent     one consented (§8.5) now that is not once what P signed counts for nothing: a confirmation of a
//	              device consented on other signatures adds none
//
// The revocation is refused when P would hold one of its signers. Its effect: the revoked sidecar revoked and every
// other in P parked at the entry, each holding a span [from, entry) in rows; what each signed inside its span void
// until a signer outside P signs it again (CascadeVoids): its recovery bindings, so a member whose binding in effect is
// one of them has none from here, nothing earlier restored (QD-1034), until one of its devices outside P binds a fresh
// code, an Owner's excepted unless an Owner signed the revocation (keepsOwners); its registered keys, its EvsShares (ACL's VoidEvsShares), the rights it helped give an own role
// (config_rights.go) and its Delegations, which end; while grants,
// approvals, suspensions, access-log statements, SponsorSets, IndexerSets, MemberAdmits and config heads it signed
// stand. The plan lists what stands, a repo's prefix rule sets among them, which stay in force until an admin files the
// next (DESIGN-DETAILS 16.2.3, QD-795).
//
// A lift: an AdmissionConfirm by one allowed to admit the sidecar, or its member's OwnerConfirm, from a standing
// signer, so one outside P, unparks it there, the device live again from that position; what it signed in P stays
// void. Every confirmation that takes effect joins its row's history.
//
// A cascade's P is a pure function of the state it is computed at, so the effect recomputes it on the state being
// built, which a base's re-application rebuilds alike at every reader. Nothing here creates, derives or unwraps a key,
// so nothing calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ConfirmationRow.kind's values.
const (
	configConfirmAdmission uint32 = 1
	configConfirmOwner     uint32 = 2
	// A signer of an admission of the device, at that admission's entry, and the entry by which the network's store left
	// it. Only the row of a device the store left and that was admitted again keeps them (configRecordReadmission).
	configRecordAdmitted uint32 = 3
	configRecordLeft     uint32 = 4
)

// Why a cascade's P holds a sidecar.
type ConfigCascadeReason int

const (
	// the revoked sidecar, from since_n
	ConfigCascadeRevoked ConfigCascadeReason = iota + 1
	// a sidecar then in P signed its admission
	ConfigCascadeAdmitted
	// admitted under a Delegation a sidecar then in P signed, or by the Delegation that admitted the revoked sidecar
	ConfigCascadeDelegation
	// a recovery key admitted it under a binding a sidecar then in P signed
	ConfigCascadeRecovery
	// a sidecar then in P lifted its park
	ConfigCascadeLifted
	// its consent rests only on what P signed
	ConfigCascadeConsent
)

// One sidecar a cascade's P holds.
type ConfigCascadeMember struct {
	SidecarId Id
	// The position from which it is in P: since_n for the revoked sidecar, else the entry that pulled it in.
	From   uint64
	Reason ConfigCascadeReason
}

// §7.9's P for a compromise revocation of TargetId from SinceN, at the state it was computed at.
type ConfigCascadeClosure struct {
	TargetId Id
	SinceN   uint64
	// Every sidecar P holds: the revoked one first, then by From and id.
	Members []ConfigCascadeMember

	from map[Id]uint64
	// No Owner signed the revocation, so it voids no Owner's recovery binding and holds no device that one let in (owner
	// decision 1350): otherwise admins could take an Owner's code from them by a report about an old device of theirs.
	keepsOwners bool
}

// Whether this P voids the member's recovery binding: a sidecar then in P signed it, and it isn't an Owner's to keep.
func (self *ConfigCascadeClosure) voidsBinding(state *ConfigState, memberId Id, binding *bridge.RecoveryBindingRow) bool {
	return len(binding.GetSigner()) == len(Id{}) && self.holdsAt(Id(binding.GetSigner()), binding.GetAt()) &&
		!(self.keepsOwners && state.isOwner(memberId))
}

// Whether P holds the sidecar, and from which position.
func (self *ConfigCascadeClosure) From(sidecarId Id) (uint64, bool) {
	from, held := self.from[sidecarId]
	return from, held
}

// Whether P held the sidecar at position at.
func (self *ConfigCascadeClosure) holdsAt(sidecarId Id, at uint64) bool {
	from, held := self.from[sidecarId]
	return held && from <= at
}

// Whether a record signed by signer (a sidecar_id, a recovery key's hash or a delegation_id) and carried at position at
// rests on what this P signed: a sidecar then in P, a Delegation one signed, or a recovery key whose binding one
// signed.
func (self *ConfigCascadeClosure) voidsRecord(state *ConfigState, signer []byte, at uint64) bool {
	switch len(signer) {
	case len(Id{}):
		return self.holdsAt(Id(signer), at)
	case sha256.Size:
		if delegation := state.delegations[string(signer)]; delegation != nil {
			return len(delegation.GetSigner()) == len(Id{}) && self.holdsAt(Id(delegation.GetSigner()), delegation.GetAt())
		}
		for memberId, binding := range state.bindingsOfKeyAt(signer, at) {
			if self.voidsBinding(state, memberId, binding) {
				return true
			}
		}
	}
	return false
}

// Adds the sidecar at from, or lowers its position; false when nothing changed.
func (self *ConfigCascadeClosure) lower(sidecarId Id, from uint64, reason ConfigCascadeReason) bool {
	if current, held := self.from[sidecarId]; held && current <= from {
		return false
	}
	self.from[sidecarId] = from
	for i := range self.Members {
		if self.Members[i].SidecarId == sidecarId {
			self.Members[i].From, self.Members[i].Reason = from, reason
			return true
		}
	}
	self.Members = append(self.Members, ConfigCascadeMember{SidecarId: sidecarId, From: from, Reason: reason})
	return true
}

// The state's view with what this P signed voided too, which §8.5's consent is judged by for the consent clause.
type configCascadeView struct {
	*ConfigState
	closure *ConfigCascadeClosure
}

// The state's voids, and this P's.
func (self configCascadeView) CascadeVoids(signer []byte, at uint64) bool {
	return self.ConfigState.CascadeVoids(signer, at) || self.closure.voidsRecord(self.ConfigState, signer, at)
}

// §7.9's P for a compromise revocation of targetId from sinceN at this state, one that an Owner signs. An error for a
// sidecar this state never admitted or a since_n of 0, which has no default.
func (self *ConfigState) CascadeClosure(targetId Id, sinceN uint64) (*ConfigCascadeClosure, error) {
	return self.cascadeClosure(targetId, sinceN, false)
}

// Whether a compromise revocation leaves the Owners' recovery as it is: these signers hold no Owner's.
func (self *ConfigState) cascadeKeepsOwners(signers []ConfigSigner, targetId Id, timeMs int64) bool {
	return self.recordedFeatureOn(AuthFeatureTeamRoles) &&
		!self.ownerSigns(signers, ConfigTargets{SidecarId: targetId, HasSidecar: true}, timeMs)
}

// CascadeClosure, with whether it leaves the Owners' recovery as it is (cascadeKeepsOwners).
func (self *ConfigState) cascadeClosure(targetId Id, sinceN uint64, keepsOwners bool) (*ConfigCascadeClosure, error) {
	target := self.sidecars[targetId]
	if target == nil {
		return nil, fmt.Errorf("%w: no such sidecar", ErrConfigRule)
	}
	if sinceN == 0 {
		return nil, fmt.Errorf("%w: a compromise revocation needs since_n", ErrConfigRule)
	}
	closure := &ConfigCascadeClosure{
		TargetId: targetId,
		SinceN:   sinceN,
		Members:  []ConfigCascadeMember{{SidecarId: targetId, From: sinceN, Reason: ConfigCascadeRevoked}},
		from:     map[Id]uint64{targetId: sinceN},

		keepsOwners: keepsOwners,
	}
	acl, err := self.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	sidecarIds := self.SidecarIds()
	// the least fixed point: positions only fall and members only join, so this ends
	for {
		changed := false
		for _, sidecarId := range sidecarIds {
			if sidecarId == targetId || keepsOwners && self.ownerRecovered(self.sidecars[sidecarId]) {
				continue
			}
			if from, reason, found := closure.recordEntry(self, self.sidecars[sidecarId], target.GetDelegationId()); found {
				changed = closure.lower(sidecarId, from, reason) || changed
			}
		}
		consentChanged, err := closure.consentEntries(self, acl, sidecarIds)
		if err != nil {
			return nil, err
		}
		if !changed && !consentChanged {
			break
		}
	}
	slices.SortStableFunc(closure.Members[1:], func(a ConfigCascadeMember, b ConfigCascadeMember) int {
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return a.SidecarId.Cmp(b.SidecarId)
	})
	return closure, nil
}

// The earliest position at which one of the row's own records pulls it into this P, and why: its admission or a
// confirmation that lifted its park.
func (self *ConfigCascadeClosure) recordEntry(state *ConfigState, row *bridge.SidecarRow, targetDelegationId []byte) (uint64, ConfigCascadeReason, bool) {
	best, reason, found := uint64(0), ConfigCascadeReason(0), false
	consider := func(position uint64, why ConfigCascadeReason) {
		if !found || position < best {
			best, reason, found = position, why, true
		}
	}
	admittedAt := row.GetAdmittedAt()
	for at, signer := range configRowAdmissions(row) {
		if at < self.SinceN || !self.voidsRecord(state, signer, at) {
			continue
		}
		switch {
		case len(signer) == len(Id{}):
			consider(at, ConfigCascadeAdmitted)
		case state.delegations[string(signer)] != nil:
			consider(at, ConfigCascadeDelegation)
		default:
			consider(at, ConfigCascadeRecovery)
		}
	}
	if self.SinceN <= admittedAt {
		if len(targetDelegationId) != 0 && bytes.Equal(row.GetDelegationId(), targetDelegationId) {
			consider(admittedAt, ConfigCascadeDelegation)
		}
	}
	for _, confirmation := range row.GetConfirmations() {
		if confirmation.GetLiftedPark() && admittedAt <= confirmation.GetAt() && self.SinceN <= confirmation.GetAt() &&
			self.voidsRecord(state, confirmation.GetSigner(), confirmation.GetAt()) {
			consider(confirmation.GetAt(), ConfigCascadeLifted)
		}
	}
	return best, reason, found
}

// §8.5's clause: each untagged member device consented now that is not once what this P signed counts for nothing
// joins P, from the earliest of its consent records P signed. One whose loss runs through another device's consent
// waits until that device has joined, so its position is that device's record's. Whether any joined. Consent is ACL's
// replay over a view voiding this P too, which counts every confirmation the rows keep (QD-1208), so a device that a
// confirmation by its member's consented device outside P consents stays out, whatever newer one P signed.
func (self *ConfigCascadeClosure) consentEntries(state *ConfigState, acl *AclState, sidecarIds []Id) (bool, error) {
	rows := state.aclRows
	if rows == nil {
		rows = &protocol.AclRows{}
	}
	hypothetical, err := NewAclState(rows, configCascadeView{ConfigState: state, closure: self})
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	changed := false
	deferred := []Id{}
	for _, sidecarId := range sidecarIds {
		if _, held := self.from[sidecarId]; held || !acl.Consented(sidecarId) || hypothetical.Consented(sidecarId) {
			continue
		}
		row := state.sidecars[sidecarId]
		if self.keepsOwners && state.ownerRecovered(row) {
			continue
		}
		best, found := uint64(0), false
		for at, signer := range configRowAdmissions(row) {
			if self.SinceN <= at && self.voidsRecord(state, signer, at) && (!found || at < best) {
				best, found = at, true
			}
		}
		for _, confirmation := range row.GetConfirmations() {
			at := confirmation.GetAt()
			if confirmation.GetKind() != configRecordAdmitted && confirmation.GetKind() != configRecordLeft && row.GetAdmittedAt() <= at && self.SinceN <= at && self.voidsRecord(state, confirmation.GetSigner(), at) && (!found || at < best) {
				best, found = at, true
			}
		}
		if !found {
			deferred = append(deferred, sidecarId)
			continue
		}
		changed = self.lower(sidecarId, best, ConfigCascadeConsent) || changed
	}
	if changed {
		return true, nil
	}
	// nothing else joins, so what still rests on P rests on it from since_n
	for _, sidecarId := range deferred {
		changed = self.lower(sidecarId, self.SinceN, ConfigCascadeConsent) || changed
	}
	return changed, nil
}

// The recovery bindings in force at position at whose key's hash is keySha256, by the member that bound it: each
// member's newest binding carried before at.
func (self *ConfigState) bindingsOfKeyAt(keySha256 []byte, at uint64) map[Id]*bridge.RecoveryBindingRow {
	bindings := map[Id]*bridge.RecoveryBindingRow{}
	for _, memberId := range self.MemberIds() {
		for _, binding := range self.members[memberId].GetBindings() {
			if binding.GetAt() < at {
				if bytes.Equal(binding.GetKeySha256(), keySha256) {
					bindings[memberId] = binding
				}
				break
			}
		}
	}
	return bindings
}

// Whether the sidecar was in an earlier compromise cascade's P at position at, by the spans its row keeps.
func (self *ConfigState) heldInCascadeAt(signer []byte, at uint64) bool {
	return self.heldInCascadeAfter(signer, at, 0)
}

// heldInCascadeAt, by the cascades whose entry comes after position after alone.
func (self *ConfigState) heldInCascadeAfter(signer []byte, at uint64, after uint64) bool {
	sidecarId, err := IdFromBytes(signer)
	if err != nil {
		return false
	}
	for _, span := range self.sidecars[sidecarId].GetCascades() {
		if span.GetFrom() <= at && at < span.GetUntil() && after < span.GetUntil() {
			return true
		}
	}
	return false
}

// Whether a compromise cascade voids the recovery binding: its signer was in P there, and it isn't one that this cascade
// left in effect, as an Owner's (RecoveryBindingRow.kept_at).
func (self *ConfigState) bindingVoided(binding *bridge.RecoveryBindingRow) bool {
	return self.heldInCascadeAfter(binding.GetSigner(), binding.GetAt(), binding.GetKeptAt())
}

// Whether a record signed by signer (a sidecar_id, a recovery key's hash or a delegation_id) and carried at position
// at rests on what a compromise cascade voids (§7.9's cascade, D-TEAM-26): a sidecar then in a cascade's P, a
// Delegation one signed, or a recovery key whose binding in force at at one signed. Read from rows alone, so every
// reader answers alike.
func (self *ConfigState) CascadeVoids(signer []byte, at uint64) bool {
	switch len(signer) {
	case len(Id{}):
		return self.heldInCascadeAt(signer, at)
	case sha256.Size:
		if delegation := self.delegations[string(signer)]; delegation != nil {
			return self.heldInCascadeAt(delegation.GetSigner(), delegation.GetAt())
		}
		for _, binding := range self.bindingsOfKeyAt(signer, at) {
			if self.bindingVoided(binding) {
				return true
			}
		}
	}
	return false
}

// Every sidecar parked now, by a compromise cascade or a leaked bundle's DelegationRevoke, in id order.
func (self *ConfigState) ParkedSet() []Id {
	parked := []Id{}
	for _, sidecarId := range self.SidecarIds() {
		if self.sidecars[sidecarId].GetParkedAt() != 0 {
			parked = append(parked, sidecarId)
		}
	}
	return parked
}

// A compromise revocation: since_n a position before the entry; never by the device itself; by whoever may revoke
// the device; and refused when its P would hold one of its signers, a recovery key whose binding P voids included.
func configCheckCompromise(state *ConfigState, statement *configStatement, sidecarId Id, row *bridge.SidecarRow) error {
	revoke := statement.body.(*bridge.SidecarRevoke)
	sinceN := revoke.GetSinceN()
	if sinceN == 0 || statement.n <= sinceN {
		return fmt.Errorf("%w: a compromise revocation needs a since_n before its entry", ErrConfigRule)
	}
	for _, signer := range statement.signers {
		if signer.Kind == ConfigSignerSidecar && signer.SidecarId == sidecarId {
			return fmt.Errorf("%w: a device revokes itself only for lost", ErrConfigAuthority)
		}
	}
	if err := state.revokeSigners(statement.signers, configRowAdmission(sidecarId, row), statement.timeMs); err != nil {
		return err
	}
	closure, err := state.cascadeClosure(sidecarId, sinceN, state.cascadeKeepsOwners(statement.signers, sidecarId, statement.timeMs))
	if err != nil {
		return err
	}
	for _, signer := range statement.signers {
		if closure.voidsRecord(state, signer.RowsSigner(), statement.n) {
			return fmt.Errorf("%w: the cascade's P would hold one of its signers", ErrConfigAuthority)
		}
	}
	return nil
}

// A compromise revocation's effect, P computed on the state being built: the target revoked and each other sidecar of
// P parked here, every one holding its span; the Delegations P signed and the target's own ended, their keys dropped;
// each member whose binding in effect P voids left with none; and the recovery proposals a voided binding's key signed
// closed.
func configApplyCompromise(next *configStateBuilder, statement *configStatement, sidecarId Id) error {
	revoke := statement.body.(*bridge.SidecarRevoke)
	before := next.snapshot()
	closure, err := before.cascadeClosure(sidecarId, revoke.GetSinceN(), before.cascadeKeepsOwners(statement.signers, sidecarId, statement.timeMs))
	if err != nil {
		return err
	}
	configKeepOwnersBindings(next, closure, statement.n, statement.timeMs)
	target := next.sidecarForWrite(sidecarId)
	configRevokeRow(target, statement.n, revoke.GetReason())
	target.Cascades = append(target.Cascades, &bridge.CascadeSpanRow{From: revoke.GetSinceN(), Until: statement.n})
	// the revoked sidecar's forwarding Delegations end with it, those from before since_n too (D-TEAM-33)
	configEndForwarding(next, sidecarId, statement.n)
	for _, member := range closure.Members[1:] {
		configParkSidecar(next, member.SidecarId, member.From, statement.n)
	}
	for _, delegation := range next.state.Delegations() {
		void := closure.voidsRecord(next.state, delegation.GetSigner(), delegation.GetAt())
		if void || bytes.Equal(delegation.GetDelegationId(), target.GetDelegationId()) {
			configEndDelegation(next.delegationForWrite(delegation.GetDelegationId()), statement.n)
		}
	}
	configRoleRightsVoid(next, closure, statement.n)
	configRoleFollowVoid(next, closure, statement.n)
	configVoidBindings(next)
	configCloseVoidedProposals(next, statement.n)
	return nil
}

// Parks a sidecar at n, unless it is revoked or parked already, and keeps its span [from, n) in P. Its forwarding
// Delegations follow it (D-TEAM-33): one it signed inside the span is void and ends here, and the key of one it signed
// before drops here until a lift returns it.
func configParkSidecar(next *configStateBuilder, sidecarId Id, from uint64, n uint64) {
	row := next.sidecarForWrite(sidecarId)
	if row == nil {
		return
	}
	if row.GetRevokedAt() == 0 && row.GetParkedAt() == 0 {
		row.ParkedAt = n
	}
	row.Cascades = append(row.Cascades, &bridge.CascadeSpanRow{From: from, Until: n})
	configParkForwarding(next, sidecarId, from, n)
}

// Marks each Owner's recovery binding that the cascade at n would void, had an Owner signed it, as left in effect there
// (bindingVoided), and one that was fresh there as contested (recoversAlone). One that an earlier cascade voided stays
// void.
func configKeepOwnersBindings(next *configStateBuilder, closure *ConfigCascadeClosure, n uint64, timeMs int64) {
	if !closure.keepsOwners {
		return
	}
	for _, memberId := range next.state.MemberIds() {
		if !next.state.isOwner(memberId) {
			continue
		}
		for i, binding := range next.member(memberId).GetBindings() {
			if len(binding.GetSigner()) == len(Id{}) && closure.holdsAt(Id(binding.GetSigner()), binding.GetAt()) && !next.state.bindingVoided(binding) {
				kept := next.memberForWrite(memberId).GetBindings()[i]
				kept.KeptAt = n
				if kept.GetContestedAt() == 0 && kept.GetTimeMs() != 0 && timeMs < kept.GetTimeMs()+configFreshCodeMs {
					kept.ContestedAt = n
					if i == 0 {
						// what waits with the code in effect
						configEndAlone(next, memberId)
					}
				}
			}
		}
	}
}

// Leaves each member whose binding in effect a cascade voids with none (§7.9's cascade; QD-1034): a void restores no
// earlier binding, so the member's rows keep its bindings as history and name no key until a RecoveryBind from a device
// outside P binds a fresh one. The binding in effect is the member's newest, the first row.
func configVoidBindings(next *configStateBuilder) {
	for _, memberId := range next.state.MemberIds() {
		member := next.member(memberId)
		bindings := member.GetBindings()
		if len(member.GetRecoveryKeySha256()) == 0 || len(bindings) == 0 {
			continue
		}
		if next.state.bindingVoided(bindings[0]) {
			next.memberForWrite(memberId).RecoveryKeySha256 = nil
		}
	}
}

// Records a confirmation that took effect at n on the sidecar's row: the newest of its kind, a ConfirmationRow in its
// history, which §8.5's consent replays whole (QD-1208), and, for a parked sidecar, the lift (§7.9's lift row):
// unparked here, and a member device standing again live from here (§7.9's leaves row).
func configConfirmSidecar(next *configStateBuilder, n uint64, kind uint32, signer []byte, sidecarId Id) {
	row := next.sidecarForWrite(sidecarId)
	if row == nil {
		return
	}
	lifted := row.GetParkedAt() != 0
	switch kind {
	case configConfirmAdmission:
		row.ConfirmSigner, row.ConfirmedAt = bytes.Clone(signer), n
	case configConfirmOwner:
		row.OwnerConfirmSigner, row.OwnerConfirmedAt = bytes.Clone(signer), n
	}
	row.Confirmations = append(row.Confirmations, &bridge.ConfirmationRow{Kind: kind, Signer: bytes.Clone(signer), At: n, LiftedPark: lifted})
	if !lifted || row.GetRevokedAt() != 0 {
		return
	}
	row.ParkedAt = 0
	// its forwarding key returns with it, unless a Suspend still holds it (D-TEAM-33)
	configReturnForwardingKey(next, sidecarId)
	if !configRowMemberDevice(row) || aclRowsSuspends(next.state.aclRows, sidecarId) {
		return
	}
	if memberId, _ := configRowMember(row); next.member(memberId) != nil {
		row.LiveSince = n
	}
}

// One recovery binding a cascade voids.
type ConfigCascadeBinding struct {
	MemberId  Id
	KeySha256 []byte
	// The sidecar in P that signed it, and its entry.
	Signer Id
	At     uint64
}

// One record a cascade leaves standing though a sidecar then in P signed it (§7.9's cascade row).
type ConfigCascadeStanding struct {
	// suspension, repo_admin, repo_grant, repo_revoke or repo_prefix_rules
	Kind string
	// The suspension's subject or the repo the row is of.
	Id     Id
	Signer Id
	At     uint64
}

// One device that sealed keychain.wrap to a binding the cascade voids: its member's devices live while that binding
// was current (§7.9's cascade row, §5.9's backup rule).
type ConfigCascadeReseal struct {
	MemberId  Id
	SidecarId Id
	KeySha256 []byte
}

// What a compromise revocation of a sidecar from since_n would do at this state (§7.9's cascade row): what P parks,
// voids and ends, what stands, and who sealed to a voided binding. Derived from rows, never stored, so CORE's
// PreviewDeviceRevoke reads what api and every reader will apply (SidecarAuthority.Cascade).
type ConfigCascadePlan struct {
	Closure *ConfigCascadeClosure
	// P but the revoked sidecar and any revoked already: what parks.
	Parks []Id
	// Each member's binding P voids, in member then position order.
	VoidedBindings []ConfigCascadeBinding
	// The registered keys P voids, by key_id.
	VoidedKeys []*bridge.KeyRow
	// The EvsShares P voids, ACL's VoidEvsShares.
	VoidedShares []AclVoidedShare
	// The Delegations the revocation ends: each P signed, and the one that admitted the revoked sidecar.
	EndedDelegationIds [][]byte
	// The own roles whose rights P helped sign, which nobody has from here until they are given again.
	VoidedRoleRights []*bridge.RoleRightsRow
	// The roles whose RoleFollow P helped sign: they follow no group from here until people say so again.
	VoidedRoleFollows []*bridge.RoleFollowRow
	// What P signed that stands.
	Stands []ConfigCascadeStanding
	// The devices that sealed to a voided binding.
	Reseals []ConfigCascadeReseal
}

// The plan of a compromise revocation of targetId from sinceN at this state, one that an Owner signs.
func (self *ConfigState) CascadePlan(targetId Id, sinceN uint64) (*ConfigCascadePlan, error) {
	return self.cascadePlan(targetId, sinceN, false)
}

// The plan of the one that these devices sign: where none is an Owner's, it leaves every Owner's recovery as it is.
func (self *ConfigState) CascadePlanBy(signerIds []Id, targetId Id, sinceN uint64) (*ConfigCascadePlan, error) {
	signers := []ConfigSigner{}
	for _, signerId := range signerIds {
		signers = append(signers, ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: signerId})
	}
	return self.cascadePlan(targetId, sinceN, self.cascadeKeepsOwners(signers, targetId, self.timeMs))
}

// CascadePlan, with whether it leaves the Owners' recovery as it is.
func (self *ConfigState) cascadePlan(targetId Id, sinceN uint64, keepsOwners bool) (*ConfigCascadePlan, error) {
	closure, err := self.cascadeClosure(targetId, sinceN, keepsOwners)
	if err != nil {
		return nil, err
	}
	plan := &ConfigCascadePlan{Closure: closure}
	for _, member := range closure.Members[1:] {
		if self.sidecars[member.SidecarId].GetRevokedAt() == 0 {
			plan.Parks = append(plan.Parks, member.SidecarId)
		}
	}
	slices.SortFunc(plan.Parks, Id.Cmp)

	for _, memberId := range self.MemberIds() {
		bindings := self.members[memberId].GetBindings()
		for i, binding := range bindings {
			if !closure.voidsBinding(self, memberId, binding) {
				continue
			}
			plan.VoidedBindings = append(plan.VoidedBindings, ConfigCascadeBinding{
				MemberId: memberId, KeySha256: bytes.Clone(binding.GetKeySha256()), Signer: Id(binding.GetSigner()), At: binding.GetAt(),
			})
			// the member's devices live while it was current, from its entry to the next binding's
			until := uint64(0)
			if 0 < i {
				until = bindings[i-1].GetAt()
			}
			for _, sidecarId := range self.SidecarIds() {
				row := self.sidecars[sidecarId]
				rowMemberId, untagged := configRowMember(row)
				if !untagged || rowMemberId != memberId || row.GetEphemeral() {
					continue
				}
				revokedAt := row.GetRevokedAt()
				if (revokedAt != 0 && revokedAt <= binding.GetAt()) || (until != 0 && until <= row.GetAdmittedAt()) {
					continue
				}
				plan.Reseals = append(plan.Reseals, ConfigCascadeReseal{MemberId: memberId, SidecarId: sidecarId, KeySha256: bytes.Clone(binding.GetKeySha256())})
			}
		}
	}

	keyIds := make([]string, 0, len(self.keys))
	for keyId := range self.keys {
		keyIds = append(keyIds, keyId)
	}
	slices.Sort(keyIds)
	for _, keyId := range keyIds {
		key := self.keys[keyId]
		if closure.voidsRecord(self, key.GetSigner(), key.GetAt()) {
			plan.VoidedKeys = append(plan.VoidedKeys, key)
		}
	}

	if acl, err := self.Acl(); err == nil {
		parkedFrom := map[Id]uint64{}
		for _, member := range closure.Members {
			parkedFrom[member.SidecarId] = member.From
		}
		plan.VoidedShares = acl.VoidEvsShares(parkedFrom)
	}

	target := self.sidecars[targetId]
	for _, delegation := range self.Delegations() {
		// the revoked sidecar's own forwarding Delegations end with it, whenever it signed them
		forwardSidecarId, forwards := configRowForwardSidecar(delegation)
		if closure.voidsRecord(self, delegation.GetSigner(), delegation.GetAt()) ||
			bytes.Equal(delegation.GetDelegationId(), target.GetDelegationId()) ||
			(forwards && forwardSidecarId == targetId && delegation.GetEndedAt() == 0) {
			plan.EndedDelegationIds = append(plan.EndedDelegationIds, bytes.Clone(delegation.GetDelegationId()))
		}
	}

	plan.VoidedRoleRights = configRoleRightsVoided(self, closure)
	plan.VoidedRoleFollows = configRoleFollowsVoided(self, closure)
	plan.Stands = configCascadeStands(self.aclRows, closure)
	return plan, nil
}

// The suspensions and access-log rows a sidecar then in P signed, which stand until revoked. A prefix rule set P
// signed is listed for an admin to replace with a set of its own, and stays in force until one does: the cascade voids
// no set, as it voids no grant, since pushes pinned in its span are judged by it (DESIGN-DETAILS 16.2.3, 16.5; QD-795).
func configCascadeStands(rows *protocol.AclRows, closure *ConfigCascadeClosure) []ConfigCascadeStanding {
	stands := []ConfigCascadeStanding{}
	add := func(kind string, id []byte, signer []byte, at uint64) {
		if len(signer) != len(Id{}) || len(id) != len(Id{}) || !closure.holdsAt(Id(signer), at) {
			return
		}
		standing := ConfigCascadeStanding{Kind: kind, Id: Id(id), Signer: Id(signer), At: at}
		if !slices.Contains(stands, standing) {
			// an enclave's RepoCreate of an agent repo gives each of its sponsor's devices a row (DESIGN-COMPUTE §16.6):
			// one entry, told once
			stands = append(stands, standing)
		}
	}
	for _, suspension := range rows.GetSuspensions() {
		add("suspension", suspension.GetSubject(), suspension.GetSigner(), suspension.GetAt())
	}
	for _, repo := range rows.GetRepos() {
		for _, admin := range repo.GetAdmins() {
			// a removed admin's row no longer stands (QD-743)
			if AclRepoAdminStands(admin) {
				add("repo_admin", repo.GetRepoId(), admin.GetSigner(), admin.GetAt())
			}
		}
		for _, grant := range repo.GetGrants() {
			add("repo_grant", repo.GetRepoId(), grant.GetSigner(), grant.GetAt())
		}
		for _, revoke := range repo.GetRevokes() {
			add("repo_revoke", repo.GetRepoId(), revoke.GetSigner(), revoke.GetAt())
		}
		// only a general repo's rows hold sets (16.2.2's repo row), so every repo's are read
		for _, prefixRules := range repo.GetPrefixRules() {
			add("repo_prefix_rules", repo.GetRepoId(), prefixRules.GetSigner(), prefixRules.GetAt())
		}
	}
	slices.SortStableFunc(stands, func(a ConfigCascadeStanding, b ConfigCascadeStanding) int {
		return cmp.Compare(a.At, b.At)
	})
	return stands
}

// The plan as DeviceRevokePlan's items (§5.6): park, void, stands and reseal, each with what it names and the entry
// that carries it. A device's name is the config head's, which rows do not hold, so it is left to the caller.
func (self *ConfigCascadePlan) Items() []DeviceRevokeItem {
	items := []DeviceRevokeItem{}
	for _, sidecarId := range self.Parks {
		from, _ := self.Closure.From(sidecarId)
		items = append(items, DeviceRevokeItem{Effect: "park", Kind: "device", Id: sidecarId.Bytes(), Position: from})
	}
	for _, binding := range self.VoidedBindings {
		items = append(items, DeviceRevokeItem{Effect: "void", Kind: "recovery_binding", Id: bytes.Clone(binding.KeySha256), Position: binding.At})
	}
	for _, key := range self.VoidedKeys {
		items = append(items, DeviceRevokeItem{Effect: "void", Kind: "key", Id: bytes.Clone(key.GetKeyId()), Position: key.GetAt()})
	}
	for _, share := range self.VoidedShares {
		items = append(items, DeviceRevokeItem{Effect: "void", Kind: "evs_share", Id: share.RepoId.Bytes(), Position: share.At})
	}
	for _, delegationId := range self.EndedDelegationIds {
		items = append(items, DeviceRevokeItem{Effect: "void", Kind: "delegation", Id: bytes.Clone(delegationId)})
	}
	for _, row := range self.VoidedRoleRights {
		items = append(items, DeviceRevokeItem{Effect: "void", Kind: "role_rights", Id: bytes.Clone(row.GetRoleId()), Position: row.GetAt()})
	}
	for _, row := range self.VoidedRoleFollows {
		id := row.GetRoleId()
		if len(id) == 0 {
			id = []byte(teamAccessRoleName(row.GetBuiltIn()))
		}
		items = append(items, DeviceRevokeItem{Effect: "void", Kind: "role_follow", Id: bytes.Clone(id), Position: row.GetAt()})
	}
	for _, standing := range self.Stands {
		items = append(items, DeviceRevokeItem{Effect: "stands", Kind: standing.Kind, Id: standing.Id.Bytes(), Position: standing.At})
	}
	for _, reseal := range self.Reseals {
		items = append(items, DeviceRevokeItem{Effect: "reseal", Kind: "device", Id: reseal.SidecarId.Bytes()})
	}
	return items
}

// Closes, as voided, each open proposal a recovery key signed under a binding a cascade now voids (§7.9's cascade and
// Recovery voiding): what that key signed rests on P.
func configCloseVoidedProposals(next *configStateBuilder, n uint64) {
	configVoidProposals(next, n, func(proposal *configProposal) bool {
		for _, signer := range proposal.row.GetSigners() {
			if len(signer.GetSigner()) == sha256.Size && next.state.CascadeVoids(signer.GetSigner(), signer.GetAt()) {
				return true
			}
		}
		return false
	})
}
