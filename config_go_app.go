// The authorization log's rules for Go apps (DESIGN-COMPUTE.md §58.6; CO-200, CO-201), a file of the config family,
// since every reader of the log judges them alike.
//
//	delegation  a Delegation with go_app, 16 random bytes that stand for one file on one device. Any member may have
//	            one: it takes the signature of one of their own devices that may sign for them (AclState.ConfigSigner),
//	            whatever their role. It names one tag, the atom of kind 8 over that member and those bytes, which every
//	            reader computes again. Never with forward, at most 90 days, and with a bound of admissions
//	admits      an ephemeral sidecar under that one tag with no capability bit, up to the Delegation's not_after; and
//	            only while the device that signed it still signs for the member, and Go apps are on
//	switch      ServiceSettings.go_apps, an Owner's or Admin's: off, no such Delegation is made, none admits, and what
//	            was admitted holds no right (acl_go_app.go)
//	ends        with its own DelegationRevoke, and with the device that signed it or that device's member, in the entry
//	            that ends those. The sidecars that it admitted are revoked there too
//	rights      its sidecar holds that one tag and no autogroup, so what a rule gives to autogroup:tagged or to the
//	            whole network isn't a Go app's; and in the repos it has what a RepoGrant to its tag says, in a repo of
//	            kind general, no more than its device may do there now, and without the config's and the directory's
//	            read (acl_go_app.go). It spends none of a Team's credit (computeservice's caller)
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. On every leg.

package sidecar

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The derived-atom kind of a Go app's tag, beside acl_statement_subject.go's kinds and the enclaves' 7.
const AclDerivedAtomGoAppTag byte = 8

const (
	// Delegation.go_app's size
	goAppDelegationIdByteCount = 16
	// the most starts that one Delegation admits, so one that got out has an end before its day
	goAppDelegationMaxAdmits = 4096
)

// The tag that a Go app's sidecars carry: goApp is the go_app of its Delegation, and memberId the signer's member.
func GoAppTagAtom(memberId Id, goApp []byte) Id {
	return AclDerivedAtom(AclDerivedAtomGoAppTag, append(memberId.Bytes(), goApp...))
}

// Whether the members' Go apps may join the network: unset or on.
func (self *ConfigState) GoAppsOn() bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool { return base.GoAppsOn() })
	}
	return self.Settings().GetGoApps() != uint32(protocol.GoAppsMode_GO_APPS_MODE_OFF)
}

// Whether the row is a Go app's Delegation.
func configDelegationRowGoApp(delegation *bridge.DelegationRow) bool {
	return len(delegation.GetGoApp()) != 0
}

// The member whose device signerId is, where it signs for them at timeMs as any of a member's own devices may.
func (self *ConfigState) goAppSigner(signerId Id, timeMs int64) (Id, bool) {
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}}
	acl, err := self.aclOf(signers)
	if err != nil {
		return Id{}, false
	}
	signerMemberId := Id{}
	_, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		signerMemberId = memberId
		return self.members[memberId] != nil && acl.ConfigSigner(signerId, memberId)
	})
	return signerMemberId, ok
}

// A Go app's Delegation (the file header's delegation row).
func configCheckGoAppDelegation(state *ConfigState, statement *configStatement) error {
	delegation := statement.body.(*protocol.Delegation)
	if len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar {
		return fmt.Errorf("%w: a Go app's Delegation takes one device's signature", ErrConfigSigner)
	}
	notAfter := delegation.GetNotAfter()
	maxLifetime := state.delegationMaxLifetime()
	switch {
	case ConfigDelegationForwards(delegation):
		return fmt.Errorf("%w: a Go app's Delegation forwards nothing", ErrConfigRule)
	case len(delegation.GetGoApp()) != goAppDelegationIdByteCount:
		return fmt.Errorf("%w: a go_app of %d bytes", ErrConfigRule, len(delegation.GetGoApp()))
	case len(delegation.GetPubkey()) != bridge.SigningPublicKeySize:
		return fmt.Errorf("%w: a signing key of %d bytes, not a double key's %d", ErrConfigRule, len(delegation.GetPubkey()), bridge.SigningPublicKeySize)
	case len(delegation.GetReaderXwingPublicKey()) != configXwingPublicKeyByteCount:
		return fmt.Errorf("%w: a reader key of %d bytes", ErrConfigRule, len(delegation.GetReaderXwingPublicKey()))
	case delegation.GetMaxAdmits() == 0 || goAppDelegationMaxAdmits < delegation.GetMaxAdmits():
		return fmt.Errorf("%w: a Go app's Delegation of %d admissions", ErrConfigRule, delegation.GetMaxAdmits())
	case notAfter <= statement.timeMs:
		return fmt.Errorf("%w: a Delegation needs a not_after to come", ErrConfigRule)
	case uint64(notAfter)-uint64(statement.timeMs) > uint64(maxLifetime.Milliseconds()):
		return fmt.Errorf("%w: a Delegation's not_after exceeds %s", ErrConfigRule, maxLifetime)
	case state.delegations[string(statement.id[:])] != nil:
		return fmt.Errorf("%w: a delegation_id declared before", ErrConfigRule)
	case !state.GoAppsOn():
		return fmt.Errorf("%w: Go apps are switched off in this network", ErrConfigAuthority)
	}
	memberId, ok := state.goAppSigner(statement.signers[0].SidecarId, statement.timeMs)
	if !ok {
		return fmt.Errorf("%w: a Go app's Delegation needs a device that signs for its member", ErrConfigAuthority)
	}
	tagIds, err := configDelegationTagIds(delegation.GetTagIds())
	if err != nil {
		return err
	}
	if len(tagIds) != 1 || tagIds[0] != GoAppTagAtom(memberId, delegation.GetGoApp()) {
		return fmt.Errorf("%w: a Go app's Delegation names its own tag alone", ErrConfigRule)
	}
	return nil
}

// The Go app of a Delegation's row: the device that signed it, that device's member, and its tag, which is computed
// here and never taken from the row. False for any other Delegation, one whose member is gone, and a row whose tag is
// another.
func (self *ConfigState) goAppDelegation(delegation *bridge.DelegationRow) (signerId Id, memberId Id, tagId Id, ok bool) {
	if !configDelegationRowGoApp(delegation) {
		return Id{}, Id{}, Id{}, false
	}
	signerId, err := IdFromBytes(delegation.GetSigner())
	if err != nil {
		return Id{}, Id{}, Id{}, false
	}
	memberId, untagged := configRowMember(self.sidecars[signerId])
	if !untagged || self.members[memberId] == nil {
		return Id{}, Id{}, Id{}, false
	}
	tagId = GoAppTagAtom(memberId, delegation.GetGoApp())
	tags := delegation.GetTagAtoms()
	return signerId, memberId, tagId, len(tags) == 1 && bytes.Equal(tags[0], tagId.Bytes())
}

// What a Go app's Delegation asks beside any other's: the switch, and a device that still signs for its member.
func (self *ConfigState) checkGoAppDelegationSigns(delegation *bridge.DelegationRow, timeMs int64) error {
	if !self.GoAppsOn() {
		return fmt.Errorf("%w: Go apps are switched off in this network", ErrConfigAuthority)
	}
	signerId, _, _, ok := self.goAppDelegation(delegation)
	if ok {
		_, ok = self.goAppSigner(signerId, timeMs)
	}
	if !ok {
		return fmt.Errorf("%w: the device that signed the Go app's Delegation signs for no member now", ErrConfigAuthority)
	}
	return nil
}

// The admission that a Go app's Delegation signs (the file header's admits row).
func (self *ConfigState) checkGoAppAdmission(statement *configStatement, admit *protocol.SidecarAdmit, admission *configAdmission, delegation *bridge.DelegationRow) error {
	if err := self.checkGoAppDelegationSigns(delegation, statement.timeMs); err != nil {
		return err
	}
	switch {
	case !admission.ephemeral:
		return fmt.Errorf("%w: a Go app's sidecar is ephemeral", ErrConfigRule)
	case admit.GetCapabilities() != 0:
		return fmt.Errorf("%w: a Go app's sidecar carries no capability bit", ErrConfigRule)
	case delegation.GetNotAfter() < admit.GetNotAfter():
		return fmt.Errorf("%w: a Go app's sidecar past its Delegation's not_after", ErrConfigRule)
	}
	return nil
}

// Ends the Go apps' Delegations that sidecarId signed at n, with what they admitted.
func configEndGoApps(next *configStateBuilder, sidecarId Id, n uint64) {
	delegationIds := [][]byte{}
	for _, row := range next.state.delegations {
		if configDelegationRowGoApp(row) && row.GetEndedAt() == 0 && bytes.Equal(row.GetSigner(), sidecarId.Bytes()) {
			delegationIds = append(delegationIds, row.GetDelegationId())
		}
	}
	slices.SortFunc(delegationIds, bytes.Compare)
	for _, delegationId := range delegationIds {
		configEndDelegation(next.delegationForWrite(delegationId), n)
		configEndGoAppSidecars(next, delegationId, n)
	}
}

// Revokes every sidecar that a Go app's Delegation admitted at n.
func configEndGoAppSidecars(next *configStateBuilder, delegationId []byte, n uint64) {
	for _, sidecarId := range next.state.SidecarIds() {
		if row := next.sidecar(sidecarId); row.GetRevokedAt() == 0 && bytes.Equal(row.GetDelegationId(), delegationId) {
			configRevokeRow(next.sidecarForWrite(sidecarId), n, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)
		}
	}
}
