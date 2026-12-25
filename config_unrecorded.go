// What a head's records don't say (DESIGN §7.9's check row; owner decision 1174): the network's settings and its access
// policy at each position, which stand in the config heads of that time and not in the log. A few rules read them:
// self_admit, scim_signer, the authorization features, who owns a tag. A replay of the records alone
// (config_records_replay.go) judges such a statement twice, once with every answer that lets it through and once with
// every one that doesn't. Where both come to the same, the log decides it; where they differ, only the base being
// checked can say what came of it, and the replay asks its rows (config_records_evidence.go).
//
// Every other state has unrecorded nil, and reads its own rows as it always did.

package sidecar

import (
	"bytes"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How a replay answers a rule that reads a setting or the policy.
type configUnrecordedAnswer int

const (
	// what lets the statement through
	configUnrecordedLets configUnrecordedAnswer = iota
	// what refuses it
	configUnrecordedRefuses
	// what the base being checked holds itself
	configUnrecordedAsBase
)

// Shared by every state of one replay, which one goroutine judges on.
type configUnrecorded struct {
	answer configUnrecordedAnswer
	// whether a rule read one since the last judgment began
	asked bool
	// whether an outcome so far rests on what the base being checked says
	rested bool
	// the state the rows of the base being checked give
	base *ConfigState
	// the enclaves' designations taken without the base's word for it
	doubted map[configIndexerKey]bool
	// each person's devices that stay, revoked ones included, and those of an enclave of theirs, by their admissions
	devices map[Id][]Id
	// what aclOf last gave, which one judgment asks for several times
	indexed configUnrecordedAcl
}

// What was read of the access document for one state and its signers.
type configUnrecordedAcl struct {
	state   *ConfigState
	signers []ConfigSigner
	acl     *AclState
	err     error
}

// Keeps a device of state among its person's.
func (self *configUnrecorded) addDevice(state *ConfigState, sidecarId Id) {
	row := state.sidecars[sidecarId]
	if row == nil || row.GetEphemeral() {
		return
	}
	if memberId, err := IdFromBytes(row.GetMemberId()); err == nil && !slices.Contains(self.devices[memberId], sidecarId) {
		self.devices[memberId] = append(self.devices[memberId], sidecarId)
	}
}

// The access state that a rule reads about a statement's signers: this state's own, and in a replay one over those
// signers' people alone. A replay judges each entry at a state of its own, and indexing every device of the network for
// each would cost the square of the log. Whether a device is consented, may sign for its person or may apply a tag rests
// on that person's devices (AclState.replayConsent), and one that is short-lived gives none of the three.
func (self *ConfigState) aclOf(signers []ConfigSigner) (*AclState, error) {
	unrecorded := self.unrecorded
	if unrecorded == nil {
		return self.Acl()
	}
	last := &unrecorded.indexed
	if last.state == self && slices.EqualFunc(last.signers, signers, func(a ConfigSigner, b ConfigSigner) bool {
		return a.Kind == b.Kind && a.SidecarId == b.SidecarId && a.MemberId == b.MemberId
	}) {
		return last.acl, last.err
	}
	view := configCopyState(self)
	view.sidecars = map[Id]*bridge.SidecarRow{}
	add := func(sidecarId Id) {
		if row := self.sidecars[sidecarId]; row != nil {
			view.sidecars[sidecarId] = row
		}
	}
	for key := range self.indexers {
		// whether a store indexer stands says what a pairing gives
		add(key.sidecarId)
	}
	for _, signer := range signers {
		add(signer.SidecarId)
		if memberId, err := IdFromBytes(self.sidecars[signer.SidecarId].GetMemberId()); err == nil {
			for _, sidecarId := range unrecorded.devices[memberId] {
				add(sidecarId)
			}
		}
	}
	acl, err := view.Acl()
	unrecorded.indexed = configUnrecordedAcl{state: self, signers: signers, acl: acl, err: err}
	return acl, err
}

// The answer to one question, which asBase gives for the base being checked.
func (self *configUnrecorded) lets(asBase func(base *ConfigState) bool) bool {
	self.asked = true
	switch self.answer {
	case configUnrecordedLets:
		return true
	case configUnrecordedAsBase:
		return asBase(self.base)
	}
	return false
}

// What a rule asks in place of this state's rows, nil where the rows answer: outside a replay, and before the first
// base, where the defaults hold.
func (self *ConfigState) asksUnrecorded() *configUnrecorded {
	if self.base == nil {
		return nil
	}
	return self.unrecorded
}

// The one rule that self_admit's being off lets through (recoveryProposalKind).
func (self *ConfigState) selfAdmitOff() bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool { return !base.SelfAdmit() })
	}
	return !self.SelfAdmit()
}

// Whether sidecarId is the device ServiceSettings.scim_signer names.
func (self *ConfigState) isScimSigner(sidecarId Id) bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool { return base.isScimSigner(sidecarId) })
	}
	scimSigner, ok := self.ScimSigner()
	return ok && scimSigner == sidecarId
}

// AclState.CanApplyTag, acl being this state's. As the base being checked has it, a device that no longer stands there
// owned what it owned.
func (self *ConfigState) canApplyTag(acl *AclState, signerId Id, tagId Id) bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool {
			if _, standing := base.standingSidecar(signerId, base.timeMs); !standing {
				return true
			}
			acl, err := base.Acl()
			return err == nil && acl.CanApplyTag(signerId, tagId)
		})
	}
	return acl.CanApplyTag(signerId, tagId)
}

// Whether no tagOwners row governs the tag, acl being this state's.
func (self *ConfigState) tagUnowned(acl *AclState, tagId Id) bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool {
			acl, err := base.Acl()
			return err == nil && !acl.tagOwned(tagId)
		})
	}
	return !acl.tagOwned(tagId)
}

// AuthFeatureOn, for RequireAuthFeature. From the base that turns team_roles on, the header of the newest base says every
// feature that is on (ProjectionHeader.auth_features), so that one itself is never unrecorded. For the others before it:
// a feature never turns off again (§16.6), so one that the base being checked lacks was never on.
func (self *ConfigState) recordedFeatureOn(feature AuthFeature) bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		if features := AuthFeature(self.base.header.GetAuthFeatures()); features != 0 || feature == AuthFeatureTeamRoles {
			return features&feature == feature
		}
		if !unrecorded.base.AuthFeatureOn(feature) {
			unrecorded.rested = true
			return false
		}
		return unrecorded.lets(func(base *ConfigState) bool { return true })
	}
	return self.AuthFeatureOn(feature)
}

// The rows that hold the policy: in a replay that answers as the base being checked, that base's.
func (self *ConfigState) policyRows() *protocol.AclRows {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil && unrecorded.answer == configUnrecordedAsBase {
		return unrecorded.base.aclRows
	}
	return self.aclRows
}

// Whether an enclave's designation may not stand, a replay having taken it without the base's word.
func (self *ConfigState) designationDoubted(key configIndexerKey) bool {
	unrecorded := self.asksUnrecorded()
	return unrecorded != nil && unrecorded.doubted[key] && unrecorded.lets(func(base *ConfigState) bool { return true })
}

// Whether a replay of the records judges the type. The others, the access statements of a repo and of a grant and
// §17.8's bridge statements, need the policy, the repos or a sealed body to judge, and write none of what the log alone
// gives (configLogPart).
func configRecordsJudge(signedType bridge.SignedType) bool {
	switch signedType {
	case bridge.SignedType_SIGNED_SUSPEND, bridge.SignedType_SIGNED_UNSUSPEND, bridge.SignedType_SIGNED_OWNER_CONFIRM,
		bridge.SignedType_SIGNED_AUDIT_OPT_IN, bridge.SignedType_SIGNED_AUDIT_OPT_OUT:
		return true
	}
	return signedType>>8 == 0x12
}

// The signer of signers whose member's id is memberId, false for none.
func (self *ConfigState) signerOfMember(signers []ConfigSigner, memberId []byte) (ConfigSigner, bool) {
	for _, signer := range signers {
		if signer.Kind != ConfigSignerSidecar {
			continue
		}
		if signerMemberId, untagged := configRowMember(self.sidecars[signer.SidecarId]); untagged && bytes.Equal(signerMemberId.Bytes(), memberId) {
			return signer, true
		}
	}
	return ConfigSigner{}, false
}
