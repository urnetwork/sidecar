//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person's laptop deletes a branch of a repo that their NAS made, so the repo's access log names the NAS alone as its
// admin. The policy gives the person's devices admin on every repo, as the implicit document does (§8.4), and by it evs
// takes the push. A reader takes it by the same right, as it does a forced push, a CUT and a DROP, at the state the push
// is pinned at: where the policy lets the device write alone, and once it is revoked, both refuse it (HOME-4).
func TestAReaderTakesThePushesThatThePolicyLetsADeviceMake(t *testing.T) {
	net := newTestConfigNet(t)
	nas := net.device("the person's NAS", net.ownerMemberId)
	laptop := net.device("the person's laptop", net.ownerMemberId)
	net.admitDevice(net.owner, nas, 0)
	net.admitDevice(net.owner, laptop, 0)
	repoId := net.movedRepo(nas, "an album in git")
	mainId := testConfigId("the album's main")

	push := func(device testConfigDevice, flags protocol.EvsPushFlag) *EvsStatement {
		return &EvsStatement{Push: &protocol.EvsPush{
			RepoId: repoId.Bytes(), RefId: mainId.Bytes(), RefKind: uint32(protocol.EvsRefKind_EVS_REF_SHARED),
			SignerSidecarId: device.sidecarId.Bytes(), Flags: uint32(flags),
		}}
	}
	// what each push that takes admin is to a reader at the state, and what evs makes of its scope there
	requireAdmin := func(label string, device testConfigDevice, want bool) {
		t.Helper()
		state := net.log.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		honored := AclHonorScope(acl, device.sidecarId, repoId, AclEvsAdmin, AclTokenAudienceEvs, time.UnixMilli(state.TimeMs()))
		if (honored == AclScopeHonored) != want {
			t.Errorf("%s: evs honors the admin scope: %v, want %t", label, honored, want)
		}
		format2 := &evsFormat2Rules{}
		for name, err := range map[string]error{
			"a DELETE": evsCheckRefRules(state, push(device, protocol.EvsPushFlag_EVS_PUSH_DELETE), repoId, mainId, device.sidecarId),
			"a FORCE":  evsCheckRefRules(state, push(device, protocol.EvsPushFlag_EVS_PUSH_FORCE), repoId, mainId, device.sidecarId),
			"a CUT":    format2.checkRefRules(state, push(device, protocol.EvsPushFlag_EVS_PUSH_CUT), repoId, device.sidecarId),
			"a DROP":   evsDropMaySign(state, state.Repo(repoId), repoId, device.sidecarId, false),
		} {
			if want && err != nil || !want && !errors.Is(err, ErrEvsStatementRefused) {
				t.Errorf("%s: a reader takes %s: %v, want it taken: %t", label, name, err, want)
			}
		}
	}
	requireAdmin("the device that made the repo", nas, true)

	// a rule on evs:* for a person's own devices, as the implicit document has it
	policy := func(actions ...uint32) {
		t.Helper()
		rows := net.groupReadRows()
		aclRows := &protocol.AclRows{}
		if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
			t.Fatal(err)
		}
		aclRows.Rules = append(aclRows.Rules, &protocol.AclRule{
			RuleId:   testConfigId("the person's devices").Bytes(),
			SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:  []*protocol.AclTarget{aclWildcardRepoTarget()},
			Actions:  actions,
		})
		rows.Acl = testConfigMarshal(t, aclRows)
		if verdict := net.push(net.policyBase(rows)); !verdict.Accepted() {
			t.Fatalf("the policy: %v", verdict.Refusal)
		}
	}
	policy(uint32(protocol.AclAction_ACL_ACTION_WRITE))
	requireAdmin("where the policy lets it write alone", laptop, false)
	policy(uint32(protocol.AclAction_ACL_ACTION_WRITE), uint32(protocol.AclAction_ACL_ACTION_ADMIN))
	requireAdmin("by the policy", laptop, true)
	// the log's own statements still ask for the row
	if EvsRepoAdminIn(net.log.State(), repoId, laptop.sidecarId) {
		t.Error("the policy makes the laptop one of the repo's admins")
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	requireAdmin("once it is lost", laptop, false)
}
