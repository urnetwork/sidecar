//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member's vault is made by its own consented devices that sign for a person, and by no other. The log's access rules
// take a RepoCreate{vault} of each of those.
func TestRecordVaultCreators(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	ephemeral := fixture.device(cast.member, cast.laptop.Bytes())
	fixture.admission(ephemeral).Ephemeral = true
	enclave := fixture.device(cast.member, cast.laptop.Bytes())
	fixture.admission(enclave).Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
	suspended := fixture.device(cast.member, cast.laptop.Bytes())
	state, _ := fixture.apply(t, fixture.state(t), fixture.statement(bridge.SignedType_SIGNED_SUSPEND,
		&bridge.Suspend{Subject: suspended.Bytes(), SuspendId: aclTestSuspendId("vault")}, cast.adminDevice))
	for _, c := range []struct {
		name      string
		sidecarId Id
		memberId  Id
		creates   bool
	}{
		{name: "the member's laptop", sidecarId: cast.laptop, memberId: cast.member, creates: true},
		{name: "the member's phone", sidecarId: cast.phone, memberId: cast.member, creates: true},
		{name: "the owner's device", sidecarId: cast.ownerDevice, memberId: cast.owner, creates: true},
		{name: "another member's device", sidecarId: cast.stranger, memberId: cast.member},
		{name: "the member's agent", sidecarId: cast.agent, memberId: cast.member},
		{name: "a read_only device", sidecarId: cast.pageWorker, memberId: cast.admin},
		{name: "an ephemeral device", sidecarId: ephemeral, memberId: cast.member},
		{name: "the member's agents' enclave", sidecarId: enclave, memberId: cast.member},
		{name: "a revoked device", sidecarId: cast.revoked, memberId: cast.member},
		{name: "a suspended device", sidecarId: suspended, memberId: cast.member},
		{name: "a sidecar the log doesn't hold", sidecarId: NewId(), memberId: cast.member},
	} {
		if creates := recordVaultCreator(state, c.sidecarId, c.memberId); creates != c.creates {
			t.Errorf("%s makes the vault: %t", c.name, creates)
		}
		if !c.creates {
			continue
		}
		create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT}
		if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create, c.sidecarId), nil); err != nil {
			t.Errorf("%s's RepoCreate: %v", c.name, err)
		}
	}
}

// A device paired for reach alone makes no vault for the member it belongs to.
func TestRecordVaultPairedDeviceIsNoCreator(t *testing.T) {
	net := newTestConfigNet(t)
	paired := net.admitPaired("paired phone")
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if recordVaultCreator(acl, paired.sidecarId, net.ownerMemberId) || !recordVaultCreator(acl, net.owner.sidecarId, net.ownerMemberId) {
		t.Fatal("the vault's creator")
	}
}
