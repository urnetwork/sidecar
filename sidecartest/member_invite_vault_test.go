//go:build !js && !ios && !android && !sdk_mobile_bind

// What an invited person's first device is let in for (DESIGN §8.5's invited clause): the vault that is the person's own.
// From the link to the vault through the calls the apps make, with the inviting device started again between its check
// of the proof and the yes.

package sidecartest

import (
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Starts the inviting laptop's Sidecar again on what it kept, with the config key and the log its host gives it.
func (self *testInviteWorld) restart() {
	self.t.Helper()
	if err := self.laptop.Sidecar.Restart(); err != nil {
		self.t.Fatal(err)
	}
	if err := self.laptop.Sidecar.AwaitState(self.admission.Context(), sidecar.SidecarStateOnline); err != nil {
		self.t.Fatal(err)
	}
	running, admission := self.running(), self.admission
	// a started Sidecar has its identity once it has read what it kept
	for deadline := time.Now().Add(30 * time.Second); running.Identity() == nil; runtime.Gosched() {
		if time.Now().After(deadline) {
			self.t.Fatalf("no identity after the restart: %+v", running.Status())
		}
	}
	configKeys, err := newFs98ConfigKeys(admission.Context(), admission.Clock(), admission.NetworkId(), admission.ConfigRepoId(), self.owner.MemberId, running.Identity().SidecarId)
	if err != nil {
		self.t.Fatal(err)
	}
	running.InstallConfigKeys(configKeys)
	self.laptop.restoreAuthority = running.InstallAuthority(self.laptop.follower.Authority())
}

// The bytes of a statement the device's own key signs.
func (self *testInviteWorld) signedBy(device *sidecar.Sidecar, signedType bridge.SignedType, message proto.Message) []byte {
	self.t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		self.t.Fatal(err)
	}
	purpose, _ := sidecar.ConfigStatementPurpose(signedType)
	signed, err := device.Sign(purpose, signedType, body, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.admission.Marshal(signed)
}

// What the network's rules let the device do in the vault, at the exchange that hands out its key.
func (self *testInviteWorld) vaultRights(sidecarId sidecar.Id, vaultId sidecar.Id) sidecar.AclEvsRights {
	self.t.Helper()
	acl, err := self.admission.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	return acl.EvsAccess(sidecar.AclSidecarSubject(sidecarId), vaultId, sidecar.AclTokenAudienceGkm, self.admission.Clock().Now()).Rights
}

func TestAPersonLetInOpensTheirOwnVault(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	world.take(world.ask(phone, link, memberId))
	approvalId := world.offered(phone).ApprovalId

	world.restart()
	if item := world.offered(phone); item.ApprovalId != approvalId {
		t.Fatalf("after the restart: %+v", item)
	}
	if err := world.laptop.Decide(approvalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)

	vaultId := sidecar.NewId()
	world.admission.MustLand(world.signedBy(phone, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.admission.Header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	}))
	if rights := world.vaultRights(phone.Identity().SidecarId, vaultId); !rights.Has(sidecar.AclEvsRead) || !rights.Has(sidecar.AclEvsWrite) {
		t.Errorf("the phone in its person's vault: %b", rights)
	}
	if rights := world.vaultRights(world.running().Identity().SidecarId, vaultId); rights != 0 {
		t.Errorf("the inviting laptop in the person's vault: %b", rights)
	}
}
