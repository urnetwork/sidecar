//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func pageMemberTestBinding(t *testing.T, world *testCleanupWorld) *SidecarIdentity {
	t.Helper()
	running := world.sidecar
	chain := world.net.log.State().genesisChain
	if err := running.TrustFirstUse(chain[:]); err != nil {
		t.Fatal(err)
	}
	target, client := NewId(), NewId()
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{NetworkId: world.net.networkId, SidecarId: target,
		ClientId: client, Generation: 1, IssuedAt: running.clock.Now()}, bytes.Repeat([]byte{78}, 32), bytes.Repeat([]byte{79}, 32))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	running.sidecarApi.setTransport(&testBrowserLookup{mode: BrowserAdmissionPage, fallback: world.api, reply: &sidecarIdentityReply{
		SidecarId: &target, Status: "active", IdentityAlg: configIdentityAlgEd25519, IdentityPublicKey: binding.IdentityPublicKey,
		Binding: signed, BrowserAdmission: BrowserAdmissionPage,
	}})
	return &SidecarIdentity{NetworkId: world.net.networkId, SidecarId: target, ClientId: client, IdentityPublicKey: binding.IdentityPublicKey}
}

func approvePageMemberForTest(t *testing.T, world *testCleanupWorld, identity *SidecarIdentity, mode string) *ConfigState {
	t.Helper()
	preview, err := world.sidecar.PreviewBrowserAdmission(t.Context(), identity.SidecarId, BrowserAdmissionTerms{Mode: mode})
	if err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, *preview, nil); err != nil {
		t.Fatal(err)
	}
	return world.catchUp()
}

func TestPageWorkerAdmittedAsMemberDevice(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	identity := pageMemberTestBinding(t, world)
	preview, err := world.sidecar.PreviewBrowserAdmission(t.Context(), identity.SidecarId, BrowserAdmissionTerms{Mode: BrowserAdmissionMemberPage})
	if err != nil {
		t.Fatal(err)
	}
	refusal := *preview
	refusal.SafetyNumber = ""
	if err := world.sidecar.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, refusal, nil); !errors.Is(err, ErrBrowserAdmissionConfirmation) {
		t.Fatalf("unconfirmed admission: %v", err)
	}
	if world.api.postCount() != 0 {
		t.Fatal("the browser signed before the safety number matched")
	}
	state := approvePageMemberForTest(t, world, identity, BrowserAdmissionMemberPage)
	own := PageDeviceAdmission(state, identity, false)
	if own == nil || own.MemberId != world.net.ownerMemberId || own.Row.GetCapabilities() != 0 || own.Row.GetOwnerConfirmedAt() == 0 {
		t.Fatalf("full member row: %+v", own)
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !acl.ConfigSigner(identity.SidecarId, own.MemberId) || !acl.ApprovalCapable(identity.SidecarId) ||
		acl.ConfigSigner(identity.SidecarId, NewId()) || acl.ConsentedFor(identity.SidecarId, NewId()) {
		t.Fatal("the browser's own member predicates differ from the app's")
	}
	unbound := *identity
	unbound.IdentityPublicKey = bytes.Repeat([]byte{83}, len(identity.IdentityPublicKey))
	if PageDeviceAdmission(state, &unbound, false) != nil || PageDeviceAdmission(state, identity, true) != nil {
		t.Fatal("another identity or a burner took the member's admission")
	}
}

func TestPageWorkerReadOnlyAdmissionNotPromoted(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	identity := pageMemberTestBinding(t, world)
	state := approvePageMemberForTest(t, world, identity, BrowserAdmissionPage)
	posts := world.api.postCount()
	_, err := world.sidecar.PreviewBrowserAdmission(t.Context(), identity.SidecarId, BrowserAdmissionTerms{Mode: BrowserAdmissionMemberPage})
	if !errors.Is(err, ErrSidecarApprovalAuthority) || world.api.postCount() != posts {
		t.Fatalf("promotion of the same identity: %v", err)
	}
	own := PageDeviceAdmission(state, identity, false)
	acl, err := state.Acl()
	if err != nil || own == nil || !sidecarIsPageWorker(own.Row.GetCapabilities()) ||
		acl.ApprovalCapable(identity.SidecarId) || acl.ConfigSigner(identity.SidecarId, world.net.ownerMemberId) {
		t.Fatalf("old admission changed: %+v %v", own, err)
	}
	burner := world.net.device("older browser burner", world.net.ownerMemberId)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		world.net.admission(burner, nil, true, world.net.timeMs+time.Hour.Milliseconds(),
			uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)))
	state = world.catchUp()
	if PageDeviceAdmission(state, &SidecarIdentity{NetworkId: state.NetworkId(), SidecarId: burner.sidecarId,
		IdentityPublicKey: burner.publicKey()}, true) == nil {
		t.Fatal("the verified legacy burner lost its separate mailbox admission path")
	}
}

func TestPageWorkerCountsTowardKOfN(t *testing.T) {
	team := newTestConfigTeam(t)
	page := team.device("owner browser", team.ownerMemberId)
	legacy := team.device("owner legacy browser", team.ownerMemberId)
	for _, row := range []struct {
		device testConfigDevice
		caps   uint32
	}{{page, 0}, {legacy, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)}} {
		verdict, proposal := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(row.device, nil, false, 0, row.caps))
		if !verdict.Accepted() || !team.cosign(team.adminB, proposal).Accepted() {
			t.Fatalf("browser admission: %v", verdict.Refusal)
		}
	}
	state := team.log.State()
	signer := func(device testConfigDevice) ConfigSigner {
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: device.sidecarId}
	}
	if !state.Authority([]ConfigSigner{signer(page), signer(team.adminB)}, ConfigTargets{}) ||
		state.Authority([]ConfigSigner{signer(page), signer(team.owner)}, ConfigTargets{}) ||
		state.Authority([]ConfigSigner{signer(legacy), signer(team.adminB)}, ConfigTargets{}) {
		t.Fatal("authority did not count the browser as one device of its member")
	}
	revoke := &bridge.SidecarRevoke{Header: team.header(), SidecarId: team.adminC.sidecarId.Bytes(),
		Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED}
	proposed, proposal := team.propose(page, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
	if !proposed.Accepted() || !team.cosign(team.adminB, proposal).Accepted() || team.log.State().SidecarRow(team.adminC.sidecarId).GetRevokedAt() == 0 {
		t.Fatalf("browser-signed authority proposal: %v", proposed.Refusal)
	}
}

func TestPageWorkerDepositsAndWrites(t *testing.T) {
	vault := NewId()
	world := newTestCleanupWorld(t, 100, func(world *testCleanupWorld) {
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: world.net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
	})
	identity := pageMemberTestBinding(t, world)
	state := approvePageMemberForTest(t, world, identity, BrowserAdmissionMemberPage)
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	now := world.sidecar.clock.Now()
	access := func(id Id) AclEvsRights {
		return acl.EvsAccess(AclSidecarSubject(id), vault, AclTokenAudienceEvs, now).Rights
	}
	browserRights, appRights := access(identity.SidecarId), access(world.device.sidecarId)
	if browserRights != appRights || !browserRights.Has(AclEvsWrite) || !browserRights.Has(AclEvsDeposit) {
		t.Fatalf("browser rights %v, app rights %v", browserRights, appRights)
	}
}
