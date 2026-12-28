//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/rand"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device stopped at a forged base may be on a state the network has moved past, so it admits, grants, approves and
// publishes nothing, whether it met the base in this run or in an earlier one. What takes rights away it still signs: whoever
// forged the base must not keep an owner from removing them.
func TestADeviceStoppedAtAForkSignsOnlyWhatTakesRightsAway(t *testing.T) {
	world := newTestRefusedBaseWorld(t)
	net := world.net
	member, _ := net.consentedMember("m")
	newDevice := net.device("m second", member)
	// three may administer, so a removal and a new admin each wait for a second signature
	adminB, adminC := testConfigId("admin b"), testConfigId("admin c")
	net.admitMember(net.owner, adminB, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(net.owner, adminC, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	adminSet := func(admins ...Id) *protocol.AdminSet {
		statement := &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.owner.memberId.Bytes()}, ItAdmins: [][]byte{world.itAdmin.memberId.Bytes()}}
		for _, admin := range admins {
			statement.Admins = append(statement.Admins, admin.Bytes())
		}
		return statement
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(adminB, adminC))
	_, removal := net.propose(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: adminC.Bytes()})
	_, promotion := net.propose(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(adminB, adminC, member))
	if len(net.log.State().OpenProposalIds()) != 2 {
		t.Fatal("the two proposals are not open")
	}
	world.publish()

	client := world.client(nil)
	held := world.caughtUp(client).Pin().GetVersion()
	newAct := func(client *ConfigClient) *sidecarAct {
		return &sidecarAct{
			sidecar:   &Sidecar{settings: testDefaultSettings(), clock: RealClock{}},
			authority: client.Authority(),
			origin:    SidecarActConfirmed,
			identity:  &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId},
			at:        client.Pin(),
			random:    rand.Reader,
		}
	}
	admit := net.admission(newDevice, nil, false, 0, 0)
	before := newAct(client)
	if err := before.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); err != nil {
		t.Fatalf("an admission while the device follows: %v", err)
	}
	if err := before.checkStops(); err != nil {
		t.Fatalf("its signing while the device follows: %v", err)
	}
	plan := func(client *ConfigClient, previous *configWriterPlan) (*configWriterPlan, error) {
		writer := newConfigWriter(t.Context(), &ConfigWriterArgs{Client: client, SidecarId: net.owner.sidecarId, Heads: &testConfirmedAclRetryRef{t: t}})
		defer writer.Close()
		return writer.plan(t.Context(), previous, &configWriterRequest{fold: true})
	}
	// the test's config repo holds no head, which is what a plan asks for first
	if _, err := plan(client, nil); !errors.Is(err, ErrConfigHeadConflict) {
		t.Fatalf("a plan while the device follows: %v", err)
	}
	if sshKeyConfigState(client) == nil {
		t.Fatal("no session is judged while the device follows")
	}
	world.forge()
	world.expectStopped("the device that followed", client, held, 0)
	if err := before.checkStops(); !errors.Is(err, ErrConfigFork) {
		t.Errorf("an admission confirmed as the log stopped: %v", err)
	}

	check := func(label string, client *ConfigClient) {
		refused := []struct {
			signedType bridge.SignedType
			statement  proto.Message
		}{
			{signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT, statement: admit},
			{signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT, statement: &protocol.MemberAdmit{MemberId: NewId().Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER}},
			{signedType: bridge.SignedType_SIGNED_ADMIN_SET, statement: &protocol.AdminSet{Owners: [][]byte{net.owner.memberId.Bytes()}}},
			{signedType: bridge.SignedType_SIGNED_OWNER_CONFIRM, statement: &protocol.OwnerConfirm{SidecarId: newDevice.sidecarId.Bytes()}},
			{signedType: bridge.SignedType_SIGNED_UNSUSPEND, statement: &bridge.Unsuspend{}},
			{signedType: bridge.SignedType_SIGNED_RECOVERY_REBIND, statement: &protocol.RecoveryRebind{Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE}},
			{signedType: bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, statement: &protocol.AuthorityProposal{
				StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT), Statement: testConfigMarshal(t, admit)}},
			{signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, statement: &protocol.AuthorityCosign{ProposalId: promotion}},
			{signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, statement: &protocol.AuthorityCosign{ProposalId: make([]byte, 32)}},
		}
		for _, c := range refused {
			if err := newAct(client).Add(c.signedType, c.statement); !errors.Is(err, ErrConfigFork) {
				t.Errorf("%s: %s: %v", label, c.signedType, err)
			}
		}
		allowed := []struct {
			signedType bridge.SignedType
			statement  proto.Message
		}{
			{signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE, statement: &bridge.SidecarRevoke{SidecarId: world.itAdmin.sidecarId.Bytes()}},
			{signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE, statement: &bridge.MemberRevoke{MemberId: world.itAdmin.memberId.Bytes()}},
			{signedType: bridge.SignedType_SIGNED_RECOVERY_VETO, statement: &protocol.RecoveryVeto{ProposalId: promotion}},
			{signedType: bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, statement: &bridge.BridgeWithdraw{RuleId: NewId().Bytes()}},
			{signedType: bridge.SignedType_SIGNED_RECOVERY_REBIND, statement: &protocol.RecoveryRebind{Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE}},
			{signedType: bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, statement: &protocol.AuthorityProposal{StatementType: uint32(bridge.SignedType_SIGNED_MEMBER_REVOKE),
				Statement: testConfigMarshal(t, &bridge.MemberRevoke{MemberId: world.itAdmin.memberId.Bytes()})}},
			{signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, statement: &protocol.AuthorityCosign{ProposalId: removal}},
		}
		for _, c := range allowed {
			act := newAct(client)
			if err := act.Add(c.signedType, c.statement); err != nil {
				t.Errorf("%s: %s: %v", label, c.signedType, err)
			} else if err := act.checkStops(); err != nil {
				t.Errorf("%s: signing %s: %v", label, c.signedType, err)
			}
		}
		// the config's writer plans no base, a new one or one it planned before the stop
		for _, previous := range []*configWriterPlan{nil, {previousN: client.State().Base().GetVersion(), foldedThrough: held}} {
			if _, err := plan(client, previous); !errors.Is(err, ErrConfigWriterNotWriter) || !errors.Is(err, ErrConfigFork) {
				t.Errorf("%s: the writer's plan: %v", label, err)
			}
		}
		// its own devices reach no session here on its state
		if state := sshKeyConfigState(client); state != nil {
			t.Errorf("%s: a session is judged on the state at %d", label, state.n)
		}
		// the approver answers the stop before it asks for anything else
		device, _, _ := newActTestSidecar(t)
		remove := device.InstallAuthority(client.Authority())
		defer remove()
		if _, err := NewApprovalApprover(device, &testApproverLog{}).Pending(t.Context()); !errors.Is(err, ErrConfigFork) {
			t.Errorf("%s: the approver: %v", label, err)
		}
	}
	check("stopped", client)
	client.Close()
	// a restart answers the stop before api serves the base again
	world.projection.stateLock.Lock()
	world.projection.withheldFrom = held + 1
	world.projection.stateLock.Unlock()
	client = world.client(nil)
	check("restarted", client)
	if client.Log().Fork() != nil {
		t.Error("the restarted log met a base that api did not serve")
	}
}
