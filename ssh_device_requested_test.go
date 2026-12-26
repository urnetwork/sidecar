//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The other member registers a real synthetic SSH key. Issue one grant
// under the concrete desktop's member and sign the actual exchange.
func testSshRequested(t *testing.T) (*testSshDevices, *ConfigState, func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) {
	t.Helper()
	world := newTestSshDevices(t)
	sign := testSshOtherMember(t, world)
	prior, at := world.local.registry.current()
	state, _ := testHarnessActivated(t, world.net, world.desktop.sidecarId, time.UnixMilli(at))
	world.net.log.state.Store(state)
	return world, prior, sign
}

// The device that connects to world's desktop is the owner's, another member's than the desktop's. The answer signs the
// exchange as that person.
func testSshOtherMember(t *testing.T, world *testSshDevices) func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
	t.Helper()
	owner := world.net.owner
	key := testConfigDeviceKey("other member registered client")
	testFileSshKey(world.net, owner, testConfigId("other client key"), key.Public().(ed25519.PublicKey))
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	world.local.signer, world.local.device = signer, owner.sidecarId
	world.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
		return world.net.networkId, AclSidecarSubject(owner.sidecarId), nil
	}
	return func(origin *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(origin)
		if err != nil {
			return nil, err
		}
		return &bridge.Signed{Body: body, SignerId: owner.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_ATTACH_ORIGIN), Signature: owner.signingKey().Sign(HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN, body)}, nil
	}
}

// Management is separate from session, launch, host and file rights.
// Removing the grant before the next command invalidates this very link.
func TestSshRequestedHarnessOnlyManagement(t *testing.T) {
	world, prior, sign := testSshRequested(t)
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	rows, err := session.listAgents(ctx)
	if err != nil || len(rows) != 1 || rows[0].Id != world.agent.id || rows[0].Name != "" || rows[0].Run != (Id{}) || rows[0].Model != "" || rows[0].Parent != nil {
		t.Fatalf("management projection = %+v, %v", rows, err)
	}
	row, err := session.ManageAgent(ctx, world.agent.id, HarnessRpcGetState, "")
	if err != nil || row == nil || *row != rows[0] {
		t.Fatalf("requested state = %+v, %v", row, err)
	}
	for _, denied := range []string{HarnessRpcLaunchAgent, HarnessRpcGetMessages, HarnessRpcFollowUp, HarnessRpcContinue, HarnessRpcManageSubscribe, "ur_hosts", "ur_file_read"} {
		if _, err := session.ManageAgent(ctx, world.agent.id, denied, ""); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("requested %s = %v", denied, err)
		}
	}
	world.net.log.state.Store(prior)
	if _, err := session.listAgents(ctx); err == nil {
		t.Fatal("a removed grant continued to list agents")
	}
	session.Close()
	<-done
	if len(world.receipts) != 2 {
		t.Fatalf("receipts = %d", len(world.receipts))
	}
}

// A request granting management cannot select a session or its editor.
func TestSshRequestedHarnessSessionRefused(t *testing.T) {
	world, _, sign := testSshRequested(t)
	ctx, conn, done := world.connect(t)
	if _, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, world.agent.run.Id(), sign); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("requested session = %v", err)
	}
	<-done
	if len(world.receipts) != 0 {
		t.Fatal("a refused session recorded a successful opening")
	}
}

// A desktop with two agents, of which the other member was given one, at level.
func testSshOneAgent(t *testing.T, level protocol.AclAgentLevel, agentId Id, endMs func(at int64) int64) (*testSshDevices, *ConfigState, func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) {
	t.Helper()
	testAgentRequestsImplemented(t)
	world := newTestSshDevices(t)
	testAgentRequestsOn(t, world.net)
	sign := testSshOtherMember(t, world)
	prior, at := world.local.registry.current()
	target := world.desktop.sidecarId
	rows, request := testHarnessRequestRows(t, world.net, target)
	grant := testAgentGrant(t, world.net, request, target, agentId, level, endMs(at))
	folded, err := testAgentGrantFolded(t, world.net, rows, grant, time.UnixMilli(at))
	if err != nil {
		t.Fatal(err)
	}
	state := configCopyState(prior)
	state.aclRows = folded
	world.net.log.state.Store(state)
	return world, prior, sign
}

// The other member sees the one agent they were given and whether it works, and nothing says that another is there. They
// can stop it only where they may prompt it, and the end of the grant counts at the next use.
func TestSshRequestedOneAgent(t *testing.T) {
	for _, level := range testAgentLevels {
		world, prior, sign := testSshOneAgent(t, level, Id{2}, func(at int64) int64 { return at + time.Hour.Milliseconds() })
		if world.agent.id != (Id{2}) {
			t.Fatalf("the desktop's agent is %s", world.agent.id)
		}
		other := testHarnessManageAgent(world.server.target, Id{3}, Id{12}, "private", "fixture/example")
		world.server.target.agents[other.id] = other
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(args.Link.(*sshDeviceLink).grant.requested, aclGrantsOfSingleAgents) {
			t.Fatal("the link is under a grant of every agent")
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := session.listAgents(ctx)
		if err != nil || len(rows) != 1 || rows[0] != (HarnessManageAgent{Id: world.agent.id, Status: rows[0].Status}) {
			t.Fatalf("level %d sees %+v, %v", level, rows, err)
		}
		if row, err := session.ManageAgent(ctx, world.agent.id, HarnessRpcGetState, ""); err != nil || row == nil || *row != rows[0] {
			t.Errorf("level %d: the state %+v, %v", level, row, err)
		}
		for _, operation := range []string{HarnessRpcGetState, HarnessRpcAbort} {
			if _, err := session.ManageAgent(ctx, other.id, operation, ""); !errors.Is(err, ErrHarnessRpcRefused) {
				t.Errorf("level %d: %s of another agent there: %v", level, operation, err)
			}
		}
		refused := []string{HarnessRpcLaunchAgent, HarnessRpcGetMessages, HarnessRpcFollowUp, HarnessRpcContinue, HarnessRpcManageSubscribe, "ur_hosts", "ur_file_read"}
		if level == testAgentLevels[0] {
			refused = append(refused, HarnessRpcAbort)
		}
		for _, denied := range refused {
			if _, err := session.ManageAgent(ctx, world.agent.id, denied, ""); !errors.Is(err, ErrHarnessRpcRefused) {
				t.Errorf("level %d: %s = %v", level, denied, err)
			}
		}
		if _, ok := sshRequestedAgent(args.Link, world.agent.id, true); ok != (level == testAgentLevels[1]) {
			t.Errorf("level %d may instruct: %v", level, ok)
		}
		world.net.log.state.Store(prior)
		if _, err := session.ManageAgent(ctx, world.agent.id, HarnessRpcGetState, ""); err == nil {
			t.Errorf("level %d: a removed grant still answers", level)
		}
		session.Close()
		<-done
	}
}

// Text for the one agent reaches it as another person's, never as its own person's, and only at the prompt level. Text for
// an agent they weren't given is not taken, also where it lies in that agent's inbox already.
func TestSshRequestedOneAgentText(t *testing.T) {
	for name, each := range map[string]struct {
		level protocol.AclAgentLevel
		other bool
		taken bool
	}{
		"to prompt":     {level: testAgentLevels[1], taken: true},
		"to look":       {level: testAgentLevels[0]},
		"another agent": {level: testAgentLevels[1], other: true},
	} {
		// the agent's id is known only once the desktop has registered it, so its grant follows
		testAgentRequestsImplemented(t)
		world := newTestSshDevices(t)
		testAgentRequestsOn(t, world.net)
		sign := testSshOtherMember(t, world)
		cards, _, _, registration := testHarnessManagementHost(t, world, true)
		testHarnessAtWork(world.agent)
		agentId := registration.AgentId
		if each.other {
			agentId = NewId()
		}
		priorState, at := world.local.registry.current()
		target := world.desktop.sidecarId
		rows, request := testHarnessRequestRows(t, world.net, target)
		folded, err := testAgentGrantFolded(t, world.net, rows, testAgentGrant(t, world.net, request, target, agentId, each.level, at+time.Hour.Milliseconds()), time.UnixMilli(at))
		if err != nil {
			t.Fatal(err)
		}
		state := configCopyState(priorState)
		state.aclRows = folded
		world.net.log.state.Store(state)
		ctx, conn, done := world.connect(t)
		args, err := world.local.openSession(ctx, conn, target, Id{}, sign)
		if err != nil {
			t.Fatal(err)
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		address := AgentAddress{MemberId: cards.member, Name: "fix", RepoId: registration.InboxRepoId}
		err = session.ManageAddressedAgent(ctx, registration.AgentId, world.agent.Run().Id(), address, HarnessRpcSteer, "check this")
		if (err == nil) != each.taken {
			t.Errorf("%s: %v", name, err)
		}
		if got := len(world.agent.steering); (got == 1) != each.taken || got > 1 {
			t.Errorf("%s: %d texts", name, got)
		} else if each.taken && (world.agent.steering[0].origin.Trusted() || !world.agent.Run().Tainted()) {
			t.Errorf("%s: another person's text is trusted", name)
		}
		if each.taken && len(world.agent.steering) == 1 {
			// what it costs counts against the limit that the grant names
			if work := world.agent.steering[0].origin.work; work == nil || len(work.guests) != 1 || work.guests[0].LimitNanoUsd != 2_500_000_000 {
				t.Errorf("%s: the text spends %+v", name, work)
			} else {
				// and it stands on that very grant: not on another device, not at its end, and not once it is taken back
				acl, err := state.Acl()
				if err != nil {
					t.Fatal(err)
				}
				bare, err := priorState.Acl()
				if err != nil {
					t.Fatal(err)
				}
				guest, now := work.guests[0], time.UnixMilli(at)
				if !acl.guestStands(guest, target, now) || acl.guestStands(guest, NewId(), now) ||
					acl.guestStands(guest, target, time.UnixMilli(guest.EndsMs)) || bare.guestStands(guest, target, now) {
					t.Errorf("%s: the grant of %+v", name, guest)
				}
			}
		}
		session.Close()
		<-done
	}
}
