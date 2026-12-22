//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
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
	prior, at := world.local.registry.current()
	state, _ := testHarnessActivated(t, world.net, world.desktop.sidecarId, time.UnixMilli(at))
	world.net.log.state.Store(state)
	return world, prior, func(origin *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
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
