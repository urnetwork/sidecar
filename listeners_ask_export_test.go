//go:build !ios_extension && !sidecar_http && !js

// The live ask's dispatchers for the external tests (package sidecar_test), which cannot reach the rpc pair: real
// dispatchers on control-class contracts both ways, the host's serving its ask server.

package sidecar

import (
	"context"
	"testing"

	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
)

// A network of dispatchers on control-class contracts both ways, as two sidecars no policy lets reach each other hold
// (D-PROTO-18): the host's dispatcher serves its ask server, and each viewer added asks over a dispatcher of its own.
type ListenersAskNetForTest struct {
	t        testing.TB
	pair     *testRpcPair
	hostId   Id
	hostSide *testRpcSide
}

// The host hostId's dispatcher, serving server until the test ends.
func NewListenersAskNetForTest(t testing.TB, hostId Id, server *ListenersAskServer) *ListenersAskNetForTest {
	t.Helper()
	pair := newTestRpcPair(t)
	identity := newTestRpcIdentity()
	identity.sidecarId = hostId
	hostSide := pair.add(identity, nil)
	hostSide.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := server.attach(ctx, hostSide.subprotocol); err != nil {
		t.Fatal(err)
	}
	return &ListenersAskNetForTest{t: t, pair: pair, hostId: hostId, hostSide: hostSide}
}

// A viewer viewerId's asker over a dispatcher of its own, which reaches the host alone: any other device is not found.
func (self *ListenersAskNetForTest) Asker(viewerId Id) ListenersAsker {
	self.t.Helper()
	identity := newTestRpcIdentity()
	identity.sidecarId = viewerId
	side := self.pair.add(identity, nil)
	side.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	return &testListenersNetAsker{net: self, side: side}
}

// One viewer's asker on the net.
type testListenersNetAsker struct {
	net  *ListenersAskNetForTest
	side *testRpcSide
}

// See ListenersAsker.
func (self *testListenersNetAsker) Ask(ctx context.Context, hostId Id, includeOwnView bool) (*protocol.ListenersResult, error) {
	resolve := func(ctx context.Context) (Id, error) {
		if hostId != self.net.hostId {
			return Id{}, ErrListenersDeviceNotFound
		}
		return Id(self.net.hostSide.clientId), nil
	}
	return askListenersHost(ctx, self.side.subprotocol, resolve, hostId, includeOwnView, DefaultListenersSettings().AskTimeout)
}
