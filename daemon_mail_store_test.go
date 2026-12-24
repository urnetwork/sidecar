//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// A desktop app's mail store setup through its daemon (daemon_mail_store.go): the person's own app alone, the receiver
// it was shown, the Owner's role as it is at each call, and nothing signed without the person's presence evidence.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A setup with a synthetic receiver, whose designation is a real statement of the presence world's device.
type testDaemonMailStoreSetup struct {
	sidecar  *Sidecar
	owner    bool
	receiver Id
	probes   int
}

// The role as the test last set it.
func (self *testDaemonMailStoreSetup) CanSetUpMailStore() bool {
	return self.owner
}

// Counts the probe, and answers the receiver to an Owner who asks for it or for none by name.
func (self *testDaemonMailStoreSetup) MailStoreReceiver(ctx context.Context, expected Id) (*MailStoreCandidate, error) {
	self.probes += 1
	if !self.owner || expected != (Id{}) && expected != self.receiver {
		return nil, ErrMailRemoteRefused
	}
	return &MailStoreCandidate{SidecarId: self.receiver, Name: "receiver", FreeBytes: 4096}, nil
}

// The probe again, then one statement that names the receiver, signed as any act is.
func (self *testDaemonMailStoreSetup) designateMailStoreReceiver(probeCtx context.Context, ctx context.Context, expected Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if _, err := self.MailStoreReceiver(probeCtx, expected); err != nil {
		return err
	}
	act, err := self.sidecar.newAct(origin)
	if err != nil {
		return err
	}
	statement := &protocol.IndexerSet{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, SidecarId: expected.Bytes()}
	if err := act.Add(bridge.SignedType_SIGNED_INDEXER_SET, statement); err != nil {
		return err
	}
	_, err = act.Run(ctx, check)
	return err
}

// The setup methods on the presence world's daemon, whose harness is pid 200.
type testDaemonMailStoreWorld struct {
	*presenceActTestWorld
	setup *testDaemonMailStoreSetup
}

// An Owner's device whose log asks a presence key for a designation.
func newTestDaemonMailStoreWorld(t *testing.T) *testDaemonMailStoreWorld {
	t.Helper()
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_INDEXER_SET)
	// the setup's own judge of callers is the one under test
	withoutTestDaemonRules(t)
	setup := &testDaemonMailStoreSetup{sidecar: world.sidecar, owner: true, receiver: NewId()}
	for _, method := range (&daemonMailStore{
		daemon:       world.daemon,
		underHarness: func(ctx context.Context, call *DaemonCall) bool { return call.Hello.PeerPid == 200 },
		setup:        func(*Sidecar) daemonMailStoreSetup { return setup },
	}).methods() {
		if err := world.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return &testDaemonMailStoreWorld{presenceActTestWorld: world, setup: setup}
}

// The first call for the receiver shown, which must answer bytes to countersign.
func (self *testDaemonMailStoreWorld) begin(t *testing.T) *DaemonPresenceBeginReply {
	t.Helper()
	begun := &DaemonPresenceBeginReply{}
	rpcErr := self.appCall(t, DaemonMethodMailStoreDesignateBegin, &DaemonMailStoreDesignateParams{SidecarId: self.setup.receiver}, begun)
	if rpcErr != nil || begun.ActId == nil || begun.Refusal != nil || len(begun.Countersigned) == 0 {
		t.Fatalf("the first call: %+v, %v", begun, rpcErr)
	}
	return begun
}

// The second call of an act begun, on the app's own session.
func (self *testDaemonMailStoreWorld) finish(t *testing.T, begun *DaemonPresenceBeginReply, evidence []byte) (*DaemonStorageReply, *DaemonRpcError) {
	t.Helper()
	reply := &DaemonStorageReply{}
	rpcErr := self.appCall(t, DaemonMethodMailStoreDesignateFinish, &DaemonPresenceFinishParams{ActId: *begun.ActId, Evidence: evidence}, reply)
	return reply, rpcErr
}

// Fails if any statement was posted.
func (self *testDaemonMailStoreWorld) nothingSigned(t *testing.T, when string) {
	t.Helper()
	if posts := self.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%s: %d statements signed", when, len(posts))
	}
}

// The methods daemon registered under names.
func testDaemonMethodsNamed(daemon *Daemon, names ...string) []*DaemonMethod {
	daemon.stateLock.Lock()
	defer daemon.stateLock.Unlock()
	methods := []*DaemonMethod{}
	for _, name := range names {
		if method := daemon.methods[name]; method != nil {
			methods = append(methods, method)
		}
	}
	return methods
}

// The Owner sees the receiver, chooses it, and proves presence over the one designation of it.
func TestDaemonMailStoreDesignatesWhatWasShown(t *testing.T) {
	world := newTestDaemonMailStoreWorld(t)
	allowed := &DaemonMailStoreAllowedReply{}
	if rpcErr := world.appCall(t, DaemonMethodMailStoreAllowed, &DaemonMailStoreParams{}, allowed); rpcErr != nil || !allowed.Allowed || world.setup.probes != 0 {
		t.Fatalf("an Owner's entry: %+v, %v, %d probes", allowed, rpcErr, world.setup.probes)
	}
	shown := &DaemonMailStoreReceiverReply{}
	if rpcErr := world.appCall(t, DaemonMethodMailStoreReceiver, &DaemonMailStoreParams{}, shown); rpcErr != nil || shown.Refusal != nil || shown.Receiver == nil ||
		*shown.Receiver != (MailStoreCandidate{SidecarId: world.setup.receiver, Name: "receiver", FreeBytes: 4096}) {
		t.Fatalf("the receiver: %+v, %v", shown, rpcErr)
	}
	begun := world.begin(t)
	world.nothingSigned(t, "after the first call")
	reply, rpcErr := world.finish(t, begun, world.appSign(t, begun.Countersigned))
	if rpcErr != nil || reply.Refusal != nil || reply.Storage == nil {
		t.Fatalf("the second call: %+v, %v", reply, rpcErr)
	}
	posts := world.deltaApi.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d statements for one choice", len(posts))
	}
	signed, statement := &bridge.Signed{}, &protocol.IndexerSet{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), statement); err != nil {
		t.Fatal(err)
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_INDEXER_SET || !statement.GetStore() || string(statement.GetSidecarId()) != string(world.setup.receiver.Bytes()) {
		t.Errorf("signed %v %+v", signed.GetType(), statement)
	}
	// the yes is spent
	if _, rpcErr := world.finish(t, begun, world.appSign(t, begun.Countersigned)); rpcErr == nil || len(world.deltaApi.postsSoFar()) != 1 {
		t.Errorf("a second use: %v, %d statements", rpcErr, len(world.deltaApi.postsSoFar()))
	}
}

// Anything that changed since the person was shown the receiver refuses, before the first call or between the two.
func TestDaemonMailStoreRefusesWhatChanged(t *testing.T) {
	world := newTestDaemonMailStoreWorld(t)
	shown := world.setup.receiver
	begin := func() *DaemonRpcError {
		return world.appCall(t, DaemonMethodMailStoreDesignateBegin, &DaemonMailStoreDesignateParams{SidecarId: shown}, &DaemonPresenceBeginReply{})
	}
	world.setup.receiver = NewId()
	if rpcErr := begin(); rpcErr == nil || !strings.Contains(rpcErr.Message, ErrMailRemoteRefused.Error()) {
		t.Errorf("a replaced receiver: %v", rpcErr)
	}
	world.setup.receiver = shown
	world.setup.owner = false
	if rpcErr := begin(); rpcErr == nil {
		t.Error("a former Owner began")
	}
	if rpcErr := world.appCall(t, DaemonMethodMailStoreReceiver, &DaemonMailStoreParams{}, &DaemonMailStoreReceiverReply{}); rpcErr == nil {
		t.Error("a former Owner was shown the receiver")
	}
	world.setup.owner = true
	begun := world.begin(t)
	act := world.heldAct(*begun.ActId)
	world.setup.owner = false
	// another app's call, which the role stops too, does not end this app's act
	if rpcErr := world.callOn(t, make(chan struct{}), DaemonMethodMailStoreDesignateFinish, &DaemonPresenceFinishParams{ActId: *begun.ActId}, nil); rpcErr == nil ||
		world.heldCount() != 1 {
		t.Errorf("another app's call: %v, %d acts wait", rpcErr, world.heldCount())
	}
	if reply, rpcErr := world.finish(t, begun, world.appSign(t, begun.Countersigned)); rpcErr != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Errorf("a role lost while the person was asked: %+v, %v", reply, rpcErr)
	}
	<-act.done
	world.nothingSigned(t, "what changed")
	if world.heldCount() != 0 {
		t.Errorf("%d acts wait", world.heldCount())
	}
	// the act is spent, whatever comes after
	world.setup.owner = true
	if _, rpcErr := world.finish(t, begun, world.appSign(t, begun.Countersigned)); rpcErr == nil {
		t.Error("an act that ended was finished")
	}
	world.nothingSigned(t, "after the act ended")
}

// Without the person's evidence over these bytes nothing is signed, and an act ends with the session that began it.
func TestDaemonMailStoreNeedsPresence(t *testing.T) {
	world := newTestDaemonMailStoreWorld(t)
	for name, evidence := range map[string]func(begun *DaemonPresenceBeginReply) []byte{
		"no evidence":          func(*DaemonPresenceBeginReply) []byte { return nil },
		"another act's":        func(*DaemonPresenceBeginReply) []byte { return world.appSign(t, []byte("another act")) },
		"undecodable evidence": func(*DaemonPresenceBeginReply) []byte { return []byte{0xff} },
	} {
		if reply, rpcErr := world.finish(t, world.begin(t), evidence(nil)); rpcErr != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
			t.Errorf("%s: %+v, %v", name, reply, rpcErr)
		}
	}
	begun := world.begin(t)
	other := make(chan struct{})
	if rpcErr := world.callOn(t, other, DaemonMethodMailStoreDesignateFinish,
		&DaemonPresenceFinishParams{ActId: *begun.ActId, Evidence: world.appSign(t, begun.Countersigned)}, nil); rpcErr == nil {
		t.Error("another app finished the act")
	}
	act := world.heldAct(*begun.ActId)
	close(world.session)
	<-act.done
	world.nothingSigned(t, "without the person's evidence")
}

// No hook, agent, harness or unconfirmed call reaches the setup.
func TestDaemonMailStoreRefusesOthers(t *testing.T) {
	world := newTestDaemonMailStoreWorld(t)
	params := map[string]any{
		DaemonMethodMailStoreAllowed:         &DaemonMailStoreParams{},
		DaemonMethodMailStoreReceiver:        &DaemonMailStoreParams{},
		DaemonMethodMailStoreDesignateBegin:  &DaemonMailStoreDesignateParams{SidecarId: world.setup.receiver},
		DaemonMethodMailStoreDesignateFinish: &DaemonPresenceFinishParams{ActId: NewId()},
	}
	for _, method := range testDaemonMethodsNamed(world.daemon, DaemonMethodMailStoreAllowed, DaemonMethodMailStoreReceiver,
		DaemonMethodMailStoreDesignateBegin, DaemonMethodMailStoreDesignateFinish) {
		encoded, err := json.Marshal(params[method.Name])
		if err != nil {
			t.Fatal(err)
		}
		for name, edit := range map[string]func(call *DaemonCall){
			"a hook":        func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook },
			"an MCP tool":   func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp },
			"an agent":      func(call *DaemonCall) { call.Agent = &SidecarAgent{} },
			"a container":   func(call *DaemonCall) { call.Hello.fromContainer = true },
			"a harness":     func(call *DaemonCall) { call.Hello.PeerPid = 200 },
			"no sidecar":    func(call *DaemonCall) { call.Sidecar = nil },
			"agent's claim": func(call *DaemonCall) { call.Hello.Agent = "agent" },
		} {
			call := &DaemonCall{
				Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: encoded, Sidecar: world.sidecar, Confirmed: true, SessionDone: world.session,
			}
			edit(call)
			if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, ErrDaemonMailStorePersonOnly) {
				t.Errorf("%s for %s: %v, %v", method.Name, name, reply, err)
			}
		}
		act := method.Name == DaemonMethodMailStoreDesignateBegin || method.Name == DaemonMethodMailStoreDesignateFinish
		if method.Confirm != act || !method.Network {
			t.Errorf("%s: confirm %t, network %t", method.Name, method.Confirm, method.Network)
		}
	}
	world.nothingSigned(t, "for others")
}

// The daemon's own methods act through the network's Sidecar, whose checks stand: one on no such island offers nothing.
func TestDaemonMailStoreKeepsTheCoresChecks(t *testing.T) {
	world := newPresenceActTestWorld(t)
	for _, method := range world.daemon.MailStoreMethods() {
		if err := world.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	call := func(name string, params string) (any, error) {
		for _, method := range testDaemonMethodsNamed(world.daemon, name) {
			return method.Handler(t.Context(), &DaemonCall{
				Hello: &DaemonHello{Mode: DaemonModeControl}, Params: json.RawMessage(params), Sidecar: world.sidecar, Confirmed: true, SessionDone: world.session,
			})
		}
		t.Fatalf("no %s", name)
		return nil, nil
	}
	// a process that cannot be named counts as a harness's
	if reply, err := call(DaemonMethodMailStoreAllowed, `{"network":""}`); reply != nil || !errors.Is(err, ErrDaemonMailStorePersonOnly) {
		t.Errorf("an unnamed process: %v, %v", reply, err)
	}
	if world.sidecar.CanSetUpMailStore() {
		t.Fatal("the world's device is on an island")
	}
	if _, err := world.sidecar.MailStoreReceiver(t.Context(), Id{}); !errors.Is(err, ErrMailRemoteRefused) {
		t.Errorf("a receiver for a device that may not set one up: %v", err)
	}
	if err := world.sidecar.DesignateMailStoreReceiver(t.Context(), NewId(), SidecarActConfirmed, nil); !errors.Is(err, ErrMailRemoteRefused) {
		t.Errorf("a designation by one: %v", err)
	}
}
