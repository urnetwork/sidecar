//go:build !sidecar_http && !ios_extension && !js

package sidecar

// Open streams across a save of the config and a new socket key.

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose sockets follow its engine through saves of the network's config, as installSocketConfig is told of
// each: the rows of a save first, and the detail compiled from its head after.
type testSocketDetailWorld struct {
	*aclEngineWorld
	fixture  *testListenFixture
	engine   *AclEngine
	listener *SocketListener
	version  uint64
}

// The device listens on app/db1, which its config lets the worker dial by a glob whose rows name no exact socket.
func newTestSocketDetailWorld(t *testing.T) *testSocketDetailWorld {
	t.Helper()
	world := &testSocketDetailWorld{aclEngineWorld: newAclEngineWorld(t), version: 5}
	world.fixture = newTestListenFixtureIn(t, world.world.networkId)
	world.fixture.dialer.SidecarId = world.agent
	world.engine = NewAclEngine(world.laptop, nil, nil, nil)
	world.save(t, true)
	world.listener = world.fixture.listen(t, "app/db1", nil)
	t.Cleanup(func() { world.listener.Close() })
	return world
}

// One more base of the config, with its detail read or still to come.
func (self *testSocketDetailWorld) save(t *testing.T, detail bool) {
	t.Helper()
	self.version += 1
	state, local := self.install(t, aclTestEnginePin(self.version, "detail"))
	self.hold(t, state, nil)
	if detail {
		self.hold(t, state, local)
	}
}

// The engine holds state, with local its detail or nil while that is read.
func (self *testSocketDetailWorld) hold(t *testing.T, state *AclState, local *AclLocalPolicy) {
	t.Helper()
	if err := self.engine.Install(state, local); err != nil {
		t.Fatal(err)
	}
	component := self.fixture.component
	component.configLock.Lock()
	defer component.configLock.Unlock()
	if local == nil {
		component.installSocketConfig(self.engine, nil, state)
		return
	}
	component.installSocketConfig(self.engine, self.engine.installed.Load(), nil)
}

// The worker's stream to the device.
func (self *testSocketDetailWorld) open(t *testing.T) *socketPipeEnd {
	t.Helper()
	stream, err := self.fixture.open(self.listener, self.fixture.request(self.fixture.ticket(t, self.listener, nil)))
	if err != nil {
		t.Fatalf("the worker's stream: %v", err)
	}
	return stream
}

// The stream was reset as revoked.
func (self *testSocketDetailWorld) requireRevoked(t *testing.T, what string, stream *socketPipeEnd) {
	t.Helper()
	if inflight := self.listener.inflightCount(); inflight != 0 {
		t.Errorf("%s: %d streams in flight", what, inflight)
		return
	}
	var resetErr *socketStreamResetError
	if _, err := stream.Read(make([]byte, 1)); !errors.As(err, &resetErr) || resetErr.Code != protocol.StreamResetCode_RST_REVOKED {
		t.Errorf("%s: the stream ended with %v", what, err)
	}
}

// A save of the config that takes nothing from an open stream leaves it as it was, through the moment in which the
// device holds the save's rows and not yet its detail. Nothing new opens in that moment (HOME-10).
func TestSocketStreamsOutliveASaveThatKeepsTheirGrant(t *testing.T) {
	world := newTestSocketDetailWorld(t)
	world.open(t)
	// made now, since the name's paths are withdrawn with the policy
	next := world.fixture.request(world.fixture.ticket(t, world.listener, nil))
	state, local := world.install(t, aclTestEnginePin(20, "kept"))
	world.hold(t, state, nil)
	if inflight := world.listener.inflightCount(); inflight != 1 {
		t.Fatalf("a save that kept the grant left %d streams before its detail was read", inflight)
	}
	if _, err := world.fixture.open(world.listener, next); err == nil {
		t.Error("a new stream opened before the detail was read")
	}
	world.hold(t, state, local)
	if inflight := world.listener.inflightCount(); inflight != 1 {
		t.Errorf("a save that kept the grant left %d streams", inflight)
	}
	// the wait for the detail ended with it
	world.fixture.clock.advance(world.fixture.component.settings.ListenDetailTimeout)
	if inflight := world.listener.inflightCount(); inflight != 1 {
		t.Errorf("%d streams once the wait's time was up", inflight)
	}
}

// A stream whose open passed the config that stood before a save, and that is counted while the save's detail is still
// read, is judged by the save's rows as the streams already open are: it stays where they keep its grant, and is denied
// where they take it.
func TestSocketOpenInTheMiddleOfASaveIsJudgedByItsRows(t *testing.T) {
	for _, taken := range []bool{false, true} {
		world := newTestSocketDetailWorld(t)
		request := world.fixture.request(world.fixture.ticket(t, world.listener, nil))
		if taken {
			world.world.setPolicy(t, `{"grants":[{"src":["autogroup:member"],"dst":["autogroup:member"],"allow":["dial"],"ip":["tcp:22"]}]}`)
		}
		state, local := world.install(t, aclTestEnginePin(20, "middle"))
		_, listenerEnd := newSocketStreamPipe(1024)
		err := world.listener.acceptStream(t.Context(), world.fixture.generation, request, func() socketStream {
			// admitted, and not counted yet
			world.hold(t, state, nil)
			return listenerEnd
		}, nil)
		if taken {
			if inflight := world.listener.inflightCount(); testRejectCode(err) != protocol.StreamRejectCode_SR_DENIED || inflight != 0 || testListenerQueued(world.listener) != 0 {
				t.Errorf("a stream whose grant the save took: %v, %d in flight", err, inflight)
			}
			continue
		}
		if err != nil {
			t.Errorf("a stream whose grant the save kept: %v", err)
			continue
		}
		world.hold(t, state, local)
		if inflight := world.listener.inflightCount(); inflight != 1 || testListenerQueued(world.listener) != 1 {
			t.Errorf("a stream whose grant the save kept: %d in flight once the detail was read", inflight)
		}
	}
}

// The config's K_sock file from the next save on.
func (self *testSocketDetailWorld) setSocketKey(file *protocol.SocketKeyFile) {
	self.world.socketKey = file
}

// A stream opened under a K_sock outlives its rotation and the head that drops that key, which any save past the overlap
// does, through the detail's wait and after it; a head that drops the key and takes the grant ends it at its rows.
func TestSocketStreamsOutliveTheKeyTheyWereOpenedUnder(t *testing.T) {
	for _, taken := range []bool{false, true} {
		world := newTestSocketDetailWorld(t)
		stream := world.open(t)
		require := func(step string) {
			t.Helper()
			if inflight := world.listener.inflightCount(); inflight != 1 {
				t.Fatalf("%s left %d streams", step, inflight)
			}
		}
		first := world.world.socketKey.CurrentKey
		second := world.world.key("k_sock after a removal")
		world.setSocketKey(&protocol.SocketKeyFile{CurrentKey: second, PreviousKey: first, RotatedAtMs: world.fixture.clock.Now().UnixMilli()})
		world.save(t, false)
		require("the rotation's rows")
		world.save(t, true)
		require("the rotation")
		world.fixture.clock.advance(DefaultSocketKeyRingSettings().Overlap)
		require("the overlap's end")

		world.setSocketKey(&protocol.SocketKeyFile{CurrentKey: second})
		if taken {
			world.world.setPolicy(t, `{"grants":[{"src":["autogroup:member"],"dst":["autogroup:member"],"allow":["dial"],"ip":["tcp:22"]}]}`)
			world.save(t, false)
			world.requireRevoked(t, "the head that took the grant and dropped the key", stream)
			continue
		}
		world.save(t, false)
		require("the rows of the head that dropped the key")
		world.save(t, true)
		require("the head that dropped the key")
		// the path the stream's ticket named reads as no grant any more
		for open := range world.listener.streams {
			if NewSocketEnginePolicy(world.engine).AllowInbound(&AclInbound{
				Source: AclSidecarSubject(world.agent), SocketName: "app/db1", NameToken: open.ticket.GetNameToken(),
			}, world.fixture.clock.Now()).Allowed {
				t.Error("the dropped key's path still names the socket")
			}
		}
	}
}

// What ends an open stream: a save whose rows take its grant, at once; a detail that does not come in time, however
// many saves come meanwhile; and a config that no longer stands.
func TestSocketStreamsEndWithTheirConfig(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(t *testing.T, world *testSocketDetailWorld)
	}{
		{name: "rows that take the grant", end: func(t *testing.T, world *testSocketDetailWorld) {
			world.world.setPolicy(t, `{"grants":[{"src":["autogroup:member"],"dst":["autogroup:member"],"allow":["dial"],"ip":["tcp:22"]}]}`)
			world.save(t, false)
		}},
		{name: "a detail that does not come", end: func(t *testing.T, world *testSocketDetailWorld) {
			wait := world.fixture.component.settings.ListenDetailTimeout
			world.save(t, false)
			world.fixture.clock.advance(wait / 2)
			world.save(t, false)
			if inflight := world.listener.inflightCount(); inflight != 1 {
				t.Errorf("%d streams halfway through the wait", inflight)
			}
			world.fixture.clock.advance(wait / 2)
		}},
		{name: "a refusal", end: func(t *testing.T, world *testSocketDetailWorld) {
			component := world.fixture.component
			component.configLock.Lock()
			defer component.configLock.Unlock()
			component.installSocketConfig(world.engine, nil, nil)
		}},
	} {
		world := newTestSocketDetailWorld(t)
		stream := world.open(t)
		c.end(t, world)
		world.requireRevoked(t, c.name, stream)
	}
}
