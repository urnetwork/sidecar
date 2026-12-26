//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// What a listener tells the service of itself as it moves (§9.5): its streams in flight, whether it serves, and a tls/
// listen's stated expiry. Each is read under the listener's lock and handed to the registrar once that is let go, so a
// second read can overtake the first between the two. Every test holds the first there, runs the second whole, and lets
// the first go on: what the next call carries is the newer read. The older one would stand until the value next moved,
// and the edges would spread visitors by it (§9.7), take a server that serves nothing for one that does, or hold a
// publish to an end it no longer has (D-TLS-16).
//
// Synthetic values only.

package sidecar

import (
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// Runs overtake inside the first pass of barrier: between a report's read and its hand-over, for the reports' barriers.
func testListenOvertake(t testing.TB, barrier string, overtake func()) {
	t.Helper()
	passed := atomic.Bool{}
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == barrier && passed.CompareAndSwap(false, true) {
			overtake()
		}
	}})
	t.Cleanup(func() {
		SetTestHooks(nil)
		if !passed.Load() {
			t.Errorf("nothing passed %s", barrier)
		}
	})
}

// What the next call tells the service of the listen under listenId.
func testListenNextCall(t testing.TB, registrar *socketRegistrar, listenId Id) *SocketRegistration {
	t.Helper()
	registrar.stateLock.Lock()
	defer registrar.stateLock.Unlock()
	entry := registrar.state.entries[listenId]
	if entry == nil || len(entry.rows) == 0 {
		t.Fatal("the registrar holds no entry for the listen")
	}
	return entry.registration(entry.rows[0])
}

// Streams that open, end, or open and end at once, the first's count held as the second's goes by: the newest count
// stands, none among them, which is what a server whose visitors all left has to be seen by.
func TestSocketListenReportsTheNewestCountOfItsStreams(t *testing.T) {
	for _, c := range []struct {
		name string
		// how many streams are open before
		open int
		// the held move and the one that overtakes it: true opens a stream, false ends one
		held      bool
		overtakes bool
		want      int
	}{
		{name: "two streams end at once", open: 2, held: false, overtakes: false, want: 0},
		{name: "two streams open at once", open: 0, held: true, overtakes: true, want: 2},
		{name: "one ends as another opens", open: 1, held: true, overtakes: false, want: 1},
		{name: "one opens as another ends", open: 1, held: false, overtakes: true, want: 1},
	} {
		fixture := newTestListenFixture(t)
		listener := fixture.listen(t, "db/primary", nil)
		conns := []*SocketConn{}
		open := func() {
			if _, err := fixture.open(listener, fixture.request(fixture.ticket(t, listener, nil))); err != nil {
				t.Fatalf("%s: an open: %v", c.name, err)
			}
			conn, err := listener.AcceptSocket(t.Context())
			if err != nil {
				t.Fatalf("%s: taking it: %v", c.name, err)
			}
			conns = append(conns, conn)
		}
		move := func(opens bool) {
			if opens {
				open()
				return
			}
			conn := conns[0]
			conns = slices.Delete(conns, 0, 1)
			conn.Abort()
		}
		for range c.open {
			open()
		}
		if inflight := testListenNextCall(t, fixture.component.registrar, listener.listenId).Inflight; inflight != c.open {
			t.Fatalf("%s: the next call states %d in flight before, want %d", c.name, inflight, c.open)
		}
		testListenOvertake(t, "socket.listen.inflight.before", func() { move(c.overtakes) })
		move(c.held)
		if inflight := listener.inflightCount(); inflight != c.want {
			t.Fatalf("%s: %d in flight, want %d", c.name, inflight, c.want)
		}
		if inflight := testListenNextCall(t, fixture.component.registrar, listener.listenId).Inflight; inflight != c.want {
			t.Errorf("%s: the next call states %d in flight with %d in flight", c.name, inflight, c.want)
		}
		listener.Close()
	}
}

// A stream opened once the service took the lease and before the listen holds its registration is in the next call's
// count, with no other stream to move it.
func TestSocketListenReportsAStreamOpenedBeforeItHoldsItsRegistration(t *testing.T) {
	fixture := newTestListenFixture(t)
	registrar := fixture.component.registrar
	testListenOvertake(t, "socket.listen.registered.before", func() {
		listener := func() *SocketListener {
			fixture.component.stateLock.Lock()
			defer fixture.component.stateLock.Unlock()
			for listener := range fixture.component.listeners {
				return listener
			}
			return nil
		}()
		if listener == nil {
			t.Fatal("the listen under way is not in the component's set")
		}
		// the service's answer gives the lease its ticket key, and the loop waits again once it has kept it
		timeout := time.After(testSocketAwaitTimeout)
		for {
			_, changed := registrar.waitCount.Get()
			if 0 < len(registrar.listenTicketKeys(listener.listenId, fixture.clock.Now())) {
				break
			}
			select {
			case <-changed:
			case <-timeout:
				t.Fatal("the service never answered for the listen")
			}
		}
		if _, err := fixture.open(listener, fixture.request(fixture.ticket(t, listener, nil))); err != nil {
			t.Fatalf("an open under the lease: %v", err)
		}
	})
	listener := fixture.listen(t, "db/primary", nil)
	defer listener.Close()
	if inflight, stated := listener.inflightCount(), testListenNextCall(t, registrar, listener.listenId).Inflight; inflight != 1 || stated != 1 {
		t.Errorf("the next call states %d in flight with %d in flight, want 1 and 1", stated, inflight)
	}
}

// A listener that stops serving as it is told that it serves takes no tickets, and says so.
func TestSocketListenReportsTheNewestServingState(t *testing.T) {
	fixture := newTestListenFixture(t)
	listener := fixture.listen(t, "db/primary", nil)
	defer listener.Close()
	listener.SetServing(false)
	testListenOvertake(t, "socket.listen.serving.before", func() { listener.SetServing(false) })
	listener.SetServing(true)
	if testListenNextCall(t, fixture.component.registrar, listener.listenId).Serving {
		t.Error("the next call states that a listener serves which was last told not to")
	}
}

// The config renews a publish while its listen states the end it read before: the renewed end stands, where the one
// before would have a Community service end the publish on it.
func TestSocketListenStatesTheNewestConfigsPublishEnd(t *testing.T) {
	publishEnd := testSocketNow.Add(3 * 24 * time.Hour).UnixMilli()
	renewedEnd := publishEnd + (2 * 24 * time.Hour).Milliseconds()
	publish := newTestListenPublish(t, "blog", publishEnd)
	testListenOvertake(t, "socket.listen.restate.before", func() {
		publish.change(func() { publish.rule.Expires = renewedEnd })
	})
	listener := publish.fixture.listen(t, "tls/443/blog", nil)
	defer listener.Close()
	if stated := testListenNextCall(t, publish.fixture.component.registrar, listener.listenId).GrantExpireMillis; stated != renewedEnd {
		t.Errorf("the next call states %d, want the renewed publish's end %d", stated, renewedEnd)
	}
}

// The platform listener's counts and serving state, each client's own, are held to the same.
func TestSocketPlatformListenerReportsTheNewestOfItsClient(t *testing.T) {
	fixture := newTestPlatformListenFixture(t)
	client := fixture.listener.clients[0]
	conns := []*SocketConn{}
	for range 2 {
		_, listenerEnd := newSocketStreamPipe(1024)
		if err := fixture.accept(fixture.request(t, time.Time{}), func() socketStream { return listenerEnd }); err != nil {
			t.Fatal(err)
		}
		conn, err := fixture.listener.AcceptSocket(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	if inflight := testListenNextCall(t, client.registrar, client.admission.listenId).Inflight; inflight != 2 {
		t.Fatalf("the next call states %d in flight, want 2", inflight)
	}
	testListenOvertake(t, "socket.platform_listen.inflight.before", func() { conns[1].Abort() })
	conns[0].Abort()
	if inflight := testListenNextCall(t, client.registrar, client.admission.listenId).Inflight; inflight != 0 || fixture.listener.InflightCount() != 0 {
		t.Errorf("the next call states %d in flight with %d in flight", inflight, fixture.listener.InflightCount())
	}

	fixture.listener.SetServing(false)
	testListenOvertake(t, "socket.platform_listen.serving.before", func() { fixture.listener.SetServing(false) })
	fixture.listener.SetServing(true)
	if testListenNextCall(t, client.registrar, client.admission.listenId).Serving {
		t.Error("the next call states that a platform listener serves which was last told not to")
	}
}
