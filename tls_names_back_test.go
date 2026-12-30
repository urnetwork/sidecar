//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a start of ur or the app brings back of the public names, and what it doesn't (tls_names_back.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The answer to the grant of a name that a person gave without an end, open now.
func (self *tlsNamesTestWorld) openForGood(t *testing.T, audience string) *TlsName {
	t.Helper()
	self.backend.longest, self.backend.links = AclMaxExpiryNone, true
	ask := self.ask()
	ask.Audience, ask.ExpiresMs = audience, TlsNameNoEndMs
	published, err := self.names.publish(t.Context(), ask)
	if err != nil || published.Problem != "" {
		t.Fatalf("%+v, %v", published, err)
	}
	self.backend.approve()
	return self.until(t, TlsNameOpen)
}

// Waits until the newest name was tried and waits for reason.
func (self *tlsNamesTestWorld) untilWaits(t *testing.T, reason string) *TlsName {
	t.Helper()
	testAwaitDone(t, "a name that waits as "+reason, func() bool {
		names := self.names.list().Names
		return len(names) != 0 && names[0].State == TlsNameWaiting && names[0].Waits == reason
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := self.clock.AwaitTimerAt(ctx, self.clock.Now().Add(tlsNamesBackWait)); err != nil {
		t.Fatalf("a name that waits isn't tried again: %v", err)
	}
	return self.names.list().Names[0]
}

// Lets the time pass that a waiting name waits, until it is open.
func (self *tlsNamesTestWorld) untilBack(t *testing.T) *TlsName {
	t.Helper()
	testAwaitDone(t, "a name that is back", func() bool {
		self.clock.Advance(tlsNamesBackWait)
		names := self.names.list().Names
		return len(names) != 0 && names[0].State == TlsNameOpen
	})
	return self.until(t, TlsNameOpen)
}

// A name that a person gave is there again after a start, with no end and until its date: the same address, port and
// link, under the same grant and with nobody asked. After its stop it isn't.
func TestTlsNamesComeBackAfterAStart(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.gate.wrap = func(endpoint tlsPublishEndpoint) tlsPublishEndpoint {
		return &tlsPublishLinkTestEndpoint{tlsPublishEndpoint: endpoint}
	}
	name := world.openForGood(t, TlsPublishAudienceLink)
	made, err := world.names.newLink(name.Key)
	if err != nil || !strings.HasSuffix(made.Name.Link, "/secret-2") {
		t.Fatalf("%+v, %v", made, err)
	}
	asked := len(world.gate.authorized)
	for start := range 2 {
		world.restart(t)
		back := world.until(t, TlsNameOpen)
		if back.Key != name.Key || back.Url != name.Url || back.Port != name.Port || back.Service != name.Service || back.UntilMs != 0 || back.Waits != "" ||
			back.Audience != TlsPublishAudienceLink || back.Link != made.Name.Link {
			t.Fatalf("start %d: %+v, before it %+v", start, back, made.Name)
		}
		first, last := world.gate.endpoints[0].target, world.gate.endpoints[start+1].target
		if world.served() != start+2 || last.Name != first.Name || last.LocalAddress != first.LocalAddress || !slices.Equal(last.ServerNames, first.ServerNames) {
			t.Fatalf("start %d: %d served, %+v after %+v", start, world.served(), last, first)
		}
		if live := world.publisher.list(); len(live) != 1 || !bytes.Equal(live[0].GrantId, world.gate.grantId) {
			t.Fatalf("start %d: %+v", start, live)
		}
	}
	if len(world.gate.authorized) != asked || len(world.revoked()) != 0 || len(world.backend.withdrawn) != 0 {
		t.Fatalf("%d asked, revoked %x, taken back %v", len(world.gate.authorized)-asked, world.revoked(), world.backend.withdrawn)
	}
	if stopped, err := world.names.stop(t.Context(), name.Key); err != nil || stopped.Name.Ended != TlsNameEndStopped || len(world.revoked()) != 1 {
		t.Fatalf("%+v, %v, revoked %x", stopped, err, world.revoked())
	}
	served := world.served()
	world.restart(t)
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndStopped || world.names.waits() || world.served() != served {
		t.Fatalf("%+v, %d served", ended, world.served())
	}

	// one with a date comes back until that date, and not after it
	world = newTlsNamesTestWorld(t)
	world.publish(t)
	world.backend.approve()
	until := world.until(t, TlsNameOpen).UntilMs
	world.restart(t, func() { world.clock.Advance(time.Hour) })
	if back := world.until(t, TlsNameOpen); back.UntilMs != until || world.served() != 2 {
		t.Fatalf("%+v, %d served", back, world.served())
	}
	world.restart(t, func() { world.clock.Advance(24 * time.Hour) })
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndTime || world.served() != 2 {
		t.Fatalf("%+v, %d served", ended, world.served())
	}
}

// What was taken back while ur didn't run opens nothing, asks nobody and says that it was stopped. One taken back while
// it is open ends too, with nobody pressing anything here.
func TestTlsNamesTakenBackWhileTheyWereOff(t *testing.T) {
	takeBack := func(world *tlsNamesTestWorld) {
		world.gate.stateLock.Lock()
		defer world.gate.stateLock.Unlock()
		world.gate.revoked = append(world.gate.revoked, world.gate.grantId)
	}
	world := newTlsNamesTestWorld(t)
	world.openForGood(t, TlsPublishAudienceMembers)
	asked := len(world.gate.authorized)
	world.restart(t, func() { takeBack(world) })
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndStopped || ended.Waits != "" {
		t.Fatalf("%+v", ended)
	}
	if world.served() != 1 || len(world.publisher.list()) != 0 || world.publisher.holds("tls/443/demo") || len(world.gate.authorized) != asked || len(world.revoked()) != 1 {
		t.Fatalf("%d served, %d open, %d asked, revoked %x", world.served(), len(world.publisher.list()), len(world.gate.authorized)-asked, world.revoked())
	}

	world = newTlsNamesTestWorld(t)
	world.openForGood(t, TlsPublishAudienceMembers)
	world.restart(t)
	world.until(t, TlsNameOpen)
	world.backend.read(world.port, world.backend.services[world.port])
	world.settled(t)
	takeBack(world)
	world.backend.read(world.port, world.backend.services[world.port])
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndStopped || !world.gate.endpoints[1].closed {
		t.Fatalf("%+v", ended)
	}
}

// While a name can't come back it says why, holds its name, keeps the daemon up, and has nothing open, asked or revoked.
// It opens by itself once it can.
func TestTlsNamesSayWhatTheyWaitFor(t *testing.T) {
	refusal := &QuotaRefusal{LimitKey: AclTlsEndpointsLimitKey, Limit: 1, Used: 1, Upgrade: true}
	other := func(change func(grant *TlsPublishGrant)) func(world *tlsNamesTestWorld) {
		return func(world *tlsNamesTestWorld) {
			world.backend.standing = func(plan *tlsPublishPlan) *TlsPublishGrant {
				grant := tlsNamesTestGrant(plan)
				change(grant)
				return grant
			}
		}
	}
	mended := func(world *tlsNamesTestWorld) { world.backend.standing = nil }
	for name, c := range map[string]struct {
		waits string
		limit *QuotaRefusal
		off   func(world *tlsNamesTestWorld)
		mend  func(world *tlsNamesTestWorld)
	}{
		"the plan ended": {waits: TlsNameWaitsPlan,
			off:  func(world *tlsNamesTestWorld) { world.backend.plan = 7 * 24 * time.Hour },
			mend: func(world *tlsNamesTestWorld) { world.backend.plan = 0 }},
		"the plan can't be read": {waits: TlsNameWaitsNetwork,
			off:  func(world *tlsNamesTestWorld) { world.backend.noPlan = true },
			mend: func(world *tlsNamesTestWorld) { world.backend.noPlan = false }},
		"the plan's addresses are used up": {waits: TlsNameWaitsPlan, limit: refusal,
			off: func(world *tlsNamesTestWorld) {
				world.gate.serveErr = &net.OpError{Op: "listen", Net: "ur", Err: newSocketListenLimitError(refusal)}
			},
			mend: func(world *tlsNamesTestWorld) { world.gate.serveErr = nil }},
		"the log can't be read": {waits: TlsNameWaitsNetwork,
			off:  func(world *tlsNamesTestWorld) { world.backend.standingErr = ErrTlsPublishUnavailable },
			mend: func(world *tlsNamesTestWorld) { world.backend.standingErr = nil }},
		"the rules don't let it": {waits: TlsNameWaitsRules,
			off: func(world *tlsNamesTestWorld) {
				world.backend.standing = func(*tlsPublishPlan) *TlsPublishGrant { return nil }
			},
			mend: mended},
		"a grant for others": {waits: TlsNameWaitsRules, mend: mended,
			off: other(func(grant *TlsPublishGrant) { grant.Audience = protocol.AclAudience_ACL_AUDIENCE_PUBLIC })},
		"a grant with open routes": {waits: TlsNameWaitsRules, mend: mended,
			off: other(func(grant *TlsPublishGrant) { grant.OpenRoutes = !grant.OpenRoutes })},
		"a grant for raw connections": {waits: TlsNameWaitsRules, mend: mended,
			off: other(func(grant *TlsPublishGrant) { grant.AppMode = protocol.AclAppMode_ACL_APP_MODE_RAW })},
		"another device serves it": {waits: TlsNameWaitsTaken,
			off:  func(world *tlsNamesTestWorld) { world.backend.elsewhere = true },
			mend: func(world *tlsNamesTestWorld) { world.backend.elsewhere = false }},
		"another device was granted it": {waits: TlsNameWaitsTaken,
			off:  func(world *tlsNamesTestWorld) { world.backend.grantedThere = true },
			mend: func(world *tlsNamesTestWorld) { world.backend.grantedThere = false }},
		"a device has the name": {waits: TlsNameWaitsTaken,
			off:  func(world *tlsNamesTestWorld) { world.gate.clients = []string{"demo"} },
			mend: func(world *tlsNamesTestWorld) { world.gate.clients = nil }},
		"no certificate": {waits: TlsNameWaitsCertificate,
			off: func(world *tlsNamesTestWorld) {
				world.gate.onCertificate = func() error { return errors.New("no order") }
			},
			mend: func(world *tlsNamesTestWorld) { world.gate.onCertificate = nil }},
		"the listen fails": {waits: TlsNameWaitsFailed,
			off:  func(world *tlsNamesTestWorld) { world.gate.serveErr = errors.New("no listener") },
			mend: func(world *tlsNamesTestWorld) { world.gate.serveErr = nil }},
	} {
		t.Log(name)
		{
			world := newTlsNamesTestWorld(t)
			given := world.openForGood(t, TlsPublishAudienceMembers)
			asked := len(world.gate.authorized)
			change := func(edit func(world *tlsNamesTestWorld)) {
				world.gate.stateLock.Lock()
				defer world.gate.stateLock.Unlock()
				world.backend.stateLock.Lock()
				defer world.backend.stateLock.Unlock()
				edit(world)
			}
			world.restart(t, func() { change(c.off) })
			waiting := world.untilWaits(t, c.waits)
			if waiting.Key != given.Key || waiting.Host != given.Host || waiting.Ended != "" || waiting.Link != "" ||
				(waiting.Limit == nil) != (c.limit == nil) || c.limit != nil && *waiting.Limit != *c.limit {
				t.Fatalf("%s: %+v, limit %+v", name, waiting, waiting.Limit)
			}
			if world.served() != 1 || len(world.publisher.list()) != 0 || len(world.gate.authorized) != asked || len(world.revoked()) != 0 {
				t.Fatalf("%s: %d served, %d open, %d asked, revoked %x", name, world.served(), len(world.publisher.list()), len(world.gate.authorized)-asked, world.revoked())
			}
			if again, err := world.names.publish(t.Context(), world.ask()); err != nil || again.Problem != TlsNameProblemTaken {
				t.Fatalf("%s: the same name again: %+v, %v", name, again, err)
			}
			if !world.names.waits() || !world.names.waitsFor("demo", 0) || world.names.waitsFor("demo", 8443) {
				t.Fatal(name + ": the name isn't said to wait")
			}
			change(c.mend)
			back := world.untilBack(t)
			if back.Url != given.Url || back.Waits != "" || back.Limit != nil || world.served() != 2 || world.names.waits() || len(world.gate.authorized) != asked {
				t.Fatalf("%s: %+v, %d served, %d asked", name, back, world.served(), len(world.gate.authorized)-asked)
			}
		}
	}
}

// The yes was to one program. The name waits while nobody or another program is on the port, and opens as the poll finds
// the approved one, with no time passing.
func TestTlsNamesComeBackWithTheirProgramAlone(t *testing.T) {
	for _, waits := range []string{TlsNameWaitsPortClosed, TlsNameWaitsChanged} {
		world := newTlsNamesTestWorld(t)
		world.openForGood(t, TlsPublishAudienceMembers)
		approved := world.backend.services[world.port]
		world.restart(t, func() {
			delete(world.backend.services, world.port)
			if waits == TlsNameWaitsChanged {
				world.backend.services[world.port] = &tlsNameService{name: "nginx", owner: ListenersOwnerProgram, address: approved.address}
			}
		})
		world.untilWaits(t, waits)
		world.backend.read(world.port, world.backend.services[world.port])
		if world.served() != 1 {
			t.Fatalf("%s: %d served", waits, world.served())
		}
		world.backend.read(world.port, approved)
		if back := world.until(t, TlsNameOpen); world.served() != 2 {
			t.Fatalf("%s: %+v, %d served", waits, back, world.served())
		}
	}
}

// A program that the OS doesn't name is known by its socket, which means something until the computer itself is started
// again.
func TestTlsNamesComeBackOnTheVerySocket(t *testing.T) {
	for name, c := range map[string]struct {
		socket uint64
		boot   string
		back   bool
	}{
		"the same socket":                       {socket: 7, boot: "one", back: true},
		"another socket":                        {socket: 8, boot: "one"},
		"the number after the computer's start": {socket: 7, boot: "two"},
		"a computer that says no start":         {socket: 7},
	} {
		world := newTlsNamesTestWorld(t)
		address := world.backend.services[world.port].address
		world.backend.services[world.port] = &tlsNameService{user: 501, address: address, socket: 7}
		world.backend.longest, world.backend.bootId = AclMaxExpiryNone, "one"
		ask := world.ask()
		ask.Service, ask.ExpiresMs = "", TlsNameNoEndMs
		if published, err := world.names.publish(t.Context(), ask); err != nil || published.Problem != "" {
			t.Fatalf("%s: %+v, %v", name, published, err)
		}
		world.backend.approve()
		world.until(t, TlsNameOpen)
		world.restart(t, func() {
			world.backend.bootId = c.boot
			world.backend.services[world.port] = &tlsNameService{user: 501, address: address, socket: c.socket}
		})
		if c.back {
			world.until(t, TlsNameOpen)
		} else {
			world.untilWaits(t, TlsNameWaitsChanged)
		}
		if (world.served() == 2) != c.back {
			t.Errorf("%s: %d served", name, world.served())
		}
	}
}

// A person ends a waiting name as they end an open one, from the app or the terminal: its grant is ended, its name is
// free, and no start brings it back.
func TestTlsNamesStopWhileTheyWait(t *testing.T) {
	for name, stop := range map[string]func(world *tlsNamesTestWorld, key string) error{
		"the app": func(world *tlsNamesTestWorld, key string) error {
			_, err := world.names.stop(t.Context(), key)
			return err
		},
		"the terminal": func(world *tlsNamesTestWorld, key string) error {
			return world.names.unpublish(t.Context(), world.publisher, "demo", 0, SidecarActUnconfirmed)
		},
	} {
		world := newTlsNamesTestWorld(t)
		given := world.openForGood(t, TlsPublishAudienceMembers)
		world.restart(t, func() { world.backend.elsewhere = true })
		world.untilWaits(t, TlsNameWaitsTaken)
		if err := stop(world, given.Key); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ended := world.names.shown(given.Key); ended.State != TlsNameEnded || ended.Ended != TlsNameEndStopped || ended.Waits != "" || len(world.revoked()) != 1 {
			t.Fatalf("%s: %+v, revoked %x", name, ended, world.revoked())
		}
		if world.publisher.holds("tls/443/demo") || world.names.waits() {
			t.Fatalf("%s: the name is still held", name)
		}
		world.restart(t, func() { world.backend.elsewhere = false })
		if ended := world.until(t, TlsNameEnded); world.served() != 1 {
			t.Fatalf("%s: %+v, %d served", name, ended, world.served())
		}
	}
}

// A name whose end had begun when ur was cut off ends at the start, and its grant with it.
func TestTlsNamesFinishAnEndThatWasCutOff(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.openForGood(t, TlsPublishAudienceMembers)
	world.names.publishEnding("tls/443/demo")
	world.restart(t)
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndStopped || world.served() != 1 {
		t.Fatalf("%+v, %d served", ended, world.served())
	}
	testAwaitDone(t, "the grant to be taken back", func() bool { return len(world.revoked()) == 1 && len(world.names.owed()) == 0 })
}

// After a change of who may open it, a name comes back under the grant of that change.
func TestTlsNamesComeBackAsLastApproved(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.openForGood(t, TlsPublishAudienceMembers)
	successor := bytes.Repeat([]byte{7}, 32)
	func() {
		world.publisher.stateLock.Lock()
		defer world.publisher.stateLock.Unlock()
		changed := *world.publisher.publishes["tls/443/demo"].result
		changed.GrantId, changed.Audience = successor, TlsPublishAudienceAccounts
		world.publisher.publishes["tls/443/demo"].result = &changed
	}()
	world.names.publishChanged("tls/443/demo")
	world.restart(t)
	if back := world.until(t, TlsNameOpen); back.Audience != TlsPublishAudienceAccounts {
		t.Fatalf("%+v", back)
	}
	if live := world.publisher.list(); len(live) != 1 || !bytes.Equal(live[0].GrantId, successor) || live[0].Audience != TlsPublishAudienceAccounts {
		t.Fatalf("%+v", live)
	}
}

// What the terminal opened comes back as it was, is listed once, and leaves nothing behind once it is ended. What an
// agent's tool published, and what a standing grant covered, doesn't.
func TestTlsNamesOfTheTerminalComeBack(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	settings := &TlsPublishSettings{Host: "blog", Port: 8443, Target: server.Listener.Addr().String(), Audience: TlsPublishAudiencePublic, Tcp: true,
		Alpn: []string{"custom"}, ProxyProtocol: true, Expires: AclMaxExpiryNone, stays: true}
	world.gate.approve()
	if _, err := world.publisher.publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	world.restart(t)
	testAwaitDone(t, "the terminal's name to be back", func() bool { return len(world.publisher.list()) == 1 })
	testAwaitDone(t, "the names to know it", func() bool { return !world.names.waits() })
	names := world.names.list().Names
	if len(names) != 1 || names[0].Key != "tls/8443/blog" || names[0].Name != "blog" || names[0].State != TlsNameOpen || names[0].UntilMs != 0 {
		t.Fatalf("%+v", names)
	}
	first, last := world.gate.endpoints[0], world.gate.endpoints[1]
	if last.target.LocalAddress != first.target.LocalAddress || last.target.AppMode != first.target.AppMode || !last.target.ProxyProtocol ||
		!slices.Equal(last.target.Alpn, first.target.Alpn) || !slices.Contains(last.target.Alpn, "custom") {
		t.Fatalf("%+v after %+v", last.target, first.target)
	}

	// nobody listens: it waits, and the terminal's stop ends it
	asked := len(world.gate.authorized)
	world.restart(t, server.Close)
	if waiting := world.untilWaits(t, TlsNameWaitsPortClosed); waiting.Key != "tls/8443/blog" || len(world.names.list().Names) != 1 {
		t.Fatalf("%+v", waiting)
	}
	if err := world.names.unpublish(t.Context(), world.publisher, "blog", 8443, SidecarActUnconfirmed); err != nil {
		t.Fatal(err)
	}
	if len(world.revoked()) != 1 || len(world.names.rows) != 0 || len(world.names.held) != 0 || world.publisher.holds("tls/8443/blog") || len(world.gate.authorized) != asked {
		t.Fatalf("revoked %x, %d kept, %d held", world.revoked(), len(world.names.rows), len(world.names.held))
	}

	world = newTlsNamesTestWorld(t)
	world.gate.approve()
	target := fmt.Sprintf("127.0.0.1:%d", world.port)
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "agents", Target: target}); err != nil {
		t.Fatal(err)
	}
	world.gate.standing = true
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "covered", Target: target, stays: true}); err != nil {
		t.Fatal(err)
	}
	world.restart(t)
	if len(world.names.rows) != 0 || len(world.publisher.list()) != 0 || world.served() != 2 {
		t.Fatalf("%d kept, %d open, %d served", len(world.names.rows), len(world.publisher.list()), world.served())
	}
}

// The listener of one of the terminal's ended by itself, and the name was given to another port since. A start opens that
// port alone, and an agent's publication in its place doesn't come back.
func TestTlsNamesOfTheTerminalLeadToTheirNewPort(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	world.gate.approve()
	settings := &TlsPublishSettings{Host: "blog", Target: fmt.Sprintf("127.0.0.1:%d", world.port), Expires: AclMaxExpiryNone, stays: true}
	if _, err := world.publisher.publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	world.gate.endpoints[0].closed = true
	world.gate.grantId = bytes.Repeat([]byte{5}, 32)
	settings.Target = server.Listener.Addr().String()
	if _, err := world.publisher.publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	if rows := world.names.rows; len(rows) != 1 || rows[0].State != TlsNameOpen || rows[0].Back == nil || rows[0].Back.Target != settings.Target ||
		!bytes.Equal(rows[0].GrantId, world.gate.grantId) {
		t.Fatalf("%d kept, %+v", len(rows), rows)
	}
	world.gate.endpoints[1].closed = true
	world.gate.grantId = bytes.Repeat([]byte{6}, 32)
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: settings.Target}); err != nil {
		t.Fatal(err)
	}
	if len(world.names.rows) != 0 {
		t.Fatalf("%+v", world.names.rows[0])
	}
}

// At the network's log: the very grant counts, for exactly its name, while it is in force and this device is one.
func TestTlsNameGrantAtIsThatVeryGrant(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	device := fixture.device(owner)
	atom := fixture.sidecarAtom(device)
	rule := fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "app"}, {PublicName: "tls/443/app"}},
		protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
	rule.Expires = aclTestNow.Add(time.Hour).UnixMilli()
	other := fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "app"}, {PublicName: "tls/8443/app"}},
		protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
	state := fixture.state(t)
	plan, err := newTlsPublishPlan(&TlsPublishSettings{Host: "app", Target: "3000"})
	if err != nil {
		t.Fatal(err)
	}
	if grant, err := tlsNameGrantAt(state, device, plan, rule.RuleId, aclTestNow); err != nil || grant == nil || !plan.grantedBy(grant) || !grant.Expires.Equal(time.UnixMilli(rule.Expires)) {
		t.Fatalf("%+v, %v", grant, err)
	}
	for name, c := range map[string]struct {
		grantId []byte
		now     time.Time
	}{
		"over":  {grantId: rule.RuleId, now: aclTestNow.Add(time.Hour)},
		"gone":  {grantId: NewId().Bytes(), now: aclTestNow},
		"empty": {now: aclTestNow},
	} {
		if grant, err := tlsNameGrantAt(state, device, plan, c.grantId, c.now); grant != nil || !errors.Is(err, ErrAclGrantEnded) {
			t.Errorf("%s: %+v, %v", name, grant, err)
		}
	}
	if grant, err := tlsNameGrantAt(state, device, plan, other.RuleId, aclTestNow); grant != nil || err != nil {
		t.Errorf("another port's: %+v, %v", grant, err)
	}
	if grant, err := tlsNameGrantAt(state, NewId(), plan, rule.RuleId, aclTestNow); grant != nil || err != nil {
		t.Errorf("another device's: %+v, %v", grant, err)
	}
}
