//go:build !sidecar_http && !ios_extension && !js

// What a tls/ registration states as its expiry (SocketRegistration.GrantExpireMillis; D-TLS-16, D-SOCK-19; QD-1576;
// storage-community-tls), which a Community network's sockets service reads as its time box in place of a publish
// grant it never sees:
//
//   - the registrar carries a tls/ entry's stated expiry on every call, moves it at once under the same listen id and
//     claim, and takes none on any other namespace;
//   - a listener states the end of its own publish grant as this device's config reads it, the end of the listen grant
//     it asked where that is sooner, none where neither ends, and an end long past where the config gives no publish
//     grant in the mode it registers, so a service that takes a publish that never ends takes no revoked one;
//   - a publish renewed, made endless, and then revoked, on this device reaches the service with the next call, at once.
//
// Synthetic values only.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

func TestSocketRegistrarStatesATlsExpiryAndMovesItAtOnce(t *testing.T) {
	state := newTestSocketState(nil, 0.5)
	signer := newTestSocketSigner("a")
	stated := testSocketNow.Add(3 * 24 * time.Hour).UnixMilli()
	args := testSocketArgs("tls/443/blog")
	args.GrantExpireMillis = stated
	entry := addTestSocketEntry(t, state, signer, nil, args, testSocketNow)
	calls := runTestSocketRound(t, state, testSocketNow)
	before := calls[0].args.Registrations[0]
	if before.GrantExpireMillis != stated {
		t.Fatalf("the entry stated %d, want %d", before.GrantExpireMillis, stated)
	}
	if state.setGrantExpire(entry.listenId, stated) {
		t.Error("the same expiry changed the set")
	}
	if state.setGrantExpire(entry.listenId, -1) {
		t.Error("a negative expiry changed the set")
	}
	renewed := stated + (24 * time.Hour).Milliseconds()
	if !state.setGrantExpire(entry.listenId, renewed) {
		t.Fatal("a renewed expiry did not change the set")
	}
	now := testSocketNow.Add(1 * time.Second)
	calls = runTestSocketRound(t, state, now)
	if len(calls) != 1 || len(calls[0].args.Registrations) != 1 {
		t.Fatalf("the change went as %d calls", len(calls))
	}
	after := calls[0].args.Registrations[0]
	if after.GrantExpireMillis != renewed {
		t.Fatalf("the entry stated %d, want %d", after.GrantExpireMillis, renewed)
	}
	if *after.ListenId != *before.ListenId || !bytes.Equal(after.Claim, before.Claim) {
		t.Error("the stated expiry moved the entry's listen id or claim")
	}
	// none stated leaves the field off the wire
	if !state.setGrantExpire(entry.listenId, 0) {
		t.Fatal("stating none did not change the set")
	}
	calls = runTestSocketRound(t, state, now.Add(1*time.Second))
	if none := calls[0].args.Registrations[0]; none.GrantExpireMillis != 0 {
		t.Fatalf("the entry stated %d, want none", none.GrantExpireMillis)
	}
	// only tls/ states one
	other := addTestSocketEntry(t, state, signer, nil, testSocketArgs("smtp/25/mx"), now)
	if state.setGrantExpire(other.listenId, stated) {
		t.Error("an smtp/ entry took a stated expiry")
	}
	for _, name := range []string{"smtp/25/mx", "db/primary"} {
		args := testSocketArgs(name)
		args.GrantExpireMillis = stated
		if _, err := newSocketRegistrarEntry(args); !errors.Is(err, errSocketRegistrationInvalid) {
			t.Errorf("%s stating an expiry: %v", name, err)
		}
	}
	negative := testSocketArgs("tls/443/blog")
	negative.GrantExpireMillis = -1
	if _, err := newSocketRegistrarEntry(negative); !errors.Is(err, errSocketRegistrationInvalid) {
		t.Errorf("a negative expiry: %v", err)
	}
}

// The fixture's listener holds one rule of its config's to publish host and listen on its tls/443 socket, in app mode
// http for the public, ending at expires, 0 for never; its engine is the component's policy, as a host installs it.
// change installs the rows again after edit.
type testListenPublish struct {
	t       testing.TB
	fixture *testListenFixture
	acl     *aclTestFixture
	engine  *AclEngine
	rule    *protocol.AclRule
}

func newTestListenPublish(t testing.TB, host string, expires int64) *testListenPublish {
	t.Helper()
	publish := &testListenPublish{t: t, fixture: newTestListenFixture(t)}
	publish.engine = publish.fixture.listenGrantsWith(t, func(acl *aclTestFixture, listener Id) {
		publish.acl = acl
		publish.rule = acl.rule([]Id{acl.sidecarAtom(listener)}, []*protocol.AclTarget{{PublicName: host}, {PublicName: "tls/443/" + host}},
			protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
		publish.rule.Audience = protocol.AclAudience_ACL_AUDIENCE_PUBLIC
		publish.rule.AppMode = protocol.AclAppMode_ACL_APP_MODE_HTTP
		publish.rule.Expires = expires
	})
	publish.fixture.component.SetPolicy(NewSocketEnginePolicy(publish.engine))
	return publish
}

func (self *testListenPublish) change(edit func()) {
	self.t.Helper()
	edit()
	if err := self.engine.Install(self.acl.state(self.t), nil); err != nil {
		self.t.Fatal(err)
	}
	self.fixture.component.PolicyChanged()
}

// What the next call states for name.
func (self *testListenPublish) awaitStated(name string) int64 {
	self.t.Helper()
	page := testSocketAwait(self.t, self.fixture.service.pages, "a registration call")
	for _, registration := range page.Registrations {
		if registration.Name == name {
			return registration.GrantExpireMillis
		}
	}
	self.t.Fatalf("the call carries no %s", name)
	return 0
}

func TestSocketListenStatesItsPublishGrantsEnd(t *testing.T) {
	publishEnd := testSocketNow.Add(3 * 24 * time.Hour).UnixMilli()
	publish := newTestListenPublish(t, "blog", publishEnd)
	listener := publish.fixture.listen(t, "tls/443/blog", nil)
	defer listener.Close()
	if stated := publish.awaitStated("tls/443/blog"); stated != publishEnd {
		t.Fatalf("the listen stated %d, want its publish grant's end %d", stated, publishEnd)
	}
	// the listen asked no grant of its own, so its own end is none, as before
	if !listener.GrantExpires().IsZero() {
		t.Errorf("the listener's own grant ends at %s", listener.GrantExpires())
	}
	// a state that changes nothing sends nothing
	publish.change(func() {})
	select {
	case page := <-publish.fixture.service.pages:
		t.Fatalf("an unchanged publish sent %+v", page.Registrations)
	default:
	}
	// renewed on this device, the next call states the new end, at once
	renewedEnd := publishEnd + (2 * 24 * time.Hour).Milliseconds()
	publish.change(func() { publish.rule.Expires = renewedEnd })
	if stated := publish.awaitStated("tls/443/blog"); stated != renewedEnd {
		t.Fatalf("the renewed publish stated %d, want %d", stated, renewedEnd)
	}
	// until it's ended, it states none
	publish.change(func() { publish.rule.Expires = 0 })
	if stated := publish.awaitStated("tls/443/blog"); stated != 0 {
		t.Fatalf("the endless publish stated %d, want none", stated)
	}
	// revoked on this device, it states an end long past, never none: a service would keep an endless one up
	publish.change(func() { publish.rule.Actions = []uint32{uint32(protocol.AclAction_ACL_ACTION_LISTEN)} })
	if stated := publish.awaitStated("tls/443/blog"); stated != socketListenEndedExpireMillis {
		t.Fatalf("the revoked publish stated %d, want an end long past", stated)
	}
}

func TestSocketListenStatedExpiryReadsThisDevicesConfig(t *testing.T) {
	now := testSocketNow
	publishEnd := now.Add(3 * 24 * time.Hour).UnixMilli()
	publish := newTestListenPublish(t, "blog", publishEnd)
	policy := NewSocketEnginePolicy(publish.engine)
	sidecarId := publish.fixture.generation.identity.SidecarId
	stated := func(name string, appMode string, listenEnd time.Time) int64 {
		return socketListenStatedExpireMillis(policy, sidecarId, name, appMode, listenEnd, now)
	}
	if got := stated("tls/443/blog", socketListenDefaultTlsAppMode, time.Time{}); got != publishEnd {
		t.Errorf("the publish grant's end: %d, want %d", got, publishEnd)
	}
	// the listen grant's end where it is sooner, and not where it is later
	sooner := now.Add(time.Hour)
	if got := stated("tls/443/blog", socketListenDefaultTlsAppMode, sooner); got != sooner.UnixMilli() {
		t.Errorf("a sooner listen grant: %d, want %d", got, sooner.UnixMilli())
	}
	if got := stated("tls/443/blog", socketListenDefaultTlsAppMode, now.Add(30*24*time.Hour)); got != publishEnd {
		t.Errorf("a later listen grant: %d, want %d", got, publishEnd)
	}
	// ended: another mode than the grant's, a name it does not cover, another sidecar, no policy at all, and at the
	// publish grant's own end, whatever the listen grant says
	if got := stated("tls/443/blog", socketListenTlsAppModeRaw, time.Time{}); got != socketListenEndedExpireMillis {
		t.Errorf("raw under an http grant stated %d", got)
	}
	if got := stated("tls/443/shop", socketListenDefaultTlsAppMode, sooner); got != socketListenEndedExpireMillis {
		t.Errorf("a name with no publish grant stated %d", got)
	}
	if got := socketListenStatedExpireMillis(policy, testSocketId("another sidecar"), "tls/443/blog", socketListenDefaultTlsAppMode, time.Time{}, now); got != socketListenEndedExpireMillis {
		t.Errorf("another sidecar stated %d", got)
	}
	if got := socketListenStatedExpireMillis(nil, sidecarId, "tls/443/blog", socketListenDefaultTlsAppMode, sooner, now); got != socketListenEndedExpireMillis {
		t.Errorf("no policy stated %d", got)
	}
	if got := socketListenStatedExpireMillis(policy, sidecarId, "tls/443/blog", socketListenDefaultTlsAppMode, now.Add(30*24*time.Hour), time.UnixMilli(publishEnd)); got != socketListenEndedExpireMillis {
		t.Errorf("at the publish grant's end %d", got)
	}
	// a publish grant that never ends states none, or the listen grant's end where that has one
	publish.change(func() { publish.rule.Expires = 0 })
	if got := stated("tls/443/blog", socketListenDefaultTlsAppMode, time.Time{}); got != 0 {
		t.Errorf("a standing publish stated %d", got)
	}
	if got := stated("tls/443/blog", socketListenDefaultTlsAppMode, sooner); got != sooner.UnixMilli() {
		t.Errorf("a standing publish under a listen grant that ends stated %d, want %d", got, sooner.UnixMilli())
	}
	// a policy that is no engine's answers by the rule its MayPublish allowed on, and as ended without one
	if got := socketListenStatedExpireMillis(publish.fixture.policy, sidecarId, "tls/443/blog", socketListenDefaultTlsAppMode, time.Time{}, now); got != socketListenEndedExpireMillis {
		t.Errorf("a decision naming no rule stated %d", got)
	}
}
