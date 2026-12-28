//go:build !sidecar_http && !ios_extension && !js

// The grants that a run's publishes leave with no open name (tls_publish_unopened.go), at the real gate and on the
// scripted backend. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A name at the real gate that a person said yes to, for expires, and whose certificate then failed.
type tlsPublishUnopenedWorld struct {
	*testListenGateWorld
	publisher *tlsPublisher
	backend   *tlsPublishGateBackend
	settings  *TlsPublishSettings
	request   *StoredApprovalRequest
	grantId   []byte
}

func newTlsPublishUnopenedWorld(t *testing.T, expires time.Duration) *tlsPublishUnopenedWorld {
	t.Helper()
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	ruleId := world.publishRequests("blog")
	world.net.withAclRows(func(rows *protocol.AclRows) {
		for _, request := range rows.Requests {
			if bytes.Equal(request.RuleId, ruleId) {
				request.MaxExpirySeconds = int64(AclMaxExpiryNone / time.Second)
			}
		}
	})
	world.install()
	unopened := &tlsPublishUnopenedWorld{testListenGateWorld: world, publisher: publisher, backend: backend,
		settings: &TlsPublishSettings{Host: "blog", Target: target, Expires: expires, stays: true}}
	backend.certificateErr = errors.New("no order")
	_, err := publisher.publish(t.Context(), unopened.settings)
	unopened.request = world.pendingRequest(err)
	grantId := AclGrantId(unopened.request.ApprovalId(), unopened.request.Action.PayloadSha256())
	unopened.grantId = grantId[:]
	unopened.settings.Decision = world.decision(unopened.request)
	if _, err := publisher.publish(t.Context(), unopened.settings); !errors.Is(err, backend.certificateErr) {
		t.Fatalf("a name with no certificate: %v", err)
	}
	if !backend.grants.grantStands(unopened.grantId, world.clock.Now()) || len(backend.serves()) != 0 {
		t.Fatalf("the grant doesn't stand, or %d listens ran", len(backend.serves()))
	}
	backend.certificateErr, unopened.settings.Decision = nil, nil
	return unopened
}

// The posts so far are the one yes and, where ended, the end of its grant, which the engine has no more.
func (self *tlsPublishUnopenedWorld) wantGrant(t *testing.T, ended bool) {
	t.Helper()
	want := []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE}
	if ended {
		want = append(want, bridge.SignedType_SIGNED_GRANT_REVOKE)
	}
	if types := self.api.postedTypes(t); !slices.Equal(types, want) {
		t.Errorf("posted %v, not %v", types, want)
	}
	if ended && self.backend.catchUp(t.Context()) == nil && self.backend.grants.grantStands(self.grantId, self.clock.Now()) {
		t.Error("the grant still stands")
	}
}

// How long the person said yes for: the usual time, a month and a name with no end.
var testTlsPublishUnopenedEnds = []time.Duration{0, 30 * 24 * time.Hour, AclMaxExpiryNone}

// The yes was to one port. The same publish goes on under it with nobody asked.
func TestTlsPublishThatDidNotOpenCoversItsOwnPortAlone(t *testing.T) {
	for _, expires := range testTlsPublishUnopenedEnds {
		name := expires.String()
		world := newTlsPublishUnopenedWorld(t, expires)
		result, err := world.publisher.publish(t.Context(), world.settings)
		if err != nil || !bytes.Equal(result.GrantId, world.grantId) || world.approvals.filedCount() != 1 {
			t.Fatalf("%s: %+v, %v, %d asked", name, result, err, world.approvals.filedCount())
		}
		world.wantGrant(t, false)
		if err := world.publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil {
			t.Fatal(name+":", err)
		}
		world.wantGrant(t, true)
		if err := world.publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); !errors.Is(err, ErrTlsPublishAbsent) {
			t.Errorf("%s: ended twice: %v", name, err)
		}
	}
}

// Another port is asked for, once the grant of the first is ended.
func TestTlsPublishThatDidNotOpenAsksForAnotherPort(t *testing.T) {
	for _, expires := range testTlsPublishUnopenedEnds {
		name := expires.String()
		world := newTlsPublishUnopenedWorld(t, expires)
		world.advance(time.Minute)
		settings := *world.settings
		settings.Target = newTlsProbeTestTarget(t, "<html><head><title>Another</title></head></html>")
		_, err := world.publisher.publish(t.Context(), &settings)
		again := world.pendingRequest(err)
		if again.ApprovalId() == world.request.ApprovalId() || again.Detail().LocalPort != uint32(netip.MustParseAddrPort(settings.Target).Port()) {
			t.Fatalf("%s: the request %s for port %d", name, again.ApprovalId(), again.Detail().LocalPort)
		}
		world.wantGrant(t, true)
		if serves := world.backend.serves(); len(serves) != 0 {
			t.Errorf("%s: %d listens ran", name, len(serves))
		}
	}
}

// The person ends it though nothing is open.
func TestTlsPublishThatDidNotOpenEndsAsItIsStopped(t *testing.T) {
	for _, expires := range testTlsPublishUnopenedEnds {
		name := expires.String()
		world := newTlsPublishUnopenedWorld(t, expires)
		if err := world.publisher.unpublish(t.Context(), "blog", 0, SidecarActConfirmed); err != nil {
			t.Fatalf("%s: the end of a name that isn't open: %v", name, err)
		}
		world.wantGrant(t, true)
		if err := world.publisher.unpublish(t.Context(), "blog", 0, SidecarActConfirmed); !errors.Is(err, ErrTlsPublishAbsent) {
			t.Errorf("%s: ended twice: %v", name, err)
		}
		world.advance(time.Minute)
		_, err := world.publisher.publish(t.Context(), world.settings)
		if again := world.pendingRequest(err); again.ApprovalId() == world.request.ApprovalId() {
			t.Error(name + ": the ended yes counts again")
		}
	}
}

// The yes is spent and the post that activates its grant is lost, so it is posted again until it lands. Another port isn't
// asked for while that is open, and then the grant has landed and is ended first.
func TestTlsPublishWhoseAnswerWasLostCoversNoOtherPort(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	world.publishRequests("blog")
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	_, err := publisher.publish(t.Context(), settings)
	first := world.pendingRequest(err)
	settings.Decision = world.decision(first)
	world.api.answers = []string{"dropped", "dropped"}
	grantId := AclGrantId(first.ApprovalId(), first.Action.PayloadSha256())
	unconfirmed := (*AclGrantUnconfirmedError)(nil)
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishUnavailable) || !errors.Is(err, ErrSidecarActPending) ||
		!errors.As(err, &unconfirmed) || !bytes.Equal(unconfirmed.GrantId, grantId[:]) {
		t.Fatalf("a publish whose post was lost: %v", err)
	}
	other := &TlsPublishSettings{Host: "blog", Target: newTlsProbeTestTarget(t, "<html><head><title>Another</title></head></html>")}
	if _, err := publisher.publish(t.Context(), other); !errors.Is(err, ErrTlsPublishUnavailable) || world.approvals.filedCount() != 1 {
		t.Fatalf("another port while the first may still land: %v, %d asked", err, world.approvals.filedCount())
	}
	_, err = publisher.publish(t.Context(), other)
	if again := world.pendingRequest(err); again.ApprovalId() == first.ApprovalId() {
		t.Fatal("the first yes counts for another port")
	}
	activate, revoke := bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_REVOKE
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{activate, activate, activate, revoke}) {
		t.Errorf("posted %v", types)
	}
	if backend.grants.grantStands(grantId[:], world.clock.Now()) || len(backend.serves()) != 0 {
		t.Errorf("the grant stands, or %d listens ran", len(backend.serves()))
	}
}

// Where the grant can't be ended, or isn't known to be, nobody is asked and nothing opens. Its end was asked for then, so
// the same port is asked for again too.
func TestTlsPublishWaitsUntilTheUnopenedGrantIsGone(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	backend.onCertificate = func() error { return errors.New("no order") }
	settings := &TlsPublishSettings{Host: "blog", Target: target, Expires: 30 * 24 * time.Hour}
	if _, err := publisher.publish(t.Context(), settings); err == nil {
		t.Fatal("a name opened with no certificate")
	}
	backend.onCertificate = nil
	other := *settings
	other.Target = newTlsProbeTestTarget(t, "<html><head><title>Another</title></head></html>")
	asked := len(backend.authorized)
	for name, fails := range map[string]*error{"no log": &backend.catchUpErr, "no revoke": &backend.revokeErr} {
		*fails = errors.New("no network")
		if _, err := publisher.publish(t.Context(), &other); !errors.Is(err, ErrTlsPublishUnavailable) {
			t.Errorf("%s: another port: %v", name, err)
		}
		if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); !errors.Is(err, ErrTlsPublishUnavailable) {
			t.Errorf("%s: its end: %v", name, err)
		}
		*fails = nil
	}
	if len(backend.authorized) != asked || len(backend.endpoints) != 0 || len(backend.revoked) != 0 {
		t.Fatalf("%d asked, %d open, %d revoked", len(backend.authorized)-asked, len(backend.endpoints), len(backend.revoked))
	}
	backend.lingers = true
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishUnavailable) || len(backend.authorized) != asked {
		t.Fatalf("a grant that the engine still has: %v", err)
	}
	backend.lingers, backend.approved = false, false
	if _, err := publisher.publish(t.Context(), settings); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatalf("the same port once its end was asked for: %v", err)
	}
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Errorf("nothing is left to end: %v", err)
	}
}

// A name whose grant couldn't be ended as it was stopped is closed, covers no other port and can be stopped again.
func TestTlsUnpublishAgainAfterItsRevokeFailed(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	if _, err := publisher.publish(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	backend.revokeErr = errors.New("no network")
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); !errors.Is(err, backend.revokeErr) || len(publisher.list()) != 0 {
		t.Fatalf("a stop with no network: %v, %d open", err, len(publisher.list()))
	}
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, ErrTlsPublishUnavailable) || len(backend.authorized) != 1 {
		t.Fatalf("it opened again under what is being ended: %v", err)
	}
	backend.revokeErr = nil
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil || len(backend.revoked) != 1 || !bytes.Equal(backend.revoked[0], backend.grantId) {
		t.Fatalf("stopped again: %v, revoked %x", err, backend.revoked)
	}
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Errorf("ended twice: %v", err)
	}
}

// An agent asks for the very publish that a person said yes to and that didn't open. It passes under that grant, and its
// end ends the grant.
func TestTlsPublishOfAnotherCallerEndsTheUnopenedGrant(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	backend.onCertificate = func() error { return errors.New("no order") }
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); err == nil {
		t.Fatal("a name opened with no certificate")
	}
	backend.onCertificate, backend.standing = nil, true
	runId, agentId := NewId(), NewId()
	result, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target, RunId: &runId, AgentId: &agentId})
	if err != nil || !bytes.Equal(result.GrantId, backend.grantId) {
		t.Fatalf("%+v, %v", result, err)
	}
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActMcp); err != nil || len(backend.revoked) != 1 {
		t.Fatalf("%v, revoked %x", err, backend.revoked)
	}
}

// A program that took its own name back serves it again with nobody asked. For a port of the device a person is asked, and
// the program's grant is ended first.
func TestTlsPublishListenLeavesItsGrantToTheProgramAlone(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "api", Audience: TlsPublishAudiencePublic}
	listener := &TlsListener{}
	for range 2 {
		if _, _, err := publisher.publishListen(t.Context(), settings, nil, func(ctx context.Context, name string) (*TlsListener, error) { return listener, nil }); err != nil {
			t.Fatal(err)
		}
		publisher.release("tls/443/api", listener)
	}
	if len(backend.revoked) != 0 || len(publisher.list()) != 0 {
		t.Fatalf("revoked %x, %d open", backend.revoked, len(publisher.list()))
	}
	backend.approved = false
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "api", Audience: TlsPublishAudiencePublic, Target: target}); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatalf("a port under the program's name: %v", err)
	}
	if len(backend.revoked) != 1 || !bytes.Equal(backend.revoked[0], backend.grantId) {
		t.Errorf("revoked %x", backend.revoked)
	}
}

// The answer of a change of who may open the name was lost, so the grant that it activated may stand beside the name's. The
// name's end ends both.
func TestTlsUnpublishEndsWhatAChangeLeft(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); err != nil {
		t.Fatal(err)
	}
	successor := bytes.Repeat([]byte{7}, 32)
	backend.refileExpiresMs = backend.current.Add(24 * time.Hour).UnixMilli()
	backend.outcomeState, backend.outcomeErr = ApprovalOutcomeUncertain, &AclGrantUnconfirmedError{GrantId: successor, Err: ErrSidecarActPending}
	if _, err := publisher.refile(t.Context(), &TlsRefileSettings{Host: "blog", Audience: TlsPublishAudiencePublic}); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Fatalf("a change whose answer was lost: %v", err)
	}
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if len(backend.revoked) != 2 || !bytes.Equal(backend.revoked[0], backend.grantId) || !bytes.Equal(backend.revoked[1], successor) {
		t.Fatalf("revoked %x", backend.revoked)
	}
}

// A publication whose listener ended while its grant stands gives its name up. The very same publish goes on under that
// grant. Another port is asked for, once the grant is ended.
func TestTlsPublishWhoseListenerEndedCoversNoOtherPort(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	settings := &TlsPublishSettings{Host: "blog", Target: target}
	for range 2 {
		if _, err := publisher.publish(t.Context(), settings); err != nil {
			t.Fatal(err)
		}
		backend.endpoints[len(backend.endpoints)-1].closed = true
	}
	if len(backend.revoked) != 0 {
		t.Fatalf("the same port: revoked %x", backend.revoked)
	}
	other := *settings
	other.Target = newTlsProbeTestTarget(t, "<html><head><title>Another</title></head></html>")
	backend.revokeErr = errors.New("no network")
	asked := len(backend.authorized)
	if _, err := publisher.publish(t.Context(), &other); !errors.Is(err, ErrTlsPublishUnavailable) || len(backend.authorized) != asked {
		t.Fatalf("another port while the grant can't be ended: %v, %d asked", err, len(backend.authorized)-asked)
	}
	backend.revokeErr, backend.approved = nil, false
	if _, err := publisher.publish(t.Context(), &other); !errors.As(err, new(*ApprovalPendingError)) {
		t.Fatalf("another port: %v", err)
	}
	if len(backend.revoked) != 1 || !bytes.Equal(backend.revoked[0], backend.grantId) || len(backend.endpoints) != 2 {
		t.Errorf("revoked %x, %d opened", backend.revoked, len(backend.endpoints))
	}
}

// An earlier daemon's grant for the name with other fields can't be ended, so nothing opens. The end of the name ends both
// that one and the grant that this publish was given.
func TestTlsPublishRemembersBothGrantsWhereTheEarlierStands(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	backend.approve()
	earlier := bytes.Repeat([]byte{9}, 32)
	backend.superseded, backend.revokeErr = [][]byte{earlier}, errors.New("no network")
	if _, err := publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: target}); !errors.Is(err, ErrTlsPublishUnavailable) || len(backend.endpoints) != 0 {
		t.Fatalf("%v, %d opened", err, len(backend.endpoints))
	}
	backend.revokeErr = nil
	if err := publisher.unpublish(t.Context(), "blog", 443, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if len(backend.revoked) != 2 || !bytes.Equal(backend.revoked[0], backend.grantId) || !bytes.Equal(backend.revoked[1], earlier) {
		t.Errorf("revoked %x", backend.revoked)
	}
}
