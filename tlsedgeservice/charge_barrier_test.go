//go:build sidecar_testhooks

// The charge bind's linearization points under the hooks (§22.4): a revocation that lands while a bind waits between
// its lease and its commit refuses the commit, so a revoked grant never binds, and a caller that gives up there
// binds nothing; either way the visitor's lease is given back.

package tlsedgeservice_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Holds the bind of connectionId at its commit barrier: reached fires as it arrives, and release lets it go on, as
// the test's end does at the latest, so a test that fails first leaves nothing held.
func testHoldChargeCommit(t *testing.T, connectionId sidecar.Id) (reached chan struct{}, release func()) {
	t.Helper()
	reached = make(chan struct{}, 1)
	released := make(chan struct{})
	var releaseOnce sync.Once
	release = func() {
		releaseOnce.Do(func() { close(released) })
	}
	remove, err := sidecartest.InstallTestHooks(nil, func(name string, key string) {
		if name != "tlsedge.charge_bind.commit" || key != connectionId.String() {
			return
		}
		reached <- struct{}{}
		select {
		case <-released:
		case <-time.After(testGuardTimeout):
			// on the handler's goroutine, where a test may fail but not stop
			t.Error("the bind was held at its commit and never released")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	// before remove, which cleanups run last first
	t.Cleanup(release)
	return reached, release
}

func TestTlsChargeRevocationRefusesAPendingBinding(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	grant := world.grant(t, claims)

	reached, release := testHoldChargeCommit(t, visitor.connectionId)

	body, err := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: visitor.connectionId.Bytes(), Grant: grant})
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan protocol.TlsChargeBindStatus, 1)
	go func() {
		// no t here: a test may fail only on its own goroutine
		result := &protocol.TlsChargeBindResult{}
		answer, err := world.service.HandleChargeBindForTest(world.ctx, world.listenerClientId, body)
		if err != nil || proto.Unmarshal(answer, result) != nil {
			answered <- protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED
			return
		}
		answered <- result.GetStatus()
	}()
	select {
	case <-reached:
	case <-time.After(testGuardTimeout):
		t.Fatal("the bind never reached its commit")
	}
	// the mark lands, and its event, while the bind holds its lease uncommitted
	world.revoke(t, claims.GrantId)
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.awaitChargeEventPass(t, passes)
	release()
	select {
	case status := <-answered:
		if status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED {
			t.Fatalf("the bind answered %v", status)
		}
	case <-time.After(testGuardTimeout):
		t.Fatal("the bind never answered")
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("a revoked grant bound %v", counts)
	}
	if counts := world.service.PayerConnectionCountsForTest(); counts[world.networkId] != 1 || counts[world.visitorNetworkId] != 0 {
		t.Fatalf("payers %v", counts)
	}
	// the connection goes on, unreset, paid for by the listening network
	world.roundTrip(t, visitor, 10)
	testNotReset(t, visitor.stream)
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength+10) || visitorBytes != 0 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}

// A bind whose caller gave up, its timeout or its Cancel, while the visitor's lease was asked for binds nothing: the
// front was told nothing, so the visitor pays for nothing it does not know of, and the lease is given back.
func TestTlsChargeBindAbandonedBeforeItsCommitBindsNothing(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	body, err := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: visitor.connectionId.Bytes(), Grant: world.grant(t, claims)})
	if err != nil {
		t.Fatal(err)
	}
	reached, release := testHoldChargeCommit(t, visitor.connectionId)
	callCtx, cancel := context.WithCancel(world.ctx)
	defer cancel()
	answered := make(chan error, 1)
	go func() {
		// no t here: a test may fail only on its own goroutine
		_, err := world.service.HandleChargeBindForTest(callCtx, world.listenerClientId, body)
		answered <- err
	}()
	select {
	case <-reached:
	case <-time.After(testGuardTimeout):
		t.Fatal("the bind never reached its commit")
	}
	cancel()
	release()
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("an abandoned bind answered")
		}
	case <-time.After(testGuardTimeout):
		t.Fatal("the bind never returned")
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("an abandoned bind bound %v", counts)
	}
	if counts := world.service.PayerConnectionCountsForTest(); counts[world.networkId] != 1 || counts[world.visitorNetworkId] != 0 {
		t.Fatalf("payers %v", counts)
	}
	// the connection is the listening network's, and a bind the front waits for binds it
	world.roundTrip(t, visitor, 10)
	if status := world.bind(t, visitor, world.grant(t, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the next bind answered %v", status)
	}
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength+10) || visitorBytes != 0 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}
