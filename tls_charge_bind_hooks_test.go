//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The charge bind's call sits between its barriers, tls.front_charge_bind.before and .after, on every bind.
func TestTlsChargeBindReachesItsBarriers(t *testing.T) {
	recorder := recordHooks(t)
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", session); charge != tlsVisitorTokenChargeVisitor {
		t.Fatalf("charge %v", charge)
	}
	recorder.stateLock.Lock()
	defer recorder.stateLock.Unlock()
	for _, barrier := range []string{"tls.front_charge_bind.before", "tls.front_charge_bind.after"} {
		if !recorder.barriers[barrier] {
			t.Errorf("no %s", barrier)
		}
	}
}

// A request of another session, with a grant or without, that arrives while a session's bind of the connection is in
// flight, held at its barrier, waits on that bind rather than sending its own or passing, and once it binds the
// connection answers 421, while the binding session's request passes.
func TestTlsChargeBindAnotherSessionWaitsOnTheBindInFlight(t *testing.T) {
	for _, secondGrant := range []string{tlsChargeTestGrant, ""} {
		arrived := make(chan struct{}, 4)
		release := make(chan struct{})
		SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
			if name != "tls.front_charge_bind.before" {
				return
			}
			arrived <- struct{}{}
			select {
			case <-release:
			case <-time.After(tlsFrontTestGuard):
				t.Error("a bind was held at its barrier and never released")
			}
		}})
		t.Cleanup(func() { SetTestHooks(nil) })
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
		first := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		second := fixture.sealChargeSession(t, secondGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnH2)
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/maybe", "", false)); response.StatusCode != http.StatusOK || response.ProtoMajor != 2 {
			t.Fatalf("the first request: %d over HTTP/%d", response.StatusCode, response.ProtoMajor)
		}
		fixture.backend.nextRequest(t)
		send := func(request *http.Request, statuses chan<- int) {
			response, err := client.Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			statuses <- response.StatusCode
		}
		firstStatuses, secondStatuses := make(chan int, 1), make(chan int, 1)
		firstRequest, secondRequest := tlsAudienceTestRequest(t, "/a", first, false), tlsAudienceTestRequest(t, "/a", second, false)
		go send(firstRequest, firstStatuses)
		tlsChargeTestAwait(t, arrived)
		go send(secondRequest, secondStatuses)
		// both wait on the one bind, held before its call
		fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
		close(release)
		if status := tlsChargeTestAwait(t, firstStatuses); status != http.StatusOK {
			t.Errorf("the binding session: %d", status)
		}
		if status := tlsChargeTestAwait(t, secondStatuses); status != http.StatusMisdirectedRequest {
			t.Errorf("the other session, a grant %t: %d", secondGrant != "", status)
		}
		if calls := edge.taken(); len(calls) != 1 {
			t.Errorf("%d binds", len(calls))
		}
	}
}

// A request whose wait on another session's bind ends first, the bind still in flight at its barrier, answers 421: that
// bind may yet bind the connection. The binding session's own request, whose wait ends with it, passes unbound under ask.
func TestTlsChargeBindAnotherSessionsWaitEndsIn421(t *testing.T) {
	arrived := make(chan struct{}, 4)
	release := make(chan struct{})
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name != "tls.front_charge_bind.before" {
			return
		}
		arrived <- struct{}{}
		select {
		case <-release:
		case <-time.After(tlsFrontTestGuard):
			t.Error("a bind was held at its barrier and never released")
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
	first := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	second := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnH2)
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/maybe", "", false)); response.StatusCode != http.StatusOK || response.ProtoMajor != 2 {
		t.Fatalf("the first request: %d over HTTP/%d", response.StatusCode, response.ProtoMajor)
	}
	fixture.backend.nextRequest(t)
	send := func(request *http.Request, statuses chan<- int) {
		response, err := client.Do(request)
		if err != nil {
			statuses <- 0
			return
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		statuses <- response.StatusCode
	}
	firstStatuses, secondStatuses := make(chan int, 1), make(chan int, 1)
	firstRequest, secondRequest := tlsAudienceTestRequest(t, "/a", first, false), tlsAudienceTestRequest(t, "/a", second, false)
	go send(firstRequest, firstStatuses)
	tlsChargeTestAwait(t, arrived)
	go send(secondRequest, secondStatuses)
	fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
	fixture.clock.advance(tlsChargeTestBindTimeout)
	if status := tlsChargeTestAwait(t, secondStatuses); status != http.StatusMisdirectedRequest {
		t.Errorf("the other session: %d", status)
	}
	if status := tlsChargeTestAwait(t, firstStatuses); status != http.StatusOK {
		t.Errorf("the binding session: %d", status)
	}
	if claims := tlsAudienceTestTokenClaims(t, fixture.backend.nextRequest(t).header.Get("Authorization")); claims["charge"] != tlsVisitorTokenChargeNone {
		t.Errorf("the binding session's charge %v", claims["charge"])
	}
	close(release)
}
