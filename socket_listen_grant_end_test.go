//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// A live stream and the end of the grant this device's own config allowed it by (I-5; §9.6's steps 6 and 7): the end a
// ticket names is the service's word, so a stream whose ticket names none, or a later one, is judged again as the grant
// ends here, and ends with it unless another grant allows it.

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Opens a stream on listener by a ticket whose grant ends at ticketEnd, zero for none, from an edge on a tls/ name.
func testGrantEndOpen(t *testing.T, fixture *testListenFixture, listener *SocketListener, ticketEnd time.Time) *socketPipeEnd {
	t.Helper()
	edge := listener.namespace == SocketNamespaceTls
	request := fixture.request(fixture.ticket(t, listener, func(ticket *protocol.SocketTicket) {
		if !ticketEnd.IsZero() {
			ticket.GrantExpireTimeMillis = uint64(ticketEnd.UnixMilli())
		}
		if edge {
			ticket.DialerNetworkId = fixture.service.urnetworkEdge.Bytes()
		}
	}))
	if edge {
		request.edge, request.peer = true, nil
	}
	end, err := fixture.open(listener, request)
	if err != nil {
		t.Fatal(err)
	}
	return end
}

// The stream stays until its grant's end by this device's config and is reset with RST_REVOKED there, whatever its
// ticket says of a later end or of none; the clock skew a config allows a check is allowed the stream too, and no more;
// and a ticket's sooner end still ends it first.
func TestSocketListenEndsAStreamAsItsOwnGrantEnds(t *testing.T) {
	for _, c := range []struct {
		name    string
		address string
		// the ticket's end after the open, zero for none
		ticketEnd time.Duration
		skew      time.Duration
		want      time.Duration
	}{
		{name: "a ticket that names no end", address: "db/primary", want: 10 * time.Minute},
		{name: "a ticket that names a later end", address: "db/primary", ticketEnd: 24 * time.Hour, want: 10 * time.Minute},
		{name: "a ticket that names a sooner end", address: "db/primary", ticketEnd: time.Minute, want: time.Minute},
		{name: "a config that allows a minute of skew", address: "db/primary", skew: time.Minute, want: 11 * time.Minute},
		{name: "a visitor's stream on a published host", address: "tls/443/blog", want: 10 * time.Minute},
	} {
		fixture := newTestListenFixture(t)
		// a tls/ listen asks for its grant, which a fixture with no engine cannot file
		fixture.component.listenAction = func(ctx context.Context, generation *socketGeneration, name string, settings *SocketListenSettings) (*SidecarAction, error) {
			return &SidecarAction{Kind: SidecarActionListen, Canonical: []byte(name), Risk: SidecarRiskNormal}, nil
		}
		listener := fixture.listen(t, c.address, nil)
		start := fixture.clock.Now()
		fixture.policy.set(func(policy *testSocketPolicy) {
			policy.inboundEnd = start.Add(10 * time.Minute)
			policy.inboundSkew = c.skew
			policy.listenEnd = start.Add(10 * time.Minute)
		})
		ticketEnd := time.Time{}
		if 0 < c.ticketEnd {
			ticketEnd = start.Add(c.ticketEnd)
		}
		stream := testGrantEndOpen(t, fixture, listener, ticketEnd)
		fixture.clock.advance(c.want - time.Second)
		if count := listener.inflightCount(); count != 1 {
			t.Errorf("%s: %d in flight a second before the end", c.name, count)
		}
		fixture.clock.advance(time.Second)
		if count := listener.inflightCount(); count != 0 {
			t.Errorf("%s: %d in flight at the end", c.name, count)
		} else if code := testClockCheckResetCode(stream); code != protocol.StreamResetCode_RST_REVOKED {
			t.Errorf("%s: %s", c.name, code)
		}
		listener.Close()
	}
}

// A dialer whose own admission ends, as an ephemeral agent's, keeps no stream past it, whether its grant has no end or a
// later one, though nothing changes in the config then.
func TestSocketListenEndsAStreamAsItsDialersAdmissionEnds(t *testing.T) {
	for _, grantEnd := range []time.Duration{0, time.Hour} {
		fixture := newTestListenFixture(t)
		listener := fixture.listen(t, "db/primary", nil)
		start := fixture.clock.Now()
		fixture.policy.set(func(policy *testSocketPolicy) {
			policy.dialerEnd = start.Add(10 * time.Minute)
			if 0 < grantEnd {
				policy.inboundEnd = start.Add(grantEnd)
			}
		})
		stream := testGrantEndOpen(t, fixture, listener, time.Time{})
		fixture.clock.advance(10*time.Minute - time.Second)
		if count := listener.inflightCount(); count != 1 {
			t.Errorf("a grant that ends after %s: %d in flight a second before the dialer's end", grantEnd, count)
		}
		fixture.clock.advance(time.Second)
		if count := listener.inflightCount(); count != 0 {
			t.Errorf("a grant that ends after %s: %d in flight at the dialer's end", grantEnd, count)
		} else if code := testClockCheckResetCode(stream); code != protocol.StreamResetCode_RST_REVOKED {
			t.Errorf("a grant that ends after %s: %s", grantEnd, code)
		}
		listener.Close()
	}
}

// While a save's detail is read nothing new opens, and a stream already open is still held to its grant's end, by the
// save's rows: it is reset there where they allow it no more, and stays where they hold a later end.
func TestSocketListenEndsAStreamInTheMiddleOfASave(t *testing.T) {
	for _, later := range []bool{false, true} {
		fixture := newTestListenFixture(t)
		listener := fixture.listen(t, "db/primary", nil)
		start := fixture.clock.Now()
		fixture.policy.set(func(policy *testSocketPolicy) { policy.inboundEnd = start.Add(10 * time.Minute) })
		stream := testGrantEndOpen(t, fixture, listener, time.Time{})
		if later {
			fixture.policy.set(func(policy *testSocketPolicy) { policy.inboundEnd = start.Add(30 * time.Minute) })
		}
		// as installSocketConfig leaves the two while the detail is read
		fixture.component.setPolicies(nil, fixture.policy)
		fixture.clock.advance(10*time.Minute - time.Second)
		if count := listener.inflightCount(); count != 1 {
			t.Errorf("a later end %t: %d in flight a second before the end", later, count)
		}
		fixture.clock.advance(time.Second)
		if later {
			if count := listener.inflightCount(); count != 1 {
				t.Errorf("a grant the save made longer: %d in flight at its old end", count)
			}
			fixture.clock.advance(20 * time.Minute)
		}
		if count := listener.inflightCount(); count != 0 {
			t.Errorf("a later end %t: %d in flight at the end", later, count)
		} else if code := testClockCheckResetCode(stream); code != protocol.StreamResetCode_RST_REVOKED {
			t.Errorf("a later end %t: %s", later, code)
		}
		listener.Close()
	}
}

// A grant that ends while another allows the stream leaves it open, held to the other's end; a config change that brings
// a sooner end holds it to that one, and one that brings a grant with no end holds it to none.
func TestSocketListenHoldsAStreamToTheGrantThatAllowsItNow(t *testing.T) {
	for _, c := range []struct {
		name string
		// what the config holds before the first grant's end, told to the listener or not, and the stream's end by it
		change func(policy *testSocketPolicy, start time.Time)
		told   bool
		want   time.Duration
	}{
		{name: "another grant with a later end", want: 30 * time.Minute, change: func(policy *testSocketPolicy, start time.Time) {
			policy.inboundEnd = start.Add(30 * time.Minute)
		}},
		{name: "a change that brings a sooner end", told: true, want: 7 * time.Minute, change: func(policy *testSocketPolicy, start time.Time) {
			policy.inboundEnd = start.Add(7 * time.Minute)
		}},
		{name: "a change that takes the end away", told: true, change: func(policy *testSocketPolicy, start time.Time) {
			policy.inboundEnd = time.Time{}
		}},
	} {
		fixture := newTestListenFixture(t)
		listener := fixture.listen(t, "db/primary", nil)
		start := fixture.clock.Now()
		fixture.policy.set(func(policy *testSocketPolicy) { policy.inboundEnd = start.Add(10 * time.Minute) })
		stream := testGrantEndOpen(t, fixture, listener, time.Time{})
		fixture.clock.advance(5 * time.Minute)
		fixture.policy.set(func(policy *testSocketPolicy) { c.change(policy, start) })
		if c.told {
			fixture.component.PolicyChanged()
		}
		if c.want == 0 {
			fixture.clock.advance(24 * time.Hour)
			if count := listener.inflightCount(); count != 1 {
				t.Errorf("%s: %d in flight a day on", c.name, count)
			}
			listener.Close()
			continue
		}
		fixture.clock.advance(c.want - 5*time.Minute - time.Second)
		if count := listener.inflightCount(); count != 1 {
			t.Errorf("%s: %d in flight a second before the end", c.name, count)
		}
		fixture.clock.advance(time.Second)
		if count := listener.inflightCount(); count != 0 {
			t.Errorf("%s: %d in flight at the end", c.name, count)
		} else if code := testClockCheckResetCode(stream); code != protocol.StreamResetCode_RST_REVOKED {
			t.Errorf("%s: %s", c.name, code)
		}
		listener.Close()
	}
}
