//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The route a connection's record names, failing the test where the member holds none labeled label.
func testConnectionEgressOf(t *testing.T, device *sidecar.ConnectDeviceForTest, label string) sidecar.AclComputeEgress {
	t.Helper()
	entries, err := device.Store.List(testConnectContext(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Connection.Label == label {
			return entry.Connection.Egress
		}
	}
	t.Fatalf("no connection %s", label)
	return ""
}

// ur connect <label> --egress (§15.1, Q-CONN-16): the person's confirmed act sets a connection's route to direct and
// back to auto in its record, answering the view; an act that is not theirs, a route other than the two and a label of no
// connection are refused, and where the network's policy sets every connection's route the choice is refused and the
// record keeps its route.
func TestConnectionEgressSetByThePerson(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	connect.connectGoogle(desktop, "personal")
	ctx := testConnectContext(t)

	view, err := desktop.SetEgress(ctx, sidecar.SidecarActConfirmed, "personal", sidecar.AclComputeEgressDirect)
	if err != nil || view.Label != "personal" || view.Service != "google" || view.Egress != sidecar.AclComputeEgressDirect {
		t.Fatalf("direct: %+v, %v", view, err)
	}
	if egress := testConnectionEgressOf(t, desktop, "personal"); egress != sidecar.AclComputeEgressDirect {
		t.Fatalf("the record names %q", egress)
	}
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActUnconfirmed, sidecar.SidecarActMcp, sidecar.SidecarActHook} {
		if _, err := desktop.SetEgress(ctx, origin, "personal", sidecar.AclComputeEgressAuto); !errors.Is(err, sidecar.ErrConnectRefused) {
			t.Errorf("as %v: %v", origin, err)
		}
	}
	if _, err := desktop.SetEgress(ctx, sidecar.SidecarActConfirmed, "personal", sidecar.AclComputeEgressExits); !errors.Is(err, sidecar.ErrConnectionInvalid) {
		t.Errorf("exits: %v", err)
	}
	if _, err := desktop.SetEgress(ctx, sidecar.SidecarActConfirmed, "nothing", sidecar.AclComputeEgressAuto); !errors.Is(err, sidecar.ErrConnectionNotFound) {
		t.Errorf("no such connection: %v", err)
	}
	if egress := testConnectionEgressOf(t, desktop, "personal"); egress != sidecar.AclComputeEgressDirect {
		t.Fatalf("a refused act changed the record to %q", egress)
	}

	view, err = desktop.SetEgress(ctx, sidecar.SidecarActConfirmed, "personal", sidecar.AclComputeEgressAuto)
	if err != nil || view.Egress != sidecar.AclComputeEgressAuto || testConnectionEgressOf(t, desktop, "personal") != sidecar.AclComputeEgressAuto {
		t.Fatalf("auto: %+v, %v", view, err)
	}
	connect.world.SetPolicy(sidecar.NewComputePolicyView(&sidecar.AclComputeBlock{Connect: &sidecar.AclComputeConnect{
		AclComputeRoute: sidecar.AclComputeRoute{Egress: sidecar.AclComputeEgressDirect}}}, true))
	if _, err := desktop.SetEgress(ctx, sidecar.SidecarActConfirmed, "personal", sidecar.AclComputeEgressDirect); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Fatalf("under a policy that sets the route: %v", err)
	}
	if egress := testConnectionEgressOf(t, desktop, "personal"); egress != sidecar.AclComputeEgressAuto {
		t.Fatalf("a refused act changed the record to %q", egress)
	}
}
