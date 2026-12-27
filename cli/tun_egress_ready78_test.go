//go:build (linux && !android) || (darwin && !ios)

package cli

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Covers the shipped terminal view and ordinary refusal through the production
// Unix daemon RPC and tun planner. The verified bridge facts, store, and TUN
// interface are test doubles, so no kernel routes or network sites are used.
func TestTunCommandReportsRequiredEgressThroughoutMockExitOutage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	networkID := sidecar.Id{0: 1, 15: 7}
	dir := shortTestDirectory(t)
	system := newTestTunSystem()
	bridges, bridge := newTestUrBridgeDaemon(t, system, networkID, false)

	root := sidecartest.NewFakeStore().Root()
	choices := &urTunSealedChoices{store: func() (sidecar.SidecarStore, error) {
		return root.Directory(urTunChoicesDirectory, urTunChoicesClass)
	}}
	bridges.networks[networkID].choices = choices
	synced := make(chan error, 16)
	bridges.onTunSync = func(err error) {
		select {
		case synced <- err:
		default:
		}
	}
	setBridge := func(exits int, required bool) {
		bridge.stateLock.Lock()
		bridge.status.EgressMode = testTunExits
		bridge.status.EgressExitCount = exits
		bridge.status.DefaultEgressRequired = required
		bridge.stateLock.Unlock()
		bridge.changed()
	}
	setBridge(1, true)

	daemon := startTestUrDaemon(t, dir, func(d *sidecar.Daemon) {
		// The registry entry supplies identity resolution, and says who calls. The
		// held bridge above has no transport, follower, or service clients.
		if err := d.AddSidecar(networkID, newTestUrHosted(t)(networkID)); err != nil {
			t.Fatal(err)
		}
		for _, method := range urTunMethods(&urDaemonNetwork{daemon: d, bridges: bridges}) {
			if err := d.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.cwd = func() (string, error) { return dir, nil }
	run := func(wantCode int, args ...string) (string, string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		code := cli.main(ctx, append([]string{"ur", "tun"}, args...))
		if code != wantCode {
			t.Fatalf("ur tun %q exited %d, want %d: %s%s", args, code, wantCode, stdout, stderr)
		}
		return stdout.String(), stderr.String()
	}

	networkArg := "--network=" + networkID.String()
	lockText := "required   default egress stays on: network " + networkID.String() + " requires it of its devices"
	routeText := "exits      the default route rides ur tun to the network's exits"
	holdText := "exits      the default route rides ur tun, which refuses it: no exit the network names is usable now, and route local traffic is off"
	nameText := "names      net.example, 70.100.in-addr.arpa through 100.70.0.53"

	assertView := func(stage, out, diagnostic, want, absent string) {
		t.Helper()
		if diagnostic != "" || !strings.Contains(out, lockText) || !strings.Contains(out, nameText) ||
			!strings.Contains(out, "choices    default egress on, route local traffic off") ||
			!strings.Contains(out, want) || strings.Contains(out, absent) {
			t.Fatalf("%s: unexpected terminal view:\n%s\n%s", stage, out, diagnostic)
		}
	}
	assertSaved := func() {
		t.Helper()
		record, err := choices.Load()
		if err != nil || record == nil || record.Version != urTunChoicesRecordVersion ||
			record.DefaultEgress == nil || !*record.DefaultEgress || record.RouteLocal == nil || *record.RouteLocal {
			t.Fatalf("the stored choice changed: %+v, %v", record, err)
		}
	}
	assertSameDevice := func() {
		t.Helper()
		system.stateLock.Lock()
		opened := len(system.opened)
		system.stateLock.Unlock()
		system.iface.stateLock.Lock()
		defer system.iface.stateLock.Unlock()
		if opened != 1 || system.iface.closeCount != 0 || !system.iface.exits || system.iface.resolverSets != 1 ||
			system.iface.resolver != netip.MustParseAddr("100.70.0.53") ||
			!slices.Equal(system.iface.zones, []string{"net.example", "70.100.in-addr.arpa"}) ||
			!slices.Equal(system.iface.routes, bridge.Routes()) {
			t.Fatalf("fixture TUN or its resolver changed: opens=%d closes=%d default=%t resolver=%s zones=%v updates=%d",
				opened, system.iface.closeCount, system.iface.exits, system.iface.resolver, system.iface.zones, system.iface.resolverSets)
		}
	}
	awaitTraffic := func(want string) {
		t.Helper()
		for {
			if status := bridges.tunStatus(); status != nil && status.DefaultTraffic == want &&
				status.DefaultEgress && status.DefaultEgressRequired && status.DefaultRoute && !status.RouteLocal &&
				status.SyncError == "" {
				return
			}
			select {
			case err := <-synced:
				if err != nil {
					t.Fatalf("sync for %q: %v", want, err)
				}
			case <-ctx.Done():
				t.Fatalf("waiting for %q: last status %+v: %v", want, bridges.tunStatus(), ctx.Err())
			}
		}
	}
	assertRefusal := func(stage string) {
		t.Helper()
		out, diagnostic := run(urExitFailed, networkArg, "--default-egress=off", "--route-local=on")
		if out != "" || !strings.Contains(diagnostic, "network "+networkID.String()+": "+errUrTunDefaultEgressRequired.Error()) {
			t.Fatalf("%s: the refusal did not name the network lock: %q %q", stage, out, diagnostic)
		}
		assertSaved()
	}

	out, diagnostic := run(urExitOk, networkArg, "--default-egress=on", "--route-local=off")
	assertView("healthy", out, diagnostic, routeText, holdText)
	if !strings.Contains(out, "IPv6 goes nowhere, since no exit carries it") {
		t.Fatalf("healthy output did not state IPv6's current disposition: %s", out)
	}
	assertSaved()
	assertSameDevice()
	assertRefusal("healthy")

	setBridge(0, true)
	awaitTraffic(urTunDefaultTrafficRefused)
	out, diagnostic = run(urExitOk, networkArg)
	assertView("outage", out, diagnostic, holdText, routeText)
	assertSameDevice()
	assertRefusal("outage")

	setBridge(1, true)
	awaitTraffic(urTunDefaultTrafficEgress)
	out, diagnostic = run(urExitOk, networkArg)
	assertView("recovered", out, diagnostic, routeText, holdText)
	assertSameDevice()
	assertRefusal("recovered")

	out, diagnostic = run(urExitOk, "down")
	if diagnostic != "" || !strings.Contains(out, "down, its routes removed") || bridges.tunStatus() != nil {
		t.Fatalf("fixture TUN did not tear down: %q %q", out, diagnostic)
	}
	system.iface.stateLock.Lock()
	defer system.iface.stateLock.Unlock()
	if system.iface.closeCount != 1 || system.iface.exits || len(system.iface.routes) != 0 || system.iface.resolver.IsValid() {
		t.Fatal("the fixture left routes or resolver state behind")
	}
}
