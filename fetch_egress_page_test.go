//go:build !ios_extension && !sidecar_http

// The egress as ur.io's page Worker runs it (DESIGN-COMPUTE §22.4, §7.5, D-HARN-15; HARN-M13-03). A page reaches a site
// only through the egress, over C4's carrier, and the egress's own rules do not change there: this holds them on every
// leg that builds it, the page Worker's (GOOS=js -tags sidecar_page) among them. Its window is the real userspace stack
// over an in-process exit, as fetch_egress_test.go's are. That the window clients ride the page's carrier is
// TestPageConnectGenerationOverCarrier's.

package sidecar_test

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// On the page as in the apps: a page comes back through the exit; a private address, one of the network's own overlay
// block and one of a subnet it routes are refused, resolved or dialed; a port the egress does not dial is refused; a
// name under the network's private suffix is never looked up; everything one session sends leaves by one exit; no
// direct egress opens; and no session opens while the network's addresses are not known.
func TestPageEgressChecksAsOnApps(t *testing.T) {
	world := newTestEgressWorld(t)
	world.network.prefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16"), netip.MustParsePrefix("198.51.100.0/24")}
	world.network.suffixes = []string{"team.example"}
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "through the exit")
	egress := world.egress(nil, nil)
	ctx := context.Background()
	session, err := egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressAuto})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	response, err := world.client(session).Get("https://page.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != "through the exit" {
		t.Fatalf("the page: %q %v", body, err)
	}

	refused := map[string]string{
		"loopback":              "127.0.0.1",
		"a LAN address":         "192.168.1.10",
		"a link-local address":  "169.254.169.254",
		"the network's overlay": "100.64.7.9",
		"a subnet it routes":    "198.51.100.7",
	}
	for name, address := range refused {
		addr := netip.MustParseAddr(address)
		if _, err := session.Resolve(ctx, address); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("%s, resolved: %v", name, err)
		}
		if _, err := session.DialPinned(ctx, "page.example", 443, []netip.Addr{addr}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("%s, dialed: %v", name, err)
		}
		// one refused address refuses the whole answer, a public one beside it included
		if _, err := session.DialPinned(ctx, "page.example", 443, []netip.Addr{netip.MustParseAddr("192.0.2.80"), addr}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("%s, beside a public address: %v", name, err)
		}
	}
	for _, port := range []uint16{0, 22, 25} {
		if _, err := session.DialPinned(ctx, "page.example", port, []netip.Addr{netip.MustParseAddr("192.0.2.80")}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodePortRefused {
			t.Errorf("port %d: %v", port, err)
		}
	}
	if _, err := session.Resolve(ctx, "host.team.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNameRefused {
		t.Errorf("a private name: %v", err)
	}
	if asked := world.doh.asked("host.team.example"); len(asked) != 0 {
		t.Errorf("a private name was looked up: %v", asked)
	}

	// one window, and one exit for all it sent
	if asked := world.links.askedArgs(); len(asked) != 1 {
		t.Errorf("one session opened %d windows", len(asked))
	}
	exit := world.links.exits[0].String()
	for _, dial := range world.exitDials() {
		if dial != exit+" 192.0.2.53:443" && dial != exit+" 192.0.2.80:443" {
			t.Errorf("the exit dialed %s", dial)
		}
	}
	for _, address := range refused {
		for _, dial := range world.exitDials() {
			if strings.HasPrefix(dial, exit+" "+address+":") {
				t.Errorf("a refused address was dialed: %s", dial)
			}
		}
	}

	if _, err := egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressDirect}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a direct session: %v", err)
	}
	func() {
		world.network.stateLock.Lock()
		defer world.network.stateLock.Unlock()
		world.network.known = false
	}()
	if _, err := egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressAuto}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNetworkUnknown {
		t.Errorf("a session with the network unknown: %v", err)
	}
}
