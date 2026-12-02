package tlsedgeservice

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// §13.5's sketch of tlsedge.yml, with blocks (reading 12) and root.
const testTlsEdgeYaml = `
root: root.example
clients: 4
max_connections: 50000
blocks: 4
proxy_header: {timeout_s: 2, max_bytes: 2048}
client_hello: {timeout_s: 10, max_bytes: 16384}
find: {timeout_s: 2, max_finds: 3}
accept: {ticket_timeout_s: 5, setup_timeout_s: 15}
idle_timeout_s: 900
drain_s: 600
`

// The design's file loads to the design's numbers.
func TestLoadTlsEdgeSettingsDesignFile(t *testing.T) {
	settings, err := LoadTlsEdgeSettings([]byte(testTlsEdgeYaml))
	if err != nil {
		t.Fatal(err)
	}
	if settings.Root != "root.example" || settings.Clients != 4 || settings.MaxConnectionCount != 50000 || settings.Blocks != 4 {
		t.Fatalf("settings %+v", settings)
	}
	if settings.ProxyHeader.Timeout != 2*time.Second || settings.ProxyHeader.MaxByteCount != 2048 {
		t.Fatalf("proxy_header %+v", settings.ProxyHeader)
	}
	if settings.ClientHelloTimeout != 10*time.Second || settings.ClientHelloMaxByteCount != 16384 {
		t.Fatalf("client_hello %v, %d", settings.ClientHelloTimeout, settings.ClientHelloMaxByteCount)
	}
	if settings.FindTimeout != 2*time.Second || settings.FindMaxCount != 3 {
		t.Fatalf("find %v, %d", settings.FindTimeout, settings.FindMaxCount)
	}
	if settings.AcceptTicketTimeout != 5*time.Second || settings.AcceptSetupTimeout != 15*time.Second {
		t.Fatalf("accept %v, %v", settings.AcceptTicketTimeout, settings.AcceptSetupTimeout)
	}
	if settings.IdleTimeout != 900*time.Second || settings.DrainTimeout != 600*time.Second {
		t.Fatalf("idle %v, drain %v", settings.IdleTimeout, settings.DrainTimeout)
	}
}

// tlsedge refuses to start without blocks or root, on a zero, and on a key it does not know.
func TestLoadTlsEdgeSettingsRefusals(t *testing.T) {
	for _, data := range []string{
		"root: root.example\n",
		"blocks: 4\n",
		"root: root.example\nblocks: 0\n",
		"root: Root.Example\nblocks: 4\n",
		"root: example\nblocks: 4\n",
		"root: root.example.\nblocks: 4\n",
		"root: root.example\nblocks: 4\nclients: 0\n",
		"root: root.example\nblocks: 4\nmax_conections: 10\n",
		"root: root.example\nblocks: 4\nfind: {timeout_s: 2, max_find: 3}\n",
		"root: root.example\nblocks: 4\nproxy_header: {timeout_s: 0}\n",
		"root: root.example\nblocks: 4\n---\nroot: root.example\n",
	} {
		if _, err := LoadTlsEdgeSettings([]byte(data)); !errors.Is(err, ErrTlsEdgeSettingsRefused) {
			t.Errorf("%q: %v", data, err)
		}
	}
}

// The charge binds' settings default to the plan's numbers (tls-signin plan section 3), and the format's limits are
// the root's own default, one place for api and tlsedge.
func TestTlsEdgeSettingsChargeDefaults(t *testing.T) {
	settings := DefaultTlsEdgeSettings()
	if settings.ChargeBindMaxByteCount != 3*1024 || settings.ChargeKeysReloadInterval != 10*time.Minute ||
		settings.ChargeRevokedRecheckInterval != 60*time.Second || settings.ChargeRetryDelay != 1*time.Second {
		t.Fatalf("charge settings %d, %v, %v, %v", settings.ChargeBindMaxByteCount, settings.ChargeKeysReloadInterval,
			settings.ChargeRevokedRecheckInterval, settings.ChargeRetryDelay)
	}
	grant := sidecar.DefaultTlsChargeGrantSettings()
	if settings.ChargeGrant == nil || *settings.ChargeGrant != *grant {
		t.Fatalf("the grant's limits are %+v, not the format's %+v", settings.ChargeGrant, grant)
	}
	// each call builds its own, so one engine's change reaches no other's
	if DefaultTlsEdgeSettings().ChargeGrant == settings.ChargeGrant {
		t.Fatal("two defaults share one grant settings object")
	}
}

// A zero or negative charge setting, no grant limits, and a bind bound that holds no grant are each refused, naming
// the field.
func TestTlsEdgeSettingsChargeRefusals(t *testing.T) {
	cases := map[string]func(settings *TlsEdgeSettings){
		"ChargeBindMaxByteCount":       func(settings *TlsEdgeSettings) { settings.ChargeBindMaxByteCount = 0 },
		"ChargeKeysReloadInterval":     func(settings *TlsEdgeSettings) { settings.ChargeKeysReloadInterval = -time.Second },
		"ChargeRevokedRecheckInterval": func(settings *TlsEdgeSettings) { settings.ChargeRevokedRecheckInterval = 0 },
		"ChargeRetryDelay":             func(settings *TlsEdgeSettings) { settings.ChargeRetryDelay = 0 },
		"ChargeGrant":                  func(settings *TlsEdgeSettings) { settings.ChargeGrant = nil },
		"ChargeGrant ":                 func(settings *TlsEdgeSettings) { settings.ChargeGrant.MaxLifetime = 0 },
		"ChargeBindMaxByteCount ": func(settings *TlsEdgeSettings) {
			settings.ChargeBindMaxByteCount = settings.ChargeGrant.MaxByteCount
		},
	}
	for name, change := range cases {
		settings := DefaultTlsEdgeSettings()
		settings.Root = "root.example"
		settings.Blocks = 1
		change(settings)
		err := settings.Validate()
		if !errors.Is(err, ErrTlsEdgeSettingsRefused) || !strings.Contains(err.Error(), strings.TrimSpace(name)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
