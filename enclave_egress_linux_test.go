//go:build linux && ur_enclave

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// ur tun's device takes forwarding, so a container's replies come back through it; a name that is no interface's, or
// names every interface, is refused before anything is written.
func TestEnclaveEgressForward(t *testing.T) {
	settings := DefaultEnclaveEgressSettings()
	settings.ProcSysPath, settings.RoutesPath = t.TempDir(), filepath.Join(t.TempDir(), "route")
	// the kernel's own form: the tun's block and two default routes over one interface, of which one is another metric
	routes := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t010200C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" +
		"ur-ur\t00005064\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"eth1\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	if err := os.WriteFile(settings.RoutesPath, []byte(routes), 0o600); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string {
		return filepath.Join(settings.ProcSysPath, "net", "ipv4", "conf", name, "forwarding")
	}
	for _, name := range []string{"ur-ur", "eth0", "eth1"} {
		if err := os.MkdirAll(filepath.Dir(path(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(name), []byte("0"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, direct := range []bool{false, true, false} {
		if err := EnclaveEgressForward(settings, "ur-ur", direct); err != nil {
			t.Fatal(err)
		}
		uplink := "0"
		if direct {
			uplink = "1"
		}
		for name, want := range map[string]string{"ur-ur": "1", "eth0": uplink, "eth1": "0"} {
			if value, err := os.ReadFile(path(name)); err != nil || string(value) != want {
				t.Fatalf("direct %t: %s forwards %q (%v), want %s", direct, name, value, err, want)
			}
		}
	}
	for _, name := range []string{"", "all", "default", "../lo", "ur ur"} {
		if err := EnclaveEgressForward(settings, name, false); !errors.Is(err, ErrEnclaveEgressNotApplied) {
			t.Errorf("%q: %v", name, err)
		}
	}
	settings.RoutesPath = filepath.Join(t.TempDir(), "absent")
	if err := EnclaveEgressForward(settings, "ur-ur", false); !errors.Is(err, ErrEnclaveEgressNotApplied) {
		t.Errorf("no routes to read: %v", err)
	}
}
