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
func TestEnclaveEgressForwardTun(t *testing.T) {
	settings := DefaultEnclaveEgressSettings()
	settings.ProcSysPath = t.TempDir()
	conf := filepath.Join(settings.ProcSysPath, "net", "ipv4", "conf", "ur-ur")
	if err := os.MkdirAll(conf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "forwarding"), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnclaveEgressForwardTun(settings, "ur-ur"); err != nil {
		t.Fatal(err)
	}
	if written, err := os.ReadFile(filepath.Join(conf, "forwarding")); err != nil || string(written) != "1" {
		t.Errorf("forwarding: %q, %v", written, err)
	}
	for _, name := range []string{"all", "default", "../../../../tmp", "", "ur ur"} {
		if err := EnclaveEgressForwardTun(settings, name); !errors.Is(err, ErrEnclaveEgressNotApplied) {
			t.Errorf("%q: %v", name, err)
		}
	}
}
