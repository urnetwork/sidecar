//go:build linux && ur_enclave

// The egress's kernel side on the enclave's leg (enclave_egress.go): forwarding on ur tun's device, so a container's
// packets come back through the tun to its veth. IPv4 forwards what arrives on an interface whose forwarding is on, and
// the containers' replies arrive on the tun; their veths' own forwarding is the container system's
// (enclave_container_linux.go). Nothing here opens a route: the firewall's forward chain decides what passes.

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
)

// Turns forwarding on for ur tun's device, tunInterface, which must be a name nft and the kernel take as written.
func EnclaveEgressForwardTun(settings *EnclaveEgressSettings, tunInterface string) error {
	if !enclaveFirewallInterfaceName.MatchString(tunInterface) || tunInterface == "all" || tunInterface == "default" {
		return fmt.Errorf("%w: the tun's name", ErrEnclaveEgressNotApplied)
	}
	path := filepath.Join(settings.ProcSysPath, "net", "ipv4", "conf", tunInterface, "forwarding")
	if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
		return fmt.Errorf("%w: the tun's forwarding: %w", ErrEnclaveEgressNotApplied, err)
	}
	return nil
}
