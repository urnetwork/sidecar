//go:build linux && ur_enclave

// The egress's kernel side on the enclave's leg (enclave_egress.go): forwarding on ur tun's device, and under direct on
// the host's own, so a container's packets come back through them to its veth. IPv4 forwards what arrives on an interface whose forwarding is on, and
// the containers' replies arrive there; their veths' own forwarding is the container system's
// (enclave_container_linux.go). Nothing here opens a route: the firewall's forward chain decides what passes.

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Turns forwarding on for ur tun's device, tunInterface, which must be a name nft and the kernel take as written, and for
// the interfaces of the host's own default route under direct alone, whose replies arrive there.
func EnclaveEgressForward(settings *EnclaveEgressSettings, tunInterface string, direct bool) error {
	uplinks, err := enclaveEgressUplinks(settings.RoutesPath)
	if err != nil {
		return fmt.Errorf("%w: the host's default route: %w", ErrEnclaveEgressNotApplied, err)
	}
	set := func(name string, on bool) error {
		if !enclaveFirewallInterfaceName.MatchString(name) || name == "all" || name == "default" {
			return fmt.Errorf("%w: an interface's name", ErrEnclaveEgressNotApplied)
		}
		value := []byte("0")
		if on {
			value = []byte("1")
		}
		if err := os.WriteFile(filepath.Join(settings.ProcSysPath, "net", "ipv4", "conf", name, "forwarding"), value, 0o644); err != nil {
			return fmt.Errorf("%w: an interface's forwarding: %w", ErrEnclaveEgressNotApplied, err)
		}
		return nil
	}
	for _, name := range uplinks {
		if name == tunInterface {
			continue
		}
		if err := set(name, direct); err != nil {
			return err
		}
	}
	return set(tunInterface, true)
}

// The interfaces that the main table's IPv4 default routes leave by, from the kernel's listing: a line's first field its
// interface, its second and eighth the destination and the mask.
func enclaveEgressUplinks(routesPath string) ([]string, error) {
	listing, err := os.ReadFile(routesPath)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, line := range strings.Split(string(listing), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" || slices.Contains(names, fields[0]) {
			continue
		}
		names = append(names, fields[0])
	}
	return names, nil
}
