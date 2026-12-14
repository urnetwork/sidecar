//go:build linux && ur_enclave

// The enclave's firewall system (enclave_firewall.go's EnclaveFirewallSystem), built only into ur's enclave build: nft,
// the image's (ENC-M14-16), run by its absolute path with an empty environment. A script goes to `nft -f -` on stdin, so
// one run is one transaction; a read back is `nft list table <family> <table>`, whose listing the firewall compares with
// its rendering. Neither ever takes a rule from argv. nft's own words on a failure reach the error, trimmed: they name
// rules and interfaces, never a key.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Gives the firewall this leg's system.
func init() {
	enclaveFirewallBuildSystem = func(settings *EnclaveFirewallSettings) EnclaveFirewallSystem {
		return &enclaveFirewallNft{settings: settings}
	}
}

// nft. Safe for concurrent use: each call is its own process.
type enclaveFirewallNft struct {
	settings *EnclaveFirewallSettings
}

// Runs nft with args and stdin, answering its stdout.
func (self *enclaveFirewallNft) run(ctx context.Context, stdin string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, self.settings.NftPath, args...)
	command.Env = []string{}
	command.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		said := strings.TrimSpace(stderr.String())
		if max(self.settings.CommandOutputMaxByteCount, 0) < len(said) {
			said = said[:max(self.settings.CommandOutputMaxByteCount, 0)]
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("nft %s: exit %d: %s", args[0], exitErr.ExitCode(), said)
		}
		return "", fmt.Errorf("nft %s: %w", args[0], err)
	}
	return stdout.String(), nil
}

// See EnclaveFirewallSystem.
func (self *enclaveFirewallNft) Apply(ctx context.Context, script string) error {
	_, err := self.run(ctx, script, "-f", "-")
	return err
}

// See EnclaveFirewallSystem. nft answers a missing table with an error naming no such file or directory.
func (self *enclaveFirewallNft) List(ctx context.Context, family string, table string) (string, error) {
	listing, err := self.run(ctx, "", "list", "table", family, table)
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return "", fmt.Errorf("%w: %w", ErrEnclaveFirewallAbsent, err)
		}
		return "", err
	}
	return listing, nil
}
