//go:build !ios_extension && !sidecar_http

// Which other programs may spend from a person's provider key, as every device shows it (DESIGN-THIRD-PASS §56.10,
// §56.11). The switches themselves are each computer's own (gateway_key.go). What the others know of them is what each
// computer last wrote beside its total (provider_key_share.go): it is shown and allows nothing.

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// One program on one of the person's computers.
type ProviderKeyAppView struct {
	SidecarId Id `json:"sidecar_id"`
	// Its name in the models key: claude or codex.
	Harness string `json:"harness"`
	Allowed bool   `json:"allowed"`
	// Whether it is on this device, where alone the switch can be turned.
	Here bool `json:"here"`
}

// The programs that a gateway serves, by their names in the models key, in the order they are shown.
var providerKeyGatewayHarnesses = []string{HarnessModelsClaudeCode, HarnessModelsCodex}

// harness as a person knows it, empty for one that has no switch.
func providerKeyGatewayApp(harness string) string {
	switch harness {
	case HarnessModelsClaudeCode:
		return "Claude Code"
	case HarnessModelsCodex:
		return "Codex"
	}
	return ""
}

// The text a person confirms before harness may use the key keyName ("your Anthropic key") on this computer.
func ProviderKeyGatewayWarning(keyName string, harness string) (string, error) {
	app := providerKeyGatewayApp(harness)
	if app == "" || keyName == "" {
		return "", fmt.Errorf("%w: no such program or key", ErrProviderKeyInvalid)
	}
	return fmt.Sprintf("%s on this computer can then spend from %s, up to its limit. URnetwork keeps a full, encrypted copy of these calls in your own vault. "+
		"Turning this off here stops it at once, but not a call that is already under way.", app, keyName), nil
}

// The programs on this device with a grant of its gateway, each with whether it may spend from entry's key; nil where the
// device has no gateway.
var providerKeyLocalHarnesses func(local *Sidecar, entry *ProviderKeyEntry) (map[string]bool, error)

// The programs on this device that may spend from the key in repoId now, for the person's other devices.
func (self *Sidecar) providerKeyHarnessesOn(ctx context.Context, keys *ProviderKeyStore, repoId Id) ([]string, error) {
	if providerKeyLocalHarnesses == nil {
		return []string{}, nil
	}
	entries, err := keys.List(ctx)
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(entries, func(entry *ProviderKeyEntry) bool { return entry.RepoId == repoId })
	if index < 0 {
		return []string{}, nil
	}
	harnesses, err := providerKeyLocalHarnesses(self, entries[index])
	if err != nil {
		return nil, err
	}
	on := []string{}
	for harness, allowed := range harnesses {
		if allowed {
			on = append(on, harness)
		}
	}
	return providerKeyHarnessesKnown(on), nil
}

// The programs with a switch for a key: those on this device, sidecarId, each with whether it is on, then those the
// person's other devices said they turned on. A device that was removed has no key any more, so its word counts for
// nothing.
func providerKeyAppViews(sidecarId Id, here map[string]bool, others []*providerKeySpend, standing func(sidecarId Id) bool) []*ProviderKeyAppView {
	views := []*ProviderKeyAppView{}
	for _, harness := range providerKeyGatewayHarnesses {
		if allowed, granted := here[harness]; granted {
			views = append(views, &ProviderKeyAppView{SidecarId: sidecarId, Harness: harness, Allowed: allowed, Here: true})
		}
	}
	for _, other := range others {
		if len(other.harnesses) == 0 || !standing(other.sidecarId) {
			continue
		}
		for _, harness := range other.harnesses {
			views = append(views, &ProviderKeyAppView{SidecarId: other.sidecarId, Harness: harness, Allowed: true})
		}
	}
	return views
}

// providerKeyAppViews of entry's key.
func (self *Sidecar) providerKeyApps(keys *ProviderKeyStore, spending *providerKeySpending, entry *ProviderKeyEntry, sidecarId Id) []*ProviderKeyAppView {
	here := map[string]bool{}
	if providerKeyLocalHarnesses != nil {
		harnesses, err := providerKeyLocalHarnesses(self, entry)
		if err != nil {
			self.log.Warningf("[provider-key]which programs may use a key can't be read: %s", err)
		}
		here = harnesses
	}
	others := []*providerKeySpend{}
	if spending != nil {
		others = spending.othersOf(entry.RepoId)
	}
	memberId, err := keys.member(false)
	return providerKeyAppViews(sidecarId, here, others, func(sidecarId Id) bool {
		if err != nil {
			return false
		}
		standing, err := keys.sealer.host.consented(sidecarId, memberId)
		return err == nil && standing
	})
}

// Those of harnesses that have a switch, each once and in the order they are shown.
func providerKeyHarnessesKnown(harnesses []string) []string {
	return slices.DeleteFunc(slices.Clone(providerKeyGatewayHarnesses), func(harness string) bool { return !slices.Contains(harnesses, harness) })
}
