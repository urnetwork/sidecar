//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Another program's use of a person's own provider key through this computer's gateway (DESIGN-THIRD-PASS §56.10; D-OWN-9,
// owner decision 1136): one switch for each key, program and computer, off until the person turns it on.
//
//	kept      in the program's gateway grant, beside its plans, in this computer's sealed files. No other device can turn
//	          one on. The others hear of it from this device's own file in the key's repo (provider_key_share.go), which
//	          allows nothing
//	bound     to the key's repo and to who reads its calls. A key that is removed and added again has another repo, and an
//	          address may change under its name: the switch is off for both. Another key for the same provider keeps it
//	limited   it can be turned on only while the key has a monthly limit, and a call is refused once it has none
//	          (provider_key_admission.go). The program spends without showing it, and any program that runs as the person
//	          can use its token, so the limit is what bounds a loss
//	asked     again for each request, from the live grant and token, never from the copy a call carries. A container's
//	          grant, a caller from another machine and an enclave have none
//
// The grant's own budget is the compute balance's and says nothing of a key.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// One key a grant's program may spend from, as the person saw it when they turned it on.
type GatewayKeySwitch struct {
	Slug   string `json:"slug"`
	RepoId Id     `json:"repo_id"`
	// The digest of who reads the calls: the provider, and an address's one spelling.
	ReaderSha256 string `json:"reader_sha256,omitempty"`
}

// The person turned on a program for a key without having seen the text that stands.
var ErrProviderKeyGatewayWarning = errors.New("the text about this program and your key has changed: read it again")

// The switch of entry's key, nil where nothing says who reads its calls.
func gatewayKeySwitchOf(entry *ProviderKeyEntry) *GatewayKeySwitch {
	if entry == nil || entry.Source == nil || entry.TypeAgain {
		return nil
	}
	reader := sha256.Sum256([]byte(entry.Source.Provider + "\x00" + entry.Source.Address))
	return &GatewayKeySwitch{Slug: entry.Slug, RepoId: entry.RepoId, ReaderSha256: hex.EncodeToString(reader[:])}
}

// The live grant behind the caller, nil for a caller that may use nothing personal: see gateway_plan.go.
func (self *GatewayCaller) personalGrant() *GatewayGrant {
	if self == nil || !self.loopback || self.Store == nil || self.Grant == nil || self.Grant.Container || self.Token == nil ||
		len(self.Token.Sha256) != sha256.Size || self.Store.planDevice == nil || !self.Store.planDevice() {
		return nil
	}
	grant, _, err := self.Store.Authenticate([sha256.Size]byte(self.Token.Sha256))
	if err != nil || grant.Container || grant.GrantId != self.Grant.GrantId || grant.Harness != self.Grant.Harness {
		return nil
	}
	return grant
}

// Whether the caller's program may use entry's key now.
func (self *GatewayCaller) allowsKey(entry *ProviderKeyEntry) bool {
	asked := gatewayKeySwitchOf(entry)
	grant := self.personalGrant()
	return asked != nil && grant != nil && slices.ContainsFunc(grant.Keys, func(on *GatewayKeySwitch) bool { return *on == *asked })
}

// Whether the caller's program was turned on for a key of slug, whatever became of the key since.
func (self *GatewayCaller) namesKey(slug string) bool {
	grant := self.personalGrant()
	return grant != nil && slices.ContainsFunc(grant.Keys, func(on *GatewayKeySwitch) bool { return on.Slug == slug })
}

// Turns slug's key on for harness's standing grants on this computer, as key says it is, or off for all of them where key
// is nil.
func (self *GatewayGrantStore) setKey(ctx context.Context, harness string, slug string, key *GatewayKeySwitch) error {
	if self.planDevice == nil || !self.planDevice() {
		return ErrProviderKeyDevice
	}
	now := self.clock.Now()
	return self.change(func(grants []*GatewayGrant, tokens map[[sha256.Size]byte]*GatewayTokenRecord) ([]*GatewayGrant, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found := false
		for _, grant := range grants {
			if grant.Harness != harness || key != nil && (grant.Container || !grant.standsAt(now)) {
				continue
			}
			found = true
			grant.Keys = slices.DeleteFunc(grant.Keys, func(on *GatewayKeySwitch) bool { return on.Slug == slug })
			if key != nil {
				on := *key
				grant.Keys = append(grant.Keys, &on)
			}
		}
		if !found {
			return nil, ErrGatewayGrantUnknown
		}
		return grants, nil
	})
}

// The programs that have a standing grant on this computer, each with whether it may spend from entry's key.
func (self *GatewayGrantStore) keyHarnesses(entry *ProviderKeyEntry) (map[string]bool, error) {
	if err := self.ensureLoaded(); err != nil {
		return nil, err
	}
	asked, now := gatewayKeySwitchOf(entry), self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	harnesses := map[string]bool{}
	for _, grant := range self.grants {
		if grant.Container || !grant.standsAt(now) || providerKeyGatewayApp(grant.Harness) == "" {
			continue
		}
		on := asked != nil && slices.ContainsFunc(grant.Keys, func(on *GatewayKeySwitch) bool { return *on == *asked })
		harnesses[grant.Harness] = harnesses[grant.Harness] || on
	}
	return harnesses, nil
}

// This computer's grants say what its programs may spend from.
func init() {
	if !daemonBuild {
		return
	}
	providerKeyLocalHarnesses = func(local *Sidecar, entry *ProviderKeyEntry) (map[string]bool, error) {
		store, err := local.GatewayGrants()
		if err != nil {
			return nil, err
		}
		return store.keyHarnesses(entry)
	}
}

// provider_key.gateway's params.
type DaemonProviderKeyGatewayParams struct {
	Network string `json:"network,omitempty"`
	Slug    string `json:"slug"`
	// The program, by its name in the models key.
	Harness string `json:"harness"`
	On      bool   `json:"on"`
	// ProviderKeyGatewayWarning's text as it was shown, needed to turn it on.
	Warning string `json:"warning,omitempty"`
}

// Turns a program on this computer on or off for one of the person's keys, by their confirmed act. Turning it off works
// for a key that is gone too, and answers nil then.
func (self *Sidecar) SetProviderKeyGateway(ctx context.Context, args *DaemonProviderKeyGatewayParams, origin SidecarActOrigin) (*ProviderKeyView, error) {
	if args == nil || origin != SidecarActConfirmed {
		return nil, ErrProviderKeyUnconfirmed
	}
	keys, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	grants, err := self.GatewayGrants()
	if err != nil {
		return nil, err
	}
	entry, err := grants.switchKey(ctx, keys, args)
	if err != nil || entry == nil {
		return nil, err
	}
	if spending, err := self.providerKeySpending(); err == nil {
		spending.appsChanged(entry.RepoId)
	}
	return self.providerKeyActed(ctx, entry, nil)
}

// See SetProviderKeyGateway: the key as it stands, nil for one that is gone.
func (self *GatewayGrantStore) switchKey(ctx context.Context, keys *ProviderKeyStore, args *DaemonProviderKeyGatewayParams) (*ProviderKeyEntry, error) {
	if providerKeyGatewayApp(args.Harness) == "" || !ProviderKeySlug(args.Slug) {
		return nil, fmt.Errorf("%w: no such program or key", ErrProviderKeyInvalid)
	}
	entry, err := keys.Get(ctx, args.Slug)
	if !args.On {
		if err != nil && !errors.Is(err, ErrProviderKeyNotFound) {
			return nil, err
		}
		return entry, self.setKey(ctx, args.Harness, args.Slug, nil)
	}
	if err != nil {
		return nil, err
	}
	if err := entry.Usable(); err != nil {
		return nil, err
	}
	if entry.Choices.limit() == nil {
		return nil, ErrProviderKeyNoLimit
	}
	name, _ := providerKeyWords(entry.Source)
	warning, err := ProviderKeyGatewayWarning(name, args.Harness)
	if err != nil {
		return nil, err
	}
	if args.Warning != warning {
		return nil, ErrProviderKeyGatewayWarning
	}
	return entry, self.setKey(ctx, args.Harness, args.Slug, gatewayKeySwitchOf(entry))
}

// What the gateway's own list of models says of a key's: that it is there, and at most that it can't be used now. The
// program may show the list to its model, so neither the key's name nor its price or limit is in it.
func gatewayKeyRow(entry *InferCatalogEntry) *InferCatalogEntry {
	clone := *entry
	clone.Key = &InferKeyModel{Provider: strings.TrimSuffix(entry.Provider, providerKeySlugSuffix)}
	if entry.Key != nil {
		clone.Key.Provider = entry.Key.Provider
	}
	if clone.Unavailable != "" {
		clone.Unavailable = providerKeyUnavailableToAgent
	}
	return &clone
}
