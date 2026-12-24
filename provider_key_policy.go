//go:build !ios_extension && !sidecar_http

// What a verified compute policy may take away from a person's own provider keys (DESIGN-THIRD-PASS §56.2; D-OWN-3,
// OWN-17): a provider, by its id, in the policy's optional provider_keys line, {"off": ["openrouter"]}. It adds nothing,
// so a device that never verified a policy uses every listed provider.
//
// What was taken away stays away. The newest verified policy counts here past its own not_after, as the withdrawals of
// featured skills do, and it is kept across restarts, so a policy that no longer arrives turns nothing back on; only a
// newer verified one does. A device that verified one before and can't read it now uses no key until it can. Safe for
// concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

var (
	// A verified policy turned the provider off for every key.
	ErrProviderKeyOff = errors.New("provider_off: URnetwork has turned this provider off for now")
	// The device verified a policy before and can't read it, so what it took away isn't known.
	ErrProviderKeyPolicyUnread = errors.New("the device can't read the last policy it verified, so no provider key is used")
)

// The provider_keys line.
type providerKeyPolicyLine struct {
	// Providers' ids. One this build doesn't know is a newer build's, and says nothing here.
	Off []string `json:"off"`
}

// Holds the line to its form before any device accepts the document.
func (self *ComputePolicy) checkProviderKeys(settings *AttestSettings) error {
	_, err := self.providerKeysOff(settings)
	return err
}

// The providers the policy turns off; none for a policy without the line, and for no policy.
func (self *ComputePolicy) providerKeysOff(settings *AttestSettings) ([]string, error) {
	if self == nil || self.ProviderKeys == nil {
		return nil, nil
	}
	line := &providerKeyPolicyLine{}
	if computePolicyJsonStrict(self.ProviderKeys, reflect.TypeFor[providerKeyPolicyLine](), settings) != nil ||
		json.Unmarshal(self.ProviderKeys, line) != nil || line.Off == nil {
		return nil, computePolicyFormatError("invalid provider_keys line")
	}
	for index, id := range line.Off {
		if !inferValidProvider(id) || slices.Contains(line.Off[:index], id) {
			return nil, computePolicyFormatError("invalid provider_keys line")
		}
	}
	return line.Off, nil
}

// ComputePolicyStore.ProviderKeyAllowed on this Sidecar's store; without one nothing is known, so no key is used.
func (self *Sidecar) providerKeyAllowed(provider string) error {
	policies, err := self.ComputePolicyStore()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProviderKeyPolicyUnread, err)
	}
	return policies.ProviderKeyAllowed(provider)
}

// Nil where a person's own key of provider may be used under what this device has verified: see the file header.
func (self *ComputePolicyStore) ProviderKeyAllowed(provider string) error {
	if err := func() error {
		self.writeLock.Lock()
		defer self.writeLock.Unlock()
		return self.loadWithWriteLock()
	}(); err != nil {
		return fmt.Errorf("%w: %w", ErrProviderKeyPolicyUnread, err)
	}
	state := self.snapshot()
	if state.newest == nil {
		if state.highestSeen != 0 || self.persistedState().malformed {
			return ErrProviderKeyPolicyUnread
		}
		return nil
	}
	off, err := state.newest.providerKeysOff(self.settings)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProviderKeyPolicyUnread, err)
	}
	if slices.Contains(off, provider) {
		return ErrProviderKeyOff
	}
	return nil
}
