//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// Local enrolled web-search tests supply a signed fixture policy, pricing,
// and the private transports. Applications still use the Sidecar's real
// disclosure component, tool, network policy, and device and agent budgets.

package sidecar

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
)

// Supplies verified policy, pricing and other dependencies for local paid search in a test-owned device.
type WebSearchDeploymentTestArgs struct {
	PolicyStore *ComputePolicyStore
	PolicyGate  *ComputePolicyGate
	// Nil reads the device's own catalog.
	Pricing WebSearchPolicy
	// Nil asks the device's own compute client, as a release does.
	Terms WebSearchTerms
	// Nil is the device's own compute broker.
	Broker   WebSearchBroker
	Egress   WebSearchDialer
	RootCAs  *x509.CertPool
	Outcomes *WebSearchOutcomeLog
	Clock    Clock
}

// The fixture catalog supplies prices. The device reads the search line only
// through its verified, freshness-checked compute policy.
type webSearchDeploymentTestPolicy struct {
	WebSearchPolicy
	device *webSearchSidecarPolicy
}

// Reads the search policy through the Sidecar's gate.
func (self *webSearchDeploymentTestPolicy) Line(ctx context.Context) (*WebSearchPolicyLine, error) {
	return self.device.Line(ctx)
}

// Configures search for the remaining lifetime of a test-owned device. Call after enrollment
// and before starting user surfaces, while the test controls the Sidecar's lifecycle.
func (self *Sidecar) InstallWebSearchDeploymentForTest(args *WebSearchDeploymentTestArgs) error {
	if args == nil || args.PolicyStore == nil || args.PolicyGate == nil || args.RootCAs == nil {
		return errors.New("web search fixture needs verified policy and local TLS roots")
	}
	components, ok := self.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	if _, err := components.component(computeAttestComponentName); err != nil {
		return err
	}
	if _, err := components.component(webSearchComponentName); err != nil {
		return err
	}
	settings := self.settings.WebSearch
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	terms := args.Terms
	if terms == nil {
		terms = &webSearchSidecarTerms{sidecar: self}
	}
	device := &webSearchSidecarPolicy{sidecar: self, settings: settings}
	policy, broker := WebSearchPolicy(device), args.Broker
	if args.Pricing != nil {
		policy = &webSearchDeploymentTestPolicy{WebSearchPolicy: args.Pricing, device: device}
	}
	if broker == nil {
		broker = &webSearchComputeBroker{sidecar: self}
	}
	client, err := NewWebSearchClient(&WebSearchClientArgs{
		Settings: settings, Policy: policy, Terms: terms, Broker: broker, Dialer: args.Egress, RootCAs: args.RootCAs, Outcomes: args.Outcomes, Clock: args.Clock,
		Budget: &webSearchSidecarBudget{sidecar: self}, Log: self.log, Version: self.settings.AppVersion,
		// as newWebSearchComponent's: a balance refusal raises compute_needed on the device
		ComputeNeeded: sidecarComputeNeeded(self),
	})
	if err != nil {
		return err
	}
	entries := slices.Clone(components.entries)
	for index, entry := range entries {
		switch entry.registration.name {
		case computeAttestComponentName:
			entries[index] = &sidecarComputeEntry{
				registration: entry.registration, component: &ComputeAttest{store: args.PolicyStore, gate: args.PolicyGate},
			}
		case webSearchComponentName:
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: &webSearchComponent{client: client}}
		}
	}
	if !self.compute.CompareAndSwap(components, &sidecarComputeComponents{entries: entries}) {
		return ErrComputeComponentUnavailable
	}
	return nil
}
