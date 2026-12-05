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

// WebSearchDeploymentTestArgs provides the deployment dependencies that a
// source build lacks for a local paid search.
type WebSearchDeploymentTestArgs struct {
	PolicyStore *ComputePolicyStore
	PolicyGate  *ComputePolicyGate
	Pricing     WebSearchPolicy
	Broker      WebSearchBroker
	Egress      WebSearchDialer
	RootCAs     *x509.CertPool
	Outcomes    *WebSearchOutcomeLog
	Clock       Clock
}

// The fixture catalog supplies prices. The device reads the search line only
// through its verified, freshness-checked compute policy.
type webSearchDeploymentTestPolicy struct {
	WebSearchPolicy
	device *webSearchSidecarPolicy
}

// Line reads the policy through the Sidecar's gate.
func (self *webSearchDeploymentTestPolicy) Line(ctx context.Context) (*WebSearchPolicyLine, error) {
	return self.device.Line(ctx)
}

// InstallWebSearchDeploymentForTest configures a test-owned device for its
// remaining lifetime. Call after enrollment, before starting user surfaces,
// while the test has exclusive control of the Sidecar's lifecycle.
func (self *Sidecar) InstallWebSearchDeploymentForTest(args *WebSearchDeploymentTestArgs) error {
	if args == nil || args.PolicyStore == nil || args.PolicyGate == nil || args.Pricing == nil || args.RootCAs == nil {
		return errors.New("web search fixture needs verified policy, pricing and local TLS roots")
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
	client, err := NewWebSearchClient(&WebSearchClientArgs{
		Settings: settings,
		Policy: &webSearchDeploymentTestPolicy{
			WebSearchPolicy: args.Pricing, device: &webSearchSidecarPolicy{sidecar: self, settings: settings},
		},
		Broker: args.Broker, Dialer: args.Egress, RootCAs: args.RootCAs, Outcomes: args.Outcomes, Clock: args.Clock,
		Budget: &webSearchSidecarBudget{sidecar: self}, Log: self.log, Version: self.settings.AppVersion,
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
