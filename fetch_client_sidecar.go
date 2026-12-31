//go:build !ios_extension && !sidecar_http

// The fetcher on a Sidecar (DESIGN-COMPUTE §22.4, §22.5, §22.7, §22.8; Q-FETCH-2; FETCH-M13-03, FETCH-M13-04): the
// compute component that holds one FetchClient, its robots.txt keep and its device rate, one FetchRunCache and one
// FetchRunUrls for the Sidecar's runs, which its web_fetch and web_search tools share, and kind 23's effect entries,
// whose Lookup it registers on the Sidecar's gate for its life; and the one way a fetch leaves this Sidecar
// (FetchPage):
//
//	policy   the compute block's fetch object (§22.7, CACL's ComputePolicyView): off answers fetch_off; a device that
//	         has not read its network's verified head answers fetch_off too, naming why, so a block that turns fetch
//	         off is never read as on before it arrives
//	egress   a session of the Sidecar's SidecarEgress (fetch_egress_sidecar.go) in the block's mode, auto or exits with
//	         its exit, opened once the URL and the device's rate pass and closed when the fetch ends; nothing falls
//	         back to another way out. On an enclave's daemon the enclave's own mode instead (fetch_enclave.go)
//	language the host's locale as the Accept-Language (SetFetchAcceptLanguage): the desktop daemon's environment
//	         (cli/cmd_fetch.go), the sdk host's in the apps; en until one is set
//
// The forwarding leg and the page Worker's sidecar_http leg build none of it.

package sidecar

import (
	"context"
	"errors"
)

// The name the fetcher registers its component under.
const fetchClientComponentName = "fetch_client"

// Registers the fetcher's component, which every Sidecar on a compute leg then constructs; its close removes kind
// 23's Lookup, and that of what a script's curl sent (kind 38).
func init() {
	registerComputeComponent(fetchClientComponentName, newFetchClientComponent, func(component *fetchClientComponent) {
		component.unregisterLookup()
	})
}

// The fetcher's parts on one Sidecar.
type fetchClientComponent struct {
	client *FetchClient
	cache  *FetchRunCache
	// §22.5's list, which web_fetch and web_search share
	runUrls *FetchRunUrls
	// where kind 23's fetches and kind 38's requests record their keys, which their Lookup reads
	entries FetchEffectEntries
	// removes both kinds' Lookup from the Sidecar's gate
	unregisterLookup func()
}

// The parts over sidecar's settings, clock and log, reading nothing of the network.
func newFetchClientComponent(sidecar *Sidecar) (*fetchClientComponent, error) {
	settings := sidecar.settings.Fetch
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	client, err := NewFetchClient(&FetchClientArgs{
		Settings: settings,
		Version:  Version,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	entries := newFetchMemoryEffectEntries(settings.EffectEntryMaxCount)
	unregisterFetch := sidecar.RegisterEffectLookup(SidecarActionFetchUnlistedUrl, FetchUnlistedUrlLookup(entries))
	unregisterSend := sidecar.RegisterEffectLookup(SidecarActionWebSend, FetchUnlistedUrlLookup(entries))
	return &fetchClientComponent{
		client:  client,
		cache:   NewFetchRunCache(settings, sidecar.clock),
		runUrls: NewFetchRunUrls(settings),
		entries: entries,
		unregisterLookup: func() {
			unregisterFetch()
			unregisterSend()
		},
	}, nil
}

// This Sidecar's §22.5 list, which its web_fetch and web_search tools share.
func (self *Sidecar) FetchRunUrls() (*FetchRunUrls, error) {
	component, err := sidecarComputeComponent[fetchClientComponent](self, fetchClientComponentName)
	if err != nil {
		return nil, err
	}
	return component.runUrls, nil
}

// This Sidecar's fetcher, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) FetchClient() (*FetchClient, error) {
	component, err := sidecarComputeComponent[fetchClientComponent](self, fetchClientComponentName)
	if err != nil {
		return nil, err
	}
	return component.client, nil
}

// This Sidecar's run cache, which its web_fetch tools share.
func (self *Sidecar) FetchRunCache() (*FetchRunCache, error) {
	component, err := sidecarComputeComponent[fetchClientComponent](self, fetchClientComponentName)
	if err != nil {
		return nil, err
	}
	return component.cache, nil
}

// Sets the Accept-Language this Sidecar's fetches send to the host's locale, one BCP 47 tag; empty puts en back.
func (self *Sidecar) SetFetchAcceptLanguage(tag string) error {
	client, err := self.FetchClient()
	if err != nil {
		return err
	}
	return client.SetAcceptLanguage(tag)
}

// The compute block's fetch object as this device reads it now (§22.7): fetch_off while the device has not read its
// network's verified head, and where the block turns fetch off. On an enclave's daemon, whose fetches leave by its
// own mode, also egress_unavailable where that mode lets nothing leave (fetch_enclave.go), so no fetch asks anyone.
func (self *Sidecar) FetchRoute() (*ComputeRoutePolicy, error) {
	policy, err := self.ComputePolicy()
	if err != nil {
		if errors.Is(err, ErrComputePolicyUnread) {
			return nil, fetchRefusal(FetchCodeOff, err, "the network's compute policy has not been read on this device yet")
		}
		return nil, fetchRefusal(FetchCodeOff, err, "the network's compute policy does not read")
	}
	route := policy.Fetch()
	if !route.Enabled {
		return nil, fetchRefusal(FetchCodeOff, nil, "the network's policy turns web fetch off")
	}
	if err := self.fetchEnclaveRefusal(); err != nil {
		return nil, err
	}
	return route, nil
}

// One fetch of rawUrl from this Sidecar as its network's policy has it (see the file header), the page whole.
func (self *Sidecar) FetchPage(ctx context.Context, rawUrl string) (*FetchedPage, error) {
	route, err := self.FetchRoute()
	if err != nil {
		return nil, err
	}
	client, err := self.FetchClient()
	if err != nil {
		return nil, fetchRefusal(FetchCodeUnreachable, err, "no fetcher on this device")
	}
	return client.GetOpening(ctx, rawUrl, self.fetchSessionOpener(route))
}
