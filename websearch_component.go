//go:build !ios_extension && !sidecar_http

// Web search's component on a Sidecar (DESIGN-COMPUTE §21, §3.3; SRCH-M13-02): the x402 client over the Sidecar's
// seams, each read at use, and the daily report of outcomes on the Sidecar's lifetime.
//
//	policy    ATTEST's gate and newest policy, INFER's catalog (webSearchSidecarPolicy, websearch_policy.go)
//	terms     the compute client's GET /compute/terms (webSearchSidecarTerms, websearch_terms.go)
//	broker    INFER's compute service client (webSearchComputeBroker, websearch_broker.go)
//	budget    the device's budget ledger, a search holding its price as a remote call holds its worst case
//	          (websearch_budget.go); on the js leg, which runs no ledger, a stand-in that refuses every hold
//	outcomes  the network's sealed store, websearch/outcomes.json, class websearch
//	egress    FETCH-M13-01's SidecarEgress on auto, one window a search, the last search's exit avoided where another
//	          opens; where the egress opens no window (no client generation, the network's addresses not known) the
//	          search answers unavailable before a byte leaves, the closed side
//
// Until G-SRCH-parallel passes, the signed policy carries no search line, so even with every seam in place the client
// answers search_off and sends nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

// The name web search registers its component under.
const webSearchComponentName = "websearch"

// What a search answers where FETCH-M13-01's egress opens no window: there is no way out for it but the device's own,
// which a search never takes (R-SRCH-4).
var ErrWebSearchNoEgress = errors.New("web search: no auto egress on this device")

// Registers web search's component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(webSearchComponentName, newWebSearchComponent, nil)
}

// Web search's parts on one Sidecar.
type webSearchComponent struct {
	client *WebSearchClient
}

// The client over sidecar's seams. Reads nothing of the network: each seam reads at use.
func newWebSearchComponent(sidecar *Sidecar) (*webSearchComponent, error) {
	settings := sidecar.settings.WebSearch
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	outcomes, err := NewWebSearchOutcomeLog(&WebSearchOutcomeLogArgs{
		Store:    &webSearchSidecarStore{sidecar: sidecar},
		Settings: settings,
		Clock:    sidecar.clock,
	})
	if err != nil {
		return nil, err
	}
	client, err := NewWebSearchClient(&WebSearchClientArgs{
		Settings:      settings,
		Policy:        &webSearchSidecarPolicy{sidecar: sidecar, settings: settings},
		Terms:         &webSearchSidecarTerms{sidecar: sidecar},
		Broker:        &webSearchComputeBroker{sidecar: sidecar},
		Dialer:        &webSearchEgressDialer{sidecar: sidecar},
		Budget:        &webSearchSidecarBudget{sidecar: sidecar},
		Outcomes:      outcomes,
		ComputeNeeded: sidecarComputeNeeded(sidecar),
		Clock:         sidecar.clock,
		Log:           sidecar.log,
		Version:       sidecar.settings.AppVersion,
	})
	if err != nil {
		return nil, err
	}
	if sidecar.ctx != nil {
		go client.run(sidecar.ctx)
	}
	return &webSearchComponent{client: client}, nil
}

// This Sidecar's web search client, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) WebSearchClient() (*WebSearchClient, error) {
	component, err := sidecarComputeComponent[webSearchComponent](self, webSearchComponentName)
	if err != nil {
		return nil, err
	}
	return component.client, nil
}

// The egress a search leaves through, the Sidecar's SidecarEgress on auto.
type webSearchEgressDialer struct {
	sidecar *Sidecar
}

// See WebSearchDialer: one session of the egress, avoiding the last search's exit where another opens.
func (self *webSearchEgressDialer) Session(ctx context.Context, args *WebSearchSessionArgs) (WebSearchSession, error) {
	egress, err := self.sidecar.SidecarEgress()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWebSearchNoEgress, err)
	}
	sessionArgs := &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto}
	if args != nil && args.AvoidExit != "" {
		if avoid, err := ParseId(args.AvoidExit); err == nil {
			sessionArgs.Avoid = &avoid
		}
	}
	session, err := egress.Session(ctx, sessionArgs)
	if err != nil {
		if sidecarEgressUnavailable(err) {
			return nil, fmt.Errorf("%w: %w", ErrWebSearchNoEgress, err)
		}
		return nil, err
	}
	return &webSearchEgressSession{session: session}, nil
}

// One search's window of the egress.
type webSearchEgressSession struct {
	session *SidecarEgressSession
}

// See WebSearchSession: the exit's provider client id.
func (self *webSearchEgressSession) Exit() string {
	clientId, _ := self.session.Exit()
	return clientId.String()
}

// See WebSearchSession: the host resolved through the window and checked, then dialed pinned.
func (self *webSearchEgressSession) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("web search egress: a %s dial", network)
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	addrs, err := self.session.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return self.session.DialPinned(ctx, host, uint16(port), addrs)
}

// See WebSearchSession.
func (self *webSearchEgressSession) Close() error {
	return self.session.Close()
}

// The Sidecar's web search directory, resolved at each call from the network it has enrolled in: before that, and
// while its keychain is locked, every call answers ErrSidecarStoreLocked.
type webSearchSidecarStore struct {
	sidecar *Sidecar
}

// The directory now.
func (self *webSearchSidecarStore) directory() (SidecarStore, error) {
	return self.sidecar.LocalStore().Directory(webSearchStoreDirectory, webSearchStoreClass)
}

// See SidecarStore.
func (self *webSearchSidecarStore) Open(name string) (io.ReadCloser, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.Open(name)
}

// See SidecarStore.
func (self *webSearchSidecarStore) Create(name string) (SidecarStoreWriter, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.Create(name)
}

// See SidecarStore.
func (self *webSearchSidecarStore) Remove(name string) error {
	directory, err := self.directory()
	if err != nil {
		return err
	}
	return directory.Remove(name)
}

// See SidecarStore.
func (self *webSearchSidecarStore) List(prefix string) ([]SidecarStoreEntry, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.List(prefix)
}

// See SidecarStore.
func (self *webSearchSidecarStore) Directory(name string, class string) (SidecarStore, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.Directory(name, class)
}
