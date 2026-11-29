// The daemon keeps each harness set to the gateway in step with the person's models key (DESIGN-COMPUTE §8.8: `ur
// install-harness <h> --gateway` "renders that into each harness's own settings and keeps them in step when the config
// changes"; GW-M12-07). The harness's tiers are rendered from the models key and the catalog of the network its grant
// stands on, as they stand, and where they differ from what the install sealed, mcp renders the gateway's files again
// and seals them (mcp.RefreshHarnessGateway): the profile and model catalog, and under --default the root keys of the
// harness's own config, the port, network, agent and default kept as the install chose.
//
//	when     before the config check ur install-harness's seals answer (harness_hash.go), which the run binder calls
//	         at each run's start and SessionStart and every Ingest.ConfigCheckInterval, and on the daemon's own every
//	         GatewaySettings.HarnessRefreshInterval, at most once an interval a harness, so a change the person made on
//	         any of their devices reaches the files within the interval whether or not the harness runs; a harness
//	         reads its settings at its start, so the change reaches its next start
//	order    every check waits for a refresh in progress, and a refresh for a check, so no check reads a file written
//	         under a seal not yet written
//	refused  a tier the key maps to no model, or to one the catalog does not offer now, a key or catalog that does not
//	         read, and files edited since the install, which the check reads as changed: nothing is written, the
//	         files stand as they are, and the reason is logged once until it changes; ur install-harness renders them
//
// Safe for concurrent use.

package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// What a refresh reads of the network a grant stands on: its models key and its catalog (*sidecar.Sidecar).
type urGatewayModelsSource interface {
	InferModelsSettings(ctx context.Context) (*sidecar.InferModelsSettings, error)
	InferModels(ctx context.Context, filter *sidecar.InferModelsFilter, pull *sidecar.InferPull) (*sidecar.InferModelsListing, error)
}

// What a urGatewayRefresher runs on.
type urGatewayRefresherArgs struct {
	// The instance's <state>, where the seals are.
	StateDirectory string
	Ingest         *sidecar.SidecarIngestSettings
	Settings       *sidecar.GatewaySettings
	// ur's own absolute path: a seal naming another ur is left as it is.
	Executable func() (string, error)
	// The hosted network of an id, false for none.
	Network func(networkId sidecar.Id) (urGatewayModelsSource, bool)
	Clock   sidecar.Clock
	Log     sidecar.Logger
}

// The daemon's refresh of the gateway's harness settings: see the file header.
type urGatewayRefresher struct {
	args *urGatewayRefresherArgs

	// held over each refresh and each check, so neither reads what the other half wrote
	orderLock sync.Mutex

	stateLock sync.Mutex
	// when each harness was last refreshed, and the reason last logged for it
	harnessRefreshed map[string]time.Time
	harnessReasons   map[string]string
}

func newUrGatewayRefresher(args *urGatewayRefresherArgs) *urGatewayRefresher {
	return &urGatewayRefresher{args: args, harnessRefreshed: map[string]time.Time{}, harnessReasons: map[string]string{}}
}

// The gateway's inputs the models key and the catalog of sealed's network give harness now (mcp's Render).
func (self *urGatewayRefresher) render(ctx context.Context, harness string, sealed *mcp.HarnessGateway) (*mcp.HarnessGateway, error) {
	source, ok := self.args.Network(sealed.NetworkId)
	if !ok {
		return nil, fmt.Errorf("network %s, whose grant the install made, is not hosted here", sealed.NetworkId)
	}
	settings, err := source.InferModelsSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("the models key: %w", err)
	}
	if settings.Unreadable {
		return nil, fmt.Errorf("the models key does not read: %s", sidecar.HarnessSanitizeLine(settings.Reason))
	}
	listing, err := source.InferModels(ctx, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("the catalog: %w", err)
	}
	tiers, models, _, err := urGatewayModels(harness, settings, listing)
	if err != nil {
		return nil, err
	}
	rendered := *sealed
	rendered.Tiers, rendered.Models = tiers, models
	return &rendered, nil
}

// Refreshes harness where an interval has passed since its last refresh, or force says to; the order lock is held.
func (self *urGatewayRefresher) refreshWithOrderLock(ctx context.Context, harness string, force bool) {
	clock := self.args.Clock
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		last, ok := self.harnessRefreshed[harness]
		if !force && ok && clock.Now().Before(last.Add(self.args.Settings.HarnessRefreshInterval)) {
			return false
		}
		self.harnessRefreshed[harness] = clock.Now()
		return true
	}()
	if !due {
		return
	}
	wrote, err := mcp.RefreshHarnessGateway(ctx, &mcp.HarnessGatewayRefreshArgs{
		Harness:        harness,
		StateDirectory: self.args.StateDirectory,
		Executable:     self.args.Executable,
		Ingest:         self.args.Ingest,
		Render:         self.render,
	})
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	logged := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.harnessReasons[harness] == reason {
			return true
		}
		self.harnessReasons[harness] = reason
		return false
	}()
	switch {
	case wrote:
		self.args.Log.Infof("[gateway]%s's gateway settings rendered again from the models key", harness)
	case err != nil && !logged:
		self.args.Log.Warningf("[gateway]%s's gateway settings were not rendered again from the models key: %s", harness, err)
	}
}

// The config check with the refresh before it (see the file header's when and order rows).
func (self *urGatewayRefresher) check(check mcp.HarnessConfigCheck) mcp.HarnessConfigCheck {
	return func(ctx context.Context, harness string, cwd string) (bool, error) {
		self.orderLock.Lock()
		defer self.orderLock.Unlock()
		self.refreshWithOrderLock(ctx, harness, false)
		return check(ctx, harness, cwd)
	}
}

// Refreshes every harness whose install set it to the gateway, where an interval has passed since its last refresh.
func (self *urGatewayRefresher) refreshAll(ctx context.Context) {
	seals, _, err := mcp.ReadHarnessSeals(self.args.StateDirectory, self.args.Ingest.HarnessConfigByteCount)
	if err != nil {
		return
	}
	for _, seal := range seals {
		if seal.Gateway == nil || seal.ProjectDirectory != "" {
			continue
		}
		func() {
			self.orderLock.Lock()
			defer self.orderLock.Unlock()
			self.refreshWithOrderLock(ctx, seal.Harness, false)
		}()
	}
}

// Refreshes every interval until ctx ends, starting at once.
func (self *urGatewayRefresher) run(ctx context.Context) {
	for {
		self.refreshAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-self.args.Clock.After(self.args.Settings.HarnessRefreshInterval):
		}
	}
}

// The daemon's config check with the gateway's refresh before it, and the refresh on its own every
// HarnessRefreshInterval until ctx ends (see the file header): for a daemon that runs the gateway.
func urGatewayConfigCheck(ctx context.Context, daemon *sidecar.Daemon, stateDirectory string, settings *sidecar.SidecarSettings, log sidecar.Logger, check mcp.HarnessConfigCheck) mcp.HarnessConfigCheck {
	refresher := newUrGatewayRefresher(&urGatewayRefresherArgs{
		StateDirectory: stateDirectory,
		Ingest:         settings.Ingest,
		Settings:       settings.Gateway,
		Executable:     urHarnessExecutable,
		Network: func(networkId sidecar.Id) (urGatewayModelsSource, bool) {
			network, ok := daemon.SidecarForNetwork(networkId)
			if !ok {
				return nil, false
			}
			return network, true
		},
		Clock: settings.ClockOrReal(),
		Log:   log,
	})
	go refresher.run(ctx)
	return refresher.check(check)
}
