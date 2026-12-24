// The daemon keeps each harness set to the gateway in step with the person's models key (DESIGN-COMPUTE §8.8: `ur
// install <h> --gateway` "renders that into each harness's own settings and keeps them in step when the config
// changes"; GW-M12-07). The harness's tiers are rendered from the models key and the catalog of the network its grant
// stands on, as they stand, and where they differ from what the install sealed, mcp renders the gateway's files again
// and seals them (mcp.RefreshHarnessGateway): the profile and model catalog, and under --default the root keys of the
// harness's own config, the port, network, agent and default kept as the install chose.
//
//	when     at the daemon's start, every GatewaySettings.HarnessRefreshInterval, and woken by each config check ur
//	         install's seals answer (harness_hash.go), which the run binder calls at each run's start and
//	         SessionStart and every Ingest.ConfigCheckInterval; at most once an interval a harness, so a change the
//	         person made on any of their devices reaches the files within the interval whether or not the harness
//	         runs. A harness reads its settings at its start, so the change reaches its next start
//	order    the key and the catalog are read on the refresher's own goroutine, so no check, and no hook behind one,
//	         waits on a read of the vault; only the compare and the write hold the order lock, as each check does, so no
//	         check reads a file written under a seal not yet written
//	skills   the same refresher, and its order lock, keep the skills ur install wrote in step with the release's set
//	         (cmd_install_refresh.go): their step runs first at each wake, whether or not the daemon runs the gateway
//	not now  a network the daemon does not host now, as at its start before the networks are unlocked, and a seal ur
//	         install wrote again between the read and the write, whose key the read may predate: nothing is
//	         written or said, and the next wake reads again
//	refused  a tier the key maps to no model, or to one the catalog does not offer now, a key or catalog that does not
//	         read, and files edited since the install, which the check reads as changed: nothing is written, the
//	         files stand as they are, and the reason is logged once until it changes; ur install renders them
//
// Safe for concurrent use.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A refresh's not now (see the file header): nothing written or said, and the next wake reads again.
var errUrGatewayRefreshNotNow = errors.New("the gateway's harness settings are not rendered now")

// What a refresh reads of the network a grant stands on: its models key, its catalog and the person's own provider keys
// (*sidecar.Sidecar).
type urGatewayModelsSource interface {
	InferModelsSettings(ctx context.Context) (*sidecar.InferModelsSettings, error)
	InferModels(ctx context.Context, filter *sidecar.InferModelsFilter, pull *sidecar.InferPull) (*sidecar.InferModelsListing, error)
	ProviderKeyViews(ctx context.Context) ([]*sidecar.ProviderKeyView, error)
}

// What a urGatewayRefresher runs on.
type urGatewayRefresherArgs struct {
	// The instance's <state>, where the seals are.
	StateDirectory string
	Ingest         *sidecar.SidecarIngestSettings
	Settings       *sidecar.GatewaySettings
	// ur's own absolute path: a seal naming another ur is left as it is.
	Executable func() (string, error)
	// The hosted network of an id, false for none. Nil for a daemon that runs no gateway: only the skills' step runs.
	Network func(networkId sidecar.Id) (urGatewayModelsSource, bool)
	// The skills' step, run before the gateway's under the same order lock (cmd_install_refresh.go). Nil for none.
	Skills *urSkillRefresher
	Clock  sidecar.Clock
	Log    sidecar.Logger
}

// The daemon's refresh of the gateway's harness settings: see the file header.
type urGatewayRefresher struct {
	args *urGatewayRefresherArgs
	// a check's wake, at most one waiting
	wake chan struct{}

	// held over each refresh's compare and write and over each check, so neither reads what the other half wrote
	orderLock sync.Mutex

	stateLock sync.Mutex
	// when each harness was last refreshed, and the reason last logged for it
	harnessRefreshed map[string]time.Time
	harnessReasons   map[string]string
}

func newUrGatewayRefresher(args *urGatewayRefresherArgs) *urGatewayRefresher {
	return &urGatewayRefresher{
		args:             args,
		wake:             make(chan struct{}, 1),
		harnessRefreshed: map[string]time.Time{},
		harnessReasons:   map[string]string{},
	}
}

// The gateway's inputs the models key and the catalog of sealed's network give harness now (mcp's Render).
func (self *urGatewayRefresher) render(ctx context.Context, harness string, sealed *mcp.HarnessGateway) (*mcp.HarnessGateway, error) {
	source, ok := self.args.Network(sealed.NetworkId)
	if !ok {
		return nil, fmt.Errorf("%w: network %s is not hosted here now", errUrGatewayRefreshNotNow, sealed.NetworkId)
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
	if err := urGatewayKeyRows(harness, listing, func() ([]*sidecar.ProviderKeyView, error) { return source.ProviderKeyViews(ctx) }); err != nil {
		return nil, err
	}
	tiers, models, _, err := urGatewayModels(harness, settings, listing)
	if err != nil {
		return nil, err
	}
	rendered := *sealed
	rendered.Tiers, rendered.Models = tiers, models
	return &rendered, nil
}

// Whether harness is due a refresh, an interval having passed since its last, marking it refreshed now where it is.
func (self *urGatewayRefresher) due(harness string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.args.Clock.Now()
	last, ok := self.harnessRefreshed[harness]
	if ok && now.Before(last.Add(self.args.Settings.HarnessRefreshInterval)) {
		return false
	}
	self.harnessRefreshed[harness] = now
	return true
}

// Whether two gateways' inputs are the same, by their JSON, the seal's form.
func urGatewaySame(a *mcp.HarnessGateway, b *mcp.HarnessGateway) bool {
	encodedA, errA := json.Marshal(a)
	encodedB, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(encodedA, encodedB)
}

// Refreshes seal's harness where it is due: its key and catalog read first, outside the order lock, then the compare
// and the write under it.
func (self *urGatewayRefresher) refresh(ctx context.Context, seal *mcp.HarnessSeal) {
	harness := seal.Harness
	if !self.due(harness) {
		return
	}
	notNow := func() {
		// the next wake reads again, nothing said
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.harnessRefreshed, harness)
	}
	rendered, renderErr := self.render(ctx, harness, seal.Gateway)
	if errors.Is(renderErr, errUrGatewayRefreshNotNow) {
		notNow()
		return
	}
	wrote, err := func() (bool, error) {
		self.orderLock.Lock()
		defer self.orderLock.Unlock()
		return mcp.RefreshHarnessGateway(ctx, &mcp.HarnessGatewayRefreshArgs{
			Harness:        harness,
			StateDirectory: self.args.StateDirectory,
			Executable:     self.args.Executable,
			Ingest:         self.args.Ingest,
			Render: func(ctx context.Context, harness string, sealed *mcp.HarnessGateway) (*mcp.HarnessGateway, error) {
				if !urGatewaySame(sealed, seal.Gateway) {
					// installed again since the read, which may predate the key it wrote
					return nil, fmt.Errorf("%w: %s was installed again", errUrGatewayRefreshNotNow, harness)
				}
				if renderErr != nil {
					return nil, renderErr
				}
				return rendered, nil
			},
		})
	}()
	if errors.Is(err, errUrGatewayRefreshNotNow) {
		notNow()
		return
	}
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

// Refreshes the installed skills, then every harness whose install set it to the gateway, each where it is due.
func (self *urGatewayRefresher) refreshAll(ctx context.Context) {
	if self.args.Skills != nil {
		self.args.Skills.refresh(ctx, &self.orderLock)
	}
	if self.args.Network == nil {
		return
	}
	seals, _, err := mcp.ReadHarnessSeals(self.args.StateDirectory, self.args.Ingest.HarnessConfigByteCount)
	if err != nil {
		return
	}
	for _, seal := range seals {
		if seal.Gateway == nil || seal.ProjectDirectory != "" {
			continue
		}
		self.refresh(ctx, seal)
	}
}

// The config check, waking the refresher first and holding the order lock over the check (see the file header).
func (self *urGatewayRefresher) check(check mcp.HarnessConfigCheck) mcp.HarnessConfigCheck {
	return func(ctx context.Context, harness string, cwd string) (bool, error) {
		select {
		case self.wake <- struct{}{}:
		default:
		}
		self.orderLock.Lock()
		defer self.orderLock.Unlock()
		return check(ctx, harness, cwd)
	}
}

// Refreshes at once, then at each wake and, for a daemon that runs the gateway, every interval, until ctx ends.
func (self *urGatewayRefresher) run(ctx context.Context) {
	for {
		self.refreshAll(ctx)
		var every <-chan time.Time
		if self.args.Network != nil {
			every = self.args.Clock.After(self.args.Settings.HarnessRefreshInterval)
		}
		select {
		case <-ctx.Done():
			return
		case <-self.wake:
		case <-every:
		}
	}
}

// The daemon's config check waking the refresh of the installed skills and, for a daemon that runs the gateway
// (gateway), of the gateway's harness settings, which runs on its own until ctx ends (see the file header).
func urHarnessRefreshConfigCheck(ctx context.Context, daemon *sidecar.Daemon, gateway bool, stateDirectory string, settings *sidecar.SidecarSettings, log sidecar.Logger, check mcp.HarnessConfigCheck) mcp.HarnessConfigCheck {
	args := &urGatewayRefresherArgs{
		StateDirectory: stateDirectory,
		Ingest:         settings.Ingest,
		Settings:       settings.Gateway,
		Executable:     urHarnessExecutable,
		Skills:         newUrDaemonSkillRefresher(stateDirectory, settings, log),
		Clock:          settings.ClockOrReal(),
		Log:            log,
	}
	if gateway {
		args.Network = func(networkId sidecar.Id) (urGatewayModelsSource, bool) {
			network, ok := daemon.SidecarForNetwork(networkId)
			if !ok {
				return nil, false
			}
			return network, true
		}
	}
	refresher := newUrGatewayRefresher(args)
	go refresher.run(ctx)
	return refresher.check(check)
}
