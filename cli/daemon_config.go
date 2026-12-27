// The daemon's config followers (QD-796): each hosted network's Sidecar runs one, the device's one judge of the
// network's §7.9 log (sidecar.SidecarConfigFollower). The daemon starts it with the Sidecar (startUrConfigFollower), so
// every network sidecar.json records at a start and the Sidecar a further enrollment takes have one, and builds the
// network's bridge over it (newUrBridgeBuild over bridge_wire.go's newUrBridgeWire) once it stands
// (urBridgeDaemon.follow; QD-1478), or when ur tun or ur tun ip asks first: the bridge follows no log of its own, and
// every followed network has one, so its host serves its routes and exits and its egress links to the compute block's
// exits whether or not ur tun ever runs.
//
// A follower takes what the daemon's composition gives it (daemon_clients.go): the config repo's head reader over evs
// (urDaemonConfigHeads), on the network's EvsClient over its key client (cmd_keys.go's urDaemonGkmClient); with either
// unset every base stays withheld and nothing past the genesis installs. A ur device whose
// enrollment recorded no anchor trusts the first genesis api serves (§5.6's genesis row), and keeps the log's full tail
// in authlog/, as §7.9's retain row has a CLI host's member device do. A network whose follower does not start runs on
// unjudged, nothing admitted on it, and the daemon's other networks follow on (CORE-M6-01).
//
// Beside each follower the daemon runs the network's scim_signer (QD-829; sidecar.SidecarScimSigner, startUrScimSigner):
// it reads the state the follower installs, and only while this network's Sidecar is the one ServiceSettings.scim_signer
// names does it install SCIM's queue source over the Sidecar's api, GET /sidecar/scim-changes (urDaemonScimSource), which
// its ConfigScimSigner signs the queued removals of members outside the AdminSet from (§7.6, D-TEAM-25).

package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The config repo's head reader over evs for a hosted network's Sidecar: the daemon's composition's
// (daemon_clients.go), sidecar.EvsConfigHeadReader over the network's EvsClient. Nil for none, which withholds every
// base.
var urDaemonConfigHeads func(running *sidecar.Sidecar) sidecar.ConfigHeadReader

// ur tun's answer for a network whose follower does not stand: it names what the follower waits for, or why it refused.
var errUrBridgeNotFollowing = errors.New("no bridge runs for this network yet: its config follower does not stand")

// The settings ur's daemon follows each network with: first use trusted, the full tail kept.
func urConfigFollowerSettings() *sidecar.SidecarConfigFollowerSettings {
	settings := sidecar.DefaultSidecarConfigFollowerSettings()
	settings.TrustFirstUse = true
	settings.ConfigClient = sidecar.DefaultConfigClientSettings()
	settings.ConfigClient.RetainFullTail = true
	settings.ConfigClient.LogSettings = sidecar.DefaultConfigLogSettings()
	settings.ConfigClient.LogSettings.AclSpendCheck = sidecar.NewSpendCheck(nil)
	return settings
}

// SCIM's queue source over a network Sidecar's api, which that network's scim_signer makes only while the Sidecar is the
// one ServiceSettings.scim_signer names (QD-829). Nil is GET /sidecar/scim-changes; a test replaces it.
var urDaemonScimSource func(api *sidecar.SidecarApi) sidecar.ScimChangeSource

// The settings each network's scim_signer runs on: the defaults, a pass every minute while designated.
func urScimSignerSettings() *sidecar.ConfigScimSignerSettings {
	return sidecar.DefaultConfigScimSignerSettings()
}

// Starts running's scim_signer, which installs SCIM's queue source only while running is the sidecar
// ServiceSettings.scim_signer names, and logs why where it cannot start: running then signs no SCIM removal, and
// nothing else changes. Nil when none started.
func startUrScimSigner(running *sidecar.Sidecar, log sidecar.Logger) *sidecar.SidecarScimSigner {
	scimSigner, err := running.RunScimSigner(&sidecar.SidecarScimSignerArgs{
		Settings:  urScimSignerSettings(),
		NewSource: urDaemonScimSource,
	})
	if err != nil {
		log.Warningf("[ur]a network runs no scim_signer, so it signs no SCIM removal: %s", err)
		return nil
	}
	return scimSigner
}

// Starts what takes a role from somebody who left the group that it follows, on a device that may (directory_roles_leave.go).
func startUrDirectoryRoles(running *sidecar.Sidecar, log sidecar.Logger) {
	if _, err := running.AddComponent(running.NewDirectoryRolesComponent(nil)); err != nil && !errors.Is(err, sidecar.ErrSidecarClosed) {
		log.Warningf("[ur]a network takes no role from people who left its group: %s", err)
	}
}

// The daemon builds each store's follower over that store's head reader, keys, and file client. followed hears the
// follower that takes this one's place when the device joins another store.
func urConfigFollowerArgs(running *sidecar.Sidecar, log sidecar.Logger, followed ...func(follower *sidecar.SidecarConfigFollower)) *sidecar.SidecarConfigFollowerArgs {
	args := &sidecar.SidecarConfigFollowerArgs{
		Settings: urConfigFollowerSettings(), BootstrapFirstOwner: true, PairedWaits: urInAppArgs.Load() != nil,
	}
	if urDaemonGkmClient != nil {
		args.RecordEvs = func() (*sidecar.EvsClient, error) {
			clients, err := urNetworkClientsOf(running)
			if err != nil {
				return nil, err
			}
			return clients.evsClient()
		}
	}
	if urDaemonConfigHeads != nil {
		args.Heads = urDaemonConfigHeads(running)
	}
	if urDaemonGkmClient != nil {
		gkm, err := urDaemonGkmClient(running)
		switch {
		case err == nil:
			args.Gkm = gkm
			if native, ok := gkm.(*urNetworkGkm); ok {
				args.HeadCheckClients = native.clients.headCheckClients
			}
		case log.V(1).Enabled():
			log.Infof("[ur]a network's follower runs with no key client: %s", err)
		}
	}
	args.PrepareStoreJoin = func() (func() error, error) {
		retireUrNetworkClientsForJoin(running)
		return func() error {
			if urDaemonGkmClient != nil {
				if _, err := urNetworkClientsOfStore(running, true); err != nil {
					return err
				}
			}
			joinedArgs := urConfigFollowerArgs(running, log, followed...)
			joinedArgs.BootstrapFirstOwner = false
			follower, err := running.FollowConfig(joinedArgs)
			if err != nil {
				retireUrNetworkClientsForJoin(running)
				return err
			}
			startUrConfigMounts(running, follower, log)
			for _, call := range followed {
				call(follower)
			}
			return nil
		}, nil
	}
	return args
}

// Starts the first config follower and the network components that follow its published authority. followed hears this
// follower, and each one after it that takes its place as the device joins another store: what is built over one
// follower reads nothing once that has closed, so it is built again over the next (urFollowedParts).
func startUrConfigFollower(running *sidecar.Sidecar, log sidecar.Logger, followed ...func(follower *sidecar.SidecarConfigFollower)) *sidecar.SidecarConfigFollower {
	// The exit components run beside every store's config follower.
	installUrFetchExits(running, log)
	follower, err := running.FollowConfig(urConfigFollowerArgs(running, log, followed...))
	if err != nil {
		log.Warningf("[ur]a network follows no config, and nothing is admitted on it: %s", err)
		return nil
	}
	installSockets := func() {
		// The Sidecar owns the component and closes it at removal or daemon shutdown.
		component, err := running.NewSocketComponent(context.Background())
		if err == nil {
			_, err = running.AddComponent(component)
			if err != nil {
				component.Close()
			}
		}
		if err != nil && !errors.Is(err, sidecar.ErrSidecarClosed) {
			log.Warningf("[ur]a network could not start its sockets: %s", err)
		}
	}
	if running.NetworkId() != nil {
		installSockets()
	} else {
		// Platform sockets only need enrollment. Application sockets additionally wait for verified config.
		go installSockets()
	}
	startUrScimSigner(running, log)
	startUrDirectoryRoles(running, log)
	startUrConfigMounts(running, follower, log)
	for _, call := range followed {
		call(follower)
	}
	return follower
}

// What the daemon builds over a network's config follower: ended and built again over the follower that takes its place.
type urFollowedParts struct {
	running *sidecar.Sidecar
	// builds them over follower; the answer ends them, nil for nothing to end
	start func(follower *sidecar.SidecarConfigFollower) func()

	// orders the starts, each of which waits for the parts before it to end; no part takes it
	startLock sync.Mutex
	end       func()
}

// Builds the parts over follower, unless another took its place already.
func (self *urFollowedParts) follow(follower *sidecar.SidecarConfigFollower) {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	if self.running.ConfigFollower() != follower {
		return
	}
	if self.end != nil {
		self.end()
	}
	self.end = self.start(follower)
}

func startUrConfigMounts(running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, log sidecar.Logger) {
	if evsClient := urDaemonEvsClient; evsClient != nil && urDaemonClients != nil && urDaemonClients.StateDirectory != "" && urDaemonClients.GitPath != "" {
		// Recover persisted pushes without waiting for a git session, and then try refs that wait for a rule again as
		// the config moves. Closing the follower ends both.
		go func() {
			config, err := follower.WaitStanding(context.Background())
			if err != nil {
				return
			}
			client, err := evsClient(running)
			if err != nil {
				log.Warningf("[ur]the network's git mounts could not start: %s", err)
				return
			}
			if mounts, err := client.Mounts(); err == nil {
				mounts.FollowRuleWaits(config)
			}
		}()
	}
}

// What the daemon builds a network's bridge over beside the network's follower.
type urBridgeBuildArgs struct {
	// The instance's state directory, which keeps each network's posture.
	StateDirectory string
	// The daemon's local listeners, whose binds are rule 0's input. Nil for none.
	Listeners func() []sidecar.DaemonLocalListenerStatus
	// The settings the daemon's Sidecars run on, whose connect settings a link's generator dials with.
	Settings *sidecar.SidecarSettings
	Log      sidecar.Logger
	// The daemon's forwards for a network, which its listeners list (cmd_listeners_wire.go). Nil lists none.
	Forwards func(networkId sidecar.Id) []*sidecar.DaemonBridgeForwardStatus
	// The shared bridge backends for device attachment and for connected services' private names, never a separate
	// listener.
	DaemonBridges func() *sidecar.DaemonBridges
	// What tells the daemon's MCP sessions of each network's changes (daemon_mcp_watch.go). Nil tells them of none.
	McpWatches *urMcpWatches
	// The prompts the daemon's hooks reported, which each network's gate may take for the person's yes
	// (urHarnessEvidence). Nil on a daemon that takes no hooks.
	Harness *mcp.HarnessEvidenceStore
}

// A builder of a network's bridge over the daemon's config follower for it (urBridgeDaemonArgs.Build): the follower's
// client, head reader, kept rows, the config repo's keys and its acl follower's local policy. Refuses a network that
// runs no follower (errUrBridgeUnwired) and one whose follower does not stand, naming why (errUrBridgeNotFollowing).
func newUrBridgeBuild(args *urBridgeBuildArgs) urBridgeBuildFunction {
	return func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
		follower := running.ConfigFollower()
		if follower == nil {
			return nil, errUrBridgeUnwired
		}
		client := follower.Client()
		if client == nil {
			status := follower.Status()
			reason := string(status.State)
			if status.Reason != "" {
				reason += ": " + status.Reason
			}
			return nil, fmt.Errorf("%w (%s)", errUrBridgeNotFollowing, reason)
		}
		if client.NetworkId() != networkId {
			return nil, fmt.Errorf("%w: the sidecar's follower follows another network", errUrBridgeUnwired)
		}
		// the engine ur bridge's previews ask holds the routes in force the device role's state was compiled from
		installRoutes := func(servedRoutes *sidecar.AclServedRoutes) {
			if engine := follower.AclEngine(); engine != nil {
				engine.InstallRoutes(servedRoutes)
			}
		}
		var routeRefusals func(uint64, []sidecar.Id, bool)
		if engine := follower.AclEngine(); engine != nil {
			routeRefusals = engine.NewBridgeRouteRefusals()
		}
		wire, err := newUrBridgeWire(ctx, &urBridgeWireArgs{
			NetworkId:        networkId,
			Sidecar:          running,
			Config:           client,
			Heads:            follower.Heads(),
			Rows:             follower.Rows(),
			RepoKeyAt:        follower.RepoKeyAt,
			AclLocal:         follower.AclLocal,
			AclLocalChanged:  follower.AclLocalChanged,
			ServedRoutes:     installRoutes,
			AclReachRefusals: routeRefusals,
			StateDirectory:   args.StateDirectory,
			DaemonListeners:  args.daemonListeners,
			SidecarSettings:  args.Settings,
			McpWatches:       args.McpWatches,
			Log:              args.Log,
		})
		if err != nil {
			return nil, err
		}
		network, err := newUrBridgeFilingNetwork(wire, running, follower, client, args.Harness)
		if err != nil {
			return nil, err
		}
		network.current = func() bool { return running.ConfigFollower() == follower }
		removeSsh, err := args.installDeviceSsh(ctx, running, network, wire.bridge)
		if err != nil {
			// A missing roster disables the device client. Preserve the
			// network's other services and any existing host binding.
			if args.Log != nil {
				args.Log.Info("[bridge] device attach client unavailable")
			}
			removeSsh = func() {}
		}
		// the network's private names for what the person connects at home (bridge_service_overlay.go)
		removeOverlay, err := args.installServiceOverlay(running, network, wire)
		if err != nil {
			// connected services and calendar links then reach public hosts alone
			if args.Log != nil {
				args.Log.Warningf("[bridge]%s private names serve no connected service: %v", networkId, err)
			}
			removeOverlay = func() {}
		}
		// the network's listeners beside its bridge, unbound with it (cmd_listeners_wire.go)
		unbindListeners := startUrListeners(args.listenersArgs(wire, network, running))
		closeNetwork := network.close
		network.close = func() {
			removeOverlay()
			removeSsh()
			unbindListeners()
			if closeNetwork != nil {
				closeNetwork()
			}
		}
		return network, nil
	}
}

// What a network's listeners are bound over beside its bridge: its device role, its discovery and its filer's claim,
// that claim only where ur tun ip auto may claim an address (§22.9's check).
func (self *urBridgeBuildArgs) listenersArgs(wire *urBridgeWire, network *urBridgeNetwork, running *sidecar.Sidecar) *urListenersArgs {
	args := &urListenersArgs{Running: running, Bridge: wire.bridge, Log: self.Log}
	if self.Settings != nil {
		args.Settings = self.Settings.Listeners
	}
	if discovery := network.discovery; discovery != nil {
		args.Discovery = discovery.component
		args.Viewing = discovery.viewing.Load
	}
	if self.Forwards != nil {
		networkId := wire.args.NetworkId
		args.Forwards = func() []*sidecar.DaemonBridgeForwardStatus { return self.Forwards(networkId) }
	}
	if network.componentSettings != nil && network.componentSettings.AutoAddressEnabled && network.config != nil {
		if claimer, ok := network.config.Filer.(urListenersClaimer); ok {
			args.Claimer = claimer
		}
	}
	return args
}

// Rule 0's input: each bind of the daemon's local listeners, host:port.
func (self *urBridgeBuildArgs) daemonListeners() []string {
	addresses := []string{}
	if self.Listeners == nil {
		return addresses
	}
	for _, listener := range self.Listeners() {
		addresses = append(addresses, listener.Addresses...)
	}
	return addresses
}

// What the harness's own prompt may approve on the network (§16.6's harness_ok; MCP-M3-10): the calls store kept a
// prompt for, judged on the states the network's gate asks. Nil where the daemon keeps no prompts, so its gate asks a
// person about every request.
func urHarnessEvidence(store *mcp.HarnessEvidenceStore, running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, client *sidecar.ConfigClient) (sidecar.ApprovalHarnessEvidence, error) {
	if store == nil {
		return nil, nil
	}
	record, err := running.Record()
	if err != nil {
		return nil, err
	}
	return mcp.NewHarnessEvidence(&mcp.HarnessEvidenceArgs{
		Store: store, NetworkId: client.NetworkId(), Signer: running, Runs: running, Record: record.Writer(),
		States: func() (sidecar.HarnessStates, error) {
			states, err := follower.ApprovalStates(client)
			if err != nil {
				return nil, err
			}
			harness, ok := states.(sidecar.HarnessStates)
			if !ok {
				return nil, sidecar.ErrApprovalNoState
			}
			return harness, nil
		},
	}), nil
}
