// The production bridge filer, address book and per-forward grant checks for one enrolled network.
package cli

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The filer's args over a network's standing follower and its client. ur daemon's follower runs no general config
// writer, only the one a person's confirmed save takes (ConfigClient.ConfirmedWriter), which `ur bridge block` and a
// share's accept, activation and end save their heads through (QD-1205; decision 1438). The ShareKeys of the shares
// accepted here stay in this device's sealed store (§17.9).
func urBridgeFilerArgs(running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, client *sidecar.ConfigClient, grants *sidecar.AclGrantFiler) (*sidecar.BridgeFilerArgs, error) {
	share, err := running.BridgeShareFilerArgs()
	if err != nil {
		return nil, err
	}
	return &sidecar.BridgeFilerArgs{
		Share:   share,
		Sidecar: running, Config: client, Heads: follower.Heads(), Grants: grants, AclLocal: follower.AclLocal,
		HeadWriter: func() sidecar.BridgeHeadWriter {
			if writer := client.Writer(); writer != nil {
				return writer
			}
			return nil
		},
		ConfirmedHeadWriter: func() sidecar.BridgeHeadWriter {
			if writer := client.ConfirmedWriter(); writer != nil {
				return writer
			}
			return nil
		},
	}, nil
}

// Hosts running's team directory on its evs client until ctx ends, and logs why where it cannot: the bridge and every
// other surface of the network run on without one, also where the host panics over what members wrote in it.
func followUrDirectory(ctx context.Context, running *sidecar.Sidecar, config *sidecar.ConfigClient, grants *sidecar.AclGrantFiler,
	rules func(ctx context.Context) ([]*sidecar.BridgeLedgerRule, error), log sidecar.Logger) {
	if urDaemonEvsClient == nil {
		return
	}
	var err error
	connect.HandleError(func() {
		var evs *sidecar.EvsClient
		if evs, err = urDaemonEvsClient(running); err != nil {
			return
		}
		err = running.FollowDirectory(ctx, &sidecar.DirectoryHostArgs{
			Config: config, Evs: evs, Grants: grants, Worker: sidecar.DirectoryWorkerHostDaemon, Rules: rules, Sync: true,
		})
	}, func(panicked error) {
		err = fmt.Errorf("the host panicked: %w", panicked)
	})
	if err != nil && ctx.Err() == nil && log != nil {
		log.Warningf("[ur]a network hosts no team directory: %s", err)
	}
}

// Both control and MCP reach this network's own signer and verified log. The effect lookups retire with the wire.
func newUrBridgeFilingNetwork(wire *urBridgeWire, running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower, client *sidecar.ConfigClient, harness *mcp.HarnessEvidenceStore) (*urBridgeNetwork, error) {
	identity := running.Identity()
	engine := follower.AclEngine()
	acl := follower.AclFollower()
	if identity == nil || engine == nil || acl == nil {
		wire.close()
		return nil, errUrBridgeUnwired
	}
	grants := sidecar.NewAclGrantFiler(running, engine)
	filerArgs, err := urBridgeFilerArgs(running, follower, client, grants)
	if err != nil {
		wire.close()
		return nil, err
	}
	filerArgs.Settings = sidecar.DefaultBridgeFilerSettings()
	filerArgs.Settings.Compile = wire.componentSettings.Compile
	filerArgs.Settings.DeviceSshPort = wire.deviceSshPort
	filer, err := sidecar.NewBridgeFiler(filerArgs)
	if err != nil {
		wire.close()
		return nil, err
	}
	network := wire.network()
	network.config = &urBridgeConfig{
		SidecarId: identity.SidecarId, Filer: filer, Rules: filer.ListRules,
		Resolve: filer.ResolvePeer, rulesChanged: acl.RulesChanged,
		PairedRoutes: func(ctx context.Context) ([]*sidecar.BridgePairedRoute, error) {
			peers := wire.component.PairedReachAnswers()
			if len(peers) == 0 {
				return nil, nil
			}
			return filer.PairedRoutes(ctx, peers)
		},
		ForwardRoute: func(ctx context.Context, request *sidecar.BridgeForwardRequest, grantId []byte) (*sidecar.DaemonBridgeForwardRoute, error) {
			if follower.Client() != client || client.Fork() != nil {
				return &sidecar.DaemonBridgeForwardRoute{}, nil
			}
			return filer.ForwardRoute(ctx, request, grantId)
		},
		Names: func() []*sidecar.DaemonBridgeName {
			compiled := wire.component.Compiled()
			if compiled == nil || compiled.State == nil {
				return nil
			}
			var names []*sidecar.DaemonBridgeName
			for label, raw := range compiled.State.GetNames() {
				var address [4]byte
				binary.BigEndian.PutUint32(address[:], raw)
				names = append(names, &sidecar.DaemonBridgeName{Name: label, Address: netip.AddrFrom4(address).String()})
			}
			slices.SortFunc(names, func(a, b *sidecar.DaemonBridgeName) int { return strings.Compare(a.Name, b.Name) })
			return names
		},
	}
	evidence, err := urHarnessEvidence(harness, running, follower, client)
	if err != nil {
		wire.close()
		return nil, err
	}
	removeRules := filer.Register()
	// an agent that waits hears of what was decided meanwhile too
	endMcpWatch := func() {}
	removeApprovals, err := follower.HostApprovals(wire.host.ctx, engine, client, evidence, func() {
		endMcpWatch = wire.args.McpWatches.watch(wire.args.NetworkId, running, client)
	})
	if err != nil {
		endMcpWatch()
		removeRules()
		wire.close()
		return nil, err
	}
	// a Team's device stands in its first role's range, and moves when that role changes (§17.4's Role ranges)
	go filer.FollowAddress(wire.host.ctx)
	// §17.7.1's discovery beside the bridge, its shares filing through this network's filer (owner decision 778); a
	// network whose discovery does not build keeps its bridge, and discovery's methods answer that none runs
	discovery, err := newUrBridgeDiscovery(wire, running, follower.AclLocal, filer)
	if err != nil && wire.args.Log != nil {
		wire.args.Log.Warningf("[discovery]%s discovery did not start: %v", wire.args.NetworkId, err)
	}
	network.discovery = discovery
	// §16.11's directory beside the gate that endorses its agents' requests and the filer its reach is granted through
	directoryCtx, endDirectory := context.WithCancel(wire.host.ctx)
	go followUrDirectory(directoryCtx, running, client, grants, filer.ListRules, wire.args.Log)
	network.close = func() {
		endMcpWatch()
		endDirectory()
		if discovery != nil {
			discovery.close()
		}
		removeApprovals()
		removeRules()
		wire.close()
	}
	return network, nil
}
