// ur indexer (TEAM-M2-18, TEAM-M10-01; §7.9's IndexerSet, owner decisions 150, 175, 178, 816; D-TEAM-27, D-TEAM-35):
//
//	ur indexer add [--scope=<scope>] [--services=<services>] [--store] [--network=<network>]
//	                                    designate this device, network or member scope, for mail, mirror and search
//	                                    (the default all three); with --store, the Community network's store indexer,
//	                                    at network scope, holding the network store on this host's disk
//	ur indexer rm [--scope=<scope>] [--network=<network>]   retire this device's designation at a scope
//	ur indexer rm --store [--network=<network>]             stop holding storage for the network: its store goes back
//	                                    into this device's own island
//	ur indexer add|rm --copy [--network=<network>]          keep a full copy of the network's storage on this device, or keep
//	                                    none any more (cmd_storage_copies.go)
//	ur indexer ls [--network=<network>]                     the network's indexers, the store indexer marked
//
// add and rm sign an IndexerSet only for a command confirmed on /dev/tty, never through MCP (D-CORE-13); add refuses
// search on an app host, which an indexer never is (owner decision 197), and installs the daemon's unit if absent
// (CORE-M2-09's installDaemonUnitIfAbsent), so the indexer restarts at login. A network designation needs an Owner's or
// Admin's device; a member one this device's member's consented device. The services ride sealed to the config's
// current generation, so the server never sees them.
//
// --store (owner decision 816; STORAGE-814 T44) designates this host from its island, Community's alone and an
// Owner's device's: the island becomes the network store in place, and every other device finds it by the listeners
// list. A device whose own store holds anything goes on with that one until its person says there that its files come in
// (ur storage join; owner decision 1593): the question names those devices, and says that it can't see every one.
// Without --services it keeps the services a standing
// network designation of this device runs, else holds the store alone. Pro and Team, a tier not known yet, an app or a
// browser are refused before anything is signed. Where another device is the store indexer this names the host that takes
// its store over, an Owner's own device alone: the same act ends the old designation's store, and this host then
// takes the store by itself, which `ur storage migrate` follows; rm refuses the store indexer's network
// designation, whose store goes only by a move. rm --store records that move on the computer that will keep the store,
// whichever holds it now: `ur storage migrate` there says what moves, what each other device keeps and loses and what
// stays readable, and starts it (sidecar's storage_migrate_keep.go). The daemon also serves
// storage.designate (DaemonStorageDesignateMethods), an app's SetStoreIndexer, which may name another daemon this
// device's island admits, or the network's indexer enclave.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur indexer calls.
const (
	urMethodIndexerList      = "indexer.list"
	urMethodIndexerDesignate = "indexer.designate"
	urMethodIndexerRetireOne = "indexer.retire_scope"
)

func init() {
	registerUrCommand(&urCommand{
		name: "indexer",
		usage: strings.Join([]string{
			"  ur indexer add [--scope=<scope>] [--services=<services>] [--store] [--network=<network>]",
			"  ur indexer add --copy [--network=<network>]",
			"  ur indexer rm [--scope=<scope>] [--store] [--network=<network>]",
			"  ur indexer rm --copy [--network=<network>]",
			"  ur indexer ls [--network=<network>]",
		}, "\n"),
		summary: "designate this device as the network's or its member's indexer, or its store indexer, retire it, or list indexers",
		run:     runUrIndexer,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urIndexerDesignationMethods, urStorageDesignateMethods)
}

// The root's storage.designate over target's daemon.
func urStorageDesignateMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	return sidecar.DaemonStorageDesignateMethods(devices.devicesDaemon())
}

// indexer.designate's and indexer.retire_scope's params.
type urIndexerParams struct {
	Network  string  `json:"network,omitempty"`
	Scope    int32   `json:"scope"`
	Services []int32 `json:"services,omitempty"`
	// indexer.designate: this device holds the network store (IndexerSet.store).
	Store bool `json:"store,omitempty"`
	// With Store: the devices with a store of their own that the question named.
	BesideIds []sidecar.Id `json:"beside_ids,omitempty"`
}

// indexer.designate's reply.
type urIndexerDesignateReply struct {
	// signed, and sent again until the network's log takes it, as while its store is on its way to another device
	Pending bool `json:"pending,omitempty"`
	// With Store: why the device that holds the network's storage took no such change. Nothing was named, and nothing waits.
	Refusal *sidecar.DaemonStorageRefusal `json:"refusal,omitempty"`
}

// indexer.designate's answer for err, what became of the designation.
func urIndexerDesignated(params *urIndexerParams, err error) (*urIndexerDesignateReply, error) {
	if errors.Is(err, sidecar.ErrSidecarActPending) {
		return &urIndexerDesignateReply{Pending: true}, nil
	}
	if refusal := sidecar.StoreNamingRefusal(err); params.Store && refusal != nil {
		return &urIndexerDesignateReply{Refusal: &sidecar.DaemonStorageRefusal{Code: refusal.Code, Message: refusal.Message}}, nil
	}
	if err != nil {
		return nil, err
	}
	return &urIndexerDesignateReply{}, nil
}

// One indexer as indexer.list answers it.
type urIndexerItem struct {
	SidecarId sidecar.Id `json:"sidecar_id"`
	Scope     string     `json:"scope"`
	At        uint64     `json:"at"`
	// The network's store indexer: the first store designation standing.
	Store bool `json:"store,omitempty"`
}

type urIndexersReply struct {
	Items []*urIndexerItem `json:"items"`
	// The other devices known to have a store of their own, where they were asked for.
	Stores []*sidecar.StoreElsewhere `json:"stores,omitempty"`
}

// indexer.list's params. An older daemon doesn't know Stores and answers none; the act itself refuses.
type urIndexerListParams struct {
	Network string `json:"network,omitempty"`
	// also the devices with a store of their own, for `ur indexer add --store`
	Stores bool `json:"stores,omitempty"`
}

// Designations belong to the network selected by the control request or its project.
func urIndexerDesignationMethods(_ urDaemonTarget) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodIndexerList,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urIndexerListParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				list, err := call.Sidecar.Indexers()
				if err != nil {
					return nil, err
				}
				storeId, store := call.Sidecar.StoreIndexer()
				reply := &urIndexersReply{Items: []*urIndexerItem{}}
				for _, indexer := range list {
					reply.Items = append(reply.Items, &urIndexerItem{
						SidecarId: indexer.SidecarId,
						Scope:     urIndexerScopeName(indexer.Scope),
						At:        indexer.At,
						Store:     store && indexer.SidecarId == storeId && indexer.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
					})
				}
				if params.Stores && !store {
					reply.Stores = call.Sidecar.StoresElsewhere(ctx)
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodIndexerDesignate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urIndexerParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				services := []protocol.IndexerService{}
				for _, service := range params.Services {
					services = append(services, protocol.IndexerService(service))
				}
				follower := call.Sidecar.ConfigFollower()
				if follower == nil {
					return nil, sidecar.ErrGkmUnavailable
				}
				var err error
				if params.Store {
					err = call.Sidecar.DesignateIndexerSidecar(ctx, &sidecar.IndexerDesignation{
						Scope:     protocol.IndexerScope(params.Scope),
						Services:  services,
						Store:     true,
						BesideIds: params.BesideIds,
						ConfigKey: follower.CurrentConfigKey,
					}, sidecar.SidecarActConfirmed, nil)
				} else {
					err = call.Sidecar.DesignateIndexer(ctx, protocol.IndexerScope(params.Scope), services, false,
						follower.CurrentConfigKey, sidecar.SidecarActConfirmed, nil)
				}
				return urIndexerDesignated(params, err)
			},
		},
		{
			Name:    urMethodIndexerRetireOne,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urIndexerParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				return nil, call.Sidecar.RetireIndexerScope(ctx, protocol.IndexerScope(params.Scope), sidecar.SidecarActConfirmed, nil)
			},
		},
	}
}

// A scope's word.
func urIndexerScopeName(scope protocol.IndexerScope) string {
	switch scope {
	case protocol.IndexerScope_INDEXER_SCOPE_NETWORK:
		return "network"
	case protocol.IndexerScope_INDEXER_SCOPE_MEMBER:
		return "member"
	}
	return "unknown"
}

// --scope's value, network unless member.
func urIndexerScope(options docopt.Opts) (protocol.IndexerScope, error) {
	scope, _ := options.String("--scope")
	switch scope {
	case "", "network":
		return protocol.IndexerScope_INDEXER_SCOPE_NETWORK, nil
	case "member":
		return protocol.IndexerScope_INDEXER_SCOPE_MEMBER, nil
	}
	return 0, fmt.Errorf("--scope is network or member: %q", scope)
}

// --services' value: a comma list of mail, mirror and search, all three when absent.
func urIndexerServices(options docopt.Opts) ([]protocol.IndexerService, error) {
	text, _ := options.String("--services")
	if text == "" {
		text = "mail,mirror,search"
	}
	services := []protocol.IndexerService{}
	for _, word := range strings.Split(text, ",") {
		switch strings.TrimSpace(word) {
		case "mail":
			services = append(services, protocol.IndexerService_INDEXER_SERVICE_MAIL)
		case "mirror":
			services = append(services, protocol.IndexerService_INDEXER_SERVICE_MIRROR)
		case "search":
			services = append(services, protocol.IndexerService_INDEXER_SERVICE_SEARCH)
		default:
			return nil, fmt.Errorf("--services takes mail, mirror and search: %q", word)
		}
	}
	return services, nil
}

// The devices of stores in a line, as they're named to the person.
func urIndexerStoreNames(stores []*sidecar.StoreElsewhere) string {
	names := []string{}
	for _, store := range stores {
		names = append(names, urLastingDevice(store.Name, &store.SidecarId))
	}
	return strings.Join(names, ", ")
}

// ur indexer: the list, or a designation or retirement confirmed on the terminal.
func runUrIndexer(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "ls") {
		reply := &urIndexersReply{}
		if err := cli.callDaemon(ctx, urMethodIndexerList, &urNetworkParams{Network: network}, false, reply); err != nil {
			return err
		}
		if len(reply.Items) == 0 {
			cli.printf("no indexer\n")
		}
		for _, item := range reply.Items {
			store := ""
			if item.Store {
				store = "  store"
			}
			cli.printf("%s  %s  from %d%s\n", item.SidecarId, item.Scope, item.At, store)
		}
		return nil
	}
	if urOptionBool(options, "--copy") {
		copies := newUrStorageCopies(cli, network)
		if urOptionBool(options, "rm") {
			return copies.remove(ctx, "")
		}
		return copies.add(ctx, "")
	}
	scope, err := urIndexerScope(options)
	if err != nil {
		return err
	}
	if urOptionBool(options, "rm") && urOptionBool(options, "--store") {
		if scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
			return fmt.Errorf("--store is a network designation's: the store indexer holds the network's one store")
		}
		kept, err := readIndexerEnclavesKept(ctx, cli, &sidecar.DaemonEnclavesKeptByIndexerParams{Network: network, Scope: int32(scope), Store: true})
		if err != nil {
			return err
		}
		confirmed, err := confirmOnTty(cli, urEnclavesKeptText(kept, "once the storage has moved nothing shows it to be always on")+
			"stop sharing the network's storage, and keep it on this device alone? Nothing moves before you start the move")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply := &sidecar.DaemonStorageReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageDesignate, &sidecar.DaemonStorageDesignateParams{Network: network, Remove: true}, true, reply); err != nil {
			return err
		}
		if reply.Refusal != nil {
			return urStorageRefusalError(reply.Refusal)
		}
		cli.printf("the move waits for you: ur storage migrate shows what moves, what each other device keeps and loses, and starts it\n")
		return nil
	}
	if urOptionBool(options, "rm") {
		kept, err := readIndexerEnclavesKept(ctx, cli, &sidecar.DaemonEnclavesKeptByIndexerParams{Network: network, Scope: int32(scope)})
		if err != nil {
			return err
		}
		question := fmt.Sprintf("retire this device's %s indexer designation?", urIndexerScopeName(scope))
		if 0 < len(kept) {
			question = urEnclavesKeptText(kept, "without the designation nothing shows it to be always on") +
				fmt.Sprintf("Retire this device's %s indexer designation and end its keeping?", urIndexerScopeName(scope))
		}
		confirmed, err := confirmOnTty(cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodIndexerRetireOne, &urIndexerParams{Network: network, Scope: int32(scope)}, true, nil); err != nil {
			return err
		}
		return printEnclaveKeepingEnded(ctx, cli, kept)
	}
	store := urOptionBool(options, "--store")
	if store && scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
		return fmt.Errorf("--store is a network designation's: the store indexer holds the network's one store")
	}
	services := []protocol.IndexerService{}
	if !store || urOptionString(options, "--services") != "" {
		if services, err = urIndexerServices(options); err != nil {
			return err
		}
	}
	names := []string{}
	params := &urIndexerParams{Network: network, Scope: int32(scope), Store: store}
	for _, service := range services {
		params.Services = append(params.Services, int32(service))
		names = append(names, strings.ToLower(strings.TrimPrefix(service.String(), "INDEXER_SERVICE_")))
	}
	beside := []*sidecar.StoreElsewhere{}
	if store {
		// named in the question
		reply := &urIndexersReply{}
		if err := cli.callDaemon(ctx, urMethodIndexerList, &urIndexerListParams{Network: network, Stores: true}, false, reply); err != nil {
			return err
		}
		beside = reply.Stores
		for _, store := range beside {
			params.BesideIds = append(params.BesideIds, store.SidecarId)
		}
	}
	question := fmt.Sprintf("designate this device as the %s indexer for %s?", urIndexerScopeName(scope), strings.Join(names, ", "))
	if store {
		question = "designate this device as the network's store indexer, holding the network store on this host's disk " +
			"for every device the store admits, and taking it over from the device that holds it now, if any"
		if 0 < len(names) {
			question += ", and its indexer for " + strings.Join(names, ", ")
		} else {
			question += ", keeping the services it indexes now, if any"
		}
		question += ". "
		if 0 < len(beside) {
			question += "These devices have storage of their own: " + urIndexerStoreNames(beside) + ". "
		}
		question += "This computer can't see every device that has storage of its own. Each such device goes on with its own files until you " +
			"say there that they come in (ur storage join, or the page that opens in its app). "
		if slices.ContainsFunc(beside, func(store *sidecar.StoreElsewhere) bool { return store.Paired }) {
			question += "Until then the devices paired with this one don't reach its services. "
		}
		question += "Go on?"
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urIndexerDesignateReply{}
	if err := cli.callDaemon(ctx, urMethodIndexerDesignate, params, true, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	// an indexer restarts at login: its unit, installed if absent (CORE-M2-09)
	if _, err := installDaemonUnitIfAbsent(ctx, cli); err != nil {
		return fmt.Errorf("designated, and the daemon's unit did not install: %w", err)
	}
	if reply.Pending {
		cli.printf("signed: the network's storage does not take it yet, so this device sends it again by itself until it does\n")
		return nil
	}
	if store {
		cli.printf("this device is the network's store indexer. On a device that has storage of its own, ur storage join brings its files in\n" +
			"a store another device holds moves here by itself: ur storage migrate follows it\n")
		return nil
	}
	cli.printf("this device is the %s indexer\n", urIndexerScopeName(scope))
	return nil
}
