//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// What a person is told, and what ends, when a computer stops being an enclave's keeper (§11.7): `ur uninstall-daemon`
// names the enclaves this computer keeps and ends each appointment before the unit goes, and `ur indexer rm` names
// those that rest on the designation it retires. A person can always uninstall: with no network the answer is what the
// daemon last read, the appointment stays in the settings, and the next daemon that runs here with a network ends it
// (daemon_enclave_keeper.go), or the person does on another device.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The enclaves that name a device of this daemon's as their keeper, in every network.
	DaemonMethodEnclavesKept = "enclave.kept"
	// Ends each of those appointments, a Confirm method: a person's answer on /dev/tty.
	DaemonMethodEnclavesKeptEnd = "enclave.kept_end"
	// The enclaves of one network that lose their keeper with this device's designation at a scope.
	DaemonMethodEnclavesKeptByIndexer = "enclave.kept_by_indexer"
)

// enclave.kept's and enclave.kept_by_indexer's answer.
type DaemonEnclavesKept struct {
	Enclaves []*EnclaveKept `json:"enclaves,omitempty"`
	// A network's settings can't be read now, and nothing is known of an enclave there that names this device.
	Unread bool `json:"unread,omitempty"`
}

// enclave.kept_end's answer.
type DaemonEnclavesKeptEnd struct {
	Ended []*EnclaveKept `json:"ended,omitempty"`
	// Those that go on naming this device, and why.
	Left   []*EnclaveKept `json:"left,omitempty"`
	Reason string         `json:"reason,omitempty"`
}

// enclave.kept_by_indexer's params.
type DaemonEnclavesKeptByIndexerParams struct {
	Network string `json:"network,omitempty"`
	Scope   int32  `json:"scope"`
	// Only the store goes from the designation, which stands where it names services too (DESIGN §11.13.1).
	Store bool `json:"store,omitempty"`
}

// Whether err is a daemon's answer that it has no such method, as one of an earlier release that still runs.
func IsDaemonMethodMissing(err error) bool {
	var rpcErr *DaemonRpcError
	return errors.As(err, &rpcErr) && rpcErr.Code == daemonRpcMethodNotFound
}

// What one network's device knows of the enclaves it keeps. settings is nil where there are none to end.
type daemonEnclavesKept struct {
	settings *EnclaveKeeperSettings
	keeper   *daemonEnclaveKeeper
	kept     []*EnclaveKept
	unread   bool
	left     []*EnclaveKept
	reason   error
}

// Reads each hosted network at once, so one that doesn't answer holds up no other, and runs then on each before its
// time is over.
func (self *Daemon) readEnclavesKept(ctx context.Context, then func(ctx context.Context, read *daemonEnclavesKept)) []*daemonEnclavesKept {
	networks := self.Sidecars()
	reads := make([]*daemonEnclavesKept, len(networks))
	var done sync.WaitGroup
	for index, network := range networks {
		read := &daemonEnclavesKept{keeper: self.enclaveKeeper(network.NetworkId)}
		reads[index] = read
		done.Add(1)
		go func() {
			defer done.Done()
			ctx := ctx
			// a network that gates enclaves off has no keeper at work
			state, err := network.Sidecar.verifiedConfigState()
			if err == nil && state != nil && !state.AuthFeatureOn(AuthFeatureEnclaves) {
				return
			}
			settings, err := network.Sidecar.EnclaveKeeperSettings()
			if err == nil {
				read.settings = settings
				bounded, cancel := context.WithTimeout(ctx, settings.local.store.settings.KeeperEndTimeout)
				defer cancel()
				ctx = bounded
				read.kept, err = settings.kept(ctx)
			}
			if errors.Is(err, ErrEnclaveSettingsWriter) {
				// a device that writes no settings is refused as a keeper
				return
			}
			if err != nil {
				if read.keeper != nil {
					read.kept = read.keeper.remembered()
				}
				read.unread = len(read.kept) == 0
			}
			if then != nil {
				then(ctx, read)
			}
		}()
	}
	done.Wait()
	return reads
}

// The component that keeps the network's enclaves, nil for a daemon that has none.
func (self *Daemon) enclaveKeeper(networkId Id) *daemonEnclaveKeeper {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keeper, _ := self.enclaveKeepers[networkId].(*daemonEnclaveKeeper)
	return keeper
}

// The enclaves that name a device of this daemon's as their keeper, as read now or else as last read.
func (self *Daemon) EnclavesKept(ctx context.Context) *DaemonEnclavesKept {
	answer := &DaemonEnclavesKept{}
	for _, read := range self.readEnclavesKept(ctx, nil) {
		answer.Enclaves = append(answer.Enclaves, read.kept...)
		answer.Unread = answer.Unread || read.unread
	}
	return answer
}

// Ends every appointment of this daemon's devices, as their person confirmed it, whatever else shows a device to be
// always on. One that can't be ended now is answered as left.
func (self *Daemon) EndEnclavesKept(ctx context.Context) *DaemonEnclavesKeptEnd {
	answer := &DaemonEnclavesKeptEnd{}
	for _, read := range self.readEnclavesKept(ctx, func(ctx context.Context, read *daemonEnclavesKept) {
		read.left, read.reason = read.kept, ErrEnclaveSettingsUnavailable
		if read.settings != nil {
			read.left, read.reason = read.settings.endKept(ctx, read.kept, 0)
		}
		if read.keeper != nil && !read.unread {
			read.keeper.setKept(read.left)
		}
	}) {
		for _, enclave := range read.kept {
			if slices.Contains(read.left, enclave) {
				answer.Left = append(answer.Left, enclave)
				if errors.Is(read.reason, context.DeadlineExceeded) {
					answer.Reason = "your settings could not be reached in time"
				} else if answer.Reason == "" {
					answer.Reason = read.reason.Error()
				}
			} else {
				answer.Ended = append(answer.Ended, enclave)
			}
		}
	}
	return answer
}

// The three methods over daemon's networks.
func DaemonEnclavesKeptMethods(daemon *Daemon) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name: DaemonMethodEnclavesKept,
			Handler: func(ctx context.Context, _ *DaemonCall) (any, error) {
				return daemon.EnclavesKept(ctx), nil
			},
		},
		{
			Name:    DaemonMethodEnclavesKeptEnd,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				// a harness's run ends no appointment, as it makes none (`ur enclave keeper`). With the keychain locked no
				// run can be told, and nothing can be written either
				for _, network := range daemon.Sidecars() {
					if call.Hello == nil || call.Hello.PeerPid <= 0 {
						break
					}
					under, err := network.Sidecar.HarnessAncestorKnown(ctx, int(call.Hello.PeerPid))
					if under || err != nil && !errors.Is(err, ErrSidecarStoreLocked) {
						return nil, ErrHarnessPersonOnly
					}
				}
				return daemon.EndEnclavesKept(ctx), nil
			},
		},
		{
			Name:    DaemonMethodEnclavesKeptByIndexer,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonEnclavesKeptByIndexerParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, ErrEnclaveSettingsInvalid
				}
				state, err := call.Sidecar.verifiedConfigState()
				if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
					return &DaemonEnclavesKept{Unread: err != nil || state == nil}, nil
				}
				settings, err := call.Sidecar.EnclaveKeeperSettings()
				if err != nil {
					return &DaemonEnclavesKept{Unread: true}, nil
				}
				scope := protocol.IndexerScope(params.Scope)
				if params.Store {
					deviceId, err := settings.local.store.args.Self()
					if err != nil {
						return &DaemonEnclavesKept{Unread: true}, nil
					}
					if slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool {
						return indexer.SidecarId == deviceId && indexer.Scope == scope && len(indexer.SealedServices) != 0
					}) {
						return &DaemonEnclavesKept{}, nil
					}
				}
				ctx, cancel := context.WithTimeout(ctx, settings.local.store.settings.KeeperEndTimeout)
				defer cancel()
				kept, err := settings.keptBy(ctx, scope)
				if err != nil {
					return &DaemonEnclavesKept{Unread: !errors.Is(err, ErrEnclaveSettingsWriter)}, nil
				}
				return &DaemonEnclavesKept{Enclaves: kept}, nil
			},
		},
	}
}
