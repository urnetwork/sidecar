//go:build !ios_extension && !sidecar_http

// What a device knows of a proposed keeper and of its enclave's spending (§11.7), for every host that launches enclaves:
// EnclaveProvisioner, which `ur daemon` and the sdk install, answers with it. A device is always on where the network's
// signed record has it standing as an indexer, which runs on an always-on computer (owner decisions 150, 197), and where
// it is this device and its service manager keeps its daemon running (EnclaveSettings.AlwaysOn). Nothing else proves it,
// an enrollment, a connection or another device's own word least of all.
package sidecar

import (
	"context"
	"slices"
)

var (
	_ EnclaveKeeperVerifier = (*EnclaveKeeperHost)(nil)
	_ EnclaveKeeperLedger   = (*EnclaveKeeperHost)(nil)
	_ EnclaveKeeperVerifier = (*EnclaveProvisioner)(nil)
	_ EnclaveKeeperLedger   = (*EnclaveProvisioner)(nil)
)

// One device's own evidence. It keeps nothing: each request reads the newest verified state and the ledger again.
type EnclaveKeeperHost struct {
	store *EnclaveSettingsStore
	state func() (*ConfigState, error)
	// What is left of the enclave's reserved month.
	left func(ctx context.Context, enclaveId Id) (int64, error)
}

// The evidence this device has, for its launch host.
func (self *Sidecar) EnclaveKeeperHost() (*EnclaveKeeperHost, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	return &EnclaveKeeperHost{store: store, state: self.verifiedConfigState, left: self.enclaveMonthLeft}, nil
}

// See EnclaveKeeperVerifier. A record that can't be read is an error, never a device that isn't always on.
func (self *EnclaveKeeperHost) ObserveEnclaveKeeper(ctx context.Context, networkId Id, deviceId Id) (*EnclaveKeeperDevice, error) {
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	if state == nil || state.NetworkId() != networkId {
		return nil, ErrSidecarGateDenied
	}
	// Indexers answers none where the access rules can't be read
	if _, err := state.Acl(); err != nil {
		return nil, err
	}
	selfId, err := self.store.args.Self()
	if err != nil {
		return nil, err
	}
	device := &EnclaveKeeperDevice{NetworkId: networkId, DeviceId: deviceId}
	device.Indexer = slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool { return indexer.SidecarId == deviceId })
	device.Daemon = deviceId == selfId && self.store.settings.AlwaysOn
	device.AlwaysOn = device.Indexer || device.Daemon
	return device, ctx.Err()
}

// See EnclaveKeeperLedger. The ledger answers for the network this device is signed in to.
func (self *EnclaveKeeperHost) EnclaveCommitment(ctx context.Context, networkId Id, enclaveId Id) (int64, bool) {
	state, err := self.state()
	if err != nil || state == nil || state.NetworkId() != networkId {
		return 0, false
	}
	left, err := self.left(ctx, enclaveId)
	return left, err == nil
}

// See EnclaveKeeperVerifier: its own device's evidence.
func (self *EnclaveProvisioner) ObserveEnclaveKeeper(ctx context.Context, networkId Id, deviceId Id) (*EnclaveKeeperDevice, error) {
	keeper, err := self.device.EnclaveKeeperHost()
	if err != nil {
		return nil, err
	}
	return keeper.ObserveEnclaveKeeper(ctx, networkId, deviceId)
}

// See EnclaveKeeperLedger: its own device's ledger.
func (self *EnclaveProvisioner) EnclaveCommitment(ctx context.Context, networkId Id, enclaveId Id) (int64, bool) {
	keeper, err := self.device.EnclaveKeeperHost()
	if err != nil {
		return 0, false
	}
	return keeper.EnclaveCommitment(ctx, networkId, enclaveId)
}
