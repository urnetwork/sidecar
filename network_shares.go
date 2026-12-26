//go:build !ios_extension

// Sharing with other networks on this Sidecar, for every host of the core (§17.9; decisions 1434, 1438): the share acts of
// a BridgeFiler (bridge_share_*.go) over the standing config follower, so an app alone does all that `ur` does.
//
//	keys       ShareKeys lie in this device's sealed store and never leave it (NewBridgeShareKeyLocalStore)
//	saves      a share's files go into the config through the writer of a person's confirmed saves (ConfigClient.
//	           ConfirmedWriter); no general writer runs for them
//	approvals  a share's grant passes the host's approval gate. A host that installs none, an app that runs the core
//	           itself, gets one for these acts alone: it is never installed, so no other action of the Sidecar passes it
//
// A filer stands for one config client, engine and identity, and is made anew when one of them is another.

package sidecar

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The filer of this Sidecar's shares and what it was made for.
type sidecarNetworkShares struct {
	lock sync.Mutex

	filer        *BridgeFiler
	client       *ConfigClient
	engine       *AclEngine
	identity     *SidecarIdentity
	gate         *ApprovalGate
	removeLookup func()
}

// The parts of the share acts that belong to this device, for a filer a host makes itself (`ur` daemon's).
func (self *Sidecar) BridgeShareFilerArgs() (*BridgeShareFilerArgs, error) {
	store, err := self.LocalStore().Directory(bridgeFileDirectory, bridgeFileClass)
	if err != nil {
		return nil, err
	}
	keyStore, err := NewBridgeShareKeyLocalStore(store)
	if err != nil {
		return nil, err
	}
	keys, err := NewBridgeShareKeyring(&BridgeShareKeyringArgs{Store: keyStore, Clock: self.settings.ClockOrReal()})
	if err != nil {
		return nil, err
	}
	return &BridgeShareFilerArgs{Keys: keys}, nil
}

// This Sidecar's shares with other networks. ErrBridgeFileNoState before its network's config stands on this device.
func (self *Sidecar) NetworkShares() (*BridgeFiler, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrBridgeFileNoState
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil || client.Fork() != nil {
		return nil, ErrBridgeFileNoState
	}
	shares := &self.networkShares
	shares.lock.Lock()
	defer shares.lock.Unlock()
	if shares.filer != nil && shares.client == client && shares.engine == engine && shares.identity.equal(identity) {
		return shares.filer, nil
	}
	shareArgs, err := self.BridgeShareFilerArgs()
	if err != nil {
		return nil, err
	}
	shareArgs.Authorize = func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
		return self.authorizeNetworkShare(ctx, engine, client, action, decision)
	}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{
		Sidecar: self, Config: client, Heads: follower.Heads(), Grants: NewAclGrantFiler(self, engine), AclLocal: follower.AclLocal,
		ConfirmedHeadWriter: func() BridgeHeadWriter {
			if writer := client.ConfirmedWriter(); writer != nil {
				return writer
			}
			return nil
		},
		Share: shareArgs, Clock: self.settings.ClockOrReal(), Log: self.log,
	})
	if err != nil {
		return nil, err
	}
	shares.dropGate()
	shares.filer, shares.client, shares.engine, shares.identity = filer, client, engine, identity
	return filer, nil
}

// Drops the gate made for a filer before. The lock is held.
func (self *sidecarNetworkShares) dropGate() {
	if self.removeLookup != nil {
		self.removeLookup()
	}
	self.gate, self.removeLookup = nil, nil
}

// Passes a share's grant through the host's gate, or, on a host with none, through the shares' own (the file's comment).
func (self *Sidecar) authorizeNetworkShare(ctx context.Context, engine *AclEngine, client *ConfigClient, action *SidecarAction, decision *bridge.Signed) error {
	if !self.mailGateAbsent() {
		return self.Authorize(ctx, action, decision)
	}
	if action == nil || action.Kind != SidecarActionForward || len(action.Canonical) == 0 {
		return ErrSidecarActionInvalid
	}
	if err := self.authorizePolicy(action.Kind); err != nil {
		return err
	}
	gate, err := self.networkShareGate(ctx, engine, client)
	if err != nil {
		return err
	}
	err = gate.Authorize(ctx, action, decision)
	if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &approvalId})
	}
	return err
}

// The shares' own gate over this engine and client, reconciled once before it serves.
func (self *Sidecar) networkShareGate(ctx context.Context, engine *AclEngine, client *ConfigClient) (*ApprovalGate, error) {
	shares := &self.networkShares
	shares.lock.Lock()
	defer shares.lock.Unlock()
	if shares.engine != engine || shares.client != client {
		// the network's config was opened again under the act
		return nil, ErrApprovalNoState
	}
	if shares.gate != nil {
		return shares.gate, nil
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrApprovalNoState
	}
	gate, err := self.newApprovalGate(&ApprovalGateSources{
		Grants: engine,
		States: func() (ApprovalStates, error) {
			if self.ConfigFollower() != follower {
				return nil, ErrApprovalNoState
			}
			return follower.ApprovalStates(client)
		},
	})
	if err != nil {
		return nil, err
	}
	// a component's lookup, which gives way to one a host registers
	removeLookup := self.registerEffectLookup(SidecarActionForward, NewAclGrantFiler(self, engine).Lookup, true)
	if _, err := gate.Reconcile(ctx); err != nil {
		removeLookup()
		return nil, err
	}
	shares.gate, shares.removeLookup = gate, removeLookup
	return gate, nil
}

// Something of this network's that a share may name.
type BridgeShareCandidate struct {
	// The device that serves it, and its name in the network's config, "" for one with none.
	Host     Id     `json:"host"`
	HostName string `json:"host_name,omitempty"`
	// Its own address as a /32, or a subnet it routes.
	Prefix netip.Prefix `json:"prefix"`
	Subnet bool         `json:"subnet,omitempty"`
}

// What this network can share: each admitted device by its address, and each subnet a device routes, by host and address.
func (self *BridgeFiler) ShareCandidates(ctx context.Context) ([]*BridgeShareCandidate, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	block, err := bridgePrefixOf(view.block.GetIpv4Prefix())
	if view.block == nil || err != nil {
		return nil, nil
	}
	names := self.args.Sidecar.deviceNames()
	candidates := []*BridgeShareCandidate{}
	admitted := func(host Id) bool {
		row := view.state.SidecarRow(host)
		return row != nil && row.GetRevokedAt() == 0
	}
	for _, address := range view.ledger.Addresses() {
		if admitted(address.SidecarId) {
			candidates = append(candidates, &BridgeShareCandidate{
				Host: address.SidecarId, HostName: names[address.SidecarId], Prefix: netip.PrefixFrom(bridgeAddressOf(block.address|address.HostBits), 32),
			})
		}
	}
	for _, rule := range view.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE) {
		if !rule.Active() || rule.Route == nil || !admitted(rule.Owner) {
			continue
		}
		for _, wire := range rule.Route.GetPrefixes() {
			prefix, err := bridgePrefixOf(wire)
			// an exit is no target (CheckBridgeShareTargets), and an alias is a /17 at the widest
			if err != nil || prefix.length < 17 {
				continue
			}
			candidates = append(candidates, &BridgeShareCandidate{
				Host: rule.Owner, HostName: names[rule.Owner], Prefix: netip.PrefixFrom(bridgeAddressOf(prefix.address), int(prefix.length)), Subnet: true,
			})
		}
	}
	slices.SortFunc(candidates, func(a *BridgeShareCandidate, b *BridgeShareCandidate) int {
		if order := a.Host.Cmp(b.Host); order != 0 {
			return order
		}
		return a.Prefix.Addr().Compare(b.Prefix.Addr())
	})
	return candidates, nil
}
