//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The room host's side of an enclave's egress (DESIGN-COMPUTE §11.8; EnclaveDeviceEgress): this device's own filer, over
// the config that it follows now, and the running incarnation's own word on what it took in while it had no internet
// (§7.10), from a peer that the config admits alone.

package sidecar

import (
	"context"
	"errors"
)

var _ EnclaveEgressHost = (*enclaveRoomHost)(nil)

// The network's config as this device follows it at each use, so that a filer outlives a follower that is replaced.
type enclaveRoomConfig struct{ device *Sidecar }

var (
	_ BridgeFilerConfig = (*enclaveRoomConfig)(nil)
	_ ConfigHeadReader  = (*enclaveRoomConfig)(nil)
)

// The follower while its client stands on one history, nil otherwise.
func (self *enclaveRoomConfig) standing() (*SidecarConfigFollower, *ConfigClient) {
	follower := self.device.ConfigFollower()
	if follower == nil {
		return nil, nil
	}
	client := follower.Client()
	if client == nil || client.Fork() != nil {
		return nil, nil
	}
	return follower, client
}

func (self *enclaveRoomConfig) State() *ConfigState {
	_, client := self.standing()
	if client == nil {
		return nil
	}
	return client.State()
}

func (self *enclaveRoomConfig) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	_, client := self.standing()
	if client == nil {
		return nil, ErrBridgeFileNoState
	}
	return client.WaitFor(ctx, n)
}

func (self *enclaveRoomConfig) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	follower, _ := self.standing()
	if follower == nil || follower.Heads() == nil {
		return nil, ErrBridgeFileNoState
	}
	return follower.Heads().ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// The device's host of its enclaves' egress choices for host, its incarnations asked as egressPeer finds them.
func newEnclaveRoomEgress(host *enclaveRoomHost) (*EnclaveDeviceEgress, error) {
	config := &enclaveRoomConfig{device: host.device}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: host.device, Config: config, Heads: config, Log: host.device.log})
	if err != nil {
		return nil, err
	}
	return newEnclaveDeviceEgress(&EnclaveDeviceEgressArgs{Device: host.device, View: host.client.Get, Peer: host.egressPeer}, filer, host.store)
}

// See RoomPeer: only a peer that the verified state admits as target's incarnation now, by the key it holds for it, is
// asked for a word of its input.
func (self *enclaveRoomHost) egressPeer(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error) {
	link, clientId, err := self.RoomPeer(ctx, target)
	if err != nil {
		return nil, Id{}, err
	}
	peer, ok := link.PeerIdentity(clientId)
	state, err := self.device.verifiedConfigState()
	if err != nil || state == nil || !ok || peer == nil || !self.admits(target) || peer.SidecarId != target.SidecarId ||
		!state.IdentityKeyMatches(target.SidecarId, peer.IdentityPublicKey) {
		return nil, Id{}, errors.Join(ErrEnclaveAdmitSigner, err)
	}
	return link, clientId, nil
}
