//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The room host's side of an enclave's egress (DESIGN-COMPUTE §11.8; EnclaveEgressHost): this device's own filer, over
// the config that it follows now, and what a review states of the running incarnation: the broker's view, the exit that a
// person named, and the daemon's own word on whether it took untrusted input while it had no internet (§7.10). A room
// that can't be asked leaves the last unknown: its egress can still be closed, and none can't be left.

package sidecar

import (
	"bytes"
	"context"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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

// This device's acts on its member's enclaves, made with the host.
func newEnclaveRoomEgress(device *Sidecar, store *EnclaveSettingsStore) (*EnclaveEgress, *BridgeFiler, error) {
	config := &enclaveRoomConfig{device: device}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: device, Config: config, Heads: config, Log: device.log})
	if err != nil {
		return nil, nil, err
	}
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: device, Filer: filer, Settings: store})
	if err != nil {
		return nil, nil, err
	}
	return egress, filer, nil
}

func (self *enclaveRoomHost) DeviceEgress() *EnclaveEgress { return self.egress }

func (self *enclaveRoomHost) ObserveEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget, choice string) (*EnclaveEgressObservation, error) {
	read, _, err := self.room(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	identity := self.device.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	facts := &EnclaveEgressObservation{NetworkId: identity.NetworkId, Target: target, Choice: choice}
	if err := self.egressExit(ctx, facts); err != nil {
		return nil, err
	}
	if facts.View, err = self.client.Get(ctx, target.EnclaveId); err != nil {
		return nil, err
	}
	if incarnation := read.File.Incarnation(target.Incarnation); incarnation != nil {
		facts.InputKnown, facts.TookTainted = self.tookTainted(ctx, target, incarnation.Bootstrap)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return facts, nil
}

// The exit that a choice names: a tag by its id, or a device by its name or address in the network. The words for a mode
// name none, and a review refuses a choice that is neither.
func (self *enclaveRoomHost) egressExit(ctx context.Context, facts *EnclaveEgressObservation) error {
	switch EnclaveEgressMode(facts.Choice) {
	case EnclaveEgressAuto, EnclaveEgressNone, EnclaveEgressDirect, EnclaveEgressExits:
		return nil
	}
	name, tag := strings.CutPrefix(facts.Choice, "tag:")
	var err error
	if tag {
		facts.ExitTagId, err = ParseId(name)
	} else {
		facts.ExitSidecarId, err = self.filer.ResolvePeer(ctx, name)
	}
	if err != nil {
		return ErrEnclaveEgressRefused
	}
	return nil
}

// Whether the incarnation's daemon says of itself, on this device's private connection to it, that it took untrusted
// input while it had no internet. The first answer is false for anything but its own word.
func (self *enclaveRoomHost) tookTainted(ctx context.Context, target EnclaveLifecycleTarget, bootstrap []byte) (bool, bool) {
	ctx, cancel := context.WithTimeout(ctx, self.store.settings.ReadinessPollTimeout)
	defer cancel()
	link, clientId, err := self.RoomPeer(ctx, target)
	if err != nil {
		return false, false
	}
	verifier, err := self.device.EnclaveVerifier()
	if err != nil {
		return false, false
	}
	nonce, err := verifier.Nonce()
	if err != nil {
		return false, false
	}
	return enclaveInputReport(ctx, link, clientId, nonce, bootstrap, func(peer *SubprotocolPeerIdentity) bool {
		state, err := self.device.verifiedConfigState()
		return err == nil && state != nil && self.admits(target) && peer.SidecarId == target.SidecarId &&
			state.IdentityKeyMatches(target.SidecarId, peer.IdentityPublicKey)
	})
}

// Asks the peer behind clientId for its evidence on nonce, and answers what it says of its input where admits takes the
// peer and the answer is of the incarnation that bootstrap started.
func enclaveInputReport(ctx context.Context, link *Subprotocol, clientId Id, nonce []byte, bootstrap []byte, admits func(peer *SubprotocolPeerIdentity) bool) (bool, bool) {
	peer, ok := link.PeerIdentity(clientId)
	if !ok || peer == nil || !admits(peer) {
		return false, false
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
	if err != nil {
		return false, false
	}
	raw, err := link.Call(ctx, clientId, protocol.MessageType_EVIDENCE, body, nil)
	if err != nil {
		return false, false
	}
	result := &protocol.EnclaveEvidenceResult{}
	after, ok := link.PeerIdentity(clientId)
	if !ok || !samePeerIdentity(peer, after) || !enclaveReadCanonical(raw, result) || !bytes.Equal(result.GetBootstrap(), bootstrap) {
		return false, false
	}
	return result.GetInputKnown(), result.GetInputKnown() && result.GetTookTainted()
}
