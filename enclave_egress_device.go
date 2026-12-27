//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The person's own device's host of its enclaves' egress choices (DESIGN-COMPUTE §11.8; IMP-10, IMP-11): what a
// provisioning source embeds to answer EnclaveEgressHost with nothing but this device's verified state and the broker's
// view.
//
//	files      through a bridge filer over the device's own config follower, whose gate asks for each change (kind 5, or
//	           kind 20 for direct) as it does for every egress change
//	an exit    a sidecar id, a device's private name or its overlay address, as `ur bridge egress` takes them, or
//	           tag:<id>; a name that resolves to none is refused, never guessed
//	the input  asked of the running incarnation itself, over this device's own session with it, for every choice but
//	           none: what it took while its internet was off (EVIDENCE's offline_input). An incarnation that does not
//	           answer, that is not the one the settings name or that gives no report leaves it unknown, and an unknown
//	           input is never a clean one (QD-1991): a move off none is then refused, and every other move stays open
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The prefix of a choice that names an exit tag.
const enclaveEgressTagPrefix = "tag:"

// What NewEnclaveDeviceEgress takes.
type EnclaveDeviceEgressArgs struct {
	Device *Sidecar
	// The broker's own view of an enclave.
	View func(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error)
	// The running dispatcher and the client target's incarnation enrolled as, once a Hello proved it is that one
	// (EnclaveProvisionSource.RoomPeer). Nil asks no incarnation, whose input is then unknown.
	Peer func(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error)
	// Nil is DefaultEnclaveEgressSettings.
	Settings *EnclaveEgressSettings
}

// See the file header.
type EnclaveDeviceEgress struct {
	args     *EnclaveDeviceEgressArgs
	settings *EnclaveEgressSettings
	egress   *EnclaveEgress
	filer    *BridgeFiler
	store    EnclaveEgressSettingsStore
}

var _ EnclaveEgressHost = (*EnclaveDeviceEgress)(nil)

// The egress host of args.Device's enclaves. It refuses a device that follows no config yet: a source is then made
// without one, and made again once it does.
func NewEnclaveDeviceEgress(args *EnclaveDeviceEgressArgs) (*EnclaveDeviceEgress, error) {
	if args == nil || args.Device == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	follower := args.Device.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, fmt.Errorf("%w: this device follows no config yet", ErrEnclaveSettingsUnavailable)
	}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{
		Sidecar: args.Device, Config: follower.Client(), Heads: follower.Heads(), AclLocal: follower.AclLocal,
	})
	if err != nil {
		return nil, err
	}
	store, err := args.Device.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	return newEnclaveDeviceEgress(args, filer, store)
}

// The device's egress over store, refused without a view of the enclaves; nil settings take the defaults.
func newEnclaveDeviceEgress(args *EnclaveDeviceEgressArgs, filer *BridgeFiler, store EnclaveEgressSettingsStore) (*EnclaveDeviceEgress, error) {
	if args.View == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: args.Device, Filer: filer, Settings: store})
	if err != nil {
		return nil, err
	}
	self := &EnclaveDeviceEgress{args: args, settings: args.Settings, egress: egress, filer: filer, store: store}
	if self.settings == nil {
		self.settings = DefaultEnclaveEgressSettings()
	}
	return self, nil
}

// See EnclaveEgressHost.
func (self *EnclaveDeviceEgress) DeviceEgress() *EnclaveEgress {
	if self == nil {
		return nil
	}
	return self.egress
}

// See EnclaveEgressHost and the file header.
func (self *EnclaveDeviceEgress) ObserveEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget, choice string) (*EnclaveEgressObservation, error) {
	identity := self.args.Device.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	facts := &EnclaveEgressObservation{NetworkId: identity.NetworkId, Target: target, Choice: choice}
	switch EnclaveEgressMode(choice) {
	case EnclaveEgressNone, EnclaveEgressAuto, EnclaveEgressDirect:
	default:
		exitTag, isTag := strings.CutPrefix(choice, enclaveEgressTagPrefix)
		if isTag {
			tagId, err := ParseId(exitTag)
			if err != nil {
				return nil, fmt.Errorf("%w: an exit tag is tag:<id>", ErrEnclaveEgressRefused)
			}
			facts.ExitTagId = tagId
			break
		}
		exitId, err := ParseId(choice)
		if err != nil {
			if exitId, err = self.filer.ResolvePeer(ctx, choice); err != nil {
				return nil, fmt.Errorf("%w: no device of this network is the exit %q names: %w", ErrEnclaveEgressRefused, choice, err)
			}
		}
		facts.ExitSidecarId = exitId
	}
	view, err := self.args.View(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	facts.View = view
	if EnclaveEgressMode(choice) != EnclaveEgressNone {
		switch self.offlineInput(ctx, target) {
		case protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_NONE:
			facts.InputKnown = true
		case protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_TAKEN:
			facts.InputKnown, facts.TookTainted = true, true
		}
	}
	return facts, ctx.Err()
}

// The word of target's running incarnation on its offline input, no report where none that holds came. The session it
// comes over proves the sidecar the config admitted as that incarnation, and the bootstrap beside it the boot this
// member's settings hold for it.
func (self *EnclaveDeviceEgress) offlineInput(ctx context.Context, target EnclaveLifecycleTarget) protocol.EnclaveOfflineInput {
	const none = protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_UNSPECIFIED
	if self.args.Peer == nil {
		return none
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.InputReportTimeout)
	defer cancel()
	read, err := self.store.Read(ctx, target.EnclaveId)
	if err != nil || read == nil || read.File == nil {
		return none
	}
	incarnation := read.File.Incarnation(target.Incarnation)
	if incarnation == nil || len(incarnation.Bootstrap) == 0 {
		return none
	}
	link, clientId, err := self.args.Peer(ctx, target)
	if err != nil || link == nil || clientId == (Id{}) {
		return none
	}
	peer, ok := link.PeerIdentity(clientId)
	if !ok || peer == nil || peer.SidecarId != target.SidecarId {
		return none
	}
	nonce := make([]byte, DefaultEnclaveFormatSettings().NonceByteCount)
	if _, err := rand.Read(nonce); err != nil {
		return none
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce, OfflineInput: true})
	if err != nil {
		return none
	}
	raw, err := link.Call(ctx, clientId, protocol.MessageType_EVIDENCE, body, nil)
	if err != nil {
		return none
	}
	result := &protocol.EnclaveEvidenceResult{}
	after, ok := link.PeerIdentity(clientId)
	if !ok || !samePeerIdentity(peer, after) || !enclaveReadCanonical(raw, result) || !bytes.Equal(result.GetBootstrap(), incarnation.Bootstrap) {
		return none
	}
	return result.GetOfflineInput()
}
