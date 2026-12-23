//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The person's own device's host of its enclaves' egress choices (DESIGN-COMPUTE §11.8; IMP-10, IMP-11): what a
// provisioning source embeds to answer EnclaveEgressHost with nothing but this device's verified state and the broker's
// view.
//
//	files      through a bridge filer over the device's own config follower, whose gate asks for each change (kind 5, or
//	           kind 20 for direct) as it does for every egress change
//	an exit    a sidecar id, a device's private name or its overlay address, as `ur bridge egress` takes them, or
//	           tag:<id>; a name that resolves to none is refused, never guessed
//	the input  reported as unknown: no call yet carries an enclave's own word on whether it took untrusted input while its
//	           internet was off, and a missing report is never a clean one (QD-1991). So a move off none is refused with
//	           that reason, and every other move is open
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The prefix of a choice that names an exit tag.
const enclaveEgressTagPrefix = "tag:"

// See the file header.
type EnclaveDeviceEgress struct {
	device *Sidecar
	egress *EnclaveEgress
	filer  *BridgeFiler
	view   func(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error)
}

var _ EnclaveEgressHost = (*EnclaveDeviceEgress)(nil)

// The egress host of device's enclaves, view the broker's own view of one. It refuses a device that follows no config
// yet: a source is then made without one, and made again once it does.
func NewEnclaveDeviceEgress(device *Sidecar, view func(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error)) (*EnclaveDeviceEgress, error) {
	if device == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	follower := device.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, fmt.Errorf("%w: this device follows no config yet", ErrEnclaveSettingsUnavailable)
	}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{
		Sidecar: device, Config: follower.Client(), Heads: follower.Heads(), AclLocal: follower.AclLocal,
	})
	if err != nil {
		return nil, err
	}
	store, err := device.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	return newEnclaveDeviceEgress(device, filer, store, view)
}

func newEnclaveDeviceEgress(device *Sidecar, filer *BridgeFiler, store EnclaveEgressSettingsStore, view func(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error)) (*EnclaveDeviceEgress, error) {
	if view == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: device, Filer: filer, Settings: store})
	if err != nil {
		return nil, err
	}
	return &EnclaveDeviceEgress{device: device, egress: egress, filer: filer, view: view}, nil
}

// See EnclaveEgressHost.
func (self *EnclaveDeviceEgress) DeviceEgress() *EnclaveEgress {
	return self.egress
}

// See EnclaveEgressHost and the file header.
func (self *EnclaveDeviceEgress) ObserveEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget, choice string) (*EnclaveEgressObservation, error) {
	identity := self.device.currentIdentity()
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
	view, err := self.view(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	facts.View = view
	return facts, ctx.Err()
}
