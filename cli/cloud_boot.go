// The serial record of a cloud VM's first enrollment (D-CORE-26, D-TEAM-40).
// Only the enrolling daemon may publish it, before it starts accepting commands.
// The wizard verifies the identity binding and decides admission separately.

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	errCloudBootConsoleIdentity = errors.New("cloud boot requires the first enrollment bound to its invite")
	errCloudBootConsoleDevice   = errors.New("cloud boot requires a serial device")
	errCloudBootConsoleWrite    = errors.New("could not write the cloud boot record")
	errCloudBootConsoleClaimed  = errors.New("the cloud boot record was already attempted")
)

// The image names its serial port. Only a direct entry in /dev is accepted.
type cloudBootConsoleSettings struct {
	DevicePath string
	// Bound on the run loop adopting the persisted identity. Non-positive refuses the write.
	IdentityWait time.Duration
}

// The first serial port on the standard Linux image.
func defaultCloudBootConsoleSettings() *cloudBootConsoleSettings {
	return &cloudBootConsoleSettings{
		DevicePath:   "/dev/ttyS0",
		IdentityWait: 30 * time.Second,
	}
}

// The public identity and lifecycle of the daemon's newly enrolled Sidecar.
type cloudBootConsoleTarget interface {
	AddEventCallback(sidecar.SidecarEventFunction) func()
	Status() sidecar.SidecarStatus
	Identity() *sidecar.SidecarIdentity
	Anchor() (*sidecar.SidecarAnchor, error)
	Admitted() bool
}

// The parser takes the id without dashes and the ungrouped digits returned by SafetyNumber.
func cloudBootConsoleLine(id sidecar.Id, safety string) []byte {
	return []byte("ur-cloud-v1 boot sidecar_id=" + hex.EncodeToString(id[:]) + " safety=" + safety + "\n")
}

// Called after a successful enrollment has erased the bearer. Require the persisted invite anchor,
// including its head, and derive both fields from the same identity snapshot.
func (self *cloudBootMetadataInvite) writeCloudBootConsole(ctx context.Context, target cloudBootConsoleTarget, record sidecar.SidecarNetworkRecord,
	settings *cloudBootConsoleSettings, write func(string, []byte) (int, error)) error {
	if self == nil || self.credential == nil || self.credential.AuthKey != "" || self.credential.Anchor == nil || target == nil {
		return errCloudBootConsoleIdentity
	}
	if self.consoleClaimed.Load() {
		return errCloudBootConsoleClaimed
	}
	if settings == nil {
		settings = defaultCloudBootConsoleSettings()
	}
	device := settings.DevicePath
	if settings.IdentityWait <= 0 || write == nil || path.Dir(device) != "/dev" ||
		path.Clean(device) != device || strings.ContainsRune(device, 0) {
		return errCloudBootConsoleDevice
	}

	if record.Generation != 1 || record.Child || record.ReplaceRequired || record.ParentClientId != (sidecar.Id{}) ||
		record.SidecarId == (sidecar.Id{}) || record.NetworkId == (sidecar.Id{}) || record.ClientId == (sidecar.Id{}) {
		return errCloudBootConsoleIdentity
	}

	// Enroll wakes the run loop after persisting the record. Subscribe before checking to catch
	// that transition even when it races the first status read. An offline client suffices.
	ctx, cancel := context.WithTimeout(ctx, settings.IdentityWait)
	defer cancel()
	changed := make(chan struct{}, 1)
	remove := target.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind == sidecar.SidecarEventState {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	defer remove()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		status := target.Status()
		if status.State == sidecar.SidecarStateOffline || status.State == sidecar.SidecarStateOnline {
			if status.Generation != record.Generation {
				return errCloudBootConsoleIdentity
			}
			break
		}
		if status.State != sidecar.SidecarStateUnenrolled || status.Reason != "" {
			return errCloudBootConsoleIdentity
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
	identity := target.Identity()
	// the key's hash takes any bytes, so its length is checked here (bridge.SigningKeyHash)
	if identity == nil || identity.Generation != record.Generation || identity.SidecarId != record.SidecarId ||
		identity.NetworkId != record.NetworkId || identity.ClientId != record.ClientId ||
		len(identity.IdentityPublicKey) != bridge.SigningPublicKeySize {
		return errCloudBootConsoleIdentity
	}
	pin := self.credential.Anchor
	anchor, err := target.Anchor()
	if err != nil || anchor == nil || anchor.Head == nil || anchor.Source != sidecar.SidecarAnchorInvite ||
		!bytes.Equal(anchor.GenesisSha256, pin.GenesisSha256) || pin.HeadVersion == 0 ||
		anchor.Head.GetVersion() != pin.HeadVersion || len(pin.HeadChain) != sha256.Size ||
		!bytes.Equal(anchor.Head.GetChain(), pin.HeadChain) {
		return errCloudBootConsoleIdentity
	}
	// The wizard's admitter hashes the binding's key the same way (OpenCloudIndexerAdmission).
	safety, err := sidecar.SafetyNumber(anchor.GenesisSha256, bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil {
		return errCloudBootConsoleIdentity
	}

	status := target.Status()
	if status.Generation != record.Generation || target.Admitted() ||
		(status.State != sidecar.SidecarStateOffline && status.State != sidecar.SidecarStateOnline) {
		return errCloudBootConsoleIdentity
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	line := cloudBootConsoleLine(identity.SidecarId, safety)
	if !self.consoleClaimed.CompareAndSwap(false, true) {
		return errCloudBootConsoleClaimed
	}
	if count, err := write(device, line); err != nil || count != len(line) {
		return errCloudBootConsoleWrite
	}
	return nil
}
