//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// The computer's own unlock before another device is let in (§5.6, §5.8, §15.8; owner decision 1489), before an auth key is
// made whose devices nobody is asked about (owner decision 1611), and before this device takes its first approval key from
// a program, which could let in devices with it. What asks for it, and when, is identity_device_unlock.go's. Here is what
// the computer's answer comes to:
//
//	it can ask     the person unlocks for each device, in a prompt that says how the number begins
//	               which they compared with the device's, or its short id where none is known; and once for the key, in a
//	               prompt that says what a key can do
//	it can't       nobody at a screen, nothing that shows a prompt, no password on the account: the person's yes stands
//	               alone, as it did before, or somebody with one such computer could never add a second device
//	it asked once  a computer that ever showed its person a prompt, for whatever it was, doesn't go on without one. Where
//	               the prompt is gone, nobody is let in here until it is back; another device of the person's or a presence
//	               key of theirs lets in the device meanwhile
//	it failed      a prompt that broke is no computer without one
//
// That it asked once is kept in the keychain of every network that is open then, beside the keys which this device signs
// with. Who deletes it there deletes those too, and the device lets in nobody. It is as safe as they are and no safer: a
// program that runs as the person, and that can read ur's key store, signs with the keys and needs no ur for it, and one
// that kept a copy of the files from before the first prompt can put it back. What a program can do in any case is to act
// before the first prompt, by ending what shows it.
//
// An account on a server whose password is locked, as one that is entered with an SSH key alone, does get the prompt on
// its terminal and has no answer to it. There the person gives the account a password once (sudo passwd), or lets the
// device in on another one.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// The refusals that say that this computer has nothing to ask with, and not that the person said no.
var personUnlockNone = map[PersonUnlockReason]bool{
	PersonUnlockNoDisplay: true, PersonUnlockNoAgent: true, PersonUnlockNotSetUp: true, PersonUnlockNotInstalled: true,
	PersonUnlockNeverAsks: true, PersonUnlockUnsupported: true,
}

// Where a network's keychain says that this computer asked its person once.
const sidecarUnlockAskedName = "unlock_asked"

// The record of when the computer was last asked for its unlock.
type sidecarUnlockAsked struct {
	TimeMs int64 `json:"time_ms"`
}

// Keeps that this computer asked its person, where this network's keychain is open and doesn't say so yet.
func (self *Sidecar) keepUnlockAsked() {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return
	}
	if _, err := secrets.Get(sidecarUnlockAskedName); !errors.Is(err, ErrSidecarStoreAbsent) {
		return
	}
	encoded, err := json.Marshal(&sidecarUnlockAsked{TimeMs: self.clock.Now().UnixMilli()})
	if err == nil {
		err = secrets.Put(sidecarUnlockAskedName, encoded)
	}
	if err != nil {
		self.log.Warningf("[unlock]that this computer can ask its person was not kept: %s", err)
	}
}

// Whether this network's keychain says that this computer asked its person once. One that can't be read says yes.
func (self *Sidecar) keptUnlockAsked() bool {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return false
	}
	_, err := secrets.Get(sidecarUnlockAskedName)
	return !errors.Is(err, ErrSidecarStoreAbsent)
}

// The network as a prompt names it: as the server does, or by its id where it gave no name.
func (self *Sidecar) promptNetwork() string {
	if name := self.TokenNetworkName(); mailSecretLine(name) != "" {
		return name
	}
	if identity := self.currentIdentity(); identity != nil {
		return identity.NetworkId.String()
	}
	return ""
}

// ctx for a yes of the person's in the process that holds ur's keys and shows this desk's prompts itself: a device that
// the yes lets in takes this computer's unlock.
func (self *PersonUnlockDesk) WithDeviceUnlock(ctx context.Context) context.Context {
	return withDeviceUnlock(ctx, func(ctx context.Context, running *Sidecar, device sidecarLetIn) error {
		return askDeviceUnlock(ctx, running, []*Sidecar{running}, self, self.ask, device)
	})
}

// Whether this computer ever asked its person: at this desk, or as one of hosted's keychains says.
func (self *PersonUnlockDesk) everAsked(hosted []*Sidecar) bool {
	return self.hasAsked() || slices.ContainsFunc(hosted, func(running *Sidecar) bool { return running.keptUnlockAsked() })
}

// Asks the person, by ask, to unlock for letting device, or a key of this one, into running's network: nil once they did,
// and where this computer can't ask and none of hosted, every network that it is in, knows that it ever did.
func askDeviceUnlock(ctx context.Context, running *Sidecar, hosted []*Sidecar, desk *PersonUnlockDesk,
	ask func(ctx context.Context, prompt *PersonUnlockPrompt) error, device sidecarLetIn) error {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockDeviceAdmit, Network: running.promptNetwork()}
	switch {
	case 0 < device.authKeyCount:
		prompt.Purpose, prompt.DeviceCount = PersonUnlockAuthKey, device.authKeyCount
	case device.key:
		prompt.Purpose = PersonUnlockKeyAdd
	case len(device.number) == sidecarSafetyNumberDigitCount:
		prompt.DeviceNumber = FormatSafetyNumber(device.number)[:personUnlockNumberByteCount]
	default:
		prompt.DeviceShortId, _, _ = strings.Cut(device.deviceId.String(), "-")
	}
	err := ask(ctx, prompt)
	asked := desk.everAsked(hosted)
	if asked {
		// a network that came since the prompt learns it too
		for _, each := range hosted {
			each.keepUnlockAsked()
		}
	}
	var refusal *PersonUnlockRefusal
	if err == nil || asked || !errors.As(err, &refusal) || !personUnlockNone[refusal.Reason] {
		return err
	}
	running.log.Infof("[identity]%s on the person's yes alone, since this computer can't ask for an unlock: %s", prompt.Purpose, refusal.Reason)
	return nil
}
