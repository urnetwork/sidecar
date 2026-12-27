// The unlock of the computer before a person's yes lets in a device (§5.6, §5.8; owner decision 1489). A confirmation is
// any program's to send, and a device that is let in may answer for the person from then on. So a caller on a computer
// carries an asker in the context of the yes (withDeviceUnlock), and what signs asks it:
//
//	what     the statement that admits a device or confirms one for its person: an admission, its proposal or cosign, an
//	         OwnerConfirm and a pairing's admission. A no, a revocation and a dismissal ask nothing. So does this
//	         device's first presence key where a program brings it (beforeOwnKey), since the key lets in devices then
//	when     once the act is built and before anything is signed or answered to a remote-mode app, and only where the log
//	         asks for no presence key: where it does, the key's answer is the person's yes, and nobody is asked twice
//	again    what the yes was for is judged once more after the prompt, which can stand for minutes. A request that is no
//	         longer open says so, and not that the person refused (ErrSidecarActPresence)
//
// A phone and a page carry none: there the key or the passkey is what the person answers with. How a computer asks, and
// what it does where it can't, is person_unlock_device.go's.

package sidecar

import (
	"context"
	"fmt"
)

// The device that a yes lets in, or this device's own first presence key.
type sidecarLetIn struct {
	deviceId Id
	// a key of this device rather than another device
	key bool
	// the safety number or the pairing number that the person compared, 60 digits, empty where none is known
	number string
}

// Asks the person at this computer before device is let into running's network: nil for a yes that goes on, an error that
// signs nothing.
type sidecarDeviceUnlock func(ctx context.Context, running *Sidecar, device sidecarLetIn) error

// The context keys of a caller's asker, and of the one act it stands before.
type sidecarDeviceUnlockKey struct{}
type sidecarActUnlockKey struct{}

// ctx, with ask asked before any act under it lets in a device.
func withDeviceUnlock(ctx context.Context, ask sidecarDeviceUnlock) context.Context {
	return context.WithValue(ctx, sidecarDeviceUnlockKey{}, ask)
}

// ctx for the acts of one yes that lets in device, for which a caller's asker is asked once. judge, nil for none, says
// after the prompt whether the yes still stands. ctx itself where the caller carries no asker.
func (self *Sidecar) letsInDevice(ctx context.Context, device sidecarLetIn, judge func() error) context.Context {
	before, _ := ctx.Value(sidecarActUnlockKey{}).(func() error)
	if before == nil {
		ask, _ := ctx.Value(sidecarDeviceUnlockKey{}).(sidecarDeviceUnlock)
		if ask == nil {
			return ctx
		}
		asked, asking := false, ctx
		before = func() error {
			if asked {
				return nil
			}
			if err := ask(asking, self, device); err != nil {
				return fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
			}
			asked = true
			return nil
		}
	}
	return context.WithValue(ctx, sidecarActUnlockKey{}, func() error {
		if err := before(); err != nil || judge == nil {
			return err
		}
		return judge()
	})
}

// ctx for registering a presence key that a program brought to this device, once a caller's asker was asked where the log
// asks for no other key of this device's. It asks before the key proves itself, and what signs asks again only where this
// device's last key went meanwhile.
func (self *Sidecar) beforeOwnKey(ctx context.Context) (context.Context, error) {
	authority, identity, _, err := self.presenceStanding()
	if err != nil {
		return nil, err
	}
	ctx = self.letsInDevice(ctx, sidecarLetIn{deviceId: identity.SidecarId, key: true}, nil)
	if len(authority.LiveKeys(identity.SidecarId)) == 0 {
		if err := askActUnlock(ctx); err != nil {
			return nil, err
		}
	}
	return ctx, nil
}

// Asks what ctx carries for an act that is built and that the log asks no presence key for. ErrSidecarActPresence where the
// person didn't unlock, else why the yes no longer stands.
func askActUnlock(ctx context.Context) error {
	if ask, ok := ctx.Value(sidecarActUnlockKey{}).(func() error); ok {
		return ask()
	}
	return nil
}
