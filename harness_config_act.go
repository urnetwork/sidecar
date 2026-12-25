//go:build !ios_extension && !sidecar_http && !js

// A person's own write into their harness config (the standing instructions, the parallel and deadline defaults, the
// approvals mode) while the network's config moves on. Every statement any of the network's devices posts moves it, a
// wrap of the very vault's key among them, seconds after a device joined or a repo was made. One attempt is bound to one
// verified config from its read to its last send, so a statement that lands inside it ends the attempt.
//
//	begins anew  the whole attempt, from the owner on: the rights, the vault and the file are judged under the config
//	             that stands now, and signed under its pin. No pin carries over
//	waits        up to ModelsKeySettings.ConfigWriteMovedTimeout in all, looking every ConfigWriteMovedInterval. Past it
//	             ErrHarnessConfigMoving, with the words for a person
//	never for    a refusal, the device's own removal among them, a store that is away, or an answer of any kind while the
//	             attempt's config still stands
//	ends with    ctx, and the app's or the daemon's lock: what a person asked for before it does not go on after it. So
//	             does a device that is another network's by then: the change was made in the one it began in
//	once         a push whose answer was lost may have landed: the next attempt finds its edit in the file and writes
//	             nothing. Nor does it write over what another device wrote since (harnessConfigAct.change). An attempt
//	             that sent nothing, or whose push the store refused, landed nothing, and however often the file was
//	             written since, the next one writes
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// A person's config write that found the network's config still moving at the end of its wait. Nothing it wrote is known
// to stand.
var ErrHarnessConfigMoving = errors.New("this device is still taking in a change to your network, try again in a moment")

// One person's write over its attempts.
type harnessConfigAct struct {
	// the device as the write began, nil where it had no identity
	identity *SidecarIdentity
	// what the person is told where another device wrote the setting since
	changed error
	apply   MemberHarnessConfigChange
	// the edits apply last gave, none before, and the path's version they were to be made on
	given []*MemberHarnessConfigEdit
	base  uint64
	// a push of the edits given last was handed to the store and not refused (safetyApprovalScope.sent)
	sent atomic.Bool
	// the version that the push of an attempt that ended was to be made on, with no word on whether it landed, or lands
	// yet; nil for none
	unanswered *uint64
}

// One attempt at a person's write. stands checks that the config the attempt was bound to still stands, nil where the
// attempt found none to be bound to.
type harnessConfigAttempt func(act *harnessConfigAct) (stands func() error, err error)

// Runs attempt until it ends for another reason than a config that moved on, as the file header says. apply gives the
// edits and changed is the refusal where another device wrote the same setting meanwhile.
func (self *Sidecar) harnessConfigAct(ctx context.Context, apply MemberHarnessConfigChange, changed error, attempt harnessConfigAttempt) error {
	settings := self.settings.ModelsKey
	if settings == nil {
		settings = DefaultModelsKeySettings()
	}
	act := &harnessConfigAct{identity: self.safetyApprovalIdentity(), changed: changed, apply: apply}
	clock := self.settings.ClockOrReal()
	var locked <-chan struct{}
	if self.instance != nil {
		_, locked = self.instance.State()
	}
	var timeout <-chan time.Time
	for {
		if act.sent.Swap(false) {
			base := act.base
			act.unanswered = &base
		}
		stands, err := attempt(act)
		if err == nil || ctx.Err() != nil || settings.ConfigWriteMovedTimeout <= 0 || !self.harnessConfigMoved(stands, err) {
			return err
		}
		if identity := self.safetyApprovalIdentity(); identity != nil && authorityRemoved(self.authority(), identity.SidecarId) {
			// what moved the config on took this device's right with it, which no wait brings back
			return fmt.Errorf("%w: this device was removed from the network: %w", ErrHarnessConfigRefused, err)
		}
		select {
		case <-locked:
			return err
		default:
		}
		if timeout == nil {
			timeout = clock.After(settings.ConfigWriteMovedTimeout)
			if stands != nil {
				// another config stands already
				continue
			}
		}
		select {
		case <-clock.After(settings.ConfigWriteMovedInterval):
		case <-locked:
			return err
		case <-timeout:
			return fmt.Errorf("%w: %w", ErrHarnessConfigMoving, err)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Whether err is an attempt's end by a config that moved on, or that does not stand on an enrolled device just now. An
// attempt whose config still stands failed for a reason of its own.
func (self *Sidecar) harnessConfigMoved(stands func() error, err error) bool {
	// no move of the config by itself consents to this device: its person does
	if errors.Is(err, ErrDeviceUnconsented) {
		return false
	}
	// the attempt's own context ends with its config's follower
	if !errors.Is(err, ErrHarnessConfigUnavailable) && !errors.Is(err, context.Canceled) {
		return false
	}
	if stands == nil {
		return self.safetyApprovalIdentity() != nil
	}
	return errors.Is(stands(), ErrHarnessConfigUnavailable)
}

// Refuses an attempt bound to identity where the write began on another device identity or in another network.
func (self *harnessConfigAct) owns(identity *SidecarIdentity) error {
	if self.identity == nil || identity.NetworkId != self.identity.NetworkId || identity.SidecarId != self.identity.SidecarId {
		return fmt.Errorf("%w: this device left the network the change was made in", ErrHarnessConfigRefused)
	}
	return nil
}

// The edits to make on the file as an attempt reads it, a MemberHarnessConfigChange. A file that holds those of an
// earlier attempt needs none. The push of an attempt that ended may have landed, one version past the file it was made
// on: a file two versions past it or more that does not hold the edits may have held them and been written again by a
// person at another device, even back to what it was, so the write ends there rather than undo a newer one.
func (self *harnessConfigAct) change(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
	if self.given != nil && harnessConfigHolds(config, self.given) {
		return nil, nil
	}
	if self.unanswered != nil {
		if *self.unanswered+1 < config.base {
			return nil, self.changed
		}
		if *self.unanswered < config.base {
			// another device's write is the version it was to land as, so it landed nowhere
			self.unanswered = nil
		}
	}
	edits, err := self.apply(config)
	if err == nil && len(edits) != 0 {
		self.given, self.base = edits, config.base
		self.sent.Store(false)
	}
	return edits, err
}

// Whether the file reads as it would after the edits.
func harnessConfigHolds(config *MemberHarnessConfigRead, edits []*MemberHarnessConfigEdit) bool {
	for _, edit := range edits {
		value, held := config.Key(edit.Path...)
		if held != (edit.Value != nil) {
			return false
		}
		if !held {
			continue
		}
		var have, want bytes.Buffer
		if json.Compact(&have, value) != nil || json.Compact(&want, edit.Value) != nil || !bytes.Equal(have.Bytes(), want.Bytes()) {
			return false
		}
	}
	return true
}
