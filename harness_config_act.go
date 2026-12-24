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
//	never for    a refusal, a store that is away, or an answer of any kind while the attempt's config still stands
//	ends with    ctx, and the app's or the daemon's lock: what a person asked for before it does not go on after it
//	once         a push whose answer was lost may have landed: the next attempt finds its edit in the file and writes
//	             nothing (harnessChangeOnce)
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// A person's config write that found the network's config still moving at the end of its wait. Nothing it wrote is known
// to stand.
var ErrHarnessConfigMoving = errors.New("this device is still taking in a change to your network, try again in a moment")

// One attempt at a person's write. stands checks that the config the attempt was bound to still stands, nil where the
// attempt found none to be bound to.
type harnessConfigAttempt func() (stands func() error, err error)

// Runs attempt until it ends for another reason than a config that moved on, as the file header says.
func (self *Sidecar) harnessConfigAct(ctx context.Context, attempt harnessConfigAttempt) error {
	settings := self.settings.ModelsKey
	if settings == nil {
		settings = DefaultModelsKeySettings()
	}
	clock := self.settings.ClockOrReal()
	var locked <-chan struct{}
	if self.instance != nil {
		_, locked = self.instance.State()
	}
	var timeout <-chan time.Time
	for {
		stands, err := attempt()
		if err == nil || ctx.Err() != nil || settings.ConfigWriteMovedTimeout <= 0 || !self.harnessConfigMoved(stands, err) {
			return err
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
	// the attempt's own context ends with its config's follower
	if !errors.Is(err, ErrHarnessConfigUnavailable) && !errors.Is(err, context.Canceled) {
		return false
	}
	if stands == nil {
		return self.safetyApprovalIdentity() != nil
	}
	return errors.Is(stands(), ErrHarnessConfigUnavailable)
}

// Change for an act of several attempts: once it has given its edits, a file that holds them all needs none.
func harnessChangeOnce(change MemberHarnessConfigChange) MemberHarnessConfigChange {
	var given []*MemberHarnessConfigEdit
	return func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if len(given) != 0 && harnessConfigHolds(config, given) {
			return nil, nil
		}
		edits, err := change(config)
		if err == nil && len(edits) != 0 {
			given = edits
		}
		return edits, err
	}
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
