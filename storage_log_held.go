//go:build !sidecar_http && !ios_extension

// A log held for a new holder that has a restart to prove (owner decision 1620): the new holder is an enclave, and nothing
// goes there before its disk has opened again after a restart. Between the two, neither store appends:
//
//	hold       the new holder asks as for any handover (PostConfigHandoff), and where HandoffHolds says so the log is held at
//	           the tip asked for: each append answers 503 unavailable, reads go on, and nobody follows anywhere, since the
//	           answer names no holder
//	restarts   the new holder keeps the log arriving, with the mark that its restart is due. It takes nothing but what
//	           opens it again: FinishRestart takes both marks away, called with the reopening that an Owner signed for this
//	           very log, and never by itself
//	go on      ContinueHeld ends the hold as if nothing had been asked. Whoever calls it knows that no reopening was signed
//	           for the log, or that the disk it would open is gone
//	end        MoveHeld writes what the new holder's log added since the hold into this one, so that every device reads here
//	           which device it goes on at, and stops this log for that device. A cut between the two finds the entries
//	           written, which no hold can be taken back from, and goes on
//
// Safe for concurrent use, as the sequencer is.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The log takes no entry until its new holder has restarted, or the move is taken back.
	ErrConfigLogHeld = errors.New("the log is held until the store it moves to has restarted")
	// The log went on past the entry it was held at, so it isn't held any more, or its new holder's entries stand in it.
	ErrConfigHeldPast = errors.New("the log is past the entry it was held at")
)

// The hold on the log, nil for none.
func (self *ConfigSequencer) HeldFor(ctx context.Context, id Id) (*ConfigSequencerHandoff, error) {
	checkpoint, err := self.checkpointNow(ctx, id)
	if err != nil || checkpoint.Held == nil {
		return nil, err
	}
	held := *checkpoint.Held
	return &held, nil
}

// Whether the log arrived here, its former holder holds it, and this store's restart is due.
func (self *ConfigSequencer) RestartDue(ctx context.Context, id Id) (bool, error) {
	checkpoint, err := self.checkpointNow(ctx, id)
	return checkpoint.Arriving != nil && checkpoint.Restarts, err
}

// Marks the arriving log, whose tip its former holder holds, and answers its state.
func (self *ConfigSequencer) awaitRestart(ctx context.Context, id Id, tip *bridge.AuthPin) (*ConfigState, error) {
	return self.changeArriving(ctx, id, func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error {
		if !equalConfigAdoptionPin(checkpoint.Arriving, tip) || !equalConfigAdoptionPin(network.log.Pin(), tip) {
			return ErrConfigAdoptDisagrees
		}
		checkpoint.Restarts = true
		return nil
	})
}

// The former holder doesn't hold the log any more, or never did: the mark goes, and the log goes on arriving.
func (self *ConfigSequencer) dropRestart(ctx context.Context, id Id) error {
	if due, err := self.RestartDue(ctx, id); err != nil || !due {
		return err
	}
	_, err := self.changeArriving(ctx, id, func(_ *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error {
		checkpoint.Restarts = false
		return nil
	})
	return err
}

// Goes on with the log that waits for this store's restart, once an Owner's signed reopening was judged against it: the
// caller appends that one's statements next. A log that doesn't arrive stays as it is, and one whose former holder doesn't
// hold it is refused.
func (self *ConfigSequencer) FinishRestart(ctx context.Context, id Id) error {
	checkpoint, err := self.checkpointNow(ctx, id)
	if err != nil {
		return err
	}
	if checkpoint.Arriving == nil {
		return checkpoint.refusal()
	}
	_, err = self.changeArriving(ctx, id, func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error {
		if !checkpoint.Restarts {
			return checkpoint.refusal()
		}
		if !equalConfigAdoptionPin(checkpoint.Arriving, network.log.Pin()) {
			return ErrConfigAdoptDisagrees
		}
		checkpoint.Arriving, checkpoint.Restarts, checkpoint.Moved = nil, false, nil
		return nil
	})
	return err
}

// Changes the checkpoint of a log that arrives, under its gate.
func (self *ConfigSequencer) changeArriving(ctx context.Context, id Id, change func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error) (*ConfigState, error) {
	return self.changeHeld(ctx, id, func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error {
		if checkpoint.Arriving == nil {
			return ErrConfigAdoptDisagrees
		}
		return change(network, checkpoint)
	})
}

// Changes the network's held log in durable control, by change. Refused where there is none.
func (self *ConfigSequencer) changeHeld(ctx context.Context, id Id, change func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error) (*ConfigState, error) {
	if self.settings.Control == nil {
		return nil, errors.New("a held log requires durable control")
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, err
	}
	checkpoint := network.checkpoint
	if checkpoint.restoring() {
		return nil, configSequencerRestoreRequired()
	}
	if err := self.catchUp(ctx, network); err != nil {
		return nil, err
	}
	if network.log == nil {
		return nil, ErrConfigAdoptDisagrees
	}
	if err := change(network, &checkpoint); err != nil {
		return nil, err
	}
	return network.log.State(), self.checkpointWrite(ctx, network, checkpoint)
}

// Ends the hold of migrationId (the file header's go on row): nil where nothing is held.
func (self *ConfigSequencer) ContinueHeld(ctx context.Context, id Id, migrationId Id) error {
	held, err := self.HeldFor(ctx, id)
	if err != nil || held == nil {
		return err
	}
	_, err = self.changeHeld(ctx, id, func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error {
		switch {
		case checkpoint.Held == nil:
			return nil
		case checkpoint.Held.MigrationId != migrationId:
			return fmt.Errorf("%w: by another move", ErrConfigLogHeld)
		case !equalConfigAdoptionPin(checkpoint.Held.Tip, network.log.Pin()):
			return ErrConfigHeldPast
		}
		checkpoint.Held = nil
		return nil
	})
	return err
}

// Ends the hold with the log at holderId, a later one than it was held for (the file header's end row). tail is the new
// holder's log from the held tip to an entry that names holderId, verified as this log's continuation; nil where this
// store has it already. Again it does nothing.
func (self *ConfigSequencer) MoveHeld(ctx context.Context, id Id, migrationId Id, holderId Id, tail *ConfigAdoptedRun) error {
	if holderId == (Id{}) {
		return errors.New("a held log goes to a device")
	}
	if moved, err := self.HandedOff(ctx, id); err != nil {
		return err
	} else if moved != nil {
		if moved.HolderId == holderId && moved.MigrationId == migrationId {
			return nil
		}
		return ConfigSequencerCheckpoint{Moved: moved}.refusal()
	}
	held, err := self.HeldFor(ctx, id)
	if err != nil {
		return err
	}
	if held == nil || held.MigrationId != migrationId {
		return fmt.Errorf("%w: it is not held for this move", ErrConfigHandoffNotStarted)
	}
	if tail != nil {
		if tail.Tip().GetVersion() <= held.Tip.GetVersion() {
			return ErrConfigAdoptDisagrees
		}
		if err := self.WriteRun(ctx, id, tail); err != nil {
			return err
		}
	}
	if err := self.barrier(ctx, "held.written", id, held.Tip.GetVersion()); err != nil {
		return err
	}
	_, err = self.changeHeld(ctx, id, func(network *configSequencerNetwork, checkpoint *ConfigSequencerCheckpoint) error {
		if checkpoint.Held == nil || checkpoint.Held.MigrationId != migrationId {
			return ErrConfigHandoffNotStarted
		}
		if indexer, named := network.log.State().StoreIndexer(); !named || indexer.SidecarId != holderId {
			return fmt.Errorf("%w: the log names another holder", ErrConfigAdoptDisagrees)
		}
		checkpoint.Moved = &ConfigSequencerHandoff{MigrationId: migrationId, HolderId: holderId, Tip: proto.Clone(network.log.Pin()).(*bridge.AuthPin)}
		checkpoint.Held = nil
		return nil
	})
	return err
}
