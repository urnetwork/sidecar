//go:build !sidecar_http && !ios_extension

// The log's way back to the hosted store, which it came from: the way up of storage_log_hosted.go for a log that went
// home. The hosted store still holds the log's start, stopped at the tip that the device took it at, and answers
// "released" until what followed is handed back to it.
//
//	asked    a store that holds that tip is the one that took the log, and writes on. One that ends before it is from
//	         before the log went there, or came home to another device, and takes nothing more
//	stopped  nothing is reserved there. This store stops at its own tip and keeps where the hosted store's copy ends,
//	         which alone says later what was handed over

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether state, this store's own log, goes on from tip, the one that the hosted store released the log at. A log that
// no longer retains what stood there does: only the store that took the log goes on past it.
func configLogWentOnFrom(state *ConfigState, tip *bridge.AuthPin) bool {
	if state.Pin().GetVersion() < tip.GetVersion() {
		return false
	}
	own := state.pinAt(tip.GetVersion())
	return own == nil || bytes.Equal(own.GetChain(), tip.GetChain())
}

// Stops the log for the hosted store as StopForHosted does, at its own tip, where the hosted store's copy ends at from,
// an entry of this log: it is handed what follows alone. The same stop again answers nil, and one that stands for
// another move refuses. ErrConfigAdoptDisagrees where from is no entry of this log.
func (self *ConfigSequencer) StopForHostedPast(ctx context.Context, id Id, sourceId Id, migrationId Id, from *bridge.AuthPin) error {
	if self.settings.Control == nil {
		return errors.New("a log's handoff requires durable control")
	}
	if migrationId == (Id{}) || sourceId == (Id{}) || !validConfigAdoptionPin(from) {
		return configLogBadRequest(errors.New("a stop for the hosted store names its move, its device and where its copy ends"))
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return configSequencerUnavailable(nil, err)
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	checkpoint := network.checkpoint
	if moved := checkpoint.Moved; moved != nil {
		if moved.HolderId == (Id{}) && moved.MigrationId == migrationId && equalConfigAdoptionPin(moved.From, from) {
			return nil
		}
		return checkpoint.refusal()
	}
	if err := checkpoint.refusal(); err != nil {
		return err
	}
	if err := self.catchUp(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	if network.log == nil {
		return errConfigHandoffRun
	}
	state, held := network.log.State(), network.log.Pin()
	if source, moving := state.HostedStorageSource(); !moving || source.SidecarId != sourceId {
		return configSequencerRefused(held, ErrConfigHandoffNotStarted)
	}
	if !state.OnChain(from) {
		return fmt.Errorf("%w: the hosted store's copy is not this log's start", ErrConfigAdoptDisagrees)
	}
	if err := self.barrier(ctx, "handoff.before", id, held.GetVersion()); err != nil {
		return configSequencerUnavailable(held, err)
	}
	checkpoint.Moved = (&ConfigSequencerHandoff{MigrationId: migrationId, Tip: proto.Clone(held).(*bridge.AuthPin), From: from}).clone()
	if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
		return configSequencerUnavailable(held, err)
	}
	if err := self.barrier(ctx, "handoff.after", id, held.GetVersion()); err != nil {
		return configSequencerUnavailable(held, err)
	}
	return nil
}
