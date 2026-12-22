//go:build !sidecar_http && !sidecar_page && !ios_extension

// The recovery windows of a held store's log (§7.9's tick row; owner decisions 314 and 816): the store's holder appends
// the tick that activates a recovery once its window ran, as api's activation task does for a hosted log (server's
// model/config_log_tick.go). Without it a member who comes back with a recovery code waits for ever on Community.
//
//	schedule  each landed entry asks for one run a proposal that a window holds open, at its window's end, keyed by the
//	          proposal's id, so a burst of entries asks once and a window a later signature moved is looked at again.
//	          The queue is in memory, so a store's open asks for one scan, which asks the same of the log at its tip
//	run       reads the proposal at the tip. Closed, expired or unknown ends it; a window still open is looked at again
//	          at its end, and one that ran less than TickInterval after the newest tick once that interval ends. Else
//	          the log takes a tick naming it, with each other proposal whose window ran that the log takes beside it. A
//	          proposal the log does not take yet, short of its cosigns, is looked at again after RecheckInterval
//	clock     the log's own, which stamps its entries and which the tasks wait on: time an app spends closed counts
//	          toward a window, and the store's next open finds one that ended meanwhile
//
// A tick is no statement and carries no signature: every reader judges it from the proposal's row, as it judges api's.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The two jobs' names in the store's queue.
const (
	storageLogActivationTaskName     = "config.log_activation"
	storageLogActivationScanTaskName = "config.log_activation_scan"
)

// How a holder activates its log's recoveries.
type StorageLogActivationSettings struct {
	// The least time between two ticks of the log: 1 min, §7.9's tick row. Positive.
	TickInterval time.Duration
	// How long a proposal whose window ran waits to be looked at again while the log does not take it, short of its
	// cosigns: 1 h. A signature that lands meanwhile looks at once. Positive.
	RecheckInterval time.Duration
	// The most proposals one tick activates: 64. Positive.
	TickMaxCount int
}

// The defaults, api's own (server's DefaultConfigLogTickSettings).
func DefaultStorageLogActivationSettings() *StorageLogActivationSettings {
	return &StorageLogActivationSettings{TickInterval: time.Minute, RecheckInterval: time.Hour, TickMaxCount: 64}
}

// A held log's activations. See the file header.
type storageLogActivations struct {
	networkId Id
	sequencer *ConfigSequencer
	tasks     Tasks
	clock     Clock
	log       Logger
	settings  *StorageLogActivationSettings
}

// Registers both jobs on tasks, which run them until the store closes. settings nil takes the defaults.
func newStorageLogActivations(networkId Id, sequencer *ConfigSequencer, tasks Tasks, clock Clock, log Logger, settings *StorageLogActivationSettings) (*storageLogActivations, error) {
	if settings == nil {
		settings = DefaultStorageLogActivationSettings()
	}
	if settings.TickInterval <= 0 || settings.RecheckInterval <= 0 || settings.TickMaxCount <= 0 {
		return nil, errors.New("storage service: log activation settings out of range")
	}
	activations := &storageLogActivations{
		networkId: networkId, sequencer: sequencer, tasks: tasks, clock: clock, log: log, settings: settings,
	}
	tasks.Register(storageLogActivationTaskName, activations.activate)
	tasks.Register(storageLogActivationScanTaskName, activations.scan)
	return activations, nil
}

// Asks for the store's open scan.
func (self *storageLogActivations) open(ctx context.Context) error {
	return self.tasks.Schedule(ctx, &TaskRequest{Name: storageLogActivationScanTaskName, OnceKey: self.networkId.String()})
}

// Asks for a run of each proposal a window holds open at state, the log's tip. A run the queue refuses is logged: the
// next entry, or the next open, asks again.
func (self *storageLogActivations) landed(ctx context.Context, state *ConfigState) {
	window := self.window()
	for _, row := range state.PendingProposals() {
		if err := self.schedule(ctx, row.GetProposalId(), time.UnixMilli(row.GetWindowTimeMs()).Add(window)); err != nil {
			self.log.Warningf("[storage]a recovery's activation is not scheduled: %v", err)
		}
	}
}

// How long a window runs, by the values the log's verifier judges it by.
func (self *storageLogActivations) window() time.Duration {
	return self.sequencer.settings.Verifier.recovery().Window
}

// One run for the proposal, not before at.
func (self *storageLogActivations) schedule(ctx context.Context, proposalId []byte, at time.Time) error {
	return self.tasks.Schedule(ctx, &TaskRequest{
		Name: storageLogActivationTaskName, OnceKey: hex.EncodeToString(proposalId), Args: bytes.Clone(proposalId), RunAt: at,
	})
}

// The open's scan: the log's windows as they stand at its tip.
func (self *storageLogActivations) scan(ctx context.Context, _ []byte) error {
	state, err := self.sequencer.State(ctx, self.networkId)
	if err != nil {
		return err
	}
	if state != nil {
		self.landed(ctx, state)
	}
	return nil
}

// One proposal's run: see the file header.
func (self *storageLogActivations) activate(ctx context.Context, proposalId []byte) error {
	tick, again, err := self.read(ctx, proposalId)
	if err != nil {
		return err
	}
	if tick != nil {
		if _, err = self.sequencer.AppendTickSpaced(ctx, self.networkId, tick, self.settings.TickInterval); err == nil {
			return nil
		}
		// the tip moved since the read, by a veto, a void or another tick: the next look reads it again
		spacing, refused := &ConfigSequencerTickSpacingError{}, &ConfigSequencerError{}
		switch {
		case errors.As(err, &spacing):
			again = spacing.After
		case errors.As(err, &refused) && refused.Status == http.StatusForbidden:
			again = self.clock.Now().Add(self.settings.TickInterval)
		default:
			return err
		}
	}
	if again.IsZero() {
		return nil
	}
	return self.schedule(ctx, proposalId, again)
}

// The tick that activates the proposal at the log's tip now, or when to look again, zero for never.
func (self *storageLogActivations) read(ctx context.Context, proposalId []byte) (tick *bridge.ApiTick, again time.Time, err error) {
	err = self.sequencer.WithNetwork(ctx, self.networkId, func(log *ConfigLog) error {
		if log == nil {
			return nil
		}
		now := self.clock.Now()
		state := log.State()
		held, ok := state.RecoveryWindow(proposalId)
		if !ok || held.ClosedAt != 0 || held.Row.GetNotAfterMs() < now.UnixMilli() {
			return nil
		}
		window := log.RecoverySettings().Window.Milliseconds()
		if due := held.Row.GetWindowTimeMs() + window; now.UnixMilli() < due {
			again = time.UnixMilli(due)
			return nil
		}
		naming := &bridge.ApiTick{ActivatedProposalIds: [][]byte{bytes.Clone(proposalId)}}
		if err := log.CheckTick(naming, now.UnixMilli()); err != nil {
			self.log.Infof("[storage]the log takes no activation of a recovery whose window ran: %v", err)
			again = now.Add(self.settings.RecheckInterval)
			return nil
		}
		for _, row := range state.PendingProposals() {
			if self.settings.TickMaxCount <= len(naming.GetActivatedProposalIds()) {
				break
			}
			if bytes.Equal(row.GetProposalId(), proposalId) || now.UnixMilli() < row.GetWindowTimeMs()+window {
				continue
			}
			with := &bridge.ApiTick{ActivatedProposalIds: append(slices.Clone(naming.GetActivatedProposalIds()), bytes.Clone(row.GetProposalId()))}
			if log.CheckTick(with, now.UnixMilli()) == nil {
				naming = with
			}
		}
		tick = naming
		return nil
	})
	return
}
