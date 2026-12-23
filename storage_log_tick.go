//go:build !sidecar_http && !sidecar_page && !ios_extension

// The ticks of a log its store's holder sequences (§7.9's tick row; D-TEAM-34; owner decision 816). api sees no
// Community log, so nobody but the holder can end a recovery window there: a person who lost every device and
// proposed a new one with the 12 words has it in the network only once a tick activates the proposal.
//
//	arm       each landed statement that moved a proposal's window arms that proposal's own run-once timer at its
//	          window time plus the log's window (72 h), as api's sequencer does (server's config_log_tick.go)
//	run       reads the proposal at the tip: closed, expired or unknown, it does nothing; its window still running, a
//	          later recovery signature having moved it, it arms again; else it appends one ApiTick naming it and every
//	          other proposal whose window ran, each kept only if the log takes the tick with it, so a holder appends no
//	          activation a reader refuses
//	recheck   one the log does not take yet, short of its cosigns, is looked at again an hour on, until it closes or
//	          expires. A failed append is the queue's to retry, which reads the tip again
//	resume    the store's queue is in memory, so an opened store arms every open proposal again, at once where the window
//	          ran while the holder was away
//
// Two ticks of a network stay a minute apart (AppendTickSpaced). An app's store runs its timers only while the app is
// open, as all its jobs. The tick's other content, the reap of an ephemeral admission, is not appended here: api's
// identity lookup gives a holder the identity's status and no word of its client's reap.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The tick jobs' names in the store's queue.
const (
	// Arms every open proposal once, as the store opens.
	StorageLogTickResumeTaskName = "storage.config_log_tick_resume"
	// One proposal's activation, its id as the args and the once key.
	StorageLogActivationTaskName = "storage.config_log_activation"
)

// A holder's tick settings.
type StorageLogTickSettings struct {
	// The least time between two ticks of the network: 1 min (§7.9's tick row). Positive.
	TickInterval time.Duration
	// How long a proposal whose window ran and that the log does not take yet waits for its next look: 1 h. Positive.
	ActivationRecheckInterval time.Duration
	// The most activations one tick names, the run's own first; the rest go in their own runs' ticks. Each is one trial
	// of the verifier. 64. Positive.
	TickActivationMaxCount int
	// A run's max time: 2 min. Positive.
	MaxTime time.Duration
}

// The defaults, which are api's.
func DefaultStorageLogTickSettings() *StorageLogTickSettings {
	return &StorageLogTickSettings{
		TickInterval:              1 * time.Minute,
		ActivationRecheckInterval: 1 * time.Hour,
		TickActivationMaxCount:    64,
		MaxTime:                   2 * time.Minute,
	}
}

// One held log's ticks. See the file header.
type storageLogTicks struct {
	networkId Id
	sequencer *ConfigSequencer
	tasks     Tasks
	// the queue's clock
	clock Clock
	// the clock the log's entries take, the queue's own in every release
	logClock Clock
	settings *StorageLogTickSettings
	log      Logger
}

// Registers the jobs and asks for the resume, which reads the log off the opening store's goroutine.
func (self *storageLogTicks) start(ctx context.Context) error {
	self.tasks.Register(StorageLogTickResumeTaskName, self.resume)
	self.tasks.Register(StorageLogActivationTaskName, self.activate)
	return self.tasks.Schedule(ctx, &TaskRequest{
		Name: StorageLogTickResumeTaskName, OnceKey: StorageLogTickResumeTaskName, MaxTime: self.settings.MaxTime,
	})
}

// Arms every proposal the log holds open. A log not readable yet, mid-adoption say, fails the run, which the queue
// repeats.
func (self *storageLogTicks) resume(ctx context.Context, _ []byte) error {
	return self.sequencer.WithNetwork(ctx, self.networkId, func(log *ConfigLog) error {
		if log == nil {
			return nil
		}
		for _, row := range log.State().PendingProposals() {
			if err := self.arm(ctx, row.GetProposalId(), storageLogWindowEnd(row, log.RecoverySettings())); err != nil {
				return err
			}
		}
		return nil
	})
}

// Arms each open proposal the entry at n signed, by its proposal's signature or a cosign's: every entry that moves a
// window or brings a counted signature. It runs under the network's gate, so it reads state and not the sequencer.
func (self *storageLogTicks) landed(ctx context.Context, state *ConfigState, n uint64) {
	if state == nil {
		return
	}
	for _, row := range state.PendingProposals() {
		if row.GetWindowEntry() != n && !slices.ContainsFunc(row.GetSigners(), func(signer *bridge.ProposalSigner) bool { return signer.GetAt() == n }) {
			continue
		}
		if err := self.arm(ctx, row.GetProposalId(), storageLogWindowEnd(row, self.sequencer.settings.Verifier.recovery())); err != nil {
			// the entry stands; the store's next open arms it
			self.log.Warningf("[storage]no timer for the activation of the proposal at %d: %v", n, err)
		}
	}
}

// When a proposal's window ends, on the log's clock.
func storageLogWindowEnd(row *bridge.ProposalRow, recovery *ConfigRecoverySettings) time.Time {
	return time.UnixMilli(row.GetWindowTimeMs()).Add(recovery.Window)
}

// Asks for one run of proposalId's activation at at, a time of the log's clock.
func (self *storageLogTicks) arm(ctx context.Context, proposalId []byte, at time.Time) error {
	return self.tasks.Schedule(ctx, &TaskRequest{
		Name:    StorageLogActivationTaskName,
		OnceKey: hex.EncodeToString(proposalId),
		Args:    bytes.Clone(proposalId),
		RunAt:   self.clock.Now().Add(at.Sub(self.logClock.Now())),
		MaxTime: self.settings.MaxTime,
	})
}

// One proposal's run.
func (self *storageLogTicks) activate(ctx context.Context, proposalId []byte) error {
	var tick *bridge.ApiTick
	var again time.Time
	err := self.sequencer.WithNetwork(ctx, self.networkId, func(log *ConfigLog) error {
		if log != nil {
			tick, again = self.readActivation(log, proposalId)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if tick != nil {
		_, err := self.sequencer.AppendTickSpaced(ctx, self.networkId, tick, self.settings.TickInterval)
		if configLogMoved(err) {
			// the log's new holder activates it
			return nil
		}
		spacing := &ConfigSequencerTickSpacingError{}
		if !errors.As(err, &spacing) {
			return err
		}
		again = spacing.After
	}
	if again.IsZero() {
		return nil
	}
	return self.arm(ctx, proposalId, again)
}

// What proposalId needs at log, the tip, held for the call: the tick that activates it, or when to look again, or
// neither for a proposal no window holds open.
func (self *storageLogTicks) readActivation(log *ConfigLog, proposalId []byte) (tick *bridge.ApiTick, again time.Time) {
	now := self.logClock.Now()
	state := log.State()
	window, held := state.RecoveryWindow(proposalId)
	if !held || window.ClosedAt != 0 || window.Row.GetNotAfterMs() < now.UnixMilli() {
		return nil, time.Time{}
	}
	if end := storageLogWindowEnd(window.Row, log.RecoverySettings()); now.UnixMilli() < end.UnixMilli() {
		return nil, end
	}
	tick = &bridge.ApiTick{ActivatedProposalIds: [][]byte{bytes.Clone(proposalId)}}
	if err := log.CheckTick(tick, now.UnixMilli()); err != nil {
		return nil, now.Add(self.settings.ActivationRecheckInterval)
	}
	triedCount := 1
	for _, row := range state.PendingProposals() {
		if self.settings.TickActivationMaxCount <= triedCount {
			break
		}
		if bytes.Equal(row.GetProposalId(), proposalId) || now.UnixMilli() < storageLogWindowEnd(row, log.RecoverySettings()).UnixMilli() {
			continue
		}
		triedCount += 1
		with := &bridge.ApiTick{ActivatedProposalIds: append(slices.Clone(tick.GetActivatedProposalIds()), bytes.Clone(row.GetProposalId()))}
		if log.CheckTick(with, now.UnixMilli()) == nil {
			tick = with
		}
	}
	return tick, time.Time{}
}
