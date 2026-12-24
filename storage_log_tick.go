//go:build !sidecar_http && !sidecar_page && !ios_extension

// §7.9's ticks at a store's holder (Local stores; D-TEAM-34): on Community the device that holds the store appends
// them to its own log, as api does to a hosted one (server's config_log_tick.go), at most one a minute, each judged by
// the verdict every reader gives it (ConfigLog.CheckTick), so a holder appends no tick that a reader refuses.
//
//	activations  a recovery window's end (§7.9's Recovery; D-TEAM-21): one job per open proposal a window holds, at the
//	             window's end, scheduled as the store opens and at each entry that lands. The job reads the proposal at
//	             the tip when it runs. Closed, expired or unknown, it does nothing; its window still running, which a
//	             later recovery signature moves, it runs again at the end; else it appends a tick naming it and every
//	             other proposal whose window ran, each kept only if the verifier takes the tick with it. One the tip
//	             does not take yet, short of its cosigns, is looked at again an hour on, until it closes or expires
//	reaps        the ephemeral admissions whose clients api's identity lookup (§5.15) shows gone, asked every five
//	             minutes while one stands. An admission api shows nothing about, one whose device never enrolled, stays
//
// Both are jobs of the store's queue (storage_tasks.go), which a restart loses and the next opening schedules again.
// An app's or a page's store runs them only while it is open, so a window that ends meanwhile is activated at the next
// opening, by an entry with that time. A log that waits for a restore takes no tick, nor does one that moved away.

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

// The jobs' names in the store's queue.
const (
	StorageLogActivationTaskName = "config_log.activation"
	StorageLogReapTaskName       = "config_log.reap"
)

// The ticks' tunables.
type StorageLogTickSettings struct {
	// The least time between two ticks: 1 min (§7.9's tick row).
	TickInterval time.Duration
	// The most activations one tick names, the job's own proposal first; the rest go in their own jobs' ticks. Each is
	// one trial of the verifier. 64.
	TickActivationMaxCount int
	// How long until another look at a proposal whose window ran and that the tip does not take yet, or at a log that
	// waits for its restore: 1 h.
	ActivationRecheckInterval time.Duration
	// How long between two looks at the ephemeral admissions: 5 min, so api is asked about each at most once in that
	// time, inside §7.9's once a minute.
	ReapInterval time.Duration
	// The most admissions one look asks api about: 64. Past it the next look, a TickInterval on, asks about the rest.
	ReapMaxCount int
	// A job's longest run: 2 min.
	MaxTime time.Duration
}

// The defaults.
func DefaultStorageLogTickSettings() *StorageLogTickSettings {
	return &StorageLogTickSettings{
		TickInterval:              1 * time.Minute,
		TickActivationMaxCount:    64,
		ActivationRecheckInterval: 1 * time.Hour,
		ReapInterval:              5 * time.Minute,
		ReapMaxCount:              64,
		MaxTime:                   2 * time.Minute,
	}
}

// Whether every client of an ephemeral sidecar is gone, as api shows it.
type StorageLogClientsGone func(ctx context.Context, sidecarId Id) (bool, error)

// What NewStorageLogTicks takes.
type StorageLogTicksArgs struct {
	Sequencer *ConfigSequencer
	NetworkId Id
	// The store's queue, which the jobs are registered in.
	Tasks Tasks
	// nil is real time.
	Clock Clock
	// nil reaps nothing.
	ClientsGone StorageLogClientsGone
	// nil is the leg's default.
	Log Logger
	// nil for the defaults.
	Settings *StorageLogTickSettings
}

// See the file header. Safe for concurrent use.
type StorageLogTicks struct {
	ctx         context.Context
	sequencer   *ConfigSequencer
	networkId   Id
	tasks       Tasks
	clock       Clock
	clientsGone StorageLogClientsGone
	log         Logger
	settings    StorageLogTickSettings
}

// The ticks of one held log, its jobs registered and none scheduled until Start or Landed. ctx is the store's.
func NewStorageLogTicks(ctx context.Context, args *StorageLogTicksArgs) *StorageLogTicks {
	settings := args.Settings
	if settings == nil {
		settings = DefaultStorageLogTickSettings()
	}
	ticks := &StorageLogTicks{
		ctx:         ctx,
		sequencer:   args.Sequencer,
		networkId:   args.NetworkId,
		tasks:       args.Tasks,
		clock:       clockOrReal(args.Clock),
		clientsGone: args.ClientsGone,
		log:         loggerOrDefault(args.Log),
		settings:    *settings,
	}
	ticks.tasks.Register(StorageLogActivationTaskName, ticks.activate)
	ticks.tasks.Register(StorageLogReapTaskName, ticks.reap)
	return ticks
}

// Schedules what the log holds as its store opens. A log that is not there yet, or cannot be read yet, schedules
// nothing: its next entry does.
func (self *StorageLogTicks) Start() {
	state, err := self.sequencer.State(self.ctx, self.networkId)
	if err != nil {
		self.log.Warningf("[storage]the log's ticks wait for its next entry: %s", err)
		return
	}
	self.schedule(state)
}

// The sequencer's Landed hook. It runs under the log's gate, so it only schedules.
func (self *StorageLogTicks) Landed(ctx context.Context, networkId Id, pin *bridge.AuthPin, state *ConfigState, entry []byte) {
	self.schedule(state)
}

// Schedules every open window's end, and a look at the ephemeral admissions while one stands. One already scheduled
// keeps its sooner time.
func (self *StorageLogTicks) schedule(state *ConfigState) {
	if state == nil {
		return
	}
	window := self.sequencer.settings.Verifier.recovery().Window
	for _, row := range state.PendingProposals() {
		self.scheduleAt(StorageLogActivationTaskName, row.GetProposalId(), time.UnixMilli(row.GetWindowTimeMs()).Add(window))
	}
	if self.clientsGone != nil && 0 < len(storageLogEphemeralAdmissions(state)) {
		self.scheduleAt(StorageLogReapTaskName, nil, self.clock.Now().Add(self.settings.ReapInterval))
	}
}

// Schedules one job of a proposal, or of the log for nil args. A queue that takes no more is the log's next entry's or
// opening's to ask again.
func (self *StorageLogTicks) scheduleAt(name string, args []byte, runAt time.Time) {
	onceKey := "log"
	if name == StorageLogActivationTaskName {
		onceKey = hex.EncodeToString(args)
	}
	err := self.tasks.Schedule(self.ctx, &TaskRequest{
		Name: name, Args: args, OnceKey: onceKey, RunAt: runAt, MaxTime: self.settings.MaxTime,
	})
	if err != nil && self.ctx.Err() == nil {
		self.log.Warningf("[storage]the log's job %s was not scheduled: %s", name, err)
	}
}

// The activation job of one proposal, whose id is its args.
func (self *StorageLogTicks) activate(ctx context.Context, args []byte) error {
	tick, lookAt, err := self.readActivation(ctx, args)
	if err == nil && tick != nil {
		lookAt, err = self.append(ctx, tick)
	}
	if errors.Is(err, ErrConfigRestoreRequired) {
		lookAt, err = self.clock.Now().Add(self.settings.ActivationRecheckInterval), nil
	}
	if err != nil {
		return err
	}
	if !lookAt.IsZero() {
		self.scheduleAt(StorageLogActivationTaskName, args, lookAt)
	}
	return nil
}

// Reads a proposal at the tip: the tick that activates it, with every other proposal whose window ran and that the
// verifier takes in the same tick; else when to look again, the zero time for never.
func (self *StorageLogTicks) readActivation(ctx context.Context, proposalId []byte) (tick *bridge.ApiTick, lookAt time.Time, err error) {
	err = self.sequencer.WithNetwork(ctx, self.networkId, func(log *ConfigLog) error {
		if log == nil {
			return nil
		}
		state := log.State()
		now := self.clock.Now()
		nowMs := now.UnixMilli()
		window, held := state.RecoveryWindow(proposalId)
		if !held || window.ClosedAt != 0 || window.Row.GetNotAfterMs() < nowMs {
			return nil
		}
		windowMs := log.RecoverySettings().Window.Milliseconds()
		if endMs := window.Row.GetWindowTimeMs() + windowMs; nowMs < endMs {
			lookAt = time.UnixMilli(endMs)
			return nil
		}
		activation := &bridge.ApiTick{ActivatedProposalIds: [][]byte{bytes.Clone(proposalId)}}
		if log.CheckTick(activation, nowMs) != nil {
			lookAt = now.Add(self.settings.ActivationRecheckInterval)
			return nil
		}
		tick = activation
		trialCount := 1
		for _, row := range state.PendingProposals() {
			if self.settings.TickActivationMaxCount <= trialCount {
				break
			}
			if bytes.Equal(row.GetProposalId(), proposalId) || nowMs < row.GetWindowTimeMs()+windowMs {
				continue
			}
			trialCount += 1
			with := &bridge.ApiTick{ActivatedProposalIds: append(slices.Clone(tick.GetActivatedProposalIds()), bytes.Clone(row.GetProposalId()))}
			if log.CheckTick(with, nowMs) == nil {
				tick = with
			}
		}
		return nil
	})
	return tick, lookAt, err
}

// Appends a tick a minute after the last at the soonest. The zero time says it landed, or that this holder's log moved
// away; another says when to look again, after a refusal that time or a moved tip explains.
func (self *StorageLogTicks) append(ctx context.Context, tick *bridge.ApiTick) (lookAt time.Time, err error) {
	_, err = self.sequencer.AppendTickSpaced(ctx, self.networkId, tick, self.settings.TickInterval)
	if err == nil {
		return time.Time{}, nil
	}
	var spacing *ConfigSequencerTickSpacingError
	if errors.As(err, &spacing) {
		return spacing.After, nil
	}
	var refusal *ConfigSequencerError
	if errors.As(err, &refusal) {
		switch {
		case refusal.Status == http.StatusForbidden:
			return self.clock.Now().Add(self.settings.TickInterval), nil
		case refusal.Code == "local_store" || refusal.Code == "local_store_moved":
			return time.Time{}, nil
		}
	}
	return time.Time{}, err
}

// The admissions a reap may end: ephemeral and not revoked, in id order.
func storageLogEphemeralAdmissions(state *ConfigState) []Id {
	sidecarIds := []Id{}
	for _, sidecarId := range state.SidecarIds() {
		if row := state.SidecarRow(sidecarId); row != nil && row.GetEphemeral() && row.GetRevokedAt() == 0 {
			sidecarIds = append(sidecarIds, sidecarId)
		}
	}
	return sidecarIds
}

// The reaps' job: asks api about the ephemeral admissions past the one its args name, at most ReapMaxCount, and ends
// those it shows gone. It runs again while one stands. An api that does not answer ends the look, not the job.
func (self *StorageLogTicks) reap(ctx context.Context, args []byte) error {
	state, err := self.sequencer.State(ctx, self.networkId)
	if errors.Is(err, ErrConfigRestoreRequired) {
		self.scheduleAt(StorageLogReapTaskName, args, self.clock.Now().Add(self.settings.ReapInterval))
		return nil
	}
	if err != nil {
		return err
	}
	if state == nil {
		return nil
	}
	admissionIds := storageLogEphemeralAdmissions(state)
	if len(admissionIds) == 0 {
		return nil
	}
	askedIds := admissionIds
	if afterId, err := IdFromBytes(args); err == nil {
		askedIds = slices.DeleteFunc(slices.Clone(admissionIds), func(sidecarId Id) bool { return sidecarId.Cmp(afterId) <= 0 })
	}
	var next []byte
	lookAt := self.clock.Now().Add(self.settings.ReapInterval)
	if self.settings.ReapMaxCount < len(askedIds) {
		askedIds = askedIds[:self.settings.ReapMaxCount]
		next = askedIds[len(askedIds)-1].Bytes()
		lookAt = self.clock.Now().Add(self.settings.TickInterval)
	}
	tick := &bridge.ApiTick{}
	for _, sidecarId := range askedIds {
		gone, err := self.clientsGone(ctx, sidecarId)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			self.log.Infof("[storage]api did not answer for an ephemeral admission: %s", err)
			break
		}
		if gone {
			tick.ReapedSidecarIds = append(tick.ReapedSidecarIds, sidecarId.Bytes())
		}
	}
	if 0 < len(tick.GetReapedSidecarIds()) {
		againAt, err := self.append(ctx, tick)
		if err != nil && !errors.Is(err, ErrConfigRestoreRequired) {
			return err
		}
		if !againAt.IsZero() {
			// the same admissions again
			next, lookAt = args, againAt
		}
	}
	self.scheduleAt(StorageLogReapTaskName, next, lookAt)
	return nil
}

// Whether api shows every client of a sidecar of this network gone (StorageLogClientsGone). An identity api does not
// hold, an admission whose device never enrolled, shows nothing.
func (self *Sidecar) sidecarClientsGone(ctx context.Context, sidecarId Id) (bool, error) {
	if self.sidecarApi == nil {
		return false, errors.New("no api to ask")
	}
	record, err := self.sidecarApi.GetIdentity(ctx, sidecarId, 0)
	var refusal *SidecarApiError
	if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return record.ClientsGone, nil
}
