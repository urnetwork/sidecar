//go:build !sidecar_http && !ios_extension

// §7.9's ticks at a store's holder (Local stores; D-TEAM-34): on Community the device that holds the store appends
// them to its own log, as api does to a hosted one (server's config_log_tick.go), at most one a minute, each judged by
// the verdict every reader gives it (ConfigLog.CheckTick), so a holder appends no tick that a reader refuses.
//
//	activations  a recovery window's end (§7.9's Recovery; D-TEAM-21): one job per open proposal a window holds, at the
//	             window's end, scheduled as the store opens and at each entry that lands. The job reads the proposal at
//	             the tip when it runs. Closed, expired or unknown, it does nothing; its window still running, which a
//	             later recovery signature moves, it runs again at the end; else it appends a tick naming it and every
//	             other proposal whose window ran, each kept only if the verifier takes the tick with it. One the tip
//	             does not take yet, short of its cosigns, is looked at again an hour on, until it closes or expires, and so is
//	             one the log goes on refusing
//	reaps        the ephemeral admissions whose clients api's identity lookup (§5.15) shows gone, asked every five
//	             minutes while one stands. An admission api shows nothing about, one whose device never enrolled, stays
//	resume       the store's queue is in memory, so an opened store schedules every open proposal again, at once where its
//	             window ran while the holder was away. A run that could not read the log yet, or that was cut off, is the
//	             queue's to repeat
//
// All are jobs of the store's queue (storage_tasks.go), which a restart loses and the next opening schedules again.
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
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The jobs' names in the store's queue.
const (
	// Schedules what the log holds, once, as the store opens.
	StorageLogTickResumeTaskName = "config_log.tick_resume"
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
	// How many refusals of one job's tick in a row are looked at again a TickInterval on, as a tip that moved since the
	// read explains one: 3. Past them the next look is an ActivationRecheckInterval on, as phones run this too.
	RefusalRetryCount int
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
		RefusalRetryCount:         3,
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
	// The queue's. nil is real time.
	Clock Clock
	// What the log's entries take, the queue's own in every release. nil is Clock.
	LogClock Clock
	// nil reaps nothing.
	ClientsGone StorageLogClientsGone
	// Whether a proposal may be activated here at all, asked beside the verifier's verdict: a restored store's lock-down
	// takes its holder's own alone (storage_recover_alone.go). Nil takes every one.
	Activates func(state *ConfigState, proposalId []byte) bool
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
	logClock    Clock
	clientsGone StorageLogClientsGone
	activates   func(state *ConfigState, proposalId []byte) bool
	log         Logger
	settings    StorageLogTickSettings

	stateLock sync.Mutex
	// by once key, how many of a job's ticks the log refused in a row, none for a job whose last one it took
	refusalCounts map[string]int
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
		activates:   args.Activates,
		log:         loggerOrDefault(args.Log),
		settings:    *settings,

		refusalCounts: map[string]int{},
	}
	ticks.logClock = args.LogClock
	if ticks.logClock == nil {
		ticks.logClock = ticks.clock
	}
	if ticks.activates == nil {
		ticks.activates = func(*ConfigState, []byte) bool { return true }
	}
	ticks.tasks.Register(StorageLogTickResumeTaskName, ticks.resume)
	ticks.tasks.Register(StorageLogActivationTaskName, ticks.activate)
	ticks.tasks.Register(StorageLogReapTaskName, ticks.reap)
	return ticks
}

// Asks for the resume, which reads the log off the opening store's goroutine.
func (self *StorageLogTicks) Start() {
	self.scheduleAt(StorageLogTickResumeTaskName, nil, self.logClock.Now())
}

// The resume's job: schedules what the log holds. A log not readable yet, mid-adoption say, fails the run, which the queue
// repeats; one that waits for its restore schedules nothing: the restored run's landing does.
func (self *StorageLogTicks) resume(ctx context.Context, _ []byte) error {
	state, err := self.sequencer.State(ctx, self.networkId)
	if errors.Is(err, ErrConfigRestoreRequired) {
		self.log.Warningf("[storage]the log's ticks wait for its restore: %s", err)
		return nil
	}
	if err != nil {
		return err
	}
	self.schedule(state)
	return nil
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
		self.scheduleAt(StorageLogReapTaskName, nil, self.logClock.Now().Add(self.settings.ReapInterval))
	}
}

// Schedules one job of a proposal, or of the log for nil args. A queue that takes no more is the log's next entry's or
// opening's to ask again. runAt is a time of the log's clock.
func (self *StorageLogTicks) scheduleAt(name string, args []byte, runAt time.Time) {
	err := self.tasks.Schedule(self.ctx, &TaskRequest{
		Name: name, Args: args, OnceKey: storageLogOnceKey(name, args), MaxTime: self.settings.MaxTime,
		RunAt: self.clock.Now().Add(runAt.Sub(self.logClock.Now())),
	})
	if err != nil && self.ctx.Err() == nil {
		self.log.Warningf("[storage]the log's job %s was not scheduled: %s", name, err)
	}
}

// What makes a log task the same one: an activation by its args, every other task by the log.
func storageLogOnceKey(name string, args []byte) string {
	if name == StorageLogActivationTaskName {
		return hex.EncodeToString(args)
	}
	return "log"
}

// The activation job of one proposal, whose id is its args.
func (self *StorageLogTicks) activate(ctx context.Context, args []byte) error {
	tick, lookAt, err := self.readActivation(ctx, args)
	onceKey := storageLogOnceKey(StorageLogActivationTaskName, args)
	if err == nil && tick != nil {
		lookAt, err = self.append(ctx, onceKey, tick)
	} else if err == nil {
		self.noteTaken(onceKey)
	}
	if errors.Is(err, ErrConfigRestoreRequired) {
		lookAt, err = self.logClock.Now().Add(self.settings.ActivationRecheckInterval), nil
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
		now := self.logClock.Now()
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
		if !self.activates(state, proposalId) || log.CheckTick(activation, nowMs) != nil {
			lookAt = now.Add(self.settings.ActivationRecheckInterval)
			return nil
		}
		tick = activation
		trialCount := 1
		for _, row := range state.PendingProposals() {
			if self.settings.TickActivationMaxCount <= trialCount {
				break
			}
			if bytes.Equal(row.GetProposalId(), proposalId) || nowMs < row.GetWindowTimeMs()+windowMs ||
				!self.activates(state, row.GetProposalId()) {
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

// Appends one job's tick, a minute after the last at the soonest. The zero time says it landed, or that this holder's log
// moved away; another says when to look again, after a refusal.
func (self *StorageLogTicks) append(ctx context.Context, onceKey string, tick *bridge.ApiTick) (lookAt time.Time, err error) {
	_, err = self.sequencer.AppendTickSpaced(ctx, self.networkId, tick, self.settings.TickInterval)
	if err == nil {
		self.noteTaken(onceKey)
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
			return self.refused(onceKey, err), nil
		case refusal.Code == "local_store" || refusal.Code == "local_store_moved":
			return time.Time{}, nil
		}
	}
	return time.Time{}, err
}

// Notes and logs that the log refused a job's tick, and says when to look again.
func (self *StorageLogTicks) refused(onceKey string, refusal error) time.Time {
	refusalCount := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refusalCounts[onceKey] += 1
		return self.refusalCounts[onceKey]
	}()
	retryInterval := self.settings.TickInterval
	if self.settings.RefusalRetryCount < refusalCount {
		retryInterval = self.settings.ActivationRecheckInterval
	}
	self.log.Warningf("[storage]the log refused a tick, %d in a row, the next look in %s: %s", refusalCount, retryInterval, refusal)
	return self.logClock.Now().Add(retryInterval)
}

// Notes that a job's tick landed, or that it has none to append.
func (self *StorageLogTicks) noteTaken(onceKey string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.refusalCounts, onceKey)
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
		self.scheduleAt(StorageLogReapTaskName, args, self.logClock.Now().Add(self.settings.ReapInterval))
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
	lookAt := self.logClock.Now().Add(self.settings.ReapInterval)
	if self.settings.ReapMaxCount < len(askedIds) {
		askedIds = askedIds[:self.settings.ReapMaxCount]
		next = askedIds[len(askedIds)-1].Bytes()
		lookAt = self.logClock.Now().Add(self.settings.TickInterval)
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
		againAt, err := self.append(ctx, storageLogOnceKey(StorageLogReapTaskName, args), tick)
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
