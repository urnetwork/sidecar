//go:build !ios_extension && !sidecar_http

package tuning

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

var (
	// Another tuning runs on this computer.
	ErrBusy = errors.New("another tuning runs on this computer. Stop it first")
	// The tuning's state doesn't allow the act.
	ErrState = errors.New("this tuning can't do that now")
	// The model, the Harness or the tasks are other ones now.
	ErrChanged = errors.New("the model, the Harness or the tasks changed since. Start a new tuning")
	// No price, no limit, or one of the wrong kind.
	ErrLimitNeeded = errors.New("a limit is needed: money where calls are charged, a number of runs where they aren't")
)

// What a tuner needs of the core. A test plays both parts by script.
type Models interface {
	// The catalog's entry for a model named without its effort.
	HarnessTunedEntry(ctx context.Context, model string) (*sidecar.InferCatalogEntry, error)
	// The name our own signed list has for a model, or nothing.
	HarnessListedModel(ctx context.Context, name string) (string, error)
	// One run.
	RunHarnessTrial(ctx context.Context, args *sidecar.HarnessTrialArgs) (*sidecar.HarnessTrialResult, error)
}

// A Tuner's args.
type TunerArgs struct {
	Models Models
	// The Sidecar's own store, which seals what it keeps.
	Store sidecar.SidecarStore
	// A folder of ur's own on this computer, for the runs' throwaway folders. Nobody else puts anything there.
	Folder string
	Tasks  *bench.Set
	// ur's version and its release channel, which a result names.
	Version, Channel string
	Settings         *Settings
	Clock            sidecar.Clock
	// Held by the one tuning that runs on this computer, over every network ur serves.
	Slot *Slot
}

// The one place on a computer a tuning runs in.
type Slot struct {
	stateLock sync.Mutex
	taken     bool
}

// Takes the slot, or answers false.
func (self *Slot) take() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.taken {
		return false
	}
	self.taken = true
	return true
}

// Gives it back.
func (self *Slot) give() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.taken = false
}

// The tunings of one Sidecar on this computer. Safe for concurrent use.
type Tuner struct {
	args     *TunerArgs
	settings *Settings
	clock    sidecar.Clock
	store    sidecar.SidecarStore
	folder   string

	stateLock sync.Mutex
	// the tunings read so far
	ledgers map[sidecar.Id]*ledger
	// the one that runs, and how it is stopped
	running *playing
	// the ones that go on by themselves once a plan serves again
	waits  map[sidecar.Id]func() (stopped bool)
	closed bool
	// the person left the app (Leave), and the tuning that goes on once they are back, nil for none
	away   bool
	awayId *sidecar.Id
	// closed and replaced at each change a surface may show
	changed  chan struct{}
	revision uint64
}

// A tuning that runs now.
type playing struct {
	id   sidecar.Id
	stop context.CancelFunc
	done chan struct{}
	// closed when the person leaves the app: no further run begins
	left chan struct{}
	// the person stopped it, so it doesn't go on when they are back
	stopped bool
}

// Whether the person left the app while it ran.
func (self *playing) isLeft() bool {
	select {
	case <-self.left:
		return true
	default:
		return false
	}
}

// A tuner over args. Folders a crash left behind go now.
func NewTuner(args *TunerArgs) (*Tuner, error) {
	if args == nil || args.Models == nil || args.Store == nil || args.Folder == "" || args.Tasks == nil || args.Slot == nil {
		return nil, errors.New("a tuner needs its models, store, folder, tasks and slot")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	store, err := openStore(args.Store)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(args.Folder, 0o700); err != nil {
		return nil, err
	}
	left, err := os.ReadDir(args.Folder)
	if err != nil {
		return nil, err
	}
	for _, entry := range left {
		if strings.HasPrefix(entry.Name(), "ur-harness-") {
			if err := os.RemoveAll(filepath.Join(args.Folder, entry.Name())); err != nil {
				return nil, err
			}
		}
	}
	return &Tuner{args: args, settings: settings, clock: clock, store: store, folder: args.Folder, ledgers: map[sidecar.Id]*ledger{},
		waits: map[sidecar.Id]func() bool{}, changed: make(chan struct{})}, nil
}

// Notes a change.
func (self *Tuner) notify() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.revision++
	close(self.changed)
	self.changed = make(chan struct{})
}

// The number of the newest change, and a channel that closes at the next.
func (self *Tuner) Changes() (uint64, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.revision, self.changed
}

// The tuning's ledger.
func (self *Tuner) ledger(id sidecar.Id) (*ledger, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept := self.ledgers[id]; kept != nil {
		return kept, nil
	}
	read, err := openLedger(self.store, id)
	if err != nil {
		return nil, err
	}
	self.ledgers[id] = read
	return read, nil
}

// The model as a tuning would measure it now.
func (self *Tuner) Subject(ctx context.Context, model string) (*Subject, error) {
	entry, err := self.args.Models.HarnessTunedEntry(ctx, model)
	if err != nil {
		return nil, err
	}
	if !entry.Tools {
		return nil, fmt.Errorf("%w: %s calls no tools", ErrState, model)
	}
	return NewSubject(entry), nil
}

// What a tuning of model would take, before anything is spent.
func (self *Tuner) Estimate(ctx context.Context, model string) (*Subject, *Estimate, error) {
	subject, err := self.Subject(ctx, model)
	if err != nil {
		return nil, nil, err
	}
	estimate, err := newSearch(subject, self.settings, self.args.Tasks).estimate(ctx, map[Key]*Run{})
	return subject, estimate, err
}

// Starts a tuning of model within limit. The person's own act.
func (self *Tuner) Start(ctx context.Context, model string, limit Limit) (*View, error) {
	subject, err := self.Subject(ctx, model)
	if err != nil {
		return nil, err
	}
	if err := checkLimit(subject, limit); err != nil {
		return nil, err
	}
	return self.play(func() (*ledger, error) {
		record := &Record{Id: sidecar.NewId(), Subject: subject, TasksDate: self.args.Tasks.Date, TasksSha256: self.args.Tasks.Sha256,
			TaskCount: len(self.args.Tasks.Tasks), Version: self.args.Version, Channel: self.args.Channel, Limit: limit, State: StateRunning}
		started, err := newLedger(self.store, record)
		if err != nil {
			return nil, err
		}
		self.ledgers[record.Id] = started
		return started, nil
	})
}

// Whether limit is one the subject's calls are counted by.
func checkLimit(subject *Subject, limit Limit) error {
	if subject.Charged() != (0 < limit.NanoUsd) || subject.Charged() == (0 < limit.Runs) {
		return ErrLimitNeeded
	}
	if subject.Charged() && (subject.Price == nil || subject.Price.Input <= 0 && subject.Price.Output <= 0) {
		return fmt.Errorf("%w. This model's price isn't known", ErrLimitNeeded)
	}
	return nil
}

// Goes on with a paused tuning, within a new limit or the old one. The person's own act.
func (self *Tuner) Go(ctx context.Context, id sidecar.Id, limit *Limit) (*View, error) {
	kept, err := self.ledger(id)
	if err != nil {
		return nil, err
	}
	record := kept.read()
	if limit != nil {
		if err := checkLimit(record.Subject, *limit); err != nil {
			return nil, err
		}
	}
	if err := self.unchanged(ctx, &record); err != nil {
		if errors.Is(err, ErrChanged) && record.State == StatePaused {
			err = errors.Join(err, kept.update(func(record *Record) { record.State, record.Pause = StateEnded, PauseChanged }))
			self.notify()
		}
		return nil, err
	}
	return self.play(func() (*ledger, error) {
		if state := kept.read().State; state != StatePaused {
			return nil, fmt.Errorf("%w: it is %s", ErrState, state)
		}
		return kept, kept.update(func(record *Record) {
			record.State, record.Pause, record.UntilMs = StateRunning, "", 0
			if limit != nil {
				record.Limit = *limit
			}
		})
	})
}

// ErrChanged where the tuning's runs and new ones would measure two different things.
func (self *Tuner) unchanged(ctx context.Context, record *Record) error {
	subject, err := self.Subject(ctx, record.Subject.Model)
	if err != nil {
		return err
	}
	if !record.Subject.same(subject) || record.TasksSha256 != self.args.Tasks.Sha256 || record.Version != self.args.Version {
		return ErrChanged
	}
	return nil
}

// Runs the tuning ready prepares, unless another one runs.
func (self *Tuner) play(ready func() (*ledger, error)) (*View, error) {
	kept, err := func() (*ledger, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, ErrState
		}
		if !self.args.Slot.take() {
			return nil, ErrBusy
		}
		kept, err := ready()
		if err != nil {
			self.args.Slot.give()
			return nil, err
		}
		ctx, cancel := context.WithCancel(context.Background())
		id := kept.read().Id
		if stop := self.waits[id]; stop != nil {
			stop()
			delete(self.waits, id)
		}
		now := &playing{id: id, stop: cancel, done: make(chan struct{}), left: make(chan struct{})}
		if self.away {
			// asked for just before they left
			close(now.left)
		}
		self.running, self.awayId = now, nil
		go self.run(ctx, kept, now)
		return kept, nil
	}()
	if err != nil {
		return nil, err
	}
	self.notify()
	return self.view(kept)
}

// Plays the tuning until it has its result or pauses, and keeps which.
func (self *Tuner) run(ctx context.Context, kept *ledger, now *playing) {
	result, halt := self.tune(ctx, kept, now.left)
	now.stop()
	back := false
	func() {
		// whoever sees the new state can act on it at once
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case halt == nil:
		case now.stopped:
			if halt.pause == PauseAway {
				halt.pause = PauseStopped
			}
		case halt.pause != PauseStopped && halt.pause != PauseOutage:
		case now.isLeft():
			// cut off by the leaving, by the system that took the app's connections, or by the app's closing after it
			halt.pause = PauseAway
		case self.closed:
			// cut off by the end of the program, which isn't the person's stop
			halt.pause = PauseRestarted
		}
		kept.halt(func(record *Record) {
			record.Result = result
			switch {
			case halt == nil:
				record.State, record.Pause, record.UntilMs = StateDone, "", 0
			case halt.pause == PauseChanged:
				record.State, record.Pause, record.UntilMs = StateEnded, halt.pause, 0
			default:
				record.State, record.Pause, record.UntilMs = StatePaused, halt.pause, halt.untilMs
			}
		})
		self.running = nil
		if halt != nil && halt.pause == PausePlanLimit && 0 < halt.untilMs && !self.closed {
			// the person started it within a limit that still holds, so it goes on without them
			self.waits[now.id] = self.clock.AfterFunc(max(time.UnixMilli(halt.untilMs).Sub(self.clock.Now()), time.Second), func() { self.goOn(now.id) })
		}
		if halt != nil && halt.pause == PauseAway {
			self.awayId = &now.id
			back = !self.away && !self.closed
		}
		self.args.Slot.give()
	}()
	close(now.done)
	self.notify()
	if back {
		// they were back before the last run had ended
		self.goOn(now.id)
	}
}

// Tells that the person left the app, on a device whose system then stops it. No further run begins, those under way
// have the settings' time to end, and the tuning pauses with all they paid for.
func (self *Tuner) Leave() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = true
	if now := self.running; now != nil && !now.isLeft() {
		close(now.left)
		self.clock.AfterFunc(self.settings.LeaveTimeout, now.stop)
	}
}

// Tells that they are back. What paused as they left goes on, within the limit they gave it, and so does a tuning whose
// plan served again meanwhile. Doesn't wait for it, since an app tells this as it opens.
func (self *Tuner) Return() {
	self.stateLock.Lock()
	self.away = false
	id := self.awayId
	self.stateLock.Unlock()
	if id != nil {
		go self.goOn(*id)
	}
}

// Goes on with the newest that paused as the person left the app, which was closed since.
func (self *Tuner) goOnAway() {
	views, err := self.List()
	if err != nil {
		return
	}
	for _, view := range views {
		if view.State == StatePaused && view.Pause == PauseAway {
			self.goOn(view.Id)
			return
		}
	}
}

// Goes on by itself after a plan's limit or the person's return, if the tuning still waits for that.
func (self *Tuner) goOn(id sidecar.Id) {
	self.stateLock.Lock()
	if self.away {
		self.awayId = &id
		self.stateLock.Unlock()
		return
	}
	self.stateLock.Unlock()
	kept, err := self.ledger(id)
	if err != nil {
		return
	}
	if record := kept.read(); record.State == StatePaused && (record.Pause == PausePlanLimit || record.Pause == PauseAway) {
		// refused where another tuning runs now or the model changed, and then it waits for the person
		_, _ = self.Go(context.Background(), id, nil)
	}
}

// Why playing stopped before the result.
type halt struct {
	pause   Pause
	untilMs int64
}

// Plays step after step. The result is the final one, or beside a halt the last look's, if there was one.
func (self *Tuner) tune(ctx context.Context, kept *ledger, left <-chan struct{}) (*Result, *halt) {
	record := kept.read()
	steps := newSearch(record.Subject, self.settings, self.args.Tasks)
	var last *Result
	for {
		if ctx.Err() != nil {
			return last, &halt{pause: PauseStopped}
		}
		if err := self.unchanged(ctx, &record); err != nil {
			return last, haltOf(ctx, err)
		}
		step, err := steps.next(ctx, kept.runs())
		if err != nil {
			return last, haltOf(ctx, err)
		}
		if len(step.Keys) == 0 {
			return step.Result, nil
		}
		if step.Result != nil {
			last = step.Result
		}
		if halted := self.playAll(ctx, kept, record.Subject, step.Keys, left); halted != nil {
			return last, halted
		}
	}
}

// Plays keys, several at once, until all are judged or one of them halts the tuning.
func (self *Tuner) playAll(ctx context.Context, kept *ledger, subject *Subject, keys []Key, left <-chan struct{}) *halt {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	next := make(chan Key)
	halts := make(chan *halt, subject.concurrent(self.settings))
	stop := make(chan struct{})
	var once sync.Once
	var workers sync.WaitGroup
	away := false
	for range subject.concurrent(self.settings) {
		workers.Go(func() {
			for key := range next {
				halted := self.playOne(ctx, kept, subject, key)
				self.notify()
				if halted == nil {
					continue
				}
				halts <- halted
				once.Do(func() { close(stop) })
				if halted.pause != PauseLimit {
					// what the others still spend would be for nothing the person can use now
					cancel()
				}
				return
			}
		})
	}
feed:
	for _, key := range keys {
		select {
		case <-left:
			away = true
			break feed
		default:
		}
		select {
		case next <- key:
		case <-stop:
			break feed
		case <-left:
			away = true
			break feed
		}
	}
	close(next)
	workers.Wait()
	select {
	case first := <-halts:
		return first
	default:
		if away {
			return &halt{pause: PauseAway}
		}
		return nil
	}
}

// Plays one run to its verdict, again where its model gave no answer.
func (self *Tuner) playOne(ctx context.Context, kept *ledger, subject *Subject, key Key) *halt {
	task := self.args.Tasks.Task(key.Task)
	if task == nil {
		return &halt{pause: PauseChanged}
	}
	settings := key.Arm.Settings
	settings.Effort = key.Arm.Effort
	if key.Arm.Effort == subject.ReleaseEffort {
		settings.Effort = ""
	}
	for replays := 0; ; replays++ {
		tried, err := kept.begin(key, dayOf(self.clock.Now()))
		if err != nil {
			return haltOf(ctx, err)
		}
		result, err := self.args.Models.RunHarnessTrial(ctx, &sidecar.HarnessTrialArgs{Model: subject.Names[key.Arm.Effort], Settings: settings,
			Prompt: task.Prompt, Files: task.Before, Parent: self.folder, ByteCount: self.settings.FolderByteCount,
			MaxTurnCount: self.settings.TurnMaxCount, Timeout: self.settings.TrialTimeout,
			Admit: func(callCtx context.Context, worst uint64) (func(*sidecar.InferUsage), error) {
				return kept.admit(callCtx.Done(), tried, worst, func(usage *sidecar.InferUsage) uint64 {
					if usage.ChargeNanoUsd != 0 {
						return usage.ChargeNanoUsd
					}
					return subject.priced(usage.InputTokens, usage.CachedTokens, usage.OutputTokens)
				})
			}})
		if err != nil {
			return haltOf(ctx, err)
		}
		switch result.End {
		case sidecar.HarnessTrialStopped:
			return &halt{pause: PauseStopped}
		case sidecar.HarnessTrialLimit:
			return &halt{pause: PauseLimit}
		case sidecar.HarnessTrialModel:
			if halted := haltOfModel(result.Failure); halted != nil {
				return halted
			}
			if self.settings.ReplayMaxCount <= replays {
				return &halt{pause: PauseOutage}
			}
			continue
		}
		if 0 < result.Usage.UnknownCalls {
			// it can't be compared without its cost
			if self.settings.ReplayMaxCount <= replays {
				return &halt{pause: PauseOutage}
			}
			continue
		}
		if err := kept.finish(tried, judge(subject, key, task, result)); err != nil {
			return haltOf(ctx, err)
		}
		return nil
	}
}

// The pause an error of this computer asks for.
func haltOf(ctx context.Context, err error) *halt {
	switch {
	case errors.Is(err, ErrLimit):
		return &halt{pause: PauseLimit}
	case errors.Is(err, ErrChanged):
		return &halt{pause: PauseChanged}
	case ctx.Err() != nil:
		return &halt{pause: PauseStopped}
	}
	var failure *sidecar.InferError
	if errors.As(err, &failure) {
		if halted := haltOfModel(failure); halted != nil {
			return halted
		}
		return &halt{pause: PauseOutage}
	}
	return &halt{pause: PauseComputer}
}

// The pause a model's failure asks for at once, nil for one that may pass by itself.
func haltOfModel(failure *sidecar.InferError) *halt {
	if failure == nil {
		return nil
	}
	switch failure.Code {
	case sidecar.InferErrorPlanLimit:
		return &halt{pause: PausePlanLimit, untilMs: failure.RetryAtMs}
	case sidecar.InferErrorInsufficientQuota:
		return &halt{pause: PauseBalance}
	case sidecar.InferErrorPlanNotAllowed, sidecar.InferErrorModelRefused, sidecar.InferErrorDisclosureRequired, sidecar.InferErrorServiceModel,
		sidecar.InferErrorTeeUnverified, sidecar.InferErrorPaused:
		return &halt{pause: PauseRefused}
	}
	return nil
}

// Stops a tuning that runs, and waits until it has, or one that waits for its plan. What it paid for stays.
func (self *Tuner) Stop(ctx context.Context, id sidecar.Id) (*View, error) {
	kept, err := self.ledger(id)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	now, stop := self.running, self.waits[id]
	delete(self.waits, id)
	self.stateLock.Unlock()
	if stop != nil && stop() {
		defer self.notify()
		if err := kept.update(func(record *Record) { record.Pause, record.UntilMs = PauseStopped, 0 }); err != nil {
			return nil, err
		}
		return self.view(kept)
	}
	if now == nil || now.id != id {
		return nil, fmt.Errorf("%w: it doesn't run", ErrState)
	}
	self.stateLock.Lock()
	now.stopped = true
	self.stateLock.Unlock()
	now.stop()
	select {
	case <-now.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return self.view(kept)
}

// Stops the tuning that runs and starts none after it, without waiting for its last write. Its program ends, or the
// Sidecar under it, so it reads as paused by that and not by the person.
func (self *Tuner) Cancel() {
	self.end()
}

// Cancel, then waits until all that the tuning paid for is written.
func (self *Tuner) Close() {
	if now := self.end(); now != nil {
		<-now.done
	}
}

// Ends the tuner, and answers the tuning that still has to stop, nil for none.
func (self *Tuner) end() *playing {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	for id, stop := range self.waits {
		stop()
		delete(self.waits, id)
	}
	if self.running != nil {
		self.running.stop()
	}
	return self.running
}

// Removes a tuning and its ledger from this computer. The settings in use stay in use.
func (self *Tuner) Forget(id sidecar.Id) error {
	kept, err := self.ledger(id)
	if err != nil {
		return err
	}
	err = func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.running != nil && self.running.id == id {
			return fmt.Errorf("%w: stop it first", ErrState)
		}
		if stop := self.waits[id]; stop != nil {
			stop()
			delete(self.waits, id)
		}
		if err := kept.remove(); err != nil {
			return err
		}
		delete(self.ledgers, id)
		return nil
	}()
	self.notify()
	return err
}

// The row a person's use of the tuning writes.
func (self *Tuner) Row(id sidecar.Id) (string, *sidecar.HarnessTunedRow, error) {
	kept, err := self.ledger(id)
	if err != nil {
		return "", nil, err
	}
	record := kept.read()
	if record.State != StateDone || record.Result == nil || record.Result.Verdict != paired.Better {
		return "", nil, fmt.Errorf("%w: only settings that came out better can be used", ErrState)
	}
	return record.Subject.Model, rowOf(&record), nil
}

// The row that puts a better result into use.
func rowOf(record *Record) *sidecar.HarnessTunedRow {
	settings := record.Result.Tuned.Settings
	if record.Result.Tuned.Effort != record.Subject.ReleaseEffort {
		settings.Effort = record.Result.Tuned.Effort
	}
	row := &sidecar.HarnessTunedRow{Pin: record.Subject.Pin, Base: record.Subject.Base, Settings: settings, Revisions: map[string]int{},
		TasksDate: record.TasksDate, TasksSha256: record.TasksSha256, MeasuredOn: record.LastDay, TuningId: record.Id.String()}
	for _, field := range settings.Fields() {
		row.Revisions[field] = record.Subject.Revisions[field]
	}
	return row
}

// A tuning as a surface shows it.
type View struct {
	Record
	// The runs judged, the tries made, and what was spent, open calls at their worst.
	Runs         int    `json:"runs"`
	Tries        int    `json:"tries"`
	SpentNanoUsd uint64 `json:"spent_nano_usd"`
	// Where it is, and what is still to come. Both are empty once it is done.
	Stage Stage     `json:"stage,omitempty"`
	Left  *Estimate `json:"left,omitempty"`
}

// The tunings on this computer, newest first.
func (self *Tuner) List() ([]*View, error) {
	ids, err := listLedgers(self.store)
	if err != nil {
		return nil, err
	}
	views := []*View{}
	for _, id := range ids {
		view, err := self.Show(id)
		if errors.Is(err, ErrUnknown) {
			// one damaged ledger hides no other
			continue
		}
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

// One tuning.
func (self *Tuner) Show(id sidecar.Id) (*View, error) {
	kept, err := self.ledger(id)
	if err != nil {
		return nil, err
	}
	return self.view(kept)
}

// The view of a ledger.
func (self *Tuner) view(kept *ledger) (*View, error) {
	view := &View{Record: kept.read()}
	runs := kept.runs()
	view.Runs = len(runs)
	view.SpentNanoUsd, view.Tries = kept.spent()
	if view.State != StateRunning && view.State != StatePaused || view.TasksSha256 != self.args.Tasks.Sha256 {
		return view, nil
	}
	steps := newSearch(view.Subject, self.settings, self.args.Tasks)
	step, err := steps.next(context.Background(), runs)
	if err != nil {
		return nil, err
	}
	view.Stage = step.Stage
	view.Left, err = steps.estimate(context.Background(), runs)
	return view, err
}

// Every judged run in the order a list shows them.
func (self *Tuner) runList(id sidecar.Id) (*Record, []*Run, uint64, error) {
	kept, err := self.ledger(id)
	if err != nil {
		return nil, nil, 0, err
	}
	record := kept.read()
	runs := []*Run{}
	for _, run := range kept.runs() {
		runs = append(runs, run)
	}
	slices.SortFunc(runs, func(a *Run, b *Run) int { return compareKeys(a.Key, b.Key) })
	spent, _ := kept.spent()
	return &record, runs, spent, nil
}

// Keeps that the person sent the result.
func (self *Tuner) Sent(id sidecar.Id) error {
	kept, err := self.ledger(id)
	if err != nil {
		return err
	}
	defer self.notify()
	return kept.update(func(record *Record) { record.SentDay = dayOf(self.clock.Now()) })
}
