//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store's ServiceHost.Tasks (§11.13.1's work row): every taskworker job of §11.12 and §11.13 the store needs
// runs in its holder's service, by the same once-keyed requests an engine makes of taskworker.
//
//	queue     in memory: a restart loses it, so each chain (evacuation's, the nightly pass's, the reconciler's) is
//	          scheduled again by its owner at open, and one-off runs (shreds, erasure finishes, epoch copies, drops)
//	          are found again by the passes that queue them, as they are after a lost taskworker queue (a reading,
//	          STORAGE-814.md section 7)
//	once key  requests of one job and one once key coalesce while pending, at the sooner RunAt and the longer MaxTime,
//	          the first request's args kept; a request while that key runs owns one successor, which runs once the
//	          run ends, at its own RunAt and with its own args (server's task.RunOnce, sidecarhost/tasks.go)
//	clock     RunAt and MaxTime are read on the injected Clock, so a test's fake clock moves every wait
//	retry     a run that fails reruns after a backoff doubling from RetryMinTimeout to RetryMaxTimeout with each failure
//	          of its key in a row, unless a successor already holds its key, which carries on in its place
//	classes   D-EVS-33's P0 safety work goes first: a job P0TaskNames names (shreds, erasure finishes, the reconciler's
//	          lifecycle) starts as soon as it is due, up to P0RunConcurrency at once, and no P2 run starts while a P0
//	          run is due or running; every other job is P2, up to P2RunConcurrency at once, behind the store's
//	          requests, whose writes the local write order (evsservice's NewLocalWriteOrder) puts first
//	in use    an app runs its jobs only while it is in use (§11.13.1's work row): SetInUse(false) starts nothing and
//	          ends the runs in progress through their ctx, each run again from its durable state, with no backoff,
//	          once SetInUse(true); a daemon stays in use
//
// Every decision to start a run is made under the lock by dispatch, which each change calls on its caller's goroutine
// (Schedule, Register, SetInUse, a run's end) and the clock calls at the next RunAt, so once a call returns, every
// run it made due has started and Running shows it. Each run is a goroutine of its own, counted while the tasks are
// open, and CloseAndWait ends and waits for them all.
//
// Args are kept in memory only, ids and positions as host_tasks.go asks. The barriers storage_tasks.run.before and
// .after sit around each run, its function and its end in the queue's state, keyed by job name. Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Which turn a job's runs take (D-EVS-33's classes, as a held store has them: §11.13.1's work row).
type StorageTaskClass int

const (
	// Safety work: starts as soon as it is due, and holds every P2 run while it is due or running.
	StorageTaskP0 StorageTaskClass = 0
	// Everything else: behind P0 and the store's requests.
	StorageTaskP2 StorageTaskClass = 2
)

// The store tasks' tunables.
type StorageTasksSettings struct {
	// The jobs whose runs are P0 (D-EVS-33's P0 safety work): evs's shred steps, its erasures' slot rewrites and the
	// reconciler that applies RepoDeletes to repo/, by their registered names (evsservice's EvsShredTaskName,
	// EvsErasureFinishTaskName and EvsReconcileTaskName). Every other job is P2.
	P0TaskNames []string
	// The most P0 runs at once: 2. Positive.
	P0RunConcurrency int
	// The most P2 runs at once: 1, so a holder's background work takes one turn at a time on its one disk. Positive.
	P2RunConcurrency int
	// A run's MaxTime when its request gives none: 1 h, taskworker's longest. Positive.
	DefaultMaxTime time.Duration
	// The first wait before a failed run reruns: 1 min, doubling with each failure of its key in a row. Positive.
	RetryMinTimeout time.Duration
	// The longest such wait: 1 h. At least RetryMinTimeout.
	RetryMaxTimeout time.Duration
	// The most requests pending at once: 65,536. A request past it is refused, an error its owner sees, so the queue
	// a holder keeps in memory stays bounded.
	PendingMaxCount int
}

// The defaults.
func DefaultStorageTasksSettings() *StorageTasksSettings {
	return &StorageTasksSettings{
		P0TaskNames:      []string{"evs.shred", "evs.erasure_finish", "evs.reconcile"},
		P0RunConcurrency: 2,
		P2RunConcurrency: 1,
		DefaultMaxTime:   1 * time.Hour,
		RetryMinTimeout:  1 * time.Minute,
		RetryMaxTimeout:  1 * time.Hour,
		PendingMaxCount:  64 * 1024,
	}
}

// The tasks are closed: nothing more is scheduled or run.
var ErrStorageTasksClosed = errors.New("storage tasks closed")

// A request's identity: its job and once key, as server's RunOnce keys it, so one once key in two jobs names two
// requests.
type storageTaskKey struct {
	name    string
	onceKey string
}

// One request waiting to run.
type storageTask struct {
	key     storageTaskKey
	request *TaskRequest
	seq     uint64
	// the failures of its key in a row before this request, which set its backoff
	failureCount int
}

// One run in progress.
type storageTaskRun struct {
	task   *storageTask
	class  StorageTaskClass
	cancel context.CancelFunc
	// a pause or the close ended it, not its own error
	endedByOwner bool
}

// See the file header.
type StorageTasks struct {
	ctx      context.Context
	cancel   context.CancelFunc
	clock    Clock
	settings *StorageTasksSettings
	p0Names  map[string]bool

	stateLock sync.Mutex
	functions map[string]TaskFunction
	// one request per key not yet running; a running key's successor lives here too
	pending map[storageTaskKey]*storageTask
	running map[storageTaskKey]*storageTaskRun
	seq     uint64
	inUse   bool
	closed  bool
	// the clock's wake for the next RunAt, and the time it is set for
	wakeStop       func() bool
	wakeAt         time.Time
	wakeGeneration uint64
	// the runs started, counted only while open
	goroutines sync.WaitGroup
	// how many runs have ended, each counted once its end is in the queue's state
	endedRunCount *MonitorValue[uint64]
}

var _ Tasks = (*StorageTasks)(nil)

// Tasks in use, on clock (nil: real time), until ctx ends or Close. settings may be nil for the defaults.
func NewStorageTasks(ctx context.Context, clock Clock, settings *StorageTasksSettings) *StorageTasks {
	if settings == nil {
		settings = DefaultStorageTasksSettings()
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	p0Names := map[string]bool{}
	for _, name := range settings.P0TaskNames {
		p0Names[name] = true
	}
	tasks := &StorageTasks{
		ctx:       cancelCtx,
		cancel:    cancel,
		clock:     clockOrReal(clock),
		settings:  settings,
		p0Names:   p0Names,
		functions: map[string]TaskFunction{},
		pending:   map[storageTaskKey]*storageTask{},
		running:   map[storageTaskKey]*storageTaskRun{},
		inUse:     true,

		endedRunCount: NewMonitorValue(uint64(0)),
	}
	// the owner's ctx ending closes the tasks, so none starts on a ctx already done
	context.AfterFunc(cancelCtx, tasks.Close)
	return tasks
}

// The class name's runs take.
func (self *StorageTasks) classOf(name string) StorageTaskClass {
	if self.p0Names[name] {
		return StorageTaskP0
	}
	return StorageTaskP2
}

// See Tasks: a second function for one name, an empty name or a nil function panics, as taskworker's does.
func (self *StorageTasks) Register(name string, function TaskFunction) {
	if name == "" {
		panic("a storage job with no name")
	}
	if function == nil {
		panic(fmt.Sprintf("storage job %q with no function", name))
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.functions[name]; ok {
			panic(fmt.Sprintf("a second function for storage job %q", name))
		}
		self.functions[name] = function
	}()
	self.dispatch()
}

// See Tasks and the file header. A request with no name or once key, or a negative MaxTime, is the caller's bug.
func (self *StorageTasks) Schedule(ctx context.Context, request *TaskRequest) error {
	if request == nil || request.Name == "" || request.OnceKey == "" {
		return errors.New("storage tasks: a request needs a job name and a once key")
	}
	if request.MaxTime < 0 {
		return fmt.Errorf("storage tasks: job %q with a max time of %v", request.Name, request.MaxTime)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return ErrStorageTasksClosed
		}
		key := storageTaskKey{name: request.Name, onceKey: request.OnceKey}
		if existing, ok := self.pending[key]; ok {
			// asking twice runs once: at the sooner time, for the longer max time, with the first args
			if request.RunAt.Before(existing.request.RunAt) {
				existing.request.RunAt = request.RunAt
			}
			existing.request.MaxTime = max(existing.request.MaxTime, request.MaxTime)
			return nil
		}
		if self.settings.PendingMaxCount <= len(self.pending) {
			return fmt.Errorf("storage tasks: %d requests pending", len(self.pending))
		}
		requestCopy := *request
		requestCopy.Args = bytes.Clone(request.Args)
		self.seq += 1
		self.pending[key] = &storageTask{key: key, request: &requestCopy, seq: self.seq}
		return nil
	}()
	if err != nil {
		return err
	}
	self.dispatch()
	return nil
}

// Whether the tasks may start runs: an app's only while it is in use (the file header). Pausing ends the runs in
// progress through their ctx; each is pending again at its own RunAt.
func (self *StorageTasks) SetInUse(inUse bool) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.inUse == inUse {
			return
		}
		self.inUse = inUse
		if !inUse {
			for _, run := range self.running {
				run.endedByOwner = true
				run.cancel()
			}
		}
	}()
	self.dispatch()
}

// The requests not yet running, a running key's successor among them, each a copy, oldest first.
func (self *StorageTasks) PendingRequests() []*TaskRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tasks := make([]*storageTask, 0, len(self.pending))
	for _, task := range self.pending {
		tasks = append(tasks, task)
	}
	slices.SortFunc(tasks, func(a *storageTask, b *storageTask) int { return cmp.Compare(a.seq, b.seq) })
	requests := make([]*TaskRequest, 0, len(tasks))
	for _, task := range tasks {
		requestCopy := *task.request
		requestCopy.Args = bytes.Clone(task.request.Args)
		requests = append(requests, &requestCopy)
	}
	return requests
}

// The jobs running now, by name, sorted.
func (self *StorageTasks) Running() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := make([]string, 0, len(self.running))
	for key := range self.running {
		names = append(names, key.name)
	}
	slices.Sort(names)
	return names
}

// How many runs have ended, each once its end, a rerun's or a successor's place among it, is in the state
// PendingRequests and Running read, and a channel that closes at the next: how a status or a test waits for a run's
// end with no clock.
func (self *StorageTasks) EndedRunCount() (count uint64, changed chan struct{}) {
	return self.endedRunCount.Get()
}

// Starts what is due and may start, then sets the clock's wake for the next RunAt. Called with no lock held.
func (self *StorageTasks) dispatch() {
	type start struct {
		task     *storageTask
		function TaskFunction
		run      *storageTaskRun
		runCtx   context.Context
	}
	starts := []*start{}
	var stopWake func() bool
	var armAt time.Time
	var armGeneration uint64
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		now := self.clock.Now()
		if self.inUse {
			due := []*storageTask{}
			for key, task := range self.pending {
				if _, running := self.running[key]; running {
					continue
				}
				if _, registered := self.functions[key.name]; !registered || now.Before(task.request.RunAt) {
					continue
				}
				due = append(due, task)
			}
			slices.SortFunc(due, func(a *storageTask, b *storageTask) int {
				if c := cmp.Compare(self.classOf(a.key.name), self.classOf(b.key.name)); c != 0 {
					return c
				}
				if c := a.request.RunAt.Compare(b.request.RunAt); c != 0 {
					return c
				}
				return cmp.Compare(a.seq, b.seq)
			})
			p0Running, p2Running := 0, 0
			for _, run := range self.running {
				if run.class == StorageTaskP0 {
					p0Running += 1
				} else {
					p2Running += 1
				}
			}
			p0Due := false
			for _, task := range due {
				class := self.classOf(task.key.name)
				if class == StorageTaskP0 {
					if self.settings.P0RunConcurrency <= p0Running {
						p0Due = true
						continue
					}
					p0Running += 1
				} else {
					// P2 waits while a P0 run is due or running
					if p0Due || 0 < p0Running || self.settings.P2RunConcurrency <= p2Running {
						continue
					}
					p2Running += 1
				}
				delete(self.pending, task.key)
				runCtx, cancel := context.WithCancel(self.ctx)
				run := &storageTaskRun{task: task, class: class, cancel: cancel}
				self.running[task.key] = run
				self.goroutines.Add(1)
				starts = append(starts, &start{task: task, function: self.functions[task.key.name], run: run, runCtx: runCtx})
			}
		}
		// the next RunAt still to come; a running key's successor and a paused queue wait for their own wake
		nextAt := time.Time{}
		if self.inUse {
			for key, task := range self.pending {
				if _, running := self.running[key]; running {
					continue
				}
				if _, registered := self.functions[key.name]; !registered || !now.Before(task.request.RunAt) {
					continue
				}
				if nextAt.IsZero() || task.request.RunAt.Before(nextAt) {
					nextAt = task.request.RunAt
				}
			}
		}
		if !nextAt.Equal(self.wakeAt) {
			stopWake = self.wakeStop
			self.wakeStop = nil
			self.wakeAt = nextAt
			self.wakeGeneration += 1
			armAt = nextAt
			armGeneration = self.wakeGeneration
		}
	}()
	if stopWake != nil {
		stopWake()
	}
	if !armAt.IsZero() {
		stop := self.clock.AfterFunc(armAt.Sub(self.clock.Now()), self.dispatch)
		stale := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed || self.wakeGeneration != armGeneration {
				return true
			}
			self.wakeStop = stop
			return false
		}()
		if stale {
			stop()
		}
	}
	for _, started := range starts {
		go self.runTask(started.task, started.function, started.run, started.runCtx)
	}
}

// One run: the function under its MaxTime, then its end.
func (self *StorageTasks) runTask(task *storageTask, function TaskFunction, run *storageTaskRun, runCtx context.Context) {
	defer self.goroutines.Done()
	maxTime := task.request.MaxTime
	if maxTime <= 0 {
		maxTime = self.settings.DefaultMaxTime
	}
	stop := self.clock.AfterFunc(maxTime, run.cancel)
	testHookBarrier("storage_tasks.run.before", task.key.name)
	err := function(runCtx, bytes.Clone(task.request.Args))
	stop()
	run.cancel()
	self.finish(task, run, err)
	testHookBarrier("storage_tasks.run.after", task.key.name)
	self.endedRunCount.Update(func(count uint64) uint64 { return count + 1 })
	self.dispatch()
}

// A run's end: a successor waiting on its key is free to run; a run a pause or the close ended goes back as it was;
// a failed one goes back after its backoff unless a successor holds its key.
func (self *StorageTasks) finish(task *storageTask, run *storageTaskRun, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.running, task.key)
	if self.closed {
		return
	}
	_, successor := self.pending[task.key]
	switch {
	case run.endedByOwner:
		if !successor {
			self.pending[task.key] = task
		}
	case err == nil:
	case successor:
	default:
		task.failureCount += 1
		task.request.RunAt = self.clock.Now().Add(self.backoff(task.failureCount))
		self.pending[task.key] = task
	}
}

// The wait before a rerun after failureCount failures in a row: RetryMinTimeout doubled each failure past the first,
// at most RetryMaxTimeout.
func (self *StorageTasks) backoff(failureCount int) time.Duration {
	timeout := self.settings.RetryMinTimeout
	for i := 1; i < failureCount && timeout < self.settings.RetryMaxTimeout; i += 1 {
		timeout *= 2
	}
	return min(timeout, self.settings.RetryMaxTimeout)
}

// Stops starting runs and ends the runs in progress through their ctx, without waiting for them.
func (self *StorageTasks) Close() {
	var stopWake func() bool
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		self.closed = true
		stopWake = self.wakeStop
		self.wakeStop = nil
		for _, run := range self.running {
			run.endedByOwner = true
		}
	}()
	if stopWake != nil {
		stopWake()
	}
	self.cancel()
}

// Close, then waits for every run to return.
func (self *StorageTasks) CloseAndWait() {
	self.Close()
	self.goroutines.Wait()
}
