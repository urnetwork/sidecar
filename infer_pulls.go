//go:build !ios_extension && !sidecar_http

// The pulls a device's surfaces share (DESIGN-COMPUTE §15.3, §15.4; INFER-M11-08, INFER-M11-09): one pull a model,
// running in its owner's context until it ends, whoever asked for it and whoever stopped listening; its status the same
// JSON on every surface, ur daemon's models.pull reply and notifications and an app's SidecarModelsPullListener, read
// now or followed to the end. ur daemon keeps one over the instance's InferPull, an app's Models() one over its core's,
// so two screens, or ur models pull and an app, asking for one model share its pull. A pull that ended is answered once:
// a status read after that starts it again, which for a whole file ends at once. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"sync"
)

// A pull's states.
const (
	InferPullRunning = "running"
	InferPullDone    = "done"
	InferPullFailed  = "failed"
)

// A pull's status, as every surface shows it: running, done or failed, how far it is, and why it failed.
type InferPullStatus struct {
	// The name the pull was asked for.
	Name string `json:"name"`
	// running, done or failed.
	State    string             `json:"state"`
	Progress *InferPullProgress `json:"progress,omitempty"`
	Error    *InferPullError    `json:"error,omitempty"`
}

// Whether the status is a pull's end.
func (self *InferPullStatus) Ended() bool {
	return self.State != InferPullRunning
}

// What runs a pull: an InferPull's Pull, or a test's in its place.
type InferPullFunc func(ctx context.Context, name string, listener func(*InferPullProgress)) error

// A follower left before the pull ended: the pull goes on.
var ErrInferPullLeft = errors.New("the follower left; the pull goes on")

// One pull a model (see the file comment).
type InferPulls struct {
	ctx      context.Context
	cancel   context.CancelFunc
	pull     InferPullFunc
	settings *InferSettings

	stateLock  sync.Mutex
	nameStates map[string]*inferPullsState
	waitGroup  sync.WaitGroup
}

// One pull's state: its newest status, and a channel closed and replaced at each change.
type inferPullsState struct {
	status  *InferPullStatus
	changed chan struct{}
}

// Pulls run by pull in ctx, which ends them; settings nil for the defaults: how often a follower hears of an engine
// file's bytes, by ModelChunkByteCount.
func NewInferPulls(ctx context.Context, pull InferPullFunc, settings *InferSettings) *InferPulls {
	if settings == nil {
		settings = DefaultInferSettings()
	}
	pullCtx, cancel := context.WithCancel(ctx)
	return &InferPulls{ctx: pullCtx, cancel: cancel, pull: pull, settings: settings, nameStates: map[string]*inferPullsState{}}
}

// Ends the pulls' context, closes admission and waits for every worker. Safe for concurrent callers outside the pulls.
func (self *InferPulls) Close() {
	self.stateLock.Lock()
	self.cancel()
	self.stateLock.Unlock()
	self.waitGroup.Wait()
}

// Whether any model is still pulling, even if its last follower left.
func (self *InferPulls) Running() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, state := range self.nameStates {
		if !state.status.Ended() {
			return true
		}
	}
	return false
}

// name's pull: the one running, or ended and not yet answered, else a new one started. A state taken after it ended
// is forgotten, so it is answered once.
func (self *InferPulls) join(name string) (*inferPullsState, *InferPullStatus, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, ok := self.nameStates[name]
	if !ok {
		if err := self.ctx.Err(); err != nil {
			return nil, &InferPullStatus{Name: name, State: InferPullFailed, Error: InferPullErrorOf(err)}, nil
		}
		state = &inferPullsState{
			status:  &InferPullStatus{Name: name, State: InferPullRunning},
			changed: make(chan struct{}),
		}
		self.nameStates[name] = state
		self.waitGroup.Add(1)
		go self.run(name, state)
	}
	return state, self.takeWithLock(name, state), state.changed
}

// The state's status now, forgetting the state where it ended. Called with stateLock held.
func (self *InferPulls) takeWithLock(name string, state *inferPullsState) *InferPullStatus {
	status := *state.status
	if status.Ended() && self.nameStates[name] == state {
		delete(self.nameStates, name)
	}
	return &status
}

// The state's status now and the channel its next change closes, forgetting it where it ended.
func (self *InferPulls) read(name string, state *inferPullsState) (*InferPullStatus, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.takeWithLock(name, state), state.changed
}

// Sets the state's status by change, and wakes its followers.
func (self *InferPulls) update(state *inferPullsState, change func(status *InferPullStatus)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	status := *state.status
	change(&status)
	state.status = &status
	close(state.changed)
	state.changed = make(chan struct{})
}

// Runs name's pull to its end in the pulls' context. The end is one step: a state has ended once its status has, so
// the first read of the end forgets the state, each follower waiting still reads the end through the state it holds,
// and a read after that starts the pull again.
func (self *InferPulls) run(name string, state *inferPullsState) {
	defer self.waitGroup.Done()
	err := self.pull(self.ctx, name, func(progress *InferPullProgress) {
		copied := *progress
		self.update(state, func(status *InferPullStatus) {
			status.Progress = &copied
		})
	})
	self.update(state, func(status *InferPullStatus) {
		if err != nil {
			status.State = InferPullFailed
			status.Error = InferPullErrorOf(err)
		} else {
			status.State = InferPullDone
		}
	})
	testHookBarrier("infer_pulls.ended", "")
}

// Whether next is news to a follower that last heard last: another state, phase, file or chunk, or an engine file's
// bytes past another ModelChunkByteCount.
func (self *InferPulls) news(last *InferPullStatus, next *InferPullStatus) bool {
	if last == nil || last.State != next.State || (last.Progress == nil) != (next.Progress == nil) {
		return true
	}
	if next.Progress == nil {
		return false
	}
	a, b := last.Progress, next.Progress
	return a.Phase != b.Phase || a.FileIndex != b.FileIndex || a.DoneChunkCount != b.DoneChunkCount ||
		self.settings.ModelChunkByteCount <= b.DoneByteCount-a.DoneByteCount
}

// name's pull's status now, the pull joined or started: models.pull without follow, which an app polls.
func (self *InferPulls) Status(name string) *InferPullStatus {
	_, status, _ := self.join(name)
	return status
}

// Follows name's pull, joined or started, telling tell each running status that is news to it until the pull ends,
// and answers the end: or ctx's error, or ErrInferPullLeft once left closes (nil never closes), the pull going on
// either way. A status tell refuses is told again with the next news.
func (self *InferPulls) Follow(ctx context.Context, name string, left <-chan struct{}, tell func(*InferPullStatus) error) (*InferPullStatus, error) {
	followCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if left != nil {
		go func() {
			select {
			case <-left:
				cancel(ErrInferPullLeft)
			case <-followCtx.Done():
			}
		}()
	}
	state, status, changed := self.join(name)
	var heard *InferPullStatus
	for !status.Ended() {
		if self.news(heard, status) {
			if err := tell(status); err == nil {
				heard = status
			}
		}
		// no deadline: the download shows its progress, and goes on without its followers
		wait := &HarnessWait{Row: "K-12", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the download of " + name}
		if err := WaitRegistered(followCtx, nil, wait, changed, nil); err != nil {
			if context.Cause(followCtx) == ErrInferPullLeft {
				return nil, ErrInferPullLeft
			}
			return nil, err
		}
		status, changed = self.read(name, state)
	}
	return status, nil
}
