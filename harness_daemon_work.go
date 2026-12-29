//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's methods for the bot tab's list of agents, a run's work and a compaction (DESIGN-UI.md's T5, T8, T11
// and T25 to T27), so a desktop app shows what a phone's own Harness shows.
//
//	harness.agents      every open agent, as Harness.AgentStates reads it
//	harness.compact     {agent, instructions, wait_ms}: compacts the idle agent's context. The model writes the summary,
//	                    which can take longer than one request may, so a reply can say that it still runs, and the call
//	                    is made again with its id. The compaction ends with the agent, never with the caller's session,
//	                    and harness.prompt's mode abort stops it. Another call that starts one while it works joins it,
//	                    so one summary is paid for, a prompt sent meanwhile runs after it, and harness.events shows it
//	                    from compaction_start to compaction_end
//	harness.work.state  {agent, run, after, wait_ms}: the run's plan, progress and activity. With a wait it follows the
//	                    run for the life of the session: each reply is the newest state past the last, at most one each
//	                    WorkUpdateMinInterval, then the final report once the agent closed
//	harness.work.items  {agent, run, step, state, search, cursor}: a page of a step's items
//
// All four are the person's, as harness.work.earlier is: the call is confirmed, and no harness process is among its
// caller's ancestors. A goal, a note and a job's output are private text, and an agent that could compact another
// would write into its context.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// No compaction of that id runs, or its result was already taken.
var ErrHarnessCompactionUnknown = errors.New("no such compaction runs")

// What a host of the methods gives them.
type HarnessWorkDaemonArgs struct {
	// the Harness of a call's network
	Harness func(call *DaemonCall) (*Harness, error)
	// Whether the call is the person's own: confirmed, and from no harness process. Nil refuses every call.
	Person func(ctx context.Context, call *DaemonCall) bool
}

// What the methods keep between calls, for one daemon.
type harnessDaemonWork struct {
	args *HarnessWorkDaemonArgs

	stateLock sync.Mutex
	// each session's watches, by the session's done channel
	sessionWatches map[<-chan struct{}]map[harnessDaemonWorkKey]*harnessDaemonWorkWatch
	idCompactions  map[Id]*harnessDaemonCompaction
}

// The run a session follows.
type harnessDaemonWorkKey struct {
	agentId Id
	runId   Id
}

// A compaction under way for a session.
type harnessDaemonCompaction struct {
	agentId Id
	// closed once it ended, err set before
	done chan struct{}
	err  error
}

// The bot tab's methods, which one Harness's daemon methods include.
func HarnessWorkDaemonMethods(args *HarnessWorkDaemonArgs) []*DaemonMethod {
	work := &harnessDaemonWork{
		args:           args,
		sessionWatches: map[<-chan struct{}]map[harnessDaemonWorkKey]*harnessDaemonWorkWatch{},
		idCompactions:  map[Id]*harnessDaemonCompaction{},
	}
	return []*DaemonMethod{
		{Name: HarnessDaemonMethodAgents, Network: true, Handler: work.agents},
		// a caller with no session to ask again from waits past the bound of a request, for as long as the model works
		{Name: HarnessDaemonMethodCompact, Network: true, Confirm: true, Finishes: true, Handler: work.compact},
		{Name: HarnessDaemonMethodWorkState, Network: true, Handler: work.state},
		{Name: HarnessDaemonMethodWorkItems, Network: true, Handler: work.items},
	}
}

// The person's call: its params decoded, and the Harness it reaches.
func (self *harnessDaemonWork) admit(ctx context.Context, call *DaemonCall, params any) (*Harness, error) {
	if self.args.Person == nil || !self.args.Person(ctx, call) {
		return nil, ErrHarnessPersonOnly
	}
	if err := harnessDaemonParams(call, params); err != nil {
		return nil, err
	}
	return self.args.Harness(call)
}

// Every open agent, as the bot tab lists it.
func (self *harnessDaemonWork) agents(ctx context.Context, call *DaemonCall) (any, error) {
	harness, err := self.admit(ctx, call, &HarnessAgentsParams{})
	if err != nil {
		return nil, err
	}
	// before the agents, so that a session that opens meanwhile is named at least once
	waiting := harness.WaitingRuns()
	return &HarnessAgentsReply{Agents: harness.AgentStates(ctx), Waiting: waiting}, nil
}

// One page of a step's items, bound to its run.
func (self *harnessDaemonWork) items(ctx context.Context, call *DaemonCall) (any, error) {
	params := &HarnessWorkItemsParams{}
	harness, err := self.admit(ctx, call, params)
	if err != nil {
		return nil, err
	}
	return harness.WorkItems(params.Agent, params.Run, HarnessWorkItemQuery{
		Step:   params.Step,
		State:  params.State,
		Search: params.Search,
		Cursor: params.Cursor,
		Cells:  params.Cells,
	})
}

// Starts a compaction, or asks after one an earlier call started, and waits for its end as long as a call may.
func (self *harnessDaemonWork) compact(ctx context.Context, call *DaemonCall) (any, error) {
	params := &HarnessCompactParams{}
	harness, err := self.admit(ctx, call, params)
	if err != nil {
		return nil, err
	}
	agent, err := harnessDaemonAgent(harness, params.Agent)
	if err != nil {
		return nil, err
	}
	compactionId := NewId()
	var compaction *harnessDaemonCompaction
	if params.Compaction != nil {
		compactionId = *params.Compaction
		compaction = func() *harnessDaemonCompaction {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.idCompactions[compactionId]
		}()
		if compaction == nil || compaction.agentId != agent.Id() {
			return nil, ErrHarnessCompactionUnknown
		}
	} else {
		compaction = self.startCompaction(call, agent, compactionId, params.Instructions)
	}

	var timeout <-chan time.Time
	if call.SessionDone != nil {
		// with no session to ask again from, the call waits for the end
		wait := min(time.Duration(params.WaitMs)*time.Millisecond, harness.settings.DaemonViewWait)
		timeout = harness.clock.After(max(0, wait))
	}
	select {
	case <-compaction.done:
		self.forgetCompaction(compactionId)
		if compaction.err != nil {
			return nil, compaction.err
		}
		return &HarnessCompactReply{Compaction: compactionId, Done: true}, nil
	case <-timeout:
		return &HarnessCompactReply{Compaction: compactionId}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Runs one compaction to its end. Its result waits for the session that asked, and goes with it.
func (self *harnessDaemonWork) startCompaction(call *DaemonCall, agent HarnessAgent, compactionId Id, instructions string) *harnessDaemonCompaction {
	compaction := &harnessDaemonCompaction{
		agentId: agent.Id(),
		done:    make(chan struct{}),
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.idCompactions[compactionId] = compaction
	}()
	go func() {
		// the request's own bound must not end it
		compaction.err = agent.Compact(context.Background(), instructions)
		close(compaction.done)
		if call.SessionDone != nil {
			<-call.SessionDone
		}
		self.forgetCompaction(compactionId)
	}()
	return compaction
}

// Drops an ended compaction that no call asks after any more.
func (self *harnessDaemonWork) forgetCompaction(compactionId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.idCompactions, compactionId)
}

// A run's next state for this session, or none once the wait passed.
func (self *harnessDaemonWork) state(ctx context.Context, call *DaemonCall) (any, error) {
	params := &HarnessWorkStateParams{}
	harness, err := self.admit(ctx, call, params)
	if err != nil {
		return nil, err
	}
	if params.WaitMs <= 0 || call.SessionDone == nil {
		update, err := harness.WorkState(params.Agent, params.Run)
		if err != nil {
			return nil, err
		}
		return &HarnessWorkStateReply{State: harness.WorkView(params.Agent, params.Run, update)}, nil
	}
	watch, err := self.watch(call.SessionDone, harness, harnessDaemonWorkKey{agentId: params.Agent, runId: params.Run})
	if err != nil {
		return nil, err
	}
	wait := min(time.Duration(params.WaitMs)*time.Millisecond, harness.settings.DaemonViewWait)
	return watch.next(ctx, params.After, wait), nil
}

// The session's watch of the run, opened at its first call.
func (self *harnessDaemonWork) watch(session <-chan struct{}, harness *Harness, key harnessDaemonWorkKey) (*harnessDaemonWorkWatch, error) {
	held := func() *harnessDaemonWorkWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.sessionWatches[session][key]
	}
	if watch := held(); watch != nil {
		return watch, nil
	}
	watch, err := newHarnessDaemonWorkWatch(session, harness, key)
	if err != nil {
		return nil, err
	}
	first, opened := func() (bool, *harnessDaemonWorkWatch) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		watches, ok := self.sessionWatches[session]
		if !ok {
			watches = map[harnessDaemonWorkKey]*harnessDaemonWorkWatch{}
			self.sessionWatches[session] = watches
		}
		if other := watches[key]; other != nil {
			return false, other
		}
		watches[key] = watch
		return !ok, watch
	}()
	if opened != watch {
		watch.stop()
	}
	if first {
		go func() {
			<-session
			watches := func() map[harnessDaemonWorkKey]*harnessDaemonWorkWatch {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				watches := self.sessionWatches[session]
				delete(self.sessionWatches, session)
				return watches
			}()
			for _, watch := range watches {
				watch.stop()
			}
		}()
	}
	return opened, nil
}

// One session's view of one run, from its first call until the session ends.
type harnessDaemonWorkWatch struct {
	harness     *Harness
	key         harnessDaemonWorkKey
	session     <-chan struct{}
	observation *HarnessWorkObservation
	stop        func()

	// held over a read of the Harness, so never taken by a report's delivery
	readLock  sync.Mutex
	shown     *HarnessWorkUpdate
	view      *HarnessWorkView
	version   uint64
	sampledAt time.Time

	stateLock sync.Mutex
	// the newest report the agent published, kept for a close that leaves no final one
	update *HarnessWorkUpdate
}

// Follows one run's reports for a session, from the report that stands now.
func newHarnessDaemonWorkWatch(session <-chan struct{}, harness *Harness, key harnessDaemonWorkKey) (*harnessDaemonWorkWatch, error) {
	watch := &harnessDaemonWorkWatch{
		harness: harness,
		key:     key,
		session: session,
	}
	initial, observation, stop, err := harness.ObserveWork(context.Background(), key.agentId, key.runId, func(event *HarnessEvent) {
		watch.offer(event.WorkUpdate())
	})
	if err != nil {
		return nil, err
	}
	watch.observation = observation
	watch.stop = stop
	watch.offer(initial)
	return watch, nil
}

// Keeps a report the agent published. Called on its emitting goroutine, so it never blocks.
func (self *harnessDaemonWorkWatch) offer(update *HarnessWorkUpdate) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if CompareHarnessWorkUpdates(self.update, update) < 0 {
		self.update = update
	}
}

// The newest report kept.
func (self *harnessDaemonWorkWatch) offered() *HarnessWorkUpdate {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.update
}

// The next state past after, or none once wait passed. Activity has no report of its own, so the run is read again at
// the pace of its reports.
func (self *harnessDaemonWorkWatch) next(ctx context.Context, after uint64, wait time.Duration) *HarnessWorkStateReply {
	clock := self.harness.clock
	interval := max(self.harness.settings.WorkUpdateMinInterval, DefaultHarnessSettings().WorkUpdateMinInterval)
	timeout := clock.After(wait)
	for {
		reply, nextReadAt := self.read(after, interval)
		if reply.State != nil || reply.Closed {
			return reply
		}
		select {
		case <-ClockAfterAt(clock, nextReadAt):
		case <-timeout:
			return reply
		case <-self.session:
			return reply
		case <-ctx.Done():
			return reply
		}
	}
}

// Reads the run where its last read is an interval old. Answers what it shows past after, and when to read next.
func (self *harnessDaemonWorkWatch) read(after uint64, interval time.Duration) (*HarnessWorkStateReply, time.Time) {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	final, closed := self.observation.Final()
	now := self.harness.clock.Now()
	if self.version == 0 || closed || !now.Before(self.sampledAt.Add(interval)) {
		self.sampledAt = now
		self.readHarness(final)
	}
	reply := &HarnessWorkStateReply{
		Version:             self.version,
		Closed:              closed,
		FinalStateAvailable: closed && final != nil,
	}
	if after != self.version {
		reply.State = self.view
	}
	return reply, self.sampledAt.Add(interval)
}

// Takes the final report, the live run, or a report that came just before the agent closed. With readLock held.
func (self *harnessDaemonWorkWatch) readHarness(final *HarnessWorkUpdate) {
	update := self.offered()
	var view *HarnessWorkView
	if final != nil {
		if 0 <= CompareHarnessWorkUpdates(final, update) {
			update = final
		}
	} else if self.observation.Live() {
		current, err := self.harness.WorkState(self.key.agentId, self.key.runId)
		if err == nil && 0 <= CompareHarnessWorkUpdates(current, update) {
			update = current
		}
		view = self.harness.WorkView(self.key.agentId, self.key.runId, update)
		if !self.observation.Live() {
			// it closed under the read: its activity is no longer this run's
			view = nil
		}
	}
	if view == nil {
		if self.view != nil && final == nil && CompareHarnessWorkUpdates(update, self.shown) == 0 {
			// nothing new was reported, and what it was doing is no longer measured
			return
		}
		view = NewHarnessWorkView(self.key.agentId, self.key.runId, update)
	}
	self.shown = update
	if !self.view.ShowsSame(view) {
		self.view = view
		self.version += 1
	}
}
