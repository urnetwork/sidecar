//go:build !ios_extension && !sidecar_http

// Whether an agent is at work on any of the member's devices, which is what turns Bot's icon (DESIGN-ICON.md 5):
//
//	an agent of a program or a session   its state is working, by the rule behind the dots on Bot's screens
//	                                     (ProgramList.statusMember): this device's Harness says so of its own agents at
//	                                     once, every other agent's last status does
//	an agent of another harness          the state that harness last wrote
//	a run sent to a session that is      from its start there to its end (harness_attached_card.go)
//	open in another harness
//
// What nobody wrote again for ProgramSettings.StatusStaleAfter is at work no more.
//
// It says too whether one of those agents waits for the person, which is the dot on Bot's icon (Q-UI-12): this device's
// Harness says so of its own agents, and every other agent's last status does by its count of waits (QD-1862), for as
// long as that status is no older than the same limit. An agent that is retired, or whose status ran out, puts no dot.
//
// A watch reads at a change alone: an event of the Harness that begins or ends something, a card, a status or a message
// in the member's agent repos, a state that grows old, and again after a read that failed. It takes no message as seen,
// which the person's view does (agents_person.go).

package sidecar

import (
	"context"
	"slices"
	"sync"
	"time"
)

// A watch's tunables.
type agentsWorkingSettings struct {
	// The least time between two looks at this device's Harness, which are of its memory alone: 250 ms.
	HarnessMinInterval time.Duration
	// The least time between two reads of the member's agents: 1 s.
	AgentsMinInterval time.Duration
	// The least time between two reads of the runs in other harnesses' sessions, which take many files: 2 s.
	RunsMinInterval time.Duration
	// The wait after a read that failed, twice as long after each one that follows it, to RetryMaxInterval: 1 s and 30 s.
	RetryMinInterval time.Duration
	RetryMaxInterval time.Duration
}

// The defaults, the only place one is set.
func defaultAgentsWorkingSettings() *agentsWorkingSettings {
	return &agentsWorkingSettings{
		HarnessMinInterval: 250 * time.Millisecond,
		AgentsMinInterval:  time.Second,
		RunsMinInterval:    2 * time.Second,
		RetryMinInterval:   time.Second,
		RetryMaxInterval:   30 * time.Second,
	}
}

// What a watch is made with.
type agentsWorkingArgs struct {
	// The watch ends with it.
	ctx    context.Context
	client func() (*AgentsClient, error)
	// This device's Harness's agents, and its events that can say that one begins or ends; an error while it has none.
	local       func() ([]*ProgramLocalAgent, error)
	followLocal func(changed func()) (stop func(), err error)
	sidecarId   func() Id
	clock       Clock
	program     *ProgramSettings
	settings    *agentsWorkingSettings
	// Called on the watch's goroutine at each change of the answer, which is the zero value before the first call.
	changed func(now AgentsWorking)
	// Called after each round: a test's. Nil for none.
	passed func()
}

// What the member's agents do now, on all of their devices together.
type AgentsWorking struct {
	// One is at work.
	Working bool
	// One waits for the person: an approval, a question, a limit, a harness's prompt or a setting to confirm.
	NeedsYou bool
}

// What a watch is told to read again, and no sooner than when.
type agentsWorkingPart struct {
	due bool
	at  time.Time
}

// One watch of the member's agents at work. Close ends it.
type agentsWorkingWatch struct {
	args   *agentsWorkingArgs
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}

	// the goroutine's own: what was read last, and until when a run in another harness's session counts
	agents    []*ProgramListAgent
	local     []*ProgramLocalAgent
	runsUntil time.Time
	// the agents that this device's Harness ran: one it no longer runs has ended, whatever its last status says
	ownAgentIds map[Id]bool
	// threads that hold no run, or one that ended
	settledThreads map[AgentThreadId]bool
	repoIds        []Id
	failureCount   int
	stopLocal      func()
	now            AgentsWorking

	stateLock  sync.Mutex
	agentsPart agentsWorkingPart
	localPart  agentsWorkingPart
	runsPart   agentsWorkingPart
	// a repo with no subscription yet is held with nil
	subscriptions map[Id]*EvsSubscription
	subscribing   sync.WaitGroup
}

// Watches whether an agent is at work, and whether one waits for the person, until stop, or until this Sidecar closes:
// changed is called with each new answer, on the watch's goroutine, and is not called for a first one that says neither.
// stop waits for a call that runs.
func (self *Sidecar) WatchAgentsWorking(changed func(now AgentsWorking)) (stop func()) {
	watch := newAgentsWorkingWatch(&agentsWorkingArgs{
		ctx:         self.ctx,
		client:      self.AgentsClient,
		local:       self.programLocalAgents,
		followLocal: self.followHarnessWork,
		sidecarId: func() Id {
			if identity := self.Identity(); identity != nil {
				return identity.SidecarId
			}
			return Id{}
		},
		clock:    self.settings.ClockOrReal(),
		program:  self.settings.Program,
		settings: defaultAgentsWorkingSettings(),
		changed:  changed,
	})
	return watch.Close
}

// Calls changed at each event of this device's Harness but a message's next words, which begin and end no work.
func (self *Sidecar) followHarnessWork(changed func()) (func(), error) {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		return nil, err
	}
	if component.harness == nil {
		return nil, ErrComputeComponentUnavailable
	}
	return component.harness.Subscribe(func(event *HarnessEvent) {
		if event.Type != HarnessEventMessageUpdate {
			changed()
		}
	}), nil
}

// Starts following what agents are at work on; the watch runs until it is closed or the context ends.
func newAgentsWorkingWatch(args *agentsWorkingArgs) *agentsWorkingWatch {
	if args.program == nil {
		args.program = DefaultProgramSettings()
	}
	ctx, cancel := context.WithCancel(args.ctx)
	watch := &agentsWorkingWatch{
		args: args, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{}),
		ownAgentIds: map[Id]bool{}, settledThreads: map[AgentThreadId]bool{}, subscriptions: map[Id]*EvsSubscription{},
		agentsPart: agentsWorkingPart{due: true}, localPart: agentsWorkingPart{due: true},
	}
	go watch.run()
	return watch
}

// Ends the watch and its subscriptions, waiting for its goroutine.
func (self *agentsWorkingWatch) Close() {
	self.cancel()
	<-self.done
}

// Reads again on every wake and hands on what is at work whenever that changes, until the context ends.
func (self *agentsWorkingWatch) run() {
	defer close(self.done)
	defer func() {
		if self.stopLocal != nil {
			self.stopLocal()
		}
		self.subscribing.Wait()
		self.follow(Id{}, nil)
	}()
	for self.ctx.Err() == nil {
		self.readLocal()
		self.readAgents()
		self.readRuns()
		if self.ctx.Err() != nil {
			return
		}
		answeredAt := self.args.clock.Now()
		if now := self.answer(answeredAt); now != self.now {
			self.now = now
			self.args.changed(now)
		}
		if self.args.passed != nil {
			self.args.passed()
		}
		self.wait(answeredAt)
	}
}

// Marks parts as due and wakes the goroutine.
func (self *agentsWorkingWatch) mark(parts ...*agentsWorkingPart) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.markWithLock(parts...)
}

// mark, for a caller that holds the state lock.
func (self *agentsWorkingWatch) markWithLock(parts ...*agentsWorkingPart) {
	for _, part := range parts {
		part.due = true
	}
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Takes a part that is due now, which is due again no sooner than after interval.
func (self *agentsWorkingWatch) take(part *agentsWorkingPart, interval time.Duration) bool {
	now := self.args.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !part.due || now.Before(part.at) {
		return false
	}
	*part = agentsWorkingPart{at: now.Add(interval)}
	return true
}

// Has part read again after a failure.
func (self *agentsWorkingWatch) retry(part *agentsWorkingPart, wait time.Duration) {
	at := self.args.clock.Now().Add(wait)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	part.due, part.at = true, at
}

// Waits for the first of a part that is due, a state that grows old, a mark and the end. It goes by the time of the answer:
// a state that grew old since then is judged again at once, and by a later time it would have nothing to wait for.
func (self *agentsWorkingWatch) wait(answeredAt time.Time) {
	var due <-chan struct{}
	if at := self.nextAt(answeredAt); !at.IsZero() {
		passed := make(chan struct{})
		stop := ClockAfterFuncAt(self.args.clock, at, func() { close(passed) })
		defer stop()
		due = passed
	}
	select {
	case <-self.ctx.Done():
	case <-self.wake:
	case <-due:
	}
}

// The next time there is something to do without a mark, zero for none.
func (self *agentsWorkingWatch) nextAt(now time.Time) time.Time {
	next := time.Time{}
	sooner := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	for _, agent := range self.agents {
		if agent.State != AgentStateWorking && agent.WorkWaits == nil && agent.Work.statusWaits() == nil || agent.StatusTime.IsZero() {
			continue
		}
		if endsAt := agent.StatusTime.Add(self.args.program.StatusStaleAfter); now.Before(endsAt) {
			sooner(endsAt)
		}
	}
	if now.Before(self.runsUntil) {
		sooner(self.runsUntil)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, part := range []*agentsWorkingPart{&self.agentsPart, &self.localPart, &self.runsPart} {
		if part.due && part.at.Before(now) {
			sooner(now)
		} else if part.due {
			sooner(part.at)
		}
	}
	return next
}

// Reads this device's Harness, from its start on: a Harness that starts later writes its first agent's card, whose
// change looks for it again.
func (self *agentsWorkingWatch) readLocal() {
	if !self.take(&self.localPart, self.args.settings.HarnessMinInterval) {
		return
	}
	if self.stopLocal == nil {
		stop, err := self.args.followLocal(func() { self.mark(&self.localPart) })
		if err != nil {
			return
		}
		self.stopLocal = stop
	}
	local, err := self.args.local()
	if err != nil {
		local = nil
	}
	self.local = local
	for _, agent := range local {
		self.ownAgentIds[agent.AgentId] = true
	}
}

// Reads the member's agents. After a failure the last read stands, and grows old.
func (self *agentsWorkingWatch) readAgents() {
	if !self.take(&self.agentsPart, self.args.settings.AgentsMinInterval) {
		return
	}
	if err := self.readCards(); err != nil {
		wait := self.args.settings.RetryMinInterval
		for i := 0; i < self.failureCount && wait < self.args.settings.RetryMaxInterval; i += 1 {
			wait *= 2
		}
		self.failureCount += 1
		self.retry(&self.agentsPart, min(wait, self.args.settings.RetryMaxInterval))
		return
	}
	self.failureCount = 0
}

// Reads the agents repo's cards, and the Team inbox's when there is one, following the repos the first time.
func (self *agentsWorkingWatch) readCards() error {
	client, err := self.args.client()
	if err != nil {
		return err
	}
	place, err := client.placeWithRepo()
	if err != nil {
		return err
	}
	repoIds := []Id{place.agentsRepoId}
	if place.teamInboxId != (Id{}) {
		repoIds = append(repoIds, place.teamInboxId)
	}
	repos := map[Id]AgentsRepoAccess{place.agentsRepoId: place.agentsRepo}
	if self.repoIds == nil {
		// what lands from here on is read again
		self.follow(place.agentsRepoId, repos)
	}
	read, err := client.ReadAgents(self.ctx, &AgentsReadArgs{})
	if err != nil {
		return err
	}
	agents := []*ProgramListAgent{}
	for _, agent := range read.Agents {
		row := programListAgentOf(agent)
		if row == nil {
			continue
		}
		agents = append(agents, row)
		// a run's messages are in its agent's own repo, or in the member's (agentsMemberRepos)
		repoId := agent.Card.Card.AgentRepo
		if repoId != (Id{}) && !slices.Contains(repoIds, repoId) && len(repoIds) < client.settings.ThreadRepoSearchCount &&
			place.authority.MemberAgentRepo(place.memberId, repoId) {
			repoIds = append(repoIds, repoId)
		}
	}
	self.agents = agents
	for _, repoId := range repoIds {
		if repos[repoId] == nil {
			repos[repoId] = client.args.Repo(repoId)
		}
	}
	self.follow(place.agentsRepoId, repos)
	if !slices.Equal(self.repoIds, repoIds) {
		self.repoIds = repoIds
		self.mark(&self.runsPart)
	}
	return nil
}

// Reads the runs in other harnesses' sessions. A failure says nothing new, and the next message reads them again.
func (self *agentsWorkingWatch) readRuns() {
	if len(self.repoIds) == 0 || !self.take(&self.runsPart, self.args.settings.RunsMinInterval) {
		return
	}
	client, err := self.args.client()
	if err != nil {
		return
	}
	place, err := client.placeWithRepo()
	if err != nil || !place.attachedWriter(place.sidecarId, true) {
		self.runsUntil = time.Time{}
		return
	}
	vault := &attachedVault{place: place, agents: client}
	until := time.Time{}
	settled := map[AgentThreadId]bool{}
	for _, repoId := range self.repoIds {
		if !place.authority.MemberAgentRepo(place.memberId, repoId) {
			continue
		}
		ids, err := client.Threads(self.ctx, repoId)
		if err != nil {
			return
		}
		for _, id := range ids {
			if self.settledThreads[id] {
				settled[id] = true
				continue
			}
			thread, err := client.Thread(self.ctx, repoId, id)
			if err != nil {
				return
			}
			if len(thread.Messages) == 0 || thread.Withheld != 0 {
				continue
			}
			if thread.Messages[0].Message.Kind != AgentMessageKindRun {
				settled[id] = true
				continue
			}
			card, err := vault.card(self.ctx, thread, nil)
			if err != nil {
				continue
			}
			if card.finished() {
				settled[id] = true
			}
			if card.State != "started" {
				continue
			}
			last := thread.Messages[len(thread.Messages)-1]
			at := last.Time
			if at.IsZero() {
				at = last.Message.Created
			}
			if at = at.Add(self.args.program.StatusStaleAfter); until.Before(at) {
				until = at
			}
		}
	}
	self.runsUntil, self.settledThreads = until, settled
}

// Subscribes to each of repos and to no other. A change since the subscription was asked for is read once it stands.
func (self *agentsWorkingWatch) follow(agentsRepoId Id, repos map[Id]AgentsRepoAccess) {
	ended := []*EvsSubscription{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for repoId, subscription := range self.subscriptions {
			if repos[repoId] == nil && subscription != nil {
				ended = append(ended, subscription)
				delete(self.subscriptions, repoId)
			}
		}
		for repoId, repo := range repos {
			if _, asked := self.subscriptions[repoId]; asked || repo == nil {
				continue
			}
			subscriber, ok := repo.(agentsRepoSubscriber)
			if !ok {
				continue
			}
			self.subscriptions[repoId] = nil
			self.subscribing.Add(1)
			go func() {
				defer self.subscribing.Done()
				self.subscribe(repoId, subscriber, repoId == agentsRepoId)
			}()
		}
	}()
	for _, subscription := range ended {
		subscription.Close()
	}
}

// Asks for one repo's changes, which can wait for a connection. The agents repo alone holds cards and states, whose read
// takes the files of every agent: of an agent's own repo, and of the Team inbox, the messages are read and nothing else.
func (self *agentsWorkingWatch) subscribe(repoId Id, subscriber agentsRepoSubscriber, agentsRepo bool) {
	paths, owed := []string{agentInboxDirectory}, []*agentsWorkingPart{&self.runsPart}
	if agentsRepo {
		paths, owed = append(paths, agentCardDirectory, agentStatusDirectory), append(owed, &self.agentsPart)
	}
	subscription, err := subscriber.Subscribe(self.ctx, &EvsSubscribeArgs{
		Paths: paths,
		Changes: func(change *EvsRepoChange) {
			parts := []*agentsWorkingPart{}
			whole := change.Gap || change.WholeRef
			if agentsRepo && (whole || slices.Contains(change.Paths, agentCardDirectory) || slices.Contains(change.Paths, agentStatusDirectory)) {
				parts = append(parts, &self.agentsPart, &self.localPart)
			}
			if whole || slices.Contains(change.Paths, agentInboxDirectory) {
				parts = append(parts, &self.runsPart)
			}
			self.mark(parts...)
		},
	})
	// that it stands, or was refused, and the read it owes are one step: nobody sees the one without the other
	retryAt := self.args.clock.Now().Add(self.args.settings.RetryMaxInterval)
	if err != nil || subscription == nil {
		subscription.Close()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.subscriptions, repoId)
		if self.ctx.Err() == nil {
			// asked for again with the next read
			self.agentsPart.at = retryAt
			self.markWithLock(&self.agentsPart)
		}
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.subscriptions[repoId] = subscription
	self.markWithLock(owed...)
}

// The answer at now, from what was read.
func (self *agentsWorkingWatch) answer(now time.Time) AgentsWorking {
	answer := AgentsWorking{Working: now.Before(self.runsUntil)}
	list := &ProgramList{sources: ProgramListSources{SidecarId: self.args.sidecarId()}, settings: *self.args.program}
	for _, agent := range list.liveAgents(&programListRead{now: now, agents: self.agents, local: self.local}) {
		if agent.retired || agent.local == nil && self.ownAgentIds[agent.agentId] {
			continue
		}
		member := list.statusMember(agent, agent.runId, now)
		answer.Working = answer.Working || member.Reachable && member.Busy == AgentStateWorking
		if agent.measured != nil {
			answer.NeedsYou = answer.NeedsYou || 0 < len(member.Attention)
		} else {
			answer.NeedsYou = answer.NeedsYou || now.Sub(agent.statusTime) < self.args.program.StatusStaleAfter && agent.remoteWaits() != nil
		}
	}
	return answer
}
