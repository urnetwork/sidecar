//go:build !ios_extension && !sidecar_http

// What a network's agents need done with nobody asking for it, as one compute component on every Sidecar, the daemon's
// and an app's own alike (DESIGN-COMPUTE §20.7):
//
//	outbox    a message whose write failed waits in the device's sealed outbox (AgentsClient.runOutbox). It goes at the
//	          component's start, whenever the device is connected again, and otherwise after a wait that doubles from
//	          SkillSettings.OutboxRetryWait up to OutboxRetryMaxWait while one is left. Each lands once: its id names
//	          its file, so a write whose answer was lost finds its own message there
//	inbox     while a run is open here and the device is connected, a watch hands the run its messages for its next turn
//	          (agents_deliver.go, agents_harness_inbox.go). It starts again with each connection
//	deposits  while the device is connected, what others in the network wrote to the agents it hosts, and to the
//	          person's me, is read into their inboxes, as the network's rules allow each sender (agents_deposit.go). A
//	          network whose only devices are the person's own has nobody to read from. A watch that did not start is
//	          tried again after the outbox's waits
//	cards     once a day, the cards of this device's agents whose key was ended (agents_end.go) are retired, and from
//	          any device of the person's own those of agents not heard from for SkillSettings.RetireAfterIdle (§20.5,
//	          AgentsClient.runRetire). A pass that failed is made again after RetireRetryWait and whenever the device is
//	          connected again. A member without agents has a pass once the network's log moves on, which is how the
//	          first one shows
//
// Nothing runs while the app is in the background, or before the device has an identity and a client.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The component's name.
const agentsUpkeepComponentName = "agents-upkeep"

// One Sidecar's agents upkeep: see the file header.
type agentsUpkeep struct {
	sidecar  *Sidecar
	settings *SkillSettings

	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	// the network's log moved on, told to the deposits' round and to the cards'
	entries     chan struct{}
	cardEntries chan struct{}
}

// Registers the upkeep, which every Sidecar on a compute leg then runs until it ends.
func init() {
	registerComputeComponent(agentsUpkeepComponentName, newSidecarAgentsUpkeep, (*agentsUpkeep).close)
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry == nil || entry.Applied {
			sidecar.tellAgentsUpkeep(func(upkeep *agentsUpkeep) chan struct{} { return upkeep.entries })
			sidecar.tellAgentsUpkeep(func(upkeep *agentsUpkeep) chan struct{} { return upkeep.cardEntries })
		}
	})
}

// The upkeep of sidecar's agents, its workers started. They read the agents client and the network at use.
func newSidecarAgentsUpkeep(sidecar *Sidecar) (*agentsUpkeep, error) {
	settings := sidecar.settings.Skill
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	upkeep := &agentsUpkeep{sidecar: sidecar, settings: settings, entries: make(chan struct{}, 1), cardEntries: make(chan struct{}, 1)}
	upkeep.ctx, upkeep.cancel = context.WithCancel(sidecar.ctx)
	for _, run := range []func(){upkeep.runClient, upkeep.runInbox, upkeep.runDeposits} {
		upkeep.workers.Add(1)
		go func() {
			defer upkeep.workers.Done()
			// the components stand once the device has its identity
			if _, err := sidecar.AwaitIdentity(upkeep.ctx); err == nil {
				run()
			}
		}()
	}
	return upkeep, nil
}

// Ends the upkeep, waiting for its workers.
func (self *agentsUpkeep) close() {
	self.cancel()
	self.workers.Wait()
}

// Signals the channel that signal picks of this Sidecar's upkeep, where it runs. Never blocks.
func (self *Sidecar) tellAgentsUpkeep(signal func(upkeep *agentsUpkeep) chan struct{}) {
	upkeep, err := sidecarComputeComponent[agentsUpkeep](self, agentsUpkeepComponentName)
	if err != nil {
		return
	}
	select {
	case signal(upkeep) <- struct{}{}:
	default:
	}
}

// Closes when the device's clients change: a connection made or lost, or an app's replica opened, ready or closed.
type agentsUpkeepChanges struct {
	generation <-chan struct{}
	replica    <-chan struct{}
}

// The changes from now on. Read before the work they would repeat.
func (self *agentsUpkeep) changes() *agentsUpkeepChanges {
	_, generation := self.sidecar.runningGenerationNumber.Get()
	_, replica := self.sidecar.WatchMemberReplica()
	return &agentsUpkeepChanges{generation: generation, replica: replica}
}

// See Sidecar.agentsWork. False once the upkeep has ended.
func (self *agentsUpkeep) work(item func(ctx context.Context)) bool {
	return self.sidecar.agentsWork(self.ctx, item)
}

// Runs item once the app may work and its client is there, within a context that also ends when the app is paused.
// False once ctx or the Sidecar has ended.
func (self *Sidecar) agentsWork(ctx context.Context, item func(ctx context.Context)) bool {
	release, err := self.awaitWorkItem(ctx)
	if err != nil {
		return false
	}
	defer release()
	working, stop := self.untilWorkPauses(ctx)
	defer stop()
	item(working)
	return ctx.Err() == nil
}

// When a worker tries again what failed: after a wait that doubles from SkillSettings.WatchRetryWait up to
// OutboxRetryMaxWait. One worker's.
type agentsUpkeepRetry struct {
	upkeep *agentsUpkeep
	wait   time.Duration
	// closes when the try is due; nil while none is set
	due  chan struct{}
	stop func() bool
}

// Sets the next try, where none is set.
func (self *agentsUpkeepRetry) again() {
	if self.due != nil {
		return
	}
	settings := self.upkeep.settings
	self.wait = min(max(2*self.wait, settings.WatchRetryWait), max(settings.OutboxRetryMaxWait, settings.WatchRetryWait))
	due := make(chan struct{})
	self.due = due
	self.stop = self.upkeep.sidecar.clock.AfterFunc(self.wait, func() { close(due) })
}

// Takes back the try that is set. The next wait is still the longer one.
func (self *agentsUpkeepRetry) clear() {
	if self.due != nil {
		self.stop()
		self.due = nil
	}
}

// The next wait is the shortest again: something changed, or nothing failed.
func (self *agentsUpkeepRetry) reset() {
	self.wait = 0
}

// The outbox's rounds and the cards', and what has them try again before their time: see the file header.
func (self *agentsUpkeep) runClient() {
	changes := self.changes()
	client, err := self.sidecar.AgentsClient()
	for ; err != nil; client, err = self.sidecar.AgentsClient() {
		if !self.pause(changes, self.settings.WatchRetryWait) {
			return
		}
		changes = self.changes()
	}
	for _, run := range []func(ctx context.Context){client.runOutbox, client.runRetire} {
		self.workers.Add(1)
		go func() {
			defer self.workers.Done()
			run(self.ctx)
		}()
	}
	for {
		isConnected := false
		select {
		case <-self.ctx.Done():
			return
		case <-changes.generation:
			isConnected = true
		case <-changes.replica:
			isConnected = true
		case <-self.cardEntries:
		}
		// taken before the wakes, so no change after them is missed
		changes = self.changes()
		if isConnected {
			client.wakeConnected()
		} else {
			client.wakeRetireOwed()
		}
	}
}

// The inbox's rounds: see the file header.
func (self *agentsUpkeep) runInbox() {
	harness := self.sidecar.builtHarness()
	if harness == nil {
		return
	}
	inbox, ok := harness.untaken.(*agentsHarnessInbox)
	if !ok {
		return
	}
	for {
		if len(inbox.names()) == 0 {
			// the first turn of a run, or its reopening, says so
			select {
			case <-self.ctx.Done():
				return
			case <-inbox.wake:
			}
			continue
		}
		changes := self.changes()
		// ends what a pass still looks up as its watch ends
		turns, endTurns := context.WithCancel(self.ctx)
		var watch *AgentInboxWatch
		var watchErr error
		if !self.work(func(ctx context.Context) {
			client, err := self.sidecar.AgentsClient()
			if err != nil {
				watchErr = err
				return
			}
			watch, watchErr = client.Watch(ctx, &AgentWatchArgs{AgentNames: inbox.names, MemberRepos: true, Delivery: inbox, Limiter: inbox.limiter,
				Limited: inbox.limited, Held: inbox.heldFor, Passed: func(error) { inbox.startTurns(turns) }})
		}) {
			endTurns()
			if watch != nil {
				watch.Close()
			}
			return
		}
		if watchErr != nil {
			endTurns()
			if !self.pause(changes, self.settings.WatchRetryWait) {
				return
			}
			continue
		}
		watching, stop := self.sidecar.untilWorkPauses(self.ctx)
		for isWatching := true; isWatching; {
			select {
			case <-watching.Done():
				isWatching = false
			case <-changes.generation:
				isWatching = false
			case <-changes.replica:
				isWatching = false
			case <-inbox.wake:
				watch.Poke()
			}
		}
		endTurns()
		watch.Close()
		stop()
	}
}

// The deposits' rounds: see the file header.
func (self *agentsUpkeep) runDeposits() {
	retry := &agentsUpkeepRetry{upkeep: self}
	defer retry.clear()
	for {
		changes := self.changes()
		var client *AgentsClient
		var watch *AgentDepositWatch
		var watchErr error
		if !self.work(func(ctx context.Context) {
			if client, watchErr = self.sidecar.AgentsClient(); watchErr != nil {
				return
			}
			takes := false
			if takes, watchErr = client.takesDeposits(); watchErr != nil || !takes {
				return
			}
			watch, watchErr = client.WatchDeposits(ctx, &AgentDepositWatchArgs{Ingest: &AgentIngestArgs{Own: true, Me: true}})
		}) {
			if watch != nil {
				watch.Close()
			}
			return
		}
		if watchErr != nil && !self.hasNoAgents(watchErr) {
			retry.again()
		} else {
			retry.reset()
		}
		watching, stop := self.sidecar.untilWorkPauses(self.ctx)
		for isWaiting := true; isWaiting; {
			select {
			case <-watching.Done():
				isWaiting = false
			case <-changes.generation:
				retry.reset()
				isWaiting = false
			case <-changes.replica:
				retry.reset()
				isWaiting = false
			case <-retry.due:
				isWaiting = false
			case <-self.entries:
				if client == nil {
					continue
				}
				// somebody came or left, or the member's first agent did
				takes, err := client.takesDeposits()
				isWaiting = err != nil || takes == (watch != nil)
			}
		}
		if watch != nil {
			watch.Close()
		}
		stop()
		retry.clear()
		if self.ctx.Err() != nil {
			return
		}
	}
}

// Whether err says, by the network's log as this device verified it, that the member has no agents: only the log or
// the device's clients change that, so no clock is asked.
func (self *agentsUpkeep) hasNoAgents(err error) bool {
	var required *AuthFeatureRequiredError
	return errors.Is(err, ErrAgentReposOff) && errors.As(err, &required) ||
		errors.Is(err, ErrAgentsRepoAbsent) && self.sidecar.EvsClient() != nil
}

// Waits until the device's clients change, at most wait. False once the upkeep has ended.
func (self *agentsUpkeep) pause(changes *agentsUpkeepChanges, wait time.Duration) bool {
	due := make(chan struct{})
	defer self.sidecar.clock.AfterFunc(wait, func() { close(due) })()
	select {
	case <-self.ctx.Done():
		return false
	case <-changes.generation:
	case <-changes.replica:
	case <-due:
	}
	return true
}
