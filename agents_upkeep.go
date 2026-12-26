//go:build !ios_extension && !sidecar_http

// What a network's agents need done with nobody asking for it, as one compute component on every Sidecar, the daemon's
// and an app's own alike (DESIGN-COMPUTE §20.7):
//
//	outbox    a message whose write failed waits in the device's sealed outbox (agents_outbox.go). It goes at the
//	          component's start, whenever the device is connected again, and otherwise after a wait that doubles from
//	          SkillSettings.WatchRetryWait up to OutboxRetryMaxWait while one is left. Each lands once: its id names
//	          its file, so a write whose answer was lost finds its own message there
//
// Nothing runs while the app is in the background, before the device has an identity and a client, or while nothing
// waits: an idle device asks its clock for nothing here.

package sidecar

import (
	"context"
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
	// a message stays in the outbox after its first write failed
	kept chan struct{}
}

// Registers the upkeep, which every Sidecar on a compute leg then runs until it ends.
func init() {
	registerComputeComponent(agentsUpkeepComponentName, newSidecarAgentsUpkeep, (*agentsUpkeep).close)
}

// The upkeep of sidecar's agents, its workers started. They read the agents client and the network at use.
func newSidecarAgentsUpkeep(sidecar *Sidecar) (*agentsUpkeep, error) {
	settings := sidecar.settings.Skill
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	upkeep := &agentsUpkeep{sidecar: sidecar, settings: settings, kept: make(chan struct{}, 1)}
	upkeep.ctx, upkeep.cancel = context.WithCancel(sidecar.ctx)
	upkeep.workers.Add(1)
	go func() {
		defer upkeep.workers.Done()
		upkeep.runOutbox()
	}()
	return upkeep, nil
}

// Ends the upkeep, waiting for its workers.
func (self *agentsUpkeep) close() {
	self.cancel()
	self.workers.Wait()
}

// Tells this Sidecar's upkeep that a message waits in the outbox. Never blocks.
func (self *Sidecar) agentsOutboxKept() {
	upkeep, err := sidecarComputeComponent[agentsUpkeep](self, agentsUpkeepComponentName)
	if err != nil {
		return
	}
	select {
	case upkeep.kept <- struct{}{}:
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

// Runs item once the app may work and its client is there, within a context that also ends when the app is paused.
// False once the upkeep has ended.
func (self *agentsUpkeep) work(item func(ctx context.Context)) bool {
	release, err := self.sidecar.awaitWorkItem(self.ctx)
	if err != nil {
		return false
	}
	defer release()
	ctx, stop := self.sidecar.untilWorkPauses(self.ctx)
	defer stop()
	item(ctx)
	return self.ctx.Err() == nil
}

// The outbox's rounds: see the file header.
func (self *agentsUpkeep) runOutbox() {
	wait := time.Duration(0)
	for {
		changes, left := self.changes(), false
		if !self.work(func(ctx context.Context) { left = self.flushOutbox(ctx) }) {
			return
		}
		var due chan struct{}
		stopTimer := func() bool { return false }
		again := func() {
			wait = min(max(2*wait, self.settings.WatchRetryWait), max(self.settings.OutboxRetryMaxWait, self.settings.WatchRetryWait))
			due = make(chan struct{})
			timer := due
			stopTimer = self.sidecar.clock.AfterFunc(wait, func() { close(timer) })
		}
		if left {
			again()
		} else {
			wait = 0
		}
		for isWaiting := true; isWaiting; {
			select {
			case <-self.ctx.Done():
				stopTimer()
				return
			case <-changes.generation:
				wait, isWaiting = 0, false
			case <-changes.replica:
				wait, isWaiting = 0, false
			case <-due:
				isWaiting = false
			case <-self.kept:
				// its write was tried just now
				if due == nil {
					again()
				}
			}
		}
		stopTimer()
	}
}

// Sends what the outbox holds. Whether a message is left that a later round may send.
func (self *agentsUpkeep) flushOutbox(ctx context.Context) bool {
	client, err := self.sidecar.AgentsClient()
	if err != nil {
		return false
	}
	waiting, err := client.outboxList()
	if err != nil || len(waiting) == 0 {
		// a locked device's outbox is read when it is connected again
		return false
	}
	landed, err := client.FlushOutbox(ctx)
	if err != nil && ctx.Err() == nil {
		self.sidecar.log.Warningf("[agents]%d of %d waiting messages were not sent: %v", len(waiting)-len(landed), len(waiting), err)
	}
	waiting, err = client.outboxList()
	return err == nil && 0 < len(waiting)
}
