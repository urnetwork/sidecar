//go:build !ios_extension && !sidecar_http

// A command of a device's agent may name several enclaves of the person's it
// may run in (DESIGN-COMPUTE §35.16). The scheduler picks one of these by
// their capacity and by where the command's data is. It adds no host, no
// right and no route: the agent could have named each of them itself.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

// A tool whose call may run on a host other than its own. It is asked after
// the call's gates and before the call counts as running, and answers no
// lease where the call runs as it would without a scheduler.
type harnessHostPlacer interface {
	place(ctx context.Context, call *HarnessCall, args []byte) (*harnessHostLease, error)
}

// One enclave a command may run in, already admitted for this very command.
type harnessCommandHost struct {
	name   string
	source HarnessHostSource
	// The call names it beside the host that holds the command's data.
	other bool
	// What brings that data to another host, nil where the call says nothing of it.
	setup *harnessCommandSetup
}

// Where the Harness placed a call's command. No model argument fills it.
type harnessCommandPlace struct {
	name  string
	setup *harnessCommandSetup
}

// One setup on one enclave. Commands that need it take turns until one of
// them has completed it.
type harnessCommandSetup struct {
	stateLock sync.Mutex
	// Closed when the command that runs it now is done with it.
	busy chan struct{}
	done bool
}

// Whether an earlier command brought the data there.
func (self *harnessCommandSetup) complete() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.done
}

// Run the setup unless an earlier command completed it, waiting while another
// one runs it.
func (self *harnessCommandSetup) run(wait func(<-chan struct{}) error, setup func() (bool, error)) error {
	for {
		self.stateLock.Lock()
		if self.done {
			self.stateLock.Unlock()
			return nil
		}
		busy := self.busy
		if busy == nil {
			self.busy = make(chan struct{})
		}
		self.stateLock.Unlock()
		if busy == nil {
			break
		}
		if err := wait(busy); err != nil {
			return err
		}
	}
	done := false
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.done = done
		close(self.busy)
		self.busy = nil
	}()
	ended, err := setup()
	done = ended && err == nil
	return err
}

// A setup counts for one agent tree, one boot of one enclave and one text.
type harnessCommandSetupKey struct {
	root *harnessAgent
	host Id
	text [sha256.Size]byte
}

// The enclaves the commands of live agents may run in. A link lasts as long
// as an agent tree that used it, so what one command measured there admits
// the next.
type harnessCommandHosts struct {
	stateLock sync.Mutex
	links     map[Id]*harnessCommandLink
	setups    map[harnessCommandSetupKey]*harnessCommandSetup
	roots     map[*harnessAgent]bool
}

// See harnessCommandHosts.
type harnessCommandLink struct {
	pool    *HarnessHostPool
	source  HarnessHostSource
	roots   map[*harnessAgent]bool
	release func()
}

// The agent the person or a schedule started, whose life bounds its helpers'.
func (self *harnessAgent) rootAgent() *harnessAgent {
	root := self
	for root.parent != nil {
		root = root.parent
	}
	return root
}

// Forget everything the agent tree used once it ended.
func (self *harnessCommandHosts) watchWithLock(root *harnessAgent) {
	if self.roots[root] {
		return
	}
	if self.roots == nil {
		self.roots = map[*harnessAgent]bool{}
	}
	self.roots[root] = true
	context.AfterFunc(root.lifeCtx, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.roots, root)
		for id, link := range self.links {
			delete(link.roots, root)
			if len(link.roots) == 0 {
				delete(self.links, id)
				link.release()
			}
		}
		for key := range self.setups {
			if key.root == root {
				delete(self.setups, key)
			}
		}
	})
}

// Read the enclave's capacity for as long as the agent tree lives. The link
// only reports, and stays behind a person's own session with that enclave.
func (self *harnessCommandHosts) hold(pool *HarnessHostPool, root *harnessAgent, source HarnessHostSource) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	link := self.links[source.SidecarId]
	if link != nil && (link.pool != pool || !link.source.Allowed(root.lifeCtx)) {
		// An earlier agent's view of the enclave ended. This one's was just read.
		delete(self.links, source.SidecarId)
		link.release()
		link = nil
	}
	if link == nil {
		source.commands = true
		release, err := pool.attach(source)
		if err != nil {
			return err
		}
		link = &harnessCommandLink{pool: pool, source: source, roots: map[*harnessAgent]bool{}, release: release}
		if self.links == nil {
			self.links = map[Id]*harnessCommandLink{}
		}
		self.links[source.SidecarId] = link
	}
	link.roots[root] = true
	self.watchWithLock(root)
	return nil
}

// The setup of that text on that enclave.
func (self *harnessCommandHosts) setup(root *harnessAgent, host Id, text string) *harnessCommandSetup {
	key := harnessCommandSetupKey{root: root, host: host, text: sha256.Sum256([]byte(text))}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	setup := self.setups[key]
	if setup == nil {
		setup = &harnessCommandSetup{}
		if self.setups == nil {
			self.setups = map[harnessCommandSetupKey]*harnessCommandSetup{}
		}
		self.setups[key] = setup
		self.watchWithLock(root)
	}
	return setup
}

// Whether the scheduler may place the run's commands at all. A tainted run
// reads no other host's capacity (QD-2069), and one that read something
// private, or that a schedule started, spreads its commands over no further
// host by itself. Such a command runs on the host it names, as without this.
func (self *harnessAgent) placesCommands() bool {
	run := self.run
	if self.lifeCtx == nil || run == nil || run.Tainted() || run.schedule != nil || run.scheduleRestricted {
		return false
	}
	marks, err := run.Marks()
	return err == nil && marks == 0
}

// How old a report may be while a command chooses among its enclaves.
func (self *HarnessHostPool) localityInterval() time.Duration {
	if interval := self.settings.LocalityInterval; interval > 0 {
		return min(interval, self.settings.SampleInterval)
	}
	return self.settings.SampleInterval
}

// Read each host whose last report isn't from just now, all at once, and
// answer those that reported. One asleep or out of reach is left out, and so
// is one whose report takes longer than the time between two, so that what the
// others answered still counts.
func (self *harnessAgent) commandTargets(ctx context.Context, hosts []harnessCommandHost) []harnessHostTarget {
	pool := self.harness.hostPool()
	sources := pool.sourceSnapshot()
	run, cancel := context.WithCancel(context.WithValue(ctx, harnessSchedulerAgent{}, self))
	defer cancel()
	stop := ClockAfterFuncAtAsync(pool.clock, pool.clock.Now().Add(pool.settings.SampleInterval), cancel)
	defer stop()
	answered := make([]bool, len(hosts))
	var readers sync.WaitGroup
	for i, host := range hosts {
		source, ok := sources[host.source.SidecarId]
		if !ok {
			continue
		}
		readers.Go(func() {
			if _, reachable := pool.stale(source); reachable && pool.sampleAge(source) < pool.localityInterval() {
				answered[i] = true
				return
			}
			_, err := pool.refresh(run, source, false)
			answered[i] = err == nil
			if err != nil && self.harness.log != nil {
				self.harness.log.Infof("[harness]%s gave no report to a command that may run there: %v", source.SidecarId, err)
			}
		})
	}
	readers.Wait()
	var targets []harnessHostTarget
	for i, host := range hosts {
		if answered[i] {
			target := harnessHostTarget{id: host.source.SidecarId}
			if host.other && (host.setup == nil || !host.setup.complete()) {
				target.transfer = 1
			}
			targets = append(targets, target)
		}
	}
	return targets
}

// Keep the reports fresh while a command waits. The run's reporter does this
// in a turn, and a waiting command may outlive its turn as a job. While it
// waits for its data's host, a place there must show before the wait ends. A
// run that read something meanwhile asks no more, and its command stops waiting.
func (self *harnessAgent) watchCommandHosts(ctx context.Context, targets []harnessHostTarget) func() {
	pool := self.harness.hostPool()
	watch, cancel := context.WithCancel(context.WithValue(ctx, harnessSchedulerAgent{}, self))
	held := pool.clock.Now().Add(pool.settings.LocalityWait)
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			interval := pool.settings.SampleInterval
			if pool.clock.Now().Before(held) {
				interval = pool.localityInterval()
			}
			due := make(chan struct{})
			stop := ClockAfterFuncAtAsync(pool.clock, pool.clock.Now().Add(interval), func() { close(due) })
			select {
			case <-due:
			case <-watch.Done():
				stop()
				return
			}
			if !self.placesCommands() {
				pool.stateLock.Lock()
				pool.changedWithLock()
				pool.stateLock.Unlock()
				return
			}
			sources := pool.sourceSnapshot()
			for _, target := range targets {
				if source, ok := sources[target.id]; ok && pool.sampleAge(source) >= interval {
					_, _ = pool.refresh(watch, source, false)
				}
			}
		}
	})
	return func() {
		cancel()
		workers.Wait()
	}
}

// Wait for room on one of the hosts, the first of which holds the command's
// data, and answer the lease and that host. No lease means that the command
// runs on the first.
func (self *harnessAgent) placeCommand(ctx context.Context, work harnessHostWork, hosts []harnessCommandHost) (*harnessHostLease, *harnessCommandHost, error) {
	pool := self.harness.hostPool()
	if pool == nil || len(hosts) == 0 || !self.placesCommands() {
		return nil, nil, nil
	}
	root := self.rootAgent()
	var held []harnessCommandHost
	for _, host := range hosts {
		if err := self.harness.commandHosts.hold(pool, root, host.source); err == nil {
			held = append(held, host)
		}
	}
	work.targets = self.commandTargets(ctx, held)
	if len(work.targets) == 0 {
		return nil, nil, ctx.Err()
	}
	self.rankWork(&work)
	work.allowed = self.placesCommands
	unwatch := self.watchCommandHosts(ctx, work.targets)
	lease, err := self.harness.reserveHost(ctx, work)
	unwatch()
	if errors.Is(err, errHarnessNoHost) && ctx.Err() == nil {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for i, host := range held {
		if host.source.SidecarId == lease.host.source.SidecarId {
			if host.other && !self.placesCommands() {
				// Another agent's answer reached the run while it waited.
				break
			}
			lease.startObservation()
			return lease, &held[i], nil
		}
	}
	lease.close()
	return nil, nil, nil
}
