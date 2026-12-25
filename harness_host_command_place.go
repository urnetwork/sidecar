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
	"sync/atomic"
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
// answer them as targets. One asleep, out of reach or silent for the time
// between two reports is given nothing until it answers, so that what the
// others answered still counts. No answer at all leaves no target.
func (self *harnessAgent) commandTargets(ctx context.Context, hosts []harnessCommandHost) []harnessHostTarget {
	pool := self.harness.hostPool()
	sources := pool.sourceSnapshot()
	run := context.WithValue(ctx, harnessSchedulerAgent{}, self)
	var answered atomic.Bool
	var readers sync.WaitGroup
	var targets []harnessHostTarget
	for _, host := range hosts {
		source, ok := sources[host.source.SidecarId]
		if !ok {
			continue
		}
		target := harnessHostTarget{id: host.source.SidecarId}
		if host.other && (host.setup == nil || !host.setup.complete()) {
			target.transfer = 1
		}
		targets = append(targets, target)
		readers.Go(func() {
			if _, reachable := pool.stale(source); reachable && pool.sampleAge(source) < pool.localityInterval() {
				answered.Store(true)
				return
			}
			_, err := pool.refresh(run, source, false)
			if err == nil {
				answered.Store(true)
			} else if self.harness.log != nil {
				self.harness.log.Infof("[harness]%s gave no report to a command that may run there: %v", source.SidecarId, err)
			}
		})
	}
	readers.Wait()
	if !answered.Load() {
		return nil
	}
	return targets
}

// Keep the reports fresh while a command waits. The run's reporter does this
// in a turn, and a waiting command may outlive its turn as a job. While it
// waits for its data's host, a place there must show before the wait ends. Each
// host is read by itself, so a silent one holds up no other's, and one that
// wakes may take the command. A run that read something meanwhile asks no
// more, and its command stops waiting.
func (self *harnessAgent) watchCommandHosts(ctx context.Context, targets []harnessHostTarget) func() {
	pool := self.harness.hostPool()
	watch, cancel := context.WithCancel(context.WithValue(ctx, harnessSchedulerAgent{}, self))
	began := pool.clock.Now()
	held := began.Add(pool.settings.LocalityWait)
	var workers sync.WaitGroup
	for _, target := range targets {
		workers.Go(func() {
			for last := began; ; last = pool.clock.Now() {
				interval := pool.settings.SampleInterval
				if last.Before(held) {
					interval = pool.localityInterval()
				}
				due := make(chan struct{})
				stop := ClockAfterFuncAtAsync(pool.clock, last.Add(interval), func() { close(due) })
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
				if source, ok := pool.sourceSnapshot()[target.id]; ok && pool.sampleAge(source) >= interval {
					if _, err := pool.refresh(watch, source, false); err != nil && watch.Err() == nil && self.harness.log != nil {
						self.harness.log.Infof("[harness]%s gave no report to a command that waits for a host: %v", source.SidecarId, err)
					}
				}
			}
		})
	}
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
	self.rankWork(&work)
	work.allowed = self.placesCommands
	lease, err := self.reserveCommandHost(ctx, work, held)
	if lease == nil || err != nil {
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

// The wait of placeCommand. One lost report leaves a waiting command with no
// host for a moment, as does a session its person opens with the only one. So
// it asks them again, and goes on waiting for those that answer.
func (self *harnessAgent) reserveCommandHost(ctx context.Context, work harnessHostWork, hosts []harnessCommandHost) (*harnessHostLease, error) {
	hold := work.held
	for {
		work.targets = self.commandTargets(ctx, hosts)
		if len(work.targets) == 0 {
			return nil, ctx.Err()
		}
		if work.since.IsZero() {
			work.since = self.harness.clock.Now()
		}
		waited := false
		work.held = func() error {
			waited = true
			first := hold
			hold = nil
			if first == nil {
				return nil
			}
			return first()
		}
		unwatch := self.watchCommandHosts(ctx, work.targets)
		lease, err := self.harness.reserveHost(ctx, work)
		unwatch()
		if !errors.Is(err, errHarnessNoHost) {
			return lease, err
		}
		if !waited || ctx.Err() != nil || !self.placesCommands() {
			return nil, ctx.Err()
		}
	}
}
