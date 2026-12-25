//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's UI and terminal share one authorized management connection
// per remote Harness. The independently authenticated run-only channels
// have no entry in this table.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
)

// Managed views have independent lifetimes. A late close releases only
// its own subscription and never a newer caller's agent or link.
type HarnessManagement struct {
	host     *harnessManagementHost
	life     context.Context
	stop     func() bool
	watch    *HarnessWatchOptions
	listener func(*HarnessRemoteSession, *HarnessEvent)
	// The host took watch once, so its cursors are what the view was shown, and the next link takes them up.
	began bool
	// Told that the host no longer has all of what the view's agents did while the link was down, or nil. Never blocks.
	missed func()
}

// One target on the signed roster. Only read-only subscription state is
// resumed. Each operation that changes the remote is submitted once.
type harnessManagementHost struct {
	table  *harnessManagementTable
	refs   int // guarded by table.lock
	hangup context.CancelFunc
	core   *Sidecar
	name   string
	lock   sync.Mutex
	open   func(context.Context, string) (*HarnessRemoteSession, error)
	link   *HarnessRemoteSession
	grant  *sshDeviceGrant
	life   context.Context
	end    context.CancelFunc
	owners map[*HarnessManagement]bool
	retry  func() bool
}

// The enrolled network owns the table. Stop its active transports even
// when a view remains open during a change of enrollment.
type harnessManagementTable struct {
	lock   sync.Mutex
	hosts  map[string]*harnessManagementHost
	closed bool
}

// Close the enrolled device's distinct management hosts.
func (self *harnessManagementTable) close() {
	self.lock.Lock()
	self.closed = true
	hosts := self.hosts
	self.hosts = nil
	self.lock.Unlock()
	for _, host := range hosts {
		host.lock.Lock()
		host.shutdownWithLock()
		host.lock.Unlock()
	}
}

// Acquire one verified target by its exact roster id. A caller cannot
// borrow a person's management authority through a tool context.
func (self *Sidecar) OpenHarnessManagement(ctx context.Context, name string) (*HarnessManagement, error) {
	if _, run := HarnessCallFromContext(ctx); run || ctx.Err() != nil || name == "" {
		return nil, ErrHarnessRpcRefused
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	component.stateLock.Lock()
	if component.closed {
		component.stateLock.Unlock()
		return nil, ErrHarnessRpcClosed
	}
	if component.links == nil {
		component.links = &harnessManagementTable{hosts: map[string]*harnessManagementHost{}}
	}
	table, ok := component.links.(*harnessManagementTable)
	component.stateLock.Unlock()
	if !ok {
		return nil, ErrHarnessRpcRefused
	}
	table.lock.Lock()
	if table.closed {
		table.lock.Unlock()
		return nil, ErrHarnessRpcClosed
	}
	host := table.hosts[name]
	if host == nil {
		host = &harnessManagementHost{table: table, core: self, name: name, open: self.ManageRemoteHarness, owners: map[*HarnessManagement]bool{}}
		table.hosts[name] = host
	}
	host.refs++
	table.lock.Unlock()
	owner, err := host.acquire(ctx)
	if err != nil {
		host.release()
	}
	return owner, err
}

// Count the pending dials as well as admitted leases. A rejected target
// cannot fill the network's table with arbitrary names.
func (self *harnessManagementHost) release() {
	table := self.table
	if table == nil {
		return
	}
	table.lock.Lock()
	defer table.lock.Unlock()
	self.refs--
	if self.refs == 0 && table.hosts[self.name] == self {
		delete(table.hosts, self.name)
	}
}

// Only the initial dial follows this view's cancellation. Once the
// connection is shared each owner's Close governs that owner alone.
func (self *harnessManagementHost) acquire(ctx context.Context) (*HarnessManagement, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.open == nil || ctx.Err() != nil {
		return nil, ErrHarnessRpcClosed
	}
	if len(self.owners) == 0 {
		self.life, self.end = context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, self.end)
		err := self.connectWithLock()
		if !stop() || err != nil || ctx.Err() != nil {
			self.disconnectWithLock()
			self.end()
			self.grant = nil
			if err != nil {
				return nil, err
			}
			return nil, ErrHarnessRpcClosed
		}
	} else if err := self.redialWithLock(); err != nil {
		// a view the link left behind still holds the host, and its person attaches again
		return nil, err
	}
	if self.link == nil || !self.link.allowed(ctx) {
		if len(self.owners) == 0 {
			self.disconnectWithLock()
			self.end()
			self.grant = nil
		}
		return nil, ErrHarnessRpcRefused
	}
	owner := &HarnessManagement{host: self, life: ctx}
	self.owners[owner] = true
	owner.stop = context.AfterFunc(ctx, func() { owner.Close() })
	return owner, nil
}

// A reconnect can neither acquire a replacement grant nor cross a host,
// caller, key, network, enrollment or attested incarnation boundary.
func sameHarnessManagementGrant(ctx context.Context, previous, next *sshDeviceGrant) bool {
	if previous == nil || next == nil || previous.local == nil || next.local == nil || previous.verifyFollowed(ctx) != nil || next.verifyFollowed(ctx) != nil ||
		previous.local.network != next.local.network || previous.source.Id != next.source.Id || previous.target != next.target ||
		!bytes.Equal(previous.identity, next.identity) || !bytes.Equal(previous.requested, next.requested) ||
		!bytes.Equal(previous.targetKey.Marshal(), next.targetKey.Marshal()) || !bytes.Equal(previous.sourceKey.Marshal(), next.sourceKey.Marshal()) {
		return false
	}
	if previous.enclave == nil || next.enclave == nil {
		return previous.enclave == nil && next.enclave == nil
	}
	return previous.enclave.id == next.enclave.id && previous.enclave.incarnation == next.enclave.incarnation
}

// Subscribe only when at least one view has explicitly requested events.
func (self *harnessManagementHost) connectWithLock() error {
	if self.open == nil || self.life.Err() != nil || self.grant != nil && self.grant.verifyFollowed(self.life) != nil {
		return ErrHarnessRpcRefused
	}
	if self.core == nil || self.core.settings == nil || self.core.settings.Ssh == nil || self.core.settings.Ssh.EvidenceTimeout <= 0 {
		return ErrHarnessRpcRefused
	}
	dial, cancel := context.WithCancel(self.life)
	timeout := clockOrReal(self.core.clock).AfterFunc(self.core.settings.Ssh.EvidenceTimeout, cancel)
	keep := false
	defer func() {
		if !keep {
			timeout()
			cancel()
		}
	}()
	link, err := self.open(dial, self.name)
	if err != nil {
		return err
	}
	if link == nil {
		return ErrHarnessRpcRefused
	}
	native, ok := link.codec.link.(*sshDeviceLink)
	if !ok || !sshAgentManagement(native) || link.targetName != self.name || !link.allowed(self.life) ||
		self.grant != nil && !sameHarnessManagementGrant(self.life, self.grant, native.grant) {
		link.Close()
		return ErrHarnessRpcRefused
	}
	self.hangup = cancel
	self.link = link
	self.grant = native.grant
	if err := self.subscribeWithLock(); err != nil {
		self.disconnectWithLock()
		return err
	}
	if !timeout() || dial.Err() != nil {
		self.disconnectWithLock()
		return ErrHarnessRpcClosed
	}
	keep = true
	go func() {
		<-link.closed
		self.lost(link)
	}()
	return nil
}

// Stop the link before reconnecting. Close interrupts a pending write.
func (self *harnessManagementHost) disconnectWithLock() {
	if self.hangup != nil {
		self.hangup()
		self.hangup = nil
	}
	if self.retry != nil {
		self.retry()
		self.retry = nil
	}
	if self.link != nil {
		self.link.Close()
		self.link = nil
	}
}

// Stop the host during network teardown. A subsequent view has no
// ability to revive it.
func (self *harnessManagementHost) shutdownWithLock() {
	self.open = nil
	self.disconnectWithLock()
	if self.end != nil {
		self.end()
	}
	for owner := range self.owners {
		owner.stop()
		delete(self.owners, owner)
	}
	self.grant = nil
}

// Reopen at the configured roster interval while a live view has a
// subscription. No pending command or unacknowledged instruction is saved.
func (self *harnessManagementHost) lost(link *HarnessRemoteSession) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.link != link || len(self.owners) == 0 || self.open == nil {
		return
	}
	if self.core != nil && self.core.log != nil {
		// no name: an enclave's is its person's own word for it
		self.core.log.Infof("[harness]a link to another Harness ended and is dialed again: %v", link.codec.endedErr())
	}
	self.disconnectWithLock()
	self.retryWithLock()
}

// Schedule a fresh dial only under the original authority and only for
// an enrolled device that still owns a live view. A configuration on its
// way is followed first: it ends the link of a grant it doesn't change too.
func (self *harnessManagementHost) retryWithLock() {
	if self.retry != nil || self.grant == nil || len(self.owners) == 0 || self.life.Err() != nil || self.grant.verifyFollowed(self.life) != nil {
		return
	}
	interval := self.grant.local.settings.RemoteHarnessProbeInterval
	if interval <= 0 {
		return
	}
	life := self.life
	self.retry = clockOrReal(self.core.clock).AfterFunc(interval, func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.life != life || life.Err() != nil || self.link != nil || self.open == nil {
			return
		}
		self.retry = nil
		if err := self.connectWithLock(); err != nil {
			self.retryWithLock()
		}
	})
}

// Closing a view never implicitly transfers its rights to a different
// caller. Last close forgets the pinned authority and cancels reconnect.
func (self *HarnessManagement) Close() error {
	host := self.host
	host.lock.Lock()
	if !host.owners[self] {
		host.lock.Unlock()
		return nil
	}
	defer host.release()
	defer host.lock.Unlock()
	self.stop()
	delete(host.owners, self)
	if len(host.owners) == 0 {
		host.end()
		host.disconnectWithLock()
		host.grant = nil
	} else if self.watch != nil {
		host.disconnectWithLock()
		if err := host.connectWithLock(); err != nil {
			host.retryWithLock()
		}
	}
	self.listener = nil
	return nil
}

// Every action is a fresh admission on the exact owned link.
func (self *HarnessManagement) currentWithLock(ctx context.Context) (*HarnessRemoteSession, error) {
	host := self.host
	if _, run := HarnessCallFromContext(ctx); run || !host.owners[self] || self.life.Err() != nil || host.link == nil {
		return nil, ErrHarnessRpcRefused
	}
	if err := host.link.refusal(ctx, host.link.codec.Mode()); err != nil {
		if host.link.down() {
			// it may have ended since the act found it up, and carried nothing of it
			return nil, &harnessRemoteUnsent{err: ErrHarnessRpcRefused}
		}
		if ctx.Err() == nil && host.core != nil && host.core.log != nil {
			// by its id: an enclave's name is what its person calls it (I-13)
			target := Id{}
			if host.grant != nil {
				target = host.grant.target
			}
			host.core.log.Infof("[harness]the link to %s may not be used: %v", target, err)
		}
		return nil, ErrHarnessRpcRefused
	}
	return host.link, nil
}

// Where the shared link is down, dial it now for a person who acts, instead
// of refusing them until the next scheduled dial.
func (self *harnessManagementHost) redialWithLock() error {
	if self.grant == nil || self.link != nil && !self.link.down() {
		return nil
	}
	self.disconnectWithLock()
	err := self.connectWithLock()
	if err != nil {
		self.retryWithLock()
	}
	return err
}

// The link for an act of this view's person, dialed now where it is down.
// The act was never sent, so nothing is replayed.
func (self *HarnessManagement) dialedWithLock(ctx context.Context) (*HarnessRemoteSession, error) {
	if _, run := HarnessCallFromContext(ctx); !run && ctx.Err() == nil && self.host.owners[self] && self.life.Err() == nil {
		if err := self.host.redialWithLock(); err != nil {
			return nil, &harnessRemoteUnsent{err: err}
		}
	}
	return self.currentWithLock(ctx)
}

// Why an act was not sent: its link could not be dialed, or ended before the act was written to it. An act that fails any
// other way may have reached the host.
type harnessRemoteUnsent struct {
	err error
}

// The link's own error, in its words.
func (self *harnessRemoteUnsent) Error() string {
	return self.err.Error()
}

// So that errors.Is and errors.As find what ended the link.
func (self *harnessRemoteUnsent) Unwrap() error {
	return self.err
}

// List only what this caller is allowed to see.
func (self *HarnessManagement) Agents(ctx context.Context) ([]HarnessManageAgent, error) {
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	link, err := self.dialedWithLock(ctx)
	if err != nil {
		return nil, err
	}
	return link.ManagedAgents(ctx)
}

// Direct a single operation to one agent on this host.
func (self *HarnessManagement) Command(ctx context.Context, agent Id, operation, text string) error {
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	link, err := self.dialedWithLock(ctx)
	if err != nil {
		return err
	}
	_, err = link.ManageAgent(ctx, agent, operation, text)
	return err
}

// Start an ordinary root as this device's person.
func (self *HarnessManagement) Launch(ctx context.Context, spec *HarnessAgentSpec) (Id, error) {
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	link, err := self.dialedWithLock(ctx)
	if err != nil {
		return Id{}, err
	}
	if _, run := HarnessCallFromContext(ctx); !run && strings.HasPrefix(self.host.name, "enclave:") {
		// the enclave registers the agent in the person's agents repo, which only a device of theirs makes (§20.4)
		agents, err := self.host.core.AgentsClient()
		if err == nil {
			err = agents.OpenRepo(ctx)
		}
		if err != nil {
			return Id{}, err
		}
	}
	return link.LaunchAgent(ctx, spec)
}

// Supply one UI's exact selection and optional resume cursors. A
// reconfiguration reopens only the management channel, never an agent.
func (self *HarnessManagement) Watch(ctx context.Context, options *HarnessWatchOptions, listener func(*HarnessEvent)) error {
	if listener == nil {
		return ErrHarnessRpcRefused
	}
	return self.watchLink(ctx, options, func(_ *HarnessRemoteSession, event *HarnessEvent) { listener(event) })
}

// A control dialog must also retain the exact delivering channel.
func (self *HarnessManagement) watchLink(ctx context.Context, options *HarnessWatchOptions, listener func(*HarnessRemoteSession, *HarnessEvent)) error {
	if options == nil || listener == nil || options.Level != "" && options.Level != "status" && options.Level != "all" ||
		options.Agents != nil && len(options.Agents) == 0 {
		return ErrHarnessRpcRefused
	}
	for i, id := range options.Agents {
		if _, ok := harnessWatchId(id); !ok || slices.Contains(options.Agents[:i], id) {
			return ErrHarnessRpcRefused
		}
	}
	for id := range options.From {
		if _, ok := harnessWatchId(id); !ok || len(options.Agents) > 0 && !slices.Contains(options.Agents, id) {
			return ErrHarnessRpcRefused
		}
	}
	host := self.host
	host.lock.Lock()
	defer host.lock.Unlock()
	link, err := self.currentWithLock(ctx)
	if err != nil || !harnessSponsorPerson(link.codec.link) {
		return ErrHarnessRpcRefused
	}
	old, prior, begun := self.watch, self.listener, self.began
	replacement := false
	for owner := range host.owners {
		if owner.watch != nil {
			replacement = true
			break
		}
	}
	self.watch = &HarnessWatchOptions{Agents: slices.Clone(options.Agents), From: maps.Clone(options.From), Level: options.Level}
	if self.watch.From == nil {
		self.watch.From = map[string]uint64{}
	}
	self.listener, self.began = listener, false
	if replacement {
		host.disconnectWithLock()
		err = host.connectWithLock()
	} else {
		err = host.subscribeWithLock()
	}
	if err != nil {
		self.watch, self.listener, self.began = old, prior, begun
		if host.link == nil {
			host.retryWithLock()
		}
	}
	return err
}

// Request the union of views. A status-only group never receives
// message deltas. Each subscriber below gets only its own selection.
func (self *harnessManagementHost) subscribeWithLock() error {
	options := &HarnessWatchOptions{From: map[string]uint64{}, Level: "status"}
	active, all := false, false
	for owner := range self.owners {
		watch := owner.watch
		if watch == nil {
			continue
		}
		active = true
		if watch.Level != "status" {
			options.Level = ""
		}
		if len(watch.Agents) == 0 {
			all = true
		}
		if owner.began && len(watch.Agents) == 0 {
			options.resume = harnessWatchResumeAll
		} else if owner.began && options.resume == "" {
			options.resume = harnessWatchResumeNamed
		}
		for _, id := range watch.Agents {
			if !slices.Contains(options.Agents, id) {
				options.Agents = append(options.Agents, id)
			}
		}
		for id, seq := range watch.From {
			if after, ok := options.From[id]; !ok || seq < after {
				options.From[id] = seq
			}
		}
	}
	if !active {
		return nil
	}
	if all {
		options.Agents = nil
	}
	link := self.link
	relay := func(event *HarnessEvent) { self.relay(link, event) }
	start, err := link.watchFrom(self.life, options, relay)
	if options.resume != "" && errors.Is(err, ErrHarnessRpcRefused) && !link.down() {
		start, err = self.watchOlderWithLock(link, options, relay)
	}
	if err != nil {
		return err
	}
	if start == nil {
		return nil
	}
	for owner := range self.owners {
		if watch := owner.watch; watch != nil && !owner.began && options.resume != "" && slices.ContainsFunc(watch.Agents, func(id string) bool {
			_, open := start.From[id]
			return !open
		}) {
			// a view's first watch is of agents that stand, also where it joins one that is taken up again
			return ErrHarnessRpcRefused
		}
	}
	for owner := range self.owners {
		if owner.watch != nil {
			owner.beginWithLock(start, options.resume)
		}
	}
	return nil
}

// Takes options' watch up again on a host of an earlier build, which refuses the whole command for a field it does not
// know, at every dial, and with it each act of the person's that dials. It refuses as well an agent that ended and a
// cursor whose next events it no longer keeps. So it is asked for the agents that stand there, each from its cursor, and
// where it can't read on from all of these, for what comes next. What that leaves out is answered as lost.
func (self *harnessManagementHost) watchOlderWithLock(link *HarnessRemoteSession, options *HarnessWatchOptions, relay func(*HarnessEvent)) (*harnessWatchStart, error) {
	rows, err := link.ManagedAgents(self.life)
	if err != nil {
		return nil, err
	}
	stands := func(id string) bool {
		return slices.ContainsFunc(rows, func(row HarnessManageAgent) bool { return row.Id.String() == id })
	}
	asked := &HarnessWatchOptions{From: map[string]uint64{}, Level: options.Level}
	for _, id := range options.Agents {
		if stands(id) {
			asked.Agents = append(asked.Agents, id)
		}
	}
	lost := []string{}
	for id, seq := range options.From {
		if stands(id) {
			asked.From[id] = seq
		} else {
			lost = append(lost, id)
		}
	}
	if len(options.Agents) != 0 && len(asked.Agents) == 0 {
		// nothing is left to watch, and a watch that names no agent is of them all
		return &harnessWatchStart{Lost: lost}, nil
	}
	start, err := link.watchFrom(self.life, asked, relay)
	if len(asked.From) != 0 && errors.Is(err, ErrHarnessRpcRefused) && !link.down() {
		lost = slices.AppendSeq(lost, maps.Keys(asked.From))
		asked.From = map[string]uint64{}
		start, err = link.watchFrom(self.life, asked, relay)
	}
	if start != nil {
		start.Lost = lost
	}
	return start, err
}

// Moves the view's cursors to where the host says the events begin. A view the link leaves before its first event
// resumes there, and not at whatever is newest by then. With the host's lock held.
func (self *HarnessManagement) beginWithLock(start *harnessWatchStart, resume string) {
	watch, missed := self.watch, false
	for _, id := range start.Lost {
		if _, held := watch.From[id]; held || self.began && len(watch.Agents) == 0 {
			missed = true
			delete(watch.From, id)
		}
	}
	if resume != "" {
		// an agent that ended, and whose end was shown
		maps.DeleteFunc(watch.From, func(id string, _ uint64) bool {
			_, follows := start.From[id]
			return !follows
		})
	}
	for id, seq := range start.From {
		if _, held := watch.From[id]; !held && (len(watch.Agents) == 0 || slices.Contains(watch.Agents, id)) {
			watch.From[id] = seq
		}
	}
	self.began = true
	if missed && self.missed != nil {
		self.missed()
	}
}

// A late event from a closed connection cannot reach a new owner.
// Release the target lock before invoking a UI callback.
func (self *harnessManagementHost) relay(link *HarnessRemoteSession, event *HarnessEvent) {
	var send []func()
	self.lock.Lock()
	if self.link == link && event != nil && event.Enclave == self.name && link.allowed(self.life) {
		for owner := range self.owners {
			opts := owner.watch
			if opts == nil || owner.life.Err() != nil || len(opts.Agents) > 0 && !slices.Contains(opts.Agents, event.Agent) || opts.From[event.Agent] >= event.Seq {
				continue
			}
			opts.From[event.Agent] = event.Seq
			deliver := owner.listener
			copy := event.Clone()
			if opts.Level == "status" {
				copy.Enclave = ""
				copy = harnessRemoteEvent(copy, true)
				if copy == nil {
					continue
				}
				copy.Enclave = self.name
			}
			send = append(send, func() { deliver(link, copy) })
		}
	}
	self.lock.Unlock()
	for _, deliver := range send {
		deliver()
	}
}
