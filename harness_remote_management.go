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
	"sync"
	"time"
)

// Managed views have independent lifetimes. A late close releases only
// its own subscription and never a newer caller's agent or link.
type HarnessManagement struct {
	host     *harnessManagementHost
	life     context.Context
	stop     func() bool
	watch    *HarnessWatchOptions
	listener func(*HarnessRemoteSession, *HarnessEvent)
	// the seq each agent's events came after as the watch began, nil until it has
	starts map[string]uint64
	// why the view ended while the connection it shares goes on, nil for one that has not
	ended error
}

// One target on the signed roster. Only read-only subscription state is
// resumed. Each operation that changes the remote is submitted once.
type harnessManagementHost struct {
	table  *harnessManagementTable
	refs   int // guarded by table.lock
	hangup context.CancelFunc
	core   *Sidecar
	name   string
	// The one place of the call, or the change of the link, that is under way (turn). Set before the first owner, and taken
	// before lock.
	asking chan struct{}
	lock   sync.Mutex
	open   func(context.Context, string) (*HarnessRemoteSession, error)
	link   *HarnessRemoteSession
	// link, once it carries a subscription
	watched *HarnessRemoteSession
	grant   *sshDeviceGrant
	life    context.Context
	end     context.CancelFunc
	owners  map[*HarnessManagement]bool
	retry   func() bool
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
	if self.asking == nil {
		self.asking = make(chan struct{}, 1)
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
func sameHarnessManagementGrant(previous, next *sshDeviceGrant) bool {
	if previous == nil || next == nil || previous.local == nil || next.local == nil || previous.verify() != nil || next.verify() != nil ||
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
	if self.open == nil || self.life.Err() != nil || self.grant != nil && self.grant.verify() != nil {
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
		self.grant != nil && !sameHarnessManagementGrant(self.grant, native.grant) {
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
		self.link, self.watched = nil, nil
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
	self.disconnectWithLock()
	self.retryWithLock()
}

// Schedule a fresh dial only under the original authority and only for
// an enrolled device that still owns a live view.
func (self *harnessManagementHost) retryWithLock() {
	if self.retry != nil || self.grant == nil || self.grant.verify() != nil || len(self.owners) == 0 || self.life.Err() != nil {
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
	end, isTurn := host.turn(context.Background())
	defer end()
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
	} else if self.watch != nil && isTurn {
		// the subscription narrows to what the others watch, unless that cut off a long call of theirs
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
	if self.ended != nil && host.owners[self] {
		return nil, self.ended
	}
	if _, run := HarnessCallFromContext(ctx); run || !host.owners[self] || self.life.Err() != nil || host.link == nil || !host.link.allowed(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	return host.link, nil
}

// Waits for the turn to call the target, or to replace or close the link that the views share: the link carries one call at a
// time, and no view cuts off the call of another. Turns come in the order in which they were asked for. One that doesn't come
// within the time that a new link has to open is given up. Call end in either case.
func (self *harnessManagementHost) turn(ctx context.Context) (end func(), ok bool) {
	late := make(chan struct{})
	stop := clockOrReal(self.core.clock).AfterFunc(self.core.settings.Ssh.EvidenceTimeout, func() { close(late) })
	defer stop()
	select {
	case self.asking <- struct{}{}:
		return func() { <-self.asking }, true
	case <-ctx.Done():
	case <-late:
	}
	return func() {}, false
}

// Runs one call on the link of now. The target may take up to limit to answer, and its events reach every view meanwhile. An
// answer that comes later finds the link closed, and one to a view that closed, or on a link that is gone, is dropped.
func (self *HarnessManagement) ask(ctx context.Context, limit time.Duration, call func(ctx context.Context, link *HarnessRemoteSession) error) error {
	host := self.host
	end, ok := host.turn(ctx)
	defer end()
	if !ok {
		return ErrHarnessRpcRefused
	}
	current := func() (*HarnessRemoteSession, error) {
		host.lock.Lock()
		defer host.lock.Unlock()
		return self.currentWithLock(ctx)
	}
	link, err := current()
	if err != nil {
		return err
	}
	limited, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := clockOrReal(host.core.clock).AfterFunc(limit, cancel)
	defer stop()
	if err := call(limited, link); err != nil {
		if ctx.Err() == nil && limited.Err() != nil {
			return ErrHarnessRpcClosed
		}
		return err
	}
	if now, err := current(); err != nil || now != link {
		return ErrHarnessRpcClosed
	}
	return nil
}

// The time that the target has to answer a call that it takes at once.
func (self *HarnessManagement) answerTimeout() time.Duration {
	return self.host.core.settings.Ssh.EvidenceTimeout
}

// The time that it has to answer a call that starts an agent there.
func (self *HarnessManagement) startTimeout() time.Duration {
	return self.host.core.settings.Ssh.RemoteHarnessStartTimeout
}

// Whether the view ended for events it missed.
func (self *HarnessManagement) missed() bool {
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	return self.ended != nil && self.host.owners[self]
}

// List only what this caller is allowed to see.
func (self *HarnessManagement) Agents(ctx context.Context) ([]HarnessManageAgent, error) {
	var agents []HarnessManageAgent
	err := self.ask(ctx, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		agents, err = link.ManagedAgents(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return agents, nil
}

// Direct a single operation to one agent on this host.
func (self *HarnessManagement) Command(ctx context.Context, agent Id, operation, text string) error {
	return self.ask(ctx, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) error {
		_, err := link.ManageAgent(ctx, agent, operation, text)
		return err
	})
}

// Start an ordinary root as this device's person.
func (self *HarnessManagement) Launch(ctx context.Context, spec *HarnessAgentSpec) (Id, error) {
	var agent Id
	err := self.ask(ctx, self.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		agent, err = link.LaunchAgent(ctx, spec)
		return err
	})
	if err != nil {
		return Id{}, err
	}
	return agent, nil
}

// Supply one UI's exact selection and optional resume cursors. A
// reconfiguration reopens only the management channel, never an agent.
func (self *HarnessManagement) Watch(ctx context.Context, options *HarnessWatchOptions, listener func(*HarnessEvent)) error {
	if listener == nil {
		return ErrHarnessRpcRefused
	}
	_, err := self.watchLink(ctx, options, func(_ *HarnessRemoteSession, event *HarnessEvent) { listener(event) })
	return err
}

// A control dialog must also retain the exact delivering channel. starts
// is the seq that this view's events of each agent come after.
func (self *HarnessManagement) watchLink(ctx context.Context, options *HarnessWatchOptions, listener func(*HarnessRemoteSession, *HarnessEvent)) (starts map[string]uint64, err error) {
	if options == nil || listener == nil || options.Level != "" && options.Level != "status" && options.Level != "all" ||
		options.Agents != nil && len(options.Agents) == 0 {
		return nil, ErrHarnessRpcRefused
	}
	for i, id := range options.Agents {
		if _, ok := harnessWatchId(id); !ok || slices.Contains(options.Agents[:i], id) {
			return nil, ErrHarnessRpcRefused
		}
	}
	for id := range options.From {
		if _, ok := harnessWatchId(id); !ok || len(options.Agents) > 0 && !slices.Contains(options.Agents, id) {
			return nil, ErrHarnessRpcRefused
		}
	}
	host := self.host
	end, ok := host.turn(ctx)
	defer end()
	if !ok {
		return nil, ErrHarnessRpcRefused
	}
	host.lock.Lock()
	defer host.lock.Unlock()
	link, err := self.currentWithLock(ctx)
	if errors.Is(err, ErrHarnessRemoteMissed) {
		return nil, err
	}
	if err != nil || !harnessSponsorPerson(link.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	old, prior, begun := self.watch, self.listener, self.starts
	endedCount := func() (count int) {
		for owner := range host.owners {
			if owner.ended != nil {
				count += 1
			}
		}
		return count
	}
	for isFirst := true; ; isFirst = false {
		// a link takes one subscription, and keeps it when the last view that it was for ended
		replacement := host.watched == host.link
		self.watch = &HarnessWatchOptions{Agents: slices.Clone(options.Agents), From: maps.Clone(options.From), Level: options.Level}
		if self.watch.From == nil {
			self.watch.From = map[string]uint64{}
		}
		self.listener = listener
		self.starts = nil
		if replacement {
			host.disconnectWithLock()
			err = host.connectWithLock()
		} else {
			err = host.subscribeOpenWithLock()
		}
		if err == nil {
			break
		}
		self.watch, self.listener, self.starts = old, prior, begun
		if host.link != nil {
			return nil, err
		}
		if !errors.Is(err, errHarnessWatchDeclined) {
			host.retryWithLock()
			return nil, err
		}
		// what is declined to this view is no matter of the others', which go on now and not at the next interval
		count := endedCount()
		if host.connectWithLock() != nil {
			host.retryWithLock()
			return nil, err
		}
		if !isFirst || endedCount() == count || self.ended != nil {
			return nil, err
		}
		// it was the gap of another view, which ended of it
	}
	return maps.Clone(self.starts), nil
}

// The union of the views' watches, nil where none has one. A status-only group never receives message deltas. Each view
// gets only its own selection (relay).
func (self *harnessManagementHost) unionWithLock() *HarnessWatchOptions {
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
	return options
}

// Subscribes on the link that is open, within the time that a new one has to open and subscribe (connectWithLock), since
// every other call and all events of the views of this target wait meanwhile. A receiver that takes longer loses the link
// and not only the view that asked: all views share the link, its replies come in order, and so none of them gets one
// before the late one.
func (self *harnessManagementHost) subscribeOpenWithLock() error {
	link := self.link
	stop := clockOrReal(self.core.clock).AfterFunc(self.core.settings.Ssh.EvidenceTimeout, func() { link.Close() })
	defer stop()
	return self.subscribeWithLock()
}

// Subscribes the link to what the views watch. Those that go on from an earlier link do so from the event that each has.
// The receiver declines all of it for one cursor that it cannot serve, now and at any later try, so the views that such a
// cursor belongs to end here with ErrHarnessRemoteMissed, and the others go on. A watch that begins with this link and is
// declined is its own view's to settle (watchLink).
func (self *harnessManagementHost) subscribeWithLock() error {
	link := self.link
	watch := func(from func(name string, after uint64) uint64) error {
		options := self.unionWithLock()
		if options == nil {
			return nil
		}
		for name, after := range options.From {
			options.From[name] = from(name, after)
		}
		starts, err := link.Watch(self.life, options, func(event *HarnessEvent) { self.relay(link, event) })
		if err == nil {
			self.watched = link
			self.startWithLock(starts)
		}
		return err
	}
	// the agents that the receiver has open now
	openAgents := func() (map[string]bool, error) {
		rows, err := link.ManagedAgents(self.life)
		if err != nil {
			return nil, err
		}
		open := map[string]bool{}
		for _, row := range rows {
			open[row.Id.String()] = true
		}
		return open, nil
	}
	// it names an agent that closed while the link was down
	namesClosed := func(open map[string]bool) func(watch *HarnessWatchOptions) bool {
		return func(watch *HarnessWatchOptions) bool {
			return slices.ContainsFunc(watch.Agents, func(name string) bool { return !open[name] })
		}
	}
	if self.namesBesideAllWithLock() {
		// beside a view of every agent the link names none, so the receiver has nothing to decline for one that closed
		open, err := openAgents()
		if err != nil {
			return err
		}
		self.endWithLock(namesClosed(open))
	}
	asHeld := func(_ string, after uint64) uint64 { return after }
	err := watch(asHeld)
	begins := false
	for owner := range self.owners {
		begins = begins || owner.watch != nil && owner.starts == nil
	}
	if begins || !errors.Is(err, errHarnessWatchDeclined) {
		return err
	}
	open, err := openAgents()
	if err != nil {
		return err
	}
	// asked from the oldest event that it keeps of an agent, the receiver says where that is, which shows whose is gone
	fromOldest := func(name string, after uint64) uint64 {
		if open[name] {
			return 0
		}
		return after
	}
	for _, isMissing := range []func(watch *HarnessWatchOptions) bool{
		namesClosed(open),
		// it watches every agent, and does not have all of one that closed, whose last events are out of reach
		func(watch *HarnessWatchOptions) bool {
			for name := range watch.From {
				if !open[name] {
					return true
				}
			}
			return false
		},
		// a receiver of an earlier version doesn't say where its events begin, so whose is gone cannot be told
		func(watch *HarnessWatchOptions) bool { return 0 < len(watch.From) },
	} {
		self.endWithLock(isMissing)
		for _, from := range []func(name string, after uint64) uint64{asHeld, fromOldest} {
			if err = watch(from); !errors.Is(err, errHarnessWatchDeclined) {
				return err
			}
		}
	}
	return err
}

// Whether a view that goes on from an earlier link names its agents beside one that watches every agent.
func (self *harnessManagementHost) namesBesideAllWithLock() bool {
	names, all := false, false
	for owner := range self.owners {
		if owner.watch != nil {
			all = all || len(owner.watch.Agents) == 0
			names = names || 0 < len(owner.watch.Agents) && owner.starts != nil
		}
	}
	return names && all
}

// Ends the views that go on from an earlier link and miss events by what each watches. All that such a view is asked from
// now on answers why it ended.
func (self *harnessManagementHost) endWithLock(isMissing func(watch *HarnessWatchOptions) bool) {
	for owner := range self.owners {
		if owner.watch != nil && owner.starts != nil && isMissing(owner.watch) {
			owner.watch, owner.listener, owner.starts = nil, nil, nil
			owner.ended = ErrHarnessRemoteMissed
		}
	}
}

// Tells each view that begins where its events do, before any of them reaches it, and keeps that as its place in each
// agent, so that what the receiver drops while the link is down is a gap to it. A view that goes on from an earlier link
// ends where the events now begin after those it had: also of an agent that it had none of, or that was started since.
func (self *harnessManagementHost) startWithLock(starts map[string]uint64) {
	self.endWithLock(func(watch *HarnessWatchOptions) bool {
		for name, start := range starts {
			if (len(watch.Agents) == 0 || slices.Contains(watch.Agents, name)) && watch.From[name] < start {
				return true
			}
		}
		return false
	})
	for owner := range self.owners {
		if owner.watch == nil || owner.starts != nil {
			continue
		}
		owner.starts = map[string]uint64{}
		for name, start := range starts {
			if len(owner.watch.Agents) == 0 || slices.Contains(owner.watch.Agents, name) {
				start = max(start, owner.watch.From[name])
				owner.starts[name], owner.watch.From[name] = start, start
			}
		}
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
