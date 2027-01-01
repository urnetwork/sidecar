//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's UI and terminal share one authorized management connection
// per remote Harness. The independently authenticated run-only channels
// have no entry in this table.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	// The seq each agent's events came after as the watch began, nil until it has. From then on the watch's cursors are
	// what the view was shown, and the next link takes them up.
	starts map[string]uint64
	// Told that the host no longer has all of what the view's agents did while the link was down, or nil. Never blocks.
	missed func()
	// why the view ended while the connection it shares goes on, nil for one that has not: it misses events and has no
	// missed to say so
	ended error
	// set as the view closes: from then on it gets no event and may call nothing
	isClosed atomic.Bool
	// closed once the host has let the view go
	gone chan struct{}
}

// One target on the signed roster. Only read-only subscription state is
// resumed. Each operation that changes the remote is submitted once.
type harnessManagementHost struct {
	table  *harnessManagementTable
	refs   int // guarded by table.lock
	hangup context.CancelFunc
	core   *Sidecar
	name   string
	// whose link it is, nil for the app's own
	permit *harnessLinkPermit
	// a turn is taken before lock
	turns harnessLinkTurns
	views harnessOpenViews
	lock  sync.Mutex
	open  func(context.Context, string) (*HarnessRemoteSession, error)
	link  *HarnessRemoteSession
	// link, once it carries a subscription
	watched *HarnessRemoteSession
	// the subscription is still for a view that closed too
	isWide bool
	grant  *sshDeviceGrant
	life   context.Context
	owners map[*HarnessManagement]bool
	retry  func() bool
}

// The enrolled network owns the table. Stop its active transports even
// when a view remains open during a change of enrollment.
type harnessManagementTable struct {
	lock   sync.Mutex
	hosts  map[harnessManagementKey]*harnessManagementHost
	closed bool
}

// Views share a target's connection under one permission alone: under another, or none, each has its own.
type harnessManagementKey struct {
	name   string
	permit *harnessLinkPermit
}

// Close the enrolled device's distinct management hosts.
func (self *harnessManagementTable) close() {
	self.lock.Lock()
	self.closed = true
	hosts := self.hosts
	self.hosts = nil
	self.lock.Unlock()
	for _, host := range hosts {
		// ends a dial, which has the lock for as long as it may take
		host.views.shut()
		host.lock.Lock()
		host.shutdownWithLock()
		host.lock.Unlock()
	}
}

// Acquire one verified target by its exact roster id. A caller cannot
// borrow a person's management authority through a tool context.
func (self *Sidecar) OpenHarnessManagement(ctx context.Context, name string) (*HarnessManagement, error) {
	return self.openHarnessManagementAs(ctx, nil, name)
}

// OpenHarnessManagement by permit, nil for an app's own over its member replica. The reconnects of its views ask the
// permission again.
func (self *Sidecar) openHarnessManagementAs(ctx context.Context, permit *harnessLinkPermit, name string) (*HarnessManagement, error) {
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
		component.links = &harnessManagementTable{hosts: map[harnessManagementKey]*harnessManagementHost{}}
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
	key := harnessManagementKey{name: name, permit: permit}
	host := table.hosts[key]
	if host == nil {
		open := self.ManageRemoteHarness
		if permit != nil {
			open = func(ctx context.Context, name string) (*HarnessRemoteSession, error) {
				if ctx.Value(sshJoinTarget{}) != nil {
					return nil, ErrHarnessRpcRefused
				}
				if permit.requested {
					session, requested, err := self.requestedDeviceManagement(ctx, permit, name)
					if !requested {
						// taken back, or ended, since the person was asked
						return nil, ErrRemoteHarnessUnavailable
					}
					return session, err
				}
				return self.openRemoteHarnessAs(ctx, permit, name, Id{})
			}
		}
		host = &harnessManagementHost{table: table, core: self, name: name, permit: permit, open: open, owners: map[*HarnessManagement]bool{}}
		table.hosts[key] = host
	}
	host.refs++
	table.lock.Unlock()
	owner, err := host.acquire(ctx)
	if err != nil {
		host.release()
		self.notOpened(name, "no link", err)
	}
	return owner, err
}

// A person's surface learns only that a host refuses it now, and this device's log why. The log has a device's id, and
// not the name that its person calls an enclave (I-13).
func (self *Sidecar) notOpened(name string, why string, err error) {
	if self.log == nil {
		return
	}
	host := "a host"
	if raw, ok := strings.CutPrefix(name, "device:"); ok {
		if id, valid := harnessWatchId(raw); valid {
			host = "device " + id.String()
		}
	}
	self.log.Infof("[harness]%s was not opened, %s: %v", host, why, sshEnclaveLogged(err))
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
	key := harnessManagementKey{name: self.name, permit: self.permit}
	if self.refs == 0 && table.hosts[key] == self {
		delete(table.hosts, key)
	}
}

// Only the initial dial follows this view's cancellation. Once the
// connection is shared each owner's Close governs that owner alone.
func (self *harnessManagementHost) acquire(ctx context.Context) (view *HarnessManagement, err error) {
	self.views.add()
	defer func() {
		if view == nil {
			self.views.remove()
		}
	}()
	self.lock.Lock()
	defer self.lock.Unlock()
	self.dropClosedWithLock()
	if self.open == nil || ctx.Err() != nil {
		return nil, ErrHarnessRpcClosed
	}
	if len(self.owners) == 0 {
		life, end := context.WithCancel(context.WithoutCancel(ctx))
		self.life = life
		self.views.begin(end)
		stop := context.AfterFunc(ctx, end)
		err := self.connectWithLock()
		if !stop() || err != nil || ctx.Err() != nil {
			self.disconnectWithLock()
			end()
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
			// the life ends with this view, which doesn't open
			self.disconnectWithLock()
			self.grant = nil
		}
		return nil, fmt.Errorf("%w: the link's grant stands no more", ErrHarnessRpcRefused)
	}
	owner := &HarnessManagement{host: self, life: ctx, gone: make(chan struct{})}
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
		return fmt.Errorf("%w: the link that opened is under no grant to manage this host now", ErrHarnessRpcRefused)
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
	self.views.shut()
	for owner := range self.owners {
		self.dropWithLock(owner)
	}
	self.grant = nil
}

// Stops an owner and takes it out of the host.
func (self *harnessManagementHost) dropWithLock(owner *HarnessManagement) {
	owner.stop()
	owner.listener = nil
	delete(self.owners, owner)
	close(owner.gone)
}

// Lets the views go that closed. The last one takes the link along, and the authority that is pinned to it.
func (self *harnessManagementHost) dropClosedWithLock() {
	closed := []*HarnessManagement{}
	for owner := range self.owners {
		if owner.isClosed.Load() {
			closed = append(closed, owner)
		}
	}
	if len(closed) == 0 {
		return
	}
	isAll := len(closed) == len(self.owners)
	if isAll {
		self.disconnectWithLock()
		self.grant = nil
	}
	for _, owner := range closed {
		self.isWide = !isAll && (self.isWide || owner.watch != nil)
		self.dropWithLock(owner)
	}
}

// Narrows the subscription to what the views that are left watch, in a turn, so that it cuts off no call of theirs. Until then the link
// carries more than they need, and nobody waits for it.
func (self *harnessManagementHost) narrow(life context.Context) {
	end, ok := self.turn(life, &harnessLinkTurn{})
	defer end()
	if !ok {
		return
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.life != life || !self.isWide || self.link == nil || len(self.owners) == 0 {
		return
	}
	self.disconnectWithLock()
	if err := self.connectWithLock(); err != nil {
		self.retryWithLock()
	}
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

// Closing a view never implicitly transfers its rights to a different caller, and waits for nobody else's call: not for one that the
// target is slow to answer, nor for a dial. The view gets no event from now on. The last close forgets the pinned authority, cancels a
// reconnect and ends the link at once, with this view's own call on it.
func (self *HarnessManagement) Close() error {
	if self.isClosed.Swap(true) {
		return nil
	}
	host := self.host
	defer host.release()
	isLast := host.views.remove()
	go func() {
		life, isWide := func() (context.Context, bool) {
			host.lock.Lock()
			defer host.lock.Unlock()
			host.dropClosedWithLock()
			return host.life, host.isWide
		}()
		if isWide {
			host.narrow(life)
		}
	}()
	if isLast {
		// whoever has the lock lets it go, since its dial ended with the life
		<-self.gone
	}
	return nil
}

// Every action is a fresh admission on the exact owned link.
func (self *HarnessManagement) currentWithLock(ctx context.Context) (*HarnessRemoteSession, error) {
	host := self.host
	isOpen := host.owners[self] && !self.isClosed.Load()
	if self.ended != nil && isOpen {
		return nil, self.ended
	}
	if _, run := HarnessCallFromContext(ctx); run || !isOpen || self.life.Err() != nil || host.link == nil {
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
	if _, run := HarnessCallFromContext(ctx); !run && ctx.Err() == nil && self.host.owners[self] && !self.isClosed.Load() &&
		self.ended == nil && self.life.Err() == nil {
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

// Runs one call in its turn, on the link of then. The target may take up to limit to answer, and its events reach every view meanwhile. An
// answer that comes later finds the link closed, and one to a view that closed, or once another link took its link's place, is dropped.
func (self *HarnessManagement) ask(ctx context.Context, limit time.Duration, call func(ctx context.Context, link *HarnessRemoteSession) error) error {
	return self.askInTurn(ctx, &harnessLinkTurn{limit: self.answerTimeout()}, limit, call)
}

// Makes a call over the link when its turn comes, dialing again first where the link is down, as after a call before it that was never
// answered.
func (self *HarnessManagement) askInTurn(ctx context.Context, turn *harnessLinkTurn, limit time.Duration, call func(ctx context.Context, link *HarnessRemoteSession) error) error {
	host := self.host
	end, ok := host.turn(ctx, turn)
	defer end()
	if !ok {
		return &harnessRemoteUnsent{err: ErrHarnessRpcRefused}
	}
	link, err := func() (*HarnessRemoteSession, error) {
		host.lock.Lock()
		defer host.lock.Unlock()
		return self.dialedWithLock(ctx)
	}()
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
	if !self.answeredBy(ctx, link) {
		return ErrHarnessRpcClosed
	}
	return nil
}

// Whether what link answered counts for this view still. Not once the view closed, its right ended or another link took link's place.
// A link that only ended after the answer takes nothing back: the act is done, and a refusal would say that it is not.
func (self *HarnessManagement) answeredBy(ctx context.Context, link *HarnessRemoteSession) bool {
	host := self.host
	host.lock.Lock()
	defer host.lock.Unlock()
	if !host.owners[self] || self.isClosed.Load() || self.ended != nil || self.life.Err() != nil || host.link != nil && host.link != link {
		return false
	}
	return link.allowed(ctx) || ctx.Err() == nil && link.down() && host.grant != nil && host.grant.verifyFollowed(ctx) == nil
}

// The time that the target has to answer a call that it takes at once.
func (self *HarnessManagement) answerTimeout() time.Duration {
	return self.host.core.settings.Ssh.EvidenceTimeout
}

// The time that it has to answer a call that starts an agent there.
func (self *HarnessManagement) startTimeout() time.Duration {
	return self.host.core.settings.Ssh.RemoteHarnessStartTimeout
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

// Whether this host may take a new task: an enclave of the person's whose tier is on (§59.5). A device always may, by
// its own rules.
func (self *HarnessManagement) workAllowed(ctx context.Context) error {
	name, isEnclave := enclaveOfTarget(self.host.name)
	if !isEnclave || self.host.core == nil {
		return nil
	}
	return self.host.core.enclaveWorkAllowed(ctx, name)
}

// Direct a single operation to one agent on this host.
func (self *HarnessManagement) Command(ctx context.Context, agent Id, operation, text string) error {
	switch operation {
	case HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp:
		if err := self.workAllowed(ctx); err != nil {
			return err
		}
	}
	turn := &harnessLinkTurn{agent: agent, limit: self.answerTimeout()}
	if operation == HarnessRpcAbort {
		turn.isStop, turn.limit = true, 0
	}
	return self.askInTurn(ctx, turn, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) error {
		_, err := link.ManageAgent(ctx, agent, operation, text)
		return err
	})
}

// Start an ordinary root as this device's person.
func (self *HarnessManagement) Launch(ctx context.Context, spec *HarnessAgentSpec) (Id, error) {
	if err := self.workAllowed(ctx); err != nil {
		return Id{}, err
	}
	var agent Id
	err := self.ask(ctx, self.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		if _, isEnclave := enclaveOfTarget(self.host.name); isEnclave {
			// the enclave registers the agent in the person's agents repo, which only a device of theirs makes (§20.4)
			agents, err := self.host.core.AgentsClient()
			if err == nil {
				err = agents.OpenRepo(ctx)
			}
			if err != nil {
				return err
			}
		}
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
	end, ok := host.turn(ctx, &harnessLinkTurn{limit: self.answerTimeout()})
	defer end()
	if !ok {
		return nil, ErrHarnessRpcRefused
	}
	host.lock.Lock()
	defer host.lock.Unlock()
	link, err := self.dialedWithLock(ctx)
	if err != nil {
		return nil, err
	}
	if !harnessSponsorPerson(link.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	old, prior, begun := self.watch, self.listener, self.starts
	self.watch = &HarnessWatchOptions{Agents: slices.Clone(options.Agents), From: maps.Clone(options.From), Level: options.Level}
	if self.watch.From == nil {
		self.watch.From = map[string]uint64{}
	}
	self.listener, self.starts = listener, nil
	if host.watched == host.link {
		// a link takes one subscription, and keeps it when the last view that it was for ended
		host.disconnectWithLock()
		err = host.connectWithLock()
	} else {
		err = host.subscribeOpenWithLock()
	}
	if err == nil {
		return maps.Clone(self.starts), nil
	}
	self.watch, self.listener, self.starts = old, prior, begun
	// what is declined to this view is no matter of the others', which go on now and not at the next interval
	if host.link == nil && (!errors.Is(err, errHarnessWatchDeclined) || host.connectWithLock() != nil) {
		host.retryWithLock()
	}
	return nil, err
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
		if owner.starts != nil && len(watch.Agents) == 0 {
			options.resume = harnessWatchResumeAll
		} else if owner.starts != nil && options.resume == "" {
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

// Subscribes the link to what the views watch. Those that go on from an earlier link do so from the event that each has, and what the
// host no longer keeps of that is said and not refused, since a refusal would be met again at every dial. A watch that begins with this
// link and is declined is its own view's to settle (watchLink).
func (self *harnessManagementHost) subscribeWithLock() error {
	self.isWide = false
	options := self.unionWithLock()
	if options == nil {
		return nil
	}
	link := self.link
	relay := func(event *HarnessEvent) { self.relay(link, event) }
	start, err := link.watchFrom(self.life, options, relay)
	if options.resume != "" && errors.Is(err, errHarnessWatchDeclined) && !link.down() {
		start, err = self.watchOlderWithLock(link, options, relay)
	}
	if err != nil {
		return err
	}
	self.watched = link
	return self.startWithLock(start, options)
}

// Takes options' watch up again on a host of an earlier build, which refuses the whole command for a field it does not
// know, at every dial, and with it each act of the person's that dials. It refuses as well an agent that ended and a
// cursor whose next events it no longer keeps. So it is asked for the agents that stand there, each from its cursor, and
// where it can't read on from all of these, for what comes next. What that leaves out is answered as lost.
func (self *harnessManagementHost) watchOlderWithLock(link *HarnessRemoteSession, options *HarnessWatchOptions, relay func(*HarnessEvent)) (*harnessWatchStarted, error) {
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
		return &harnessWatchStarted{Lost: lost}, nil
	}
	start, err := link.watchFrom(self.life, asked, relay)
	if len(asked.From) != 0 && errors.Is(err, errHarnessWatchDeclined) && !link.down() {
		lost = slices.AppendSeq(lost, maps.Keys(asked.From))
		asked.From = map[string]uint64{}
		start, err = link.watchFrom(self.life, asked, relay)
	}
	if err != nil {
		return nil, err
	}
	start.Lost = lost
	return start, nil
}

// Tells each view where its events begin on the link that was just subscribed with options, before any of them reaches it.
// An error declines a view whose watch begins with this link, and has moved none.
func (self *harnessManagementHost) startWithLock(start *harnessWatchStarted, options *HarnessWatchOptions) error {
	for owner := range self.owners {
		// beside a watch that is taken up again the host refuses no cursor and no agent, so a view's first is checked here
		if options.resume != "" && owner.watch != nil && owner.starts == nil && !start.serves(owner.watch) {
			return errHarnessWatchDeclined
		}
	}
	for owner := range self.owners {
		if owner.watch != nil {
			owner.startWithLock(start, options)
		}
	}
	return nil
}

// Moves the view's cursors to where the host says the events begin. A view that the link leaves before its first event
// resumes there, and not at whatever is newest by then. One that goes on from an earlier link and misses events of its own
// is told so, or ends where it has no way to be told. With the host's lock held.
func (self *HarnessManagement) startWithLock(start *harnessWatchStarted, options *HarnessWatchOptions) {
	watch := self.watch
	isAll := len(watch.Agents) == 0
	if self.starts == nil {
		self.starts = map[string]uint64{}
		for id, seq := range start.Starts {
			if isAll || slices.Contains(watch.Agents, id) {
				seq = max(seq, watch.From[id])
				self.starts[id], watch.From[id] = seq, seq
			}
		}
		return
	}
	isMissing := false
	for id, after := range watch.From {
		seq, follows := start.Starts[id]
		isLost := slices.Contains(start.Lost, id)
		switch {
		case !follows && isLost:
			isMissing = true
			delete(watch.From, id)
		case !follows && options.resume != "":
			// an agent that ended, and whose end was shown
			delete(watch.From, id)
		case follows && (after < seq || isLost && seq < options.From[id]):
			// events between are gone, or the agent's are numbered anew since
			isMissing = true
			watch.From[id] = seq
		}
	}
	for id, seq := range start.Starts {
		if _, held := watch.From[id]; !held && (isAll || slices.Contains(watch.Agents, id)) {
			// a view of every agent is owed all of one launched since
			isMissing = isMissing || isAll && 0 < seq
			watch.From[id] = seq
		}
	}
	switch {
	case !isMissing:
	case self.missed != nil:
		self.missed()
	default:
		self.watch, self.listener, self.starts = nil, nil, nil
		self.ended = ErrHarnessRemoteMissed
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
			if opts == nil || owner.isClosed.Load() || owner.life.Err() != nil || len(opts.Agents) > 0 && !slices.Contains(opts.Agents, event.Agent) || opts.From[event.Agent] >= event.Seq {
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
			send = append(send, func() {
				if !owner.isClosed.Load() {
					deliver(link, copy)
				}
			})
		}
	}
	self.lock.Unlock()
	for _, deliver := range send {
		deliver()
	}
}
