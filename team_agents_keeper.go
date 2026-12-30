//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the team's sessions need done with nobody asking for it, as one compute component on every Sidecar:
//
//	shown     a session that its person shows to the team is announced again within DirectoryRunsSettings.RenewInterval
//	          while it is open here. One that isn't lapses, and is there again once it is open
//	granted   a yes to a request that this device filed, for a session or for a port of another device
//	          (listeners_access.go), becomes access once the request's own bytes are presented again (record_gate.go).
//	          That is done as soon as the decision is read here, and at each start for one that came while the device was
//	          off
//	answers   what is kept for an access that ended goes (harness_guest_answer.go)
//	links     one management link to each device whose session this person uses, closed after teamAgentLinkIdle. In ur
//	          daemon each control connection has its own, by the person's permission (daemon_team_agents_link.go)
//
// A device that shows nothing and waits for nothing asks the clock for nothing. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

const (
	teamAgentsName = "team-agents"
	// How long a link to a teammate's device stays open unused, and how long one question to it may take.
	teamAgentLinkIdle   = 2 * time.Minute
	teamAgentAskTimeout = 15 * time.Second
	// How long a used task's name is kept, so that the same task is never given twice.
	teamAgentTaskKept = 7 * 24 * time.Hour
	// How long an approved request that gave no access waits before it is presented again: each time twice as long.
	teamAgentTryWait    = 1 * time.Minute
	teamAgentTryWaitMax = 1 * time.Hour
)

// One Sidecar's: see the file header.
type teamAgents struct {
	sidecar *Sidecar
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	wake    chan struct{}
	// The directory of the used sessions' files, read at each use: a locked network has none.
	store func() (SidecarStore, error)

	// held across each read and write of the used sessions' files
	fileLock sync.Mutex

	stateLock sync.Mutex
	links     map[teamAgentLinkKey]*teamAgentLink
	// the approved requests whose access isn't there yet, by request
	tries map[Id]*teamAgentTry
	// the gate whose decisions are listened to, and the end of that
	gate    *ApprovalGate
	unwatch func()
	closed  bool
}

// How often an approved request was presented, and when it is again.
type teamAgentTry struct {
	count int
	next  time.Time
	// its access stood already at the last one
	held bool
}

// A link's device, and the person's permission that it was opened by: nil for an app's own, which needs none.
type teamAgentLinkKey struct {
	device Id
	permit *harnessLinkPermit
}

// Nobody gave the connection that asks this computer's unlock for links to the session's device.
var errTeamAgentLinkClosed = errors.New("the way to this session opens with this computer's unlock")

// The permission that stands for links to a teammate's device, nil for none.
type teamAgentPermits func(ctx context.Context, device Id) *harnessLinkPermit

// The context key of a call's teamAgentPermits.
type teamAgentPermitsKey struct{}

// ctx, in which each link to a teammate's device is opened by a permission of permits and by nothing else: ur daemon's
// (daemon_team_agents_link.go). An app that runs its own core needs none.
func withTeamAgentPermits(ctx context.Context, permits teamAgentPermits) context.Context {
	return context.WithValue(ctx, teamAgentPermitsKey{}, permits)
}

// Whether a permission for links to device stands in ctx. Never where links need none.
func teamAgentPermitted(ctx context.Context, device Id) bool {
	permits, ok := ctx.Value(teamAgentPermitsKey{}).(teamAgentPermits)
	return ok && permits(ctx, device) != nil
}

// The link to one device, held while it is opened.
type teamAgentLink struct {
	lock    sync.Mutex
	session *HarnessRemoteSession
	close   context.CancelFunc
	idle    func() bool
}

// Gives every Sidecar the keeper of the team's sessions, and has it told of new log entries and approvals.
func init() {
	registerComputeComponent(teamAgentsName, newTeamAgents, (*teamAgents).end)
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry == nil || entry.Applied {
			sidecar.tellTeamAgents()
		}
	})
	approvalGateListeners = append(approvalGateListeners, (*Sidecar).tellTeamAgents)
}

// A keeper that starts its loop once the sidecar has an identity.
func newTeamAgents(sidecar *Sidecar) (*teamAgents, error) {
	keeper := &teamAgents{sidecar: sidecar, wake: make(chan struct{}, 1), links: map[teamAgentLinkKey]*teamAgentLink{}, tries: map[Id]*teamAgentTry{},
		store: func() (SidecarStore, error) { return sidecar.LocalStore().Directory(teamAgentsName, teamAgentsName) }}
	keeper.ctx, keeper.cancel = context.WithCancel(sidecar.ctx)
	keeper.workers.Add(1)
	go func() {
		defer keeper.workers.Done()
		if _, err := sidecar.AwaitIdentity(keeper.ctx); err == nil {
			keeper.run()
		}
	}()
	return keeper, nil
}

// The Sidecar's keeper of team sessions.
func (self *Sidecar) teamAgents() (*teamAgents, error) {
	return sidecarComputeComponent[teamAgents](self, teamAgentsName)
}

// Asks for a pass. Never blocks.
func (self *Sidecar) tellTeamAgents() {
	if keeper, err := self.teamAgents(); err == nil {
		keeper.tell()
	}
}

// Wakes the keeper's loop without waiting for it.
func (self *teamAgents) tell() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Ends the component, waiting for its worker.
func (self *teamAgents) end() {
	self.cancel()
	links, unwatch := func() (map[teamAgentLinkKey]*teamAgentLink, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		links, unwatch := self.links, self.unwatch
		self.links, self.unwatch, self.gate = map[teamAgentLinkKey]*teamAgentLink{}, nil, nil
		return links, unwatch
	}()
	if unwatch != nil {
		unwatch()
	}
	for _, link := range links {
		link.lock.Lock()
		link.endWithLock()
		link.lock.Unlock()
	}
	self.workers.Wait()
}

// Makes a pass whenever it is woken or something is due, while work isn't paused.
func (self *teamAgents) run() {
	for {
		release, err := self.sidecar.awaitWorkItem(self.ctx)
		if err != nil {
			return
		}
		ctx, stop := self.sidecar.untilWorkPauses(self.ctx)
		again := self.pass(ctx)
		stop()
		release()
		var due chan struct{}
		unset := func() bool { return true }
		if 0 < again {
			due = make(chan struct{})
			unset = self.sidecar.clock.AfterFunc(again, func() { close(due) })
		}
		select {
		case <-self.ctx.Done():
			unset()
			return
		case <-self.wake:
		case <-due:
		}
		unset()
	}
}

// One pass over all of it, and when the next is due, 0 for never.
func (self *teamAgents) pass(ctx context.Context) time.Duration {
	if !self.sidecar.settings.Directory.AccessRequests {
		return 0
	}
	self.watchGate()
	present, err := self.presentGranted(ctx)
	if err != nil && ctx.Err() == nil {
		self.sidecar.log.Warningf("[team]an approved request gives no access yet: %v", err)
	}
	if answers, err := self.sidecar.guestAnswers(); err == nil {
		if _, err := answers.waiting(); err != nil {
			self.sidecar.log.Warningf("[team]what was kept for ended accesses doesn't read: %v", err)
		}
	}
	again, err := self.renewShown()
	if err != nil {
		self.sidecar.log.Warningf("[team]a shown session wasn't announced again: %v", err)
	}
	if again == 0 || 0 < present && present < again {
		again = present
	}
	return again
}

// Listens to the gate that stands now, so that a decision is acted on when it is read.
func (self *teamAgents) watchGate() {
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.gate == gate {
		return
	}
	if self.unwatch != nil {
		self.unwatch()
	}
	self.gate, self.unwatch = gate, gate.Inbox().AddUpdateCallback(func(Id) { self.tell() })
}

// Announces the sessions that are shown and open here again where their time comes, and answers when the next one's does.
func (self *teamAgents) renewShown() (time.Duration, error) {
	client := self.sidecar.Directory()
	if client == nil || client.Runs() == nil {
		return 0, nil
	}
	runs := client.Runs()
	shown, err := runs.ShownRuns()
	if err != nil || len(shown) == 0 {
		return 0, err
	}
	interval, now := runs.settings.RenewInterval, clockOrReal(self.sidecar.clock).Now()
	next, errs := interval, []error{}
	for _, run := range shown {
		left := time.UnixMilli(run.RenewedMillis).Add(interval).Sub(now)
		start := self.sidecar.teamAgentRunStart(run.AgentId)
		if 0 < left && (start == nil || start.RunId == run.RunId) {
			next = min(next, left)
			continue
		}
		if start != nil {
			errs = append(errs, runs.Show(start))
		}
	}
	return max(next, time.Minute), errors.Join(errs...)
}

// What the team is shown of one of this device's sessions, nil for one that isn't open here.
func (self *Sidecar) teamAgentRunStart(agentId Id) *DirectoryRunStart {
	agent := self.sharedHarnessAgent(agentId)
	if agent == nil {
		return nil
	}
	row, open := agent.manageListRow()
	if !open {
		return nil
	}
	name, harness := self.teamAgentShownAs(agentId, row.Name)
	return &DirectoryRunStart{RunId: row.Run, AgentId: &agentId, Harness: harness, Title: name}
}

// Runs call on the management link to device, opened where none stands. A call that fails ends the link; it isn't tried
// again, since the other side may have taken it.
func (self *teamAgents) withLink(ctx context.Context, device Id, call func(ctx context.Context, session *HarnessRemoteSession) error) error {
	key := teamAgentLinkKey{device: device}
	if permits, ok := ctx.Value(teamAgentPermitsKey{}).(teamAgentPermits); ok {
		if key.permit = permits(ctx, device); key.permit == nil {
			return errTeamAgentLinkClosed
		}
	}
	link := func() *teamAgentLink {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		link := self.links[key]
		if link == nil {
			link = &teamAgentLink{}
			self.links[key] = link
			if key.permit != nil {
				context.AfterFunc(key.permit.life, func() { self.drop(key, link) })
			}
		}
		return link
	}()
	if link == nil {
		return ErrRemoteHarnessUnavailable
	}
	link.lock.Lock()
	defer link.lock.Unlock()
	if link.idle != nil {
		link.idle()
		link.idle = nil
	}
	if link.session == nil {
		// the link outlives this call, and its opening doesn't
		opened, closeLink := context.WithCancel(self.ctx)
		if key.permit != nil {
			// it ends with its permission, also while it is opened or used
			kept, end := context.AfterFunc(key.permit.life, closeLink), closeLink
			closeLink = func() {
				kept()
				end()
			}
		}
		stop := context.AfterFunc(ctx, closeLink)
		session, requested, err := self.sidecar.requestedDeviceManagement(opened, key.permit, "device:"+device.String())
		if !stop() && err == nil && session != nil {
			session.Close()
			err = ctx.Err()
		}
		if err == nil && (!requested || session == nil) {
			err = ErrRemoteHarnessUnavailable
		}
		if err != nil {
			closeLink()
			return err
		}
		link.session, link.close = session, closeLink
	}
	if err := call(ctx, link.session); err != nil {
		link.endWithLock()
		return err
	}
	link.idle = self.sidecar.clock.AfterFunc(teamAgentLinkIdle, func() {
		link.lock.Lock()
		defer link.lock.Unlock()
		link.endWithLock()
	})
	return nil
}

// Forgets a link whose permission ended, and closes it.
func (self *teamAgents) drop(key teamAgentLinkKey, link *teamAgentLink) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.links[key] == link {
			delete(self.links, key)
		}
	}()
	link.lock.Lock()
	defer link.lock.Unlock()
	link.endWithLock()
}

// Closes the link to a teammate's session and stops its idle timer. The caller holds the lock.
func (self *teamAgentLink) endWithLock() {
	if self.idle != nil {
		self.idle()
		self.idle = nil
	}
	if self.session != nil {
		self.session.Close()
		self.close()
		self.session, self.close = nil, nil
	}
}

// What this device keeps of a teammate's session that it was given: the last answer that came, and the tasks it gave.
type teamAgentUsed struct {
	Version int              `json:"version"`
	Ref     TeamAgentRef     `json:"ref"`
	Answer  *TeamAgentAnswer `json:"answer,omitempty"`
	// Each task that was given, by its name.
	Tasks map[string]teamAgentTask `json:"tasks,omitempty"`
}

// One task that this device gave.
type teamAgentTask struct {
	AtMillis int64 `json:"at_millis"`
	// The session took it. False while it is sent, and for good where nobody can tell.
	Taken bool `json:"taken,omitempty"`
}

const teamAgentUsedVersion = 1

// The file that keeps what this device used of one teammate's agent.
func teamAgentUsedName(ref TeamAgentRef) string {
	return hex.EncodeToString(ref.DeviceId[:]) + "-" + hex.EncodeToString(ref.AgentId[:]) + ".json"
}

// What is kept of ref, an empty one for nothing.
func (self *teamAgents) used(ref TeamAgentRef) (*teamAgentUsed, error) {
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	return self.usedWithLock(ref)
}

// What this device keeps of its use of a teammate's agent, such as the tasks given, empty where nothing was saved. The caller
// holds the lock.
func (self *teamAgents) usedWithLock(ref TeamAgentRef) (*teamAgentUsed, error) {
	used := &teamAgentUsed{Version: teamAgentUsedVersion, Ref: ref, Tasks: map[string]teamAgentTask{}}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(teamAgentUsedName(ref))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return used, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	read := &teamAgentUsed{}
	if err := json.Unmarshal(content, read); err != nil || read.Version != teamAgentUsedVersion || read.Ref != ref {
		return nil, ErrSidecarStoreFailed
	}
	if read.Tasks == nil {
		read.Tasks = map[string]teamAgentTask{}
	}
	return read, nil
}

// Changes what is kept of ref. change answers whether there is something to write.
func (self *teamAgents) keep(ref TeamAgentRef, change func(used *teamAgentUsed) bool) error {
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	used, err := self.usedWithLock(ref)
	if err != nil {
		return err
	}
	if !change(used) {
		return nil
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	content, err := json.Marshal(used)
	if err != nil {
		return err
	}
	writer, err := store.Create(teamAgentUsedName(ref))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// The requests for sessions that this device filed, the newest last.
func (self *teamAgents) filed() (*ApprovalInbox, []*StoredApprovalRequest, error) {
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return nil, nil, err
	}
	requests, err := gate.Inbox().Filed(func(request *StoredApprovalRequest) bool {
		return request.Action != nil && aclAgentRequestTerms(request.Action.Action) != nil &&
			len(request.Request.GetRunId()) == 0 && len(request.Request.GetAgentId()) == 0
	})
	return gate.Inbox(), requests, err
}

// Presents each approved request for a session or a port again, which files its grant, and answers when the next one is
// due, 0 for never.
func (self *teamAgents) presentGranted(ctx context.Context) (time.Duration, error) {
	inbox, sessions, err := self.filed()
	if err != nil {
		// no gate stands yet: its installation asks for the next pass
		return 0, nil
	}
	filer, err := self.sidecar.agentGrantFiler()
	if err != nil {
		// nor a policy: its first entry does
		return 0, nil
	}
	again, err := self.presentApproved(inbox, filer, sessions, func(request *StoredApprovalRequest) (*SidecarOutcome, error) {
		return self.sidecar.authorizeAgentRequest(ctx, request.Action, request.Request.GetSummary())
	})
	_, ports, portsErr := self.sidecar.filedPortRequests()
	if portsErr != nil {
		return again, errors.Join(err, portsErr)
	}
	ports = slices.DeleteFunc(ports, func(request *StoredApprovalRequest) bool {
		if waits, err := teamAgentGrantWaits(inbox, request, false, clockOrReal(self.sidecar.clock).Now()); err != nil || !waits {
			return false
		}
		forward, err := self.sidecar.personPortRequest(request)
		return err == nil && forward == nil
	})
	portsAgain, portsErr := self.presentApproved(inbox, filer, ports, func(request *StoredApprovalRequest) (*SidecarOutcome, error) {
		return nil, self.sidecar.presentPortRequest(ctx, request)
	})
	if again == 0 || 0 < portsAgain && portsAgain < again {
		again = portsAgain
	}
	return again, errors.Join(err, portsErr)
}

// Presents each approved one of requests, and answers when the next is due, 0 for never. The ledger's own rows wake the
// keeper, so one that gave no access waits, each time longer, however often this is called. present answers what is known
// of the grant's entry, nil for nothing, which says why one isn't there yet.
func (self *teamAgents) presentApproved(inbox *ApprovalInbox, filer *AclGrantFiler, requests []*StoredApprovalRequest,
	present func(request *StoredApprovalRequest) (*SidecarOutcome, error)) (time.Duration, error) {
	again, errs := time.Duration(0), []error{}
	for _, request := range slices.Backward(requests) {
		approvalId, now := request.ApprovalId(), clockOrReal(self.sidecar.clock).Now()
		grantId := AclGrantId(approvalId, request.Action.PayloadSha256())
		try, held := self.tryOf(approvalId), filer.held(grantId[:])
		if waits, err := teamAgentGrantWaits(inbox, request, held, now); err != nil {
			errs = append(errs, err)
			continue
		} else if !waits {
			self.tried(approvalId, nil)
			continue
		}
		if try == nil || !now.Before(try.next) || held && !try.held {
			next := &teamAgentTry{count: 1, held: held}
			if try != nil {
				next.count = try.count + 1
			}
			next.next = now.Add(teamAgentTryWaitOf(next.count))
			// kept first: what this files wakes the keeper before it returns
			self.tried(approvalId, next)
			outcome, err := present(request)
			if waits, statusErr := teamAgentGrantWaits(inbox, request, held, now); statusErr != nil {
				err = errors.Join(err, statusErr)
			} else if !waits {
				self.tried(approvalId, nil)
				errs = append(errs, err)
				continue
			}
			if err == nil {
				err = errors.New("the network's log hasn't confirmed it")
				if outcome != nil && outcome.Err != nil {
					err = fmt.Errorf("%w: %w", err, outcome.Err)
				}
			}
			errs = append(errs, fmt.Errorf("try %d, the next in %s: %w", next.count, teamAgentTryWaitOf(next.count), err))
			try = next
		}
		if left := max(try.next.Sub(now), time.Second); again == 0 || left < again {
			again = left
		}
	}
	return again, errors.Join(errs...)
}

// Whether an approved request has still to be presented: nobody knows yet that its grant was filed, and the grant stands
// in the log already (held) or may still come.
func teamAgentGrantWaits(inbox *ApprovalInbox, request *StoredApprovalRequest, held bool, now time.Time) (bool, error) {
	status, err := inbox.Status(request.ApprovalId())
	if err != nil || status.State != ApprovalStatusApproved && status.State != ApprovalStatusUncertain {
		return false, err
	}
	return held || teamAgentGrantLands(inbox, status, request.Action.Action.GetExpiresMillis(), now), nil
}

// How long to wait after a number of failed tries, doubling each time up to a limit.
func teamAgentTryWaitOf(count int) time.Duration {
	return min(teamAgentTryWait<<min(count-1, 10), teamAgentTryWaitMax)
}

// How the tries for an approval stand, or nil.
func (self *teamAgents) tryOf(approvalId Id) *teamAgentTry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tries[approvalId]
}

// Keeps try for the request, nil to forget it.
func (self *teamAgents) tried(approvalId Id, try *teamAgentTry) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if try == nil {
		delete(self.tries, approvalId)
	} else {
		self.tries[approvalId] = try
	}
}
