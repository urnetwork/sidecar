//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the team's sessions need done with nobody asking for it, as one compute component on every Sidecar:
//
//	shown     a session that its person shows to the team is announced again within DirectoryRunsSettings.RenewInterval
//	          while it is open here. One that isn't lapses, and is there again once it is open
//	granted   a yes to a request that this device filed becomes access once the request's own bytes are presented again
//	          (record_gate.go). That is done as soon as the decision is read here, and at each start for one that came
//	          while the device was off
//	answers   what is kept for an access that ended goes (harness_guest_answer.go)
//	links     one management link to each device whose session this person uses, closed after teamAgentLinkIdle
//
// A device that shows nothing and waits for nothing asks the clock for nothing. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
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
)

// One Sidecar's: see the file header.
type teamAgents struct {
	sidecar *Sidecar
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	wake    chan struct{}

	// held across each read and write of the used sessions' files
	fileLock sync.Mutex

	stateLock sync.Mutex
	links     map[Id]*teamAgentLink
	// the gate whose decisions are listened to, and the end of that
	gate    *ApprovalGate
	unwatch func()
	closed  bool
}

// The link to one device, held while it is opened.
type teamAgentLink struct {
	lock    sync.Mutex
	session *HarnessRemoteSession
	close   context.CancelFunc
	idle    func() bool
}

func init() {
	registerComputeComponent(teamAgentsName, newTeamAgents, (*teamAgents).end)
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry == nil || entry.Applied {
			sidecar.tellTeamAgents()
		}
	})
	approvalGateListeners = append(approvalGateListeners, (*Sidecar).tellTeamAgents)
}

func newTeamAgents(sidecar *Sidecar) (*teamAgents, error) {
	keeper := &teamAgents{sidecar: sidecar, wake: make(chan struct{}, 1), links: map[Id]*teamAgentLink{}}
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

func (self *Sidecar) teamAgents() (*teamAgents, error) {
	return sidecarComputeComponent[teamAgents](self, teamAgentsName)
}

// Asks for a pass. Never blocks.
func (self *Sidecar) tellTeamAgents() {
	if keeper, err := self.teamAgents(); err == nil {
		keeper.tell()
	}
}

func (self *teamAgents) tell() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Ends the component, waiting for its worker.
func (self *teamAgents) end() {
	self.cancel()
	links, unwatch := func() (map[Id]*teamAgentLink, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		links, unwatch := self.links, self.unwatch
		self.links, self.unwatch, self.gate = map[Id]*teamAgentLink{}, nil, nil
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
	if err := self.presentGranted(ctx); err != nil && ctx.Err() == nil {
		self.sidecar.log.Warningf("[team]an approved request for a session gives no access yet: %v", err)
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
	return &DirectoryRunStart{RunId: row.Run, AgentId: &agentId, Harness: HarnessRunHarnessName, Title: row.Name}
}

// Runs call on the management link to device, opened where none stands. A call that fails ends the link; it isn't tried
// again, since the other side may have taken it.
func (self *teamAgents) withLink(ctx context.Context, device Id, call func(ctx context.Context, session *HarnessRemoteSession) error) error {
	link := func() *teamAgentLink {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		link := self.links[device]
		if link == nil {
			link = &teamAgentLink{}
			self.links[device] = link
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
		stop := context.AfterFunc(ctx, closeLink)
		session, requested, err := self.sidecar.requestedDeviceManagement(opened, "device:"+device.String())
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
	// Each task's name, and when it was given.
	Tasks map[string]int64 `json:"tasks,omitempty"`
}

const teamAgentUsedVersion = 1

func (self *teamAgents) store() (SidecarStore, error) {
	return self.sidecar.LocalStore().Directory(teamAgentsName, teamAgentsName)
}

func teamAgentUsedName(ref TeamAgentRef) string {
	return hex.EncodeToString(ref.DeviceId[:]) + "-" + hex.EncodeToString(ref.AgentId[:]) + ".json"
}

// What is kept of ref, an empty one for nothing.
func (self *teamAgents) used(ref TeamAgentRef) (*teamAgentUsed, error) {
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	return self.usedWithLock(ref)
}

func (self *teamAgents) usedWithLock(ref TeamAgentRef) (*teamAgentUsed, error) {
	used := &teamAgentUsed{Version: teamAgentUsedVersion, Ref: ref, Tasks: map[string]int64{}}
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
		read.Tasks = map[string]int64{}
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

// Presents each approved request again, which files its grant.
func (self *teamAgents) presentGranted(ctx context.Context) error {
	inbox, requests, err := self.filed()
	if err != nil {
		// no gate stands yet: its installation asks for the next pass
		return nil
	}
	errs := []error{}
	for _, request := range slices.Backward(requests) {
		status, err := inbox.Status(request.ApprovalId())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if status.State != ApprovalStatusApproved && status.State != ApprovalStatusUncertain {
			continue
		}
		if err := self.sidecar.authorizeAgentRequest(ctx, request.Action, request.Request.GetSummary()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
