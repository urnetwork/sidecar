//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A daemon publishes one member's open sessions on this device. Only the
// daemon's hook and relay adapters supply facts here. No tool takes them.
// One writer per network replaces the whole versionless file on a change.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Facts from the verified handshake and the daemon's own process table.
// The agent label is the registered card base, not a routing instruction.
type AttachedHarnessRelay struct {
	// Daemon-only proof of this process incarnation and open handshake.
	Current func() bool
	// The verified stream, present only after a compatible legacy handshake.
	Channel   func(string) error
	NetworkId Id
	Binary    string
	Agent     string
	Client    string
	Version   string
	Process   ProcessIdentity
}

// A hook event on the same process, resolved network and session. A missing
// model on a later status event leaves the current model unchanged.
type AttachedHarnessHook struct {
	// Reported on the verified local adapter. No choice from a caller can add to this list.
	ModelPath     string
	ModelsCurrent func(context.Context) bool
	Models        []AttachedHarnessModel
	RestoreModel  bool
	// Verified working directory and actual permission ceiling.
	Directory string
	ReadOnly  bool
	// Seals only the verified provenance of the task into this session’s
	// current record. A task cannot start without a positive receipt.
	RecordStart  func(context.Context, AttachedTaskOrigin) error
	NetworkId    Id
	Binary       string
	Session      string
	Version      string
	Process      ProcessIdentity
	Project      string
	Model        string
	Effort       string
	Permission   string
	Paths        []string
	Notification bool
	FirstCapture bool
	Start        bool
	End          bool
	Idle         bool
	// It came while the network was locked, so its run could not be read: it binds no session, and of a bound one it says
	// how that session stands now (owner decision 1716).
	Locked bool
	// Authenticated on the original daemon peer, outside the host lock.
	Codex *AttachedCodexDelivery
	// Starts further sessions of the harness while this one is busy (§34.11),
	// from the same verified process owner. Nil where no release adapter does.
	Starter AttachedSessionStarter
}

// The host projection kept until the associated relay closes.
type attachedHostSession struct {
	claim        *attachedSessionClaim
	registration Id
	watch        *AttachedHarnessWatch
	wakeUntil    time.Time
	tasks        map[AgentThreadId]*attachedReservation
	relay        *AttachedHarnessRelay
	hook         AttachedHarnessHook
	session      *attachedSession
	codex        *attachedCodexController
	over         map[AgentThreadId]bool // the threads of its agent's inbox that have ended (end)
}

// A single writer. The lock serializes publications with closure, including
// an in-progress periodic write, so a stale snapshot cannot resurrect a session.
type AttachedHarnessHost struct {
	// The harness sessions this host started for runs, each until its run is over. Their hooks reach it as any session's do.
	ownSessions map[string]bool

	claims         *harnessSessionClaims
	finishObserver attachedFinishObserver
	inspections    map[*attachedFinishReservation]struct{}
	finishing      map[Id]*attachedFinishReservation
	pollStop       func() bool
	queue          *HarnessSessionQueue
	consent        func(context.Context, string) error
	stateLock      sync.Mutex
	sessions       map[string]*attachedHostSession
	clock          Clock
	vault          func() (*attachedVault, error)
	// Makes the person's agents repo, nil where nothing here does.
	open     func(ctx context.Context) error
	register func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay, hook *AttachedHarnessHook) (AgentName, error)
	eligible func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error
	next     time.Time
	stop     func() bool
	// The runs whose sessions are over and whose threads do not say so yet, and the timer of the next try.
	ended     []*attachedEndedRun
	endedStop func() bool
	// Those of the last vault the host published in, nil before the first.
	settings *SkillSettings

	// The keychain under the vault, nil where a test gives the vault itself.
	keychain *attachedKeychain
	// One waits for the keychain to open (awaitKeychain), and the polls of the open sessions stand still until publish can write.
	awaiting bool
	asleep   bool
	// The last vault an event was judged by, which judges a bound session's while none can be opened.
	last *attachedVault
	// The sessions of the last offer written, less those that ended since. Read without stateLock.
	offered atomic.Pointer[[]attachedOfferedSession]
}

// No gateway grant or active run handle may offer models as the person's
// own plan, including a bound handle minted under a different agent label.
func (self *Sidecar) attachedGatewayClear(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
	identity := self.Identity()
	if ctx.Err() != nil || identity == nil || identity.NetworkId != relay.NetworkId || identity.SidecarId != vault.place.sidecarId ||
		!vault.place.attachedWriter(identity.SidecarId, false) {
		return errAttachedStale
	}
	grants, err := self.GatewayGrants()
	if err != nil || grants == nil {
		return errAttachedStale
	}
	views, err := grants.Views(identity.NetworkId)
	if err != nil {
		return errAttachedStale
	}
	for _, view := range views {
		if view == nil || view.Grant == nil {
			return errAttachedStale
		}
		grant := view.Grant
		if grant.Harness == relay.Binary && (grant.AgentLabel == "" || grant.AgentLabel == relay.Agent) {
			return errAttachedStale
		}
		handles, err := grants.Handles(grant.GrantId)
		if err != nil {
			return errAttachedStale
		}
		for _, handle := range handles {
			if handle == nil || handle.Process == relay.Process || slices.Contains(handle.Above, relay.Process) {
				return errAttachedStale
			}
		}
	}
	return self.checkAttachedModel(ctx, relay.Binary)
}

// A network's own vault and live model gate are re-opened on every pass.
// The card registration's returned name includes the device suffix.
func (self *Sidecar) NewAttachedHarnessHost() (*AttachedHarnessHost, error) {
	agents, err := self.AgentsClient()
	if err != nil {
		return nil, err
	}
	if err := agents.attachedOwner(); err != nil {
		return nil, err
	}
	register := func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay, hook *AttachedHarnessHook) (AgentName, error) {
		registration, err := vault.agents.Register(ctx, &AgentRegisterArgs{Name: relay.Agent, Harness: relay.Binary, Model: hook.Model})
		if err != nil {
			return "", err
		}
		if registration.Card == nil || registration.Card.SidecarId != vault.place.sidecarId || registration.Card.IsRetired() {
			return "", errAttachedSession
		}
		return registration.Name, nil
	}
	settings := self.settings.Harness
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	claims := &harnessSessionClaims{open: self.sessionClaimVault, clock: agents.clock, settings: settings}
	host := &AttachedHarnessHost{claims: claims, sessions: map[string]*attachedHostSession{}, clock: agents.clock, vault: self.attachedVault, open: agents.OpenRepo,
		keychain: &attachedKeychain{closed: self.keychainClosed, awaitOpen: func(wait time.Duration) error { return self.awaitKeychainOpen(agents.clock, wait) }},
		register: register, eligible: self.attachedGatewayClear, consent: func(ctx context.Context, binary string) error {
			check, err := self.ComputeDisclosureCheck()
			if err != nil {
				return err
			}
			if err := check.requireHarness(ctx, binary); err != nil {
				return errAttachedDisclosure
			}
			return nil
		}}
	// a host stands for as long as its Sidecar
	self.offeredHarnesses.Add(host.offeredHarness)
	return host, nil
}

// A verified event must be unambiguous even where two machines use the same
// directory name. A fresh start alone may establish a binding.
func (self *AttachedHarnessHost) Observe(ctx context.Context, relay *AttachedHarnessRelay, event *AttachedHarnessHook) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if relay == nil || event == nil || event.Session == "" || event.Binary != relay.Binary || relay.Version == "" ||
		relay.Process.Pid <= 0 || relay.Process.StartMillis <= 0 || event.Process != relay.Process ||
		relay.NetworkId == (Id{}) || event.NetworkId != relay.NetworkId || !AttachedHarnessClient(relay.Binary, relay.Client) {
		return errAttachedSession
	}
	if self.ownSessions[event.Session] {
		// a run's own session is recorded by its hooks and offered to nobody
		return errAttachedSession
	}
	previous := self.sessions[event.Session]
	if previous != nil && previous.relay != relay {
		if previous.claim != nil && previous.claim.lease.verify(ctx) {
			return &SessionClaimHeldError{Holder: previous.claim.device}
		}
		return errAttachedSession
	}
	closed := self.keychainClosed()
	if event.End || event.Version != "" && event.Version != relay.Version || closed && event.Start && previous != nil {
		if previous == nil {
			return errAttachedSession
		}
		failed := self.endTasks(ctx, previous)
		self.forget(event.Session)
		return errors.Join(failed, self.publish(ctx))
	}
	if previous == nil && !event.Start && !(event.FirstCapture && event.RecordStart != nil && (relay.Binary == "grok" || relay.Binary == "codex" && event.Codex != nil)) {
		return errAttachedSession
	}
	if closed && previous == nil {
		return ErrSidecarStoreLocked
	}
	vault, err := self.vault()
	if errors.Is(err, ErrAgentsRepoAbsent) && self.open != nil && !closed {
		// the first agent that this person has anywhere: its card needs the repo
		if err = self.open(ctx); err == nil {
			vault, err = self.vault()
		}
	}
	// What an event says of a bound session holds without the vault too, so that the session is offered as it stands
	// once there is one again.
	unread := closed || errors.Is(err, ErrAgentsUnavailable)
	if unread && previous != nil && !event.Start && self.last != nil {
		vault, err = self.last, nil
	}
	if err != nil {
		return err
	}
	self.last = vault
	if previous != nil {
		// Without the store's answer the event still changes the session here,
		// and publish asks again before it offers that.
		if held, over := self.checkRegistration(ctx, vault, previous); over {
			self.forget(event.Session)
			return errors.Join(errAttachedStale, self.publish(ctx))
		} else if !held && ctx.Err() != nil {
			return errors.Join(errAttachedStale, ctx.Err())
		}
	}
	// SessionStart is a new adapter registration, even if its process,
	// session label and member are unchanged. It must reacquire the CAS.
	if previous != nil && event.Start {
		self.endTasks(ctx, previous)
		self.forget(event.Session)
		previous = nil
	}
	hook := *event
	hook.Paths = slices.Clone(event.Paths)
	if hook.Models != nil {
		hook.Models = slices.Clone(hook.Models)
		for i := range hook.Models {
			hook.Models[i].Efforts = slices.Clone(hook.Models[i].Efforts)
		}
	}
	if hook.Start && relay.Binary == "claude" && relay.Channel != nil {
		hook.Paths = append(hook.Paths, "channel")
	}
	var name AgentName
	if previous != nil {
		name = previous.session.Agent
		hook.Codex = previous.hook.Codex
		if hook.Starter == nil {
			hook.Starter = previous.hook.Starter
		}
		if event.Locked {
			hook.RecordStart = previous.hook.RecordStart
		}
		if previous.codex != nil {
			temporary := previous.codex.leaving && previous.session.Path == "app-server"
			for _, task := range previous.tasks {
				temporary = temporary || task.inSession()
			}
			if temporary {
				// A temporary turn model cannot replace the user's settings.
				hook.Model, hook.Effort = previous.hook.Model, previous.hook.Effort
			}
		}
		hook.Directory = previous.hook.Directory
		if hook.Permission == "" {
			hook.ReadOnly = previous.hook.ReadOnly
		}
		if hook.Model == "" {
			hook.Model = previous.hook.Model
		}
		if hook.ModelPath != "" && event.Directory != previous.hook.Directory {
			hook.clearAdapterModels()
		}
		if hook.Models == nil && hook.Model == previous.hook.Model {
			hook.ModelPath = previous.hook.ModelPath
			hook.ModelsCurrent = previous.hook.ModelsCurrent
			hook.Models = previous.hook.Models
			hook.RestoreModel = previous.hook.RestoreModel
		}
		if hook.Effort == "" {
			hook.Effort = previous.hook.Effort
		}
		if hook.Project == "" {
			hook.Project = previous.hook.Project
		}
		if hook.Permission == "" {
			hook.Permission = previous.hook.Permission
		}
		if event.Paths == nil || event.FirstCapture {
			hook.Paths = slices.Clone(previous.hook.Paths)
		}
	}
	path := vault.paths.selectPath(relay.Binary, relay.Version, hook.Paths)
	if hook.ModelPath != "" && (hook.ModelPath != path || hook.ModelsCurrent == nil) {
		hook.clearAdapterModels()
	}
	if path == "" || hook.Project == "" || hook.Model == "" || strings.Contains(hook.Model, "/") {
		if previous != nil {
			self.forget(event.Session)
			return errors.Join(errAttachedSession, self.publish(ctx))
		}
		return errAttachedSession
	}
	// A policy refusal keeps the session, and publish refuses what waits on it.
	// One that can't be read now, or a vault that can't, decides nothing: publish asks again.
	if err := self.eligible(ctx, vault, relay); err != nil && !attachedPolicyRefusal(relay.Binary, err) {
		if previous == nil {
			return err
		}
		if !unread && !attachedPolicyUnread(err) && !self.closedSince(previous) {
			self.forget(event.Session)
			return errors.Join(err, self.publish(ctx))
		}
	}
	var registration Id
	installed := false
	var claim *attachedSessionClaim
	if previous == nil {
		registration = NewId()
		claim, err = self.claimSession(ctx, vault, relay, hook.Session, registration)
		if err != nil {
			return err
		}
		defer func() {
			if claim != nil && !installed {
				claim.lease.release()
			}
		}()
		name, err = self.register(ctx, vault, relay, &hook)
		if err != nil {
			return err
		}
	} else {
		registration, claim = previous.registration, previous.claim
	}
	description := &attachedRelay{binary: relay.Binary, agent: name, clientName: relay.Client, version: relay.Version,
		networkId: relay.NetworkId, sidecarId: vault.place.sidecarId, live: true}
	verified := &attachedHookSession{binary: hook.Binary, agent: name, version: hook.Version, networkId: hook.NetworkId, session: hook.Session}
	if !description.binds(vault.place, verified) {
		return errAttachedSession
	}

	session := &attachedSession{Session: hook.Session, Harness: hook.Binary, Version: relay.Version, Label: hook.Project, Agent: name,
		Idle: hook.Idle, Permissions: hook.Permission, Path: path, Models: attachedDeliveryModels(relay, &hook, path)}
	if previous != nil {
		session.Queued = previous.session.Queued
	}
	if !session.valid(vault.agents.settings) {
		return errAttachedSession
	}
	current := &attachedHostSession{relay: relay, hook: hook, session: session, registration: registration, claim: claim}
	if previous != nil {
		current.tasks = previous.tasks
		current.codex = previous.codex
		current.watch = previous.watch
		if event.Notification {
			current.wakeUntil = previous.wakeUntil
			session.Idle = previous.session.Idle
		}
	}
	if previous == nil && relay.Binary == "codex" && hook.Codex != nil {
		current.codex = &attachedCodexController{delivery: *hook.Codex}
	}
	self.sessions[hook.Session] = current
	installed = true
	if previous == nil {
		self.watchClaim(claim)
	}
	self.arm()
	return self.publish(ctx)
}

// Closing a relay withdraws all and only its own sessions, even when a
// different relay has opened for that process before its close arrived.
func (self *AttachedHarnessHost) CloseRelay(ctx context.Context, relay *AttachedHarnessRelay) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := false
	var failed error
	for key, row := range self.sessions {
		if row.relay == relay {
			failed = errors.Join(failed, self.endTasks(ctx, row))
			self.forget(key)
			changed = true
		}
	}
	if changed {
		return errors.Join(failed, self.publish(ctx))
	}
	return nil
}

// Recheck ownership and path conformance while preparing every refresh.
// Retry only the advertisement. A refresh never resubmits a task.
func (self *AttachedHarnessHost) publish(ctx context.Context) error {
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
	if self.keychainClosed() {
		self.awaitKeychain()
		return ErrSidecarStoreLocked
	}
	vault, err := self.vault()
	if err != nil {
		self.noteOffered(nil)
		if errors.Is(err, ErrAgentsUnavailable) && self.settings != nil && len(self.sessions) != 0 {
			// the device has no store or no identity to read by for now, as while its store changes
			self.asleep = true
			self.publishIn(self.settings.WatchRetryWait)
			return err
		}
		for key := range self.sessions {
			self.forget(key)
		}
		return err
	}
	self.settings, self.last = vault.agents.settings, vault
	// What the device offers is not its caller's, whose process may have gone:
	// a session that ended is withdrawn by then too, and no other with it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vault.agents.settings.Attached.WatchTimeout)
	defer cancel()
	sessions := []*attachedSession{}
	offered := []attachedOfferedSession{}
	var refused, unanswered error
	for key, row := range self.sessions {
		held, over := self.checkRegistration(ctx, vault, row)
		over = over || !vault.paths.enabled(row.session.Harness, row.session.Version, row.session.Path)
		if !held && !over && ctx.Err() == nil && row.claim != nil && !row.claim.lease.live() {
			held, over = self.claimAgain(ctx, vault, row)
		}
		var cause error
		if held && !over {
			cause = self.eligible(ctx, vault, row.relay)
		}
		if ctx.Err() != nil {
			// Out of time, which says nothing of the session: the retry asks again.
			break
		}
		if over {
			self.forget(key)
			continue
		}
		if !held || attachedPolicyUnread(cause) || cause != nil && self.closedSince(row) {
			// Nor does a store that did not answer for its claim, or for what
			// the person's settings allow.
			unanswered = errAttachedStale
			break
		}
		if cause != nil {
			refused = errors.Join(refused, self.closeIneligible(ctx, vault, row, cause))
			if self.sessions[key] != row {
				continue
			}
		}
		sessions = append(sessions, row.session)
		if cause == nil {
			offered = append(offered, attachedOfferedSession{session: key, relay: row.relay})
		}
	}
	slices.SortFunc(sessions, func(a *attachedSession, b *attachedSession) int { return strings.Compare(a.Session, b.Session) })
	device := agentCardIdText(vault.place.sidecarId)
	if lookup := vault.agents.args.HostName; lookup != nil {
		if name := lookup(vault.place.sidecarId); name != "" {
			device = name
		}
	}
	if err = errors.Join(ctx.Err(), unanswered); err == nil {
		err = vault.publish(ctx, device, sessions)
	}
	if err == nil {
		self.noteOffered(offered)
	}
	if len(sessions) > 0 || err != nil {
		wait := vault.agents.settings.Attached.OfferRefresh
		if err != nil {
			wait = vault.agents.settings.WatchRetryWait
		}
		self.publishIn(wait)
	}
	if self.asleep {
		self.asleep = false
		self.arm()
	}
	return errors.Join(refused, err)
}

// Has the next publication come after wait, in place of any other that was due, or where wait is zero leaves that.
func (self *AttachedHarnessHost) publishIn(wait time.Duration) {
	if wait <= 0 {
		return
	}
	if self.stop != nil {
		self.stop()
	}
	next := self.clock.Now().Add(wait)
	self.next = next
	self.stop = self.clock.AfterFunc(wait, func() {
		self.refreshModels(next)
	})
}

// Exactly the facts §7.12 keeps in a session's vault-only context entry.
// No prompt, permission text, file reference or result can enter this type.
type AttachedTaskOrigin struct {
	ThreadId  AgentThreadId
	SidecarId Id
	MemberId  Id
	Agent     AgentName
	Tainted   bool
}

// A control command cannot supply or override these values. The signed
// first push and the current agent registration are the only sources.
func (self *attachedVault) taskOrigin(opening *AgentMessageRead) (AttachedTaskOrigin, error) {
	if !self.place.attachedSender(opening, false) || opening.Message.Kind != AgentMessageKindRun ||
		opening.Message.Run == nil || opening.Message.Run.Op != "request" || opening.Message.Seq != 1 ||
		opening.Message.Thread == (AgentThreadId{}) || len(opening.Rewritten) > 0 {
		return AttachedTaskOrigin{}, errAttachedStale
	}
	sender := opening.Trust.Sender
	origin := AttachedTaskOrigin{ThreadId: opening.Message.Thread, SidecarId: opening.SignerSidecarId, MemberId: sender.MemberId, Tainted: opening.attachedTaint}
	if !opening.Message.From.Person {
		if sender.Name == "" || sender.Name != opening.Message.From.Name {
			return AttachedTaskOrigin{}, errAttachedStale
		}
		origin.Agent = sender.Name
	}
	return origin, nil
}
