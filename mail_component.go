//go:build !sidecar_http && !ios_extension

// The mail SidecarComponent (§5.4, §15.5-§15.7; MAIL-M7-17): MailClient on a Sidecar's client generations, Name()
// "mail". Each pass, at attach, at each change the client hears of (an enable, the network's status turning mail on, a
// policy change, the receiver's own state) and every CheckInterval:
//
//	bind      what the Sidecar holds as it stands (MailBinding): the evs component's EvsClient, with its key client
//	          and statement poster, the config follower's AclEngine, the zone's row from the DnsClient with the
//	          aliases in their 90 days of retiring that the zone and the network's label table keep
//	          (dns_label_zone_row.go), the Sidecar as the outward-action gate, the generation's SidecarApi for the
//	          mail routes, and the opener of the designations' sealed services over the key client's config keys
//	          (owner decision 634). A host that bound its own (MailClient made without a Sidecar) keeps it
//	follow    mailcfg, through MailConfig, which follows its repo itself once built
//	send      on a locally enabled, consented prover host, prepare the release keys and drain the member's outbox;
//	          elsewhere, or where its composition fails, Status says why no sender runs (MailClientSenderStatus)
//	ingest    the member's mailbox: one MailIngestor running while the generation lives (MAIL-M7-15)
//	groups    each group repo this device ingests or references a goroutine of its own, its passes brought by the
//	          repo's hints, as the mailbox's ingest's are, and by each pass, the fallback (mail_component_group.go)
//	receive   once mail is on, the receive settings say receive, and policy grants this device the listen on
//	          smtp/25/mx or lets it ask for it where a person chose it to receive (mayAskToReceive), one receiver (mail_receiver.go) with its sessions (mail_session.go) on the legs that build
//	          them (mail_component_receive.go): started once, asking for its listen and retrying it itself, ended with
//	          the generation or once mail turns off or policy neither grants the listen nor lets it ask. Revoking the
//	          receiver ends its listen at once
//	mta-sts   while the receiver listens and the device holds a §13 certificate for the network's pair, §15.5's
//	          MTA-STS policy as this receiver's system publish (mail_mta_sts.go), ended with the receiver
//	rotation  each rotated label of the member's past its end burned, once, by the first owner device to pass it
//	          (mail_burner_rotate.go)
//	outcomes  while mail is on, once an OutcomeSweepInterval, the member's or/ records past their 30 days are removed
//	          (§15.7; MAIL-M9-02); and a send watch reads or/ as it changes, raising mail_send for each outcome that
//	          changed (§15.10's step 4; QD-1122, mail_send_result.go)
//	trash     on a goroutine of its own, what has stood 30 days in the trash of the mailbox and of each inbox this
//	          device administers is erased, once a day; each pass makes a consented device the mailbox's admin first
//	          (mail_component_trash.go)
//	index     on a goroutine of its own, the one whole build of each mail repo's search index that mail from before it
//	          needs (mail_component_index.go)
//	woken     on a phone that a wake alone lets run (Sidecar.onlyWoken; §18.7, owner decision 88), ingest, groups and
//	          receive alone: nothing is sent, published, burned or erased until the person has the app in front
//	idle      Active while mail is on, so a daemon with mail on never idles out (§5.8); `ur status` says so and
//	          prompts for a mail indexer until one stands (§15.6)
//
// connect legs only, ur.io's page Worker among them where it is a member device (owner decision 794). Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	_ SidecarComponent       = (*MailClient)(nil)
	_ SidecarActiveComponent = (*MailClient)(nil)
	_ SidecarRestorer        = (*MailClient)(nil)
)

// This Sidecar's mail with its component attached, so a network with mail on keeps its daemon up from the start
// (§5.8): what a host that runs components calls for each network it hosts. A second call answers the same client.
func (self *Sidecar) StartMail() (*MailClient, error) {
	client, err := self.Mail()
	if err != nil {
		return nil, err
	}
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil, fmt.Errorf("%w: this Sidecar runs no components", ErrSidecarClosed)
	}
	if leg.listed(mailComponentName) {
		return client, nil
	}
	if _, err := self.AddComponent(client); err != nil && !leg.listed(mailComponentName) {
		return nil, err
	}
	return client, nil
}

// What builds a receiver over a Sidecar, on the legs whose sessions build (mail_component_receive.go); nil on the js
// leg, which runs no receiver.
var mailSidecarReceiverFactory func(sidecar *Sidecar) mailReceiverFactory

// Desktop and native hosts install the SMTP composition. Other hosts keep using the member's outbox.
var mailSidecarSenderFactory func(*MailClient, *mailComponentRun, Id, Id) (*mailComponentSmtp, error)

// One member mailbox's sender and workers, owned by this component generation.
type mailComponentSmtp struct {
	mailboxId Id
	memberId  Id
	sender    *SmtpSender
	runner    *SmtpOutboxRunner
	dkim      *SmtpDkimKeys
	close     func()
}

// Builds a receiver for the component, and what closes its parts once the receiver has ended.
type mailReceiverFactory func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error)

// What a receiver is built over.
type mailReceiverFactoryArgs struct {
	// Only the network's indexer enclave waits for its Team notice period.
	Indexer *EnclaveIndexerServingGate
	// The signed network-scope mail designation of this daemon, checked before each direct bind.
	DirectMxEligible func() bool
	recordsWake      chan<- struct{}
	// The receiver says something else of itself (MailReceiverArgs.Changed).
	receiverWake chan<- struct{}
	// A phone's: its listener doesn't hold off the idle lock (MailClient.Active).
	YieldsToIdleLock bool
	// A page's: it gives way to the network's other receivers (MailReceiverArgs.YieldsToReceivers).
	YieldsToReceivers bool
	Evs               *EvsClient
	Config            *MailConfig
	Api               MailApi
	Store             SidecarStore
	Asks              *mailReceiverAsks
	Settings          *MailReceiveSettings
	Clock             Clock
	Log               Logger
}

// The receiver's Changed: asks the component's next pass, once however often it is called before that.
func (self *mailReceiverFactoryArgs) receiverChanged() {
	select {
	case self.receiverWake <- struct{}{}:
	default:
	}
}

// One generation's running parts, under the client's stateLock.
type mailComponentRun struct {
	env    *SidecarEnv
	ctx    context.Context
	cancel context.CancelFunc
	// One coalesced request to verify the zone after an enhanced SMTP refusal.
	verifyRecords chan struct{}
	// A changed live key or DNS push requests a local verification.
	recordsWake chan struct{}
	// The receiver says something else of itself, so the next pass takes its status at once.
	receiverWake chan struct{}
	// A fill read installed the verified read dependencies while this run was waiting for its regular bind.
	fillBinding *MailBinding
	// the ingestor running and its repo
	ingestRepoId Id
	ingestCancel context.CancelFunc
	ingestor     *MailIngestor
	// the waiting mail a list last read through it, and when (MailClient.waitingEntries)
	waitingMail     *MailWaitingList
	waitingMailTime time.Time
	// each group repo's goroutine, by repo (mail_component_group.go)
	groupInboxes map[Id]*mailGroupInbox
	// the receiver running, what ends it, and what closes its parts after
	receiver       *MailReceiver
	receiverCancel context.CancelFunc
	receiverClose  func()
	// the receiver's MTA-STS system publish while it serves one, and when a refused one is tried again
	mtaSts          io.Closer
	mtaStsRetryTime time.Time
	// when the member's or/ is next swept for records past their days
	outcomeSweepTime time.Time
	smtp             *mailComponentSmtp
	// one pending look of the trash's goroutine (mail_component_trash.go)
	trashWake chan struct{}
	// one pending look of the index build's goroutine (mail_component_index.go)
	indexWake chan struct{}
	// one pending look of the rules' goroutine (mail_list_rule_run.go)
	listRulesWake chan struct{}
	// one pending look of the spam model's goroutine (mail_spam_choice_run.go)
	spamModelWake chan struct{}
}

// What the component keeps on the client beside its run: a test's seams.
type mailComponentSeams struct {
	// whether policy grants this device the receiver's listen; nil asks the bound engine
	mayReceive func() bool
	// builds the receiver; nil asks mailSidecarReceiverFactory over the client's Sidecar
	factory mailReceiverFactory
	// whether this device registers a listener by its own choice (MailReceiverEligible); nil asks the bound config
	eligible func() bool
	// serves the receiver's MTA-STS system publish; nil serves through the client's Sidecar
	mtaSts mailMtaStsPublisher
	// closed at the next state policy is judged by; nil follows the client's Sidecar
	policyChanged func() <-chan struct{}
}

// "mail".
func (self *MailClient) Name() string {
	return mailComponentName
}

// Follows one generation: its passes run until env.Ctx ends. A generation of another network is refused.
func (self *MailClient) Attach(env *SidecarEnv) error {
	if env == nil || env.Identity == nil || env.Identity.NetworkId != self.networkId {
		return fmt.Errorf("%w: mail needs a generation of its own network", ErrMailClientInvalid)
	}
	ctx, cancel := context.WithCancel(env.Ctx)
	run := &mailComponentRun{env: env, ctx: ctx, cancel: cancel, verifyRecords: make(chan struct{}, 1), recordsWake: make(chan struct{}, 1),
		receiverWake: make(chan struct{}, 1)}
	previous := func() *mailComponentRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous, _ := self.componentRun.(*mailComponentRun)
		self.componentRun = run
		return previous
	}()
	if previous != nil {
		previous.cancel()
	}
	if self.sidecar != nil && self.sidecar.foregroundOf() != nil {
		self.sidecar.wake()
	}
	go self.runGeneration(run)
	return nil
}

// The grant or ordinary read admission selected before dispatching a native call.
type mailForegroundReadScope struct {
	client     *MailClient
	foreground *sidecarForeground
	grant      *sidecarForegroundWindow
	admitted   bool
}

// Key for the Mail read admission captured before worker dispatch.
type mailForegroundReadContextKey struct{}

// Carries the admission selected now into the worker's context after dispatch.
func (self *MailClient) CaptureForegroundFillRead() func(context.Context) context.Context {
	scope := self.foregroundReadScope()
	return func(ctx context.Context) context.Context {
		return context.WithValue(ctx, mailForegroundReadContextKey{}, scope)
	}
}

// Reads the app role's fill and ordinary admission together. A continuous host reads as usual.
func (self *MailClient) foregroundReadScope() mailForegroundReadScope {
	scope := mailForegroundReadScope{client: self, admitted: true}
	if self.sidecar != nil {
		scope.foreground = self.sidecar.foregroundOf()
	}
	if scope.foreground != nil {
		scope.grant, scope.admitted = scope.foreground.fillReadWindow()
	}
	return scope
}

// Waits for the selected fill's generation and verified Mail read dependencies. The context cancels when either
// ends, and check must pass before publishing the result, including when a cancellation callback has yet to run.
// A regular app read or continuous host with no fill uses its own context and a no-op check.
func (self *MailClient) ForegroundFillReadContext(ctx context.Context) (context.Context, context.CancelFunc, func() error, error) {
	scope, _ := ctx.Value(mailForegroundReadContextKey{}).(mailForegroundReadScope)
	if scope.client != self {
		scope = self.foregroundReadScope()
	}
	if !scope.admitted {
		return nil, nil, nil, ErrMailUnbound
	}
	if scope.grant == nil {
		return ctx, func() {}, func() error { return nil }, nil
	}
	core := self.sidecar
	foreground, grant := scope.foreground, scope.grant
	readCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(grant.ctx, cancel)
	for readCtx.Err() == nil && grant.ctx.Err() == nil && core.clock.Now().Before(grant.until) {
		_, wake := core.wakes.Get()
		run, bindingChanged := func() (*mailComponentRun, <-chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			run, _ := self.componentRun.(*mailComponentRun)
			return run, self.changed
		}()
		var standingChanged, policyChanged <-chan struct{}
		if follower := core.ConfigFollower(); follower != nil {
			state, changed := follower.state.Get()
			standingChanged = changed
			if acl := follower.AclFollower(); acl != nil {
				_, policyChanged = acl.GrantsChanged()
			}
			if run != nil && state == SidecarConfigFollowerStanding {
				if binding := self.bindForegroundFill(foreground, grant, run, follower); binding != nil {
					acl := binding.Engine.State()
					stopRun := context.AfterFunc(run.ctx, cancel)
					finish := func() {
						stopRun()
						stop()
						cancel()
					}
					check := func() error {
						return self.checkForegroundFillRead(readCtx, foreground, grant, run, follower, binding, acl)
					}
					if err := check(); err != nil {
						finish()
						return nil, nil, nil, err
					}
					return readCtx, finish, check, nil
				}
			}
		}
		select {
		case <-readCtx.Done():
		case <-grant.ctx.Done():
		case <-wake:
		case <-standingChanged:
		case <-policyChanged:
		case <-bindingChanged:
		}
	}
	stop()
	err := readCtx.Err()
	cancel()
	if err == nil {
		err = grant.ctx.Err()
	}
	if err == nil {
		err = context.DeadlineExceeded
	}
	return nil, nil, nil, err
}

// The result needs the original grant, generation, verified authority and reader.
func (self *MailClient) checkForegroundFillRead(ctx context.Context, foreground *sidecarForeground, grant *sidecarForegroundWindow, run *mailComponentRun, follower *SidecarConfigFollower, binding *MailBinding, acl *AclState) error {
	// Enter the replica before locking foreground or Mail. Opening the replica can attach a config follower.
	evs := self.sidecar.EvsClient()
	foreground.stateLock.Lock()
	defer foreground.stateLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, valid := foreground.windows[grant]; !valid || foreground.stopping || grant.ctx.Err() != nil || !self.foregroundFillRunCurrentWithLock(run) {
		return context.Canceled
	}
	standing, _ := follower.StandingPolicy()
	if standing != binding.Engine || self.binding == nil || self.binding.Engine != binding.Engine || self.binding.Evs != binding.Evs ||
		evs != binding.Evs || acl == nil || binding.Engine.State() != acl {
		return ErrMailUnbound
	}
	if !self.sidecar.clock.Now().Before(grant.until) {
		return context.DeadlineExceeded
	}
	return nil
}

// The component's attachment and the core's running number both name this same live generation.
func (self *MailClient) foregroundFillRunCurrentWithLock(run *mailComponentRun) bool {
	return self.componentRun == run && run.ctx.Err() == nil && self.sidecar.runningGenerationNumber.Value() == run.env.Identity.Generation
}

// Installs only the read dependencies. A fill must not trigger a mail pass or register outbox reconciliation.
func (self *MailClient) bindForegroundFill(foreground *sidecarForeground, grant *sidecarForegroundWindow, run *mailComponentRun, follower *SidecarConfigFollower) *MailBinding {
	engine, _ := follower.StandingPolicy()
	evs := self.sidecar.EvsClient()
	if evs == nil || engine == nil || engine.State() == nil {
		return nil
	}
	foreground.stateLock.Lock()
	defer foreground.stateLock.Unlock()
	if _, valid := foreground.windows[grant]; !valid || !self.sidecar.clock.Now().Before(grant.until) || !foreground.allowedWithLock() {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.foregroundFillRunCurrentWithLock(run) {
		return nil
	}
	if standing, _ := follower.StandingPolicy(); standing != engine {
		return nil
	}
	var binding MailBinding
	if self.binding != nil {
		binding = *self.binding
		if binding.Evs != nil && binding.Engine != nil {
			if binding.Evs == evs && binding.Engine == engine {
				return self.binding
			}
			return nil
		}
	}
	binding.Evs, binding.Engine = evs, engine
	binding.Gkm, binding.FileStatement = evs.args.Gkm, evs.args.FileStatement
	self.binding = &binding
	run.fillBinding = &binding
	return &binding
}

// Ends the component for good: the running generation's parts, then what the client built.
func (self *MailClient) Close() {
	run := func() *mailComponentRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run, _ := self.componentRun.(*mailComponentRun)
		self.componentRun = nil
		return run
	}()
	if run != nil {
		run.cancel()
	}
	self.closeParts()
	self.closePairedMailWake()
}

// Whether mail is on, which keeps a daemon from idling out (§5.8) and its keychain open. A phone's locks all the same:
// receiving pauses, senders try again later, and the next unlock starts it. In a page the listen alone holds the lock off
// (MailHostProfile.YieldsToIdleLock), since mail may be on for a device elsewhere.
func (self *MailClient) Active() bool {
	return !self.Profile().ForegroundOnly() && self.Enabled()
}

// After a restore check both signing and receiving keys on the owning desktop.
func (self *MailClient) Reregister(ctx context.Context) error {
	if !self.settings.Profile.MayIndex() {
		return nil
	}
	dkim, receiver := self.mailRecordWorkers()
	if dkim != nil || receiver != nil && receiver.recordLookup != nil {
		if _, err := self.mailRecordKeys(ctx, &mailRecordRepair{}); err != nil {
			return err
		}
		if receiver == nil || receiver.recordLookup != nil && receiver.Status().Serving {
			return nil
		}
	}
	if receiver == nil {
		return nil
	}
	return receiver.Reregister(ctx)
}

// Closed once policy is judged by another state than now, as after an admin's rule or grant: what this device may
// receive changes then (follow's and receive's rows). Nil where the client follows none.
func (self *MailClient) policyChanged() <-chan struct{} {
	if seams := self.seams(); seams != nil && seams.policyChanged != nil {
		return seams.policyChanged()
	}
	if self.sidecar == nil {
		return nil
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil
	}
	acl := follower.AclFollower()
	if acl == nil {
		return nil
	}
	_, changed := acl.GrantsChanged()
	return changed
}

// The client's seams, nil for none.
func (self *MailClient) seams() *mailComponentSeams {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	seams, _ := self.componentSeams.(*mailComponentSeams)
	return seams
}

// A generation's passes until it ends, then its parts stopped. No pass starts once the generation has ended, a change
// or a timer taken as it ended included, so nothing starts, publishes or binds on the dead generation, and an ended
// generation asks the clock for nothing.
func (self *MailClient) runGeneration(run *mailComponentRun) {
	defer self.stopRun(run)
	defer self.startTrash(run)()
	defer self.startIndexBuild(run)()
	defer self.watchMailBlocks(run)()
	defer self.startListRules(run)()
	defer self.startSpamModel(run)()
	// The push callback never touches storage and coalesces overlapping requests.
	recordsWake := run.recordsWake
	if self.settings.Profile.MayIndex() && run.env != nil && run.env.Subprotocol != nil {
		for _, topic := range []string{PushTopicDns, PushTopicMail} {
			if remove, err := run.env.Subprotocol.Subscribe(topic, func(notice PushNotice) {
				if mailRecordsWake(notice) {
					select {
					case recordsWake <- struct{}{}:
					default:
					}
				}
			}); err == nil {
				defer remove()
			}
		}
	}
	var verifyServer bool
	var nextRecords time.Time
	var beforeWork sidecarWorkWait
	if self.sidecar != nil {
		beforeWork = self.sidecar.awaitWorkItem
	}
	// select takes any of its ready cases at random: a change or a timer taken as the generation ended reads as the end
	for run.ctx.Err() == nil {
		release, err := beforeWork.begin(run.ctx)
		if err != nil {
			return
		}
		changed := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.changed
		}()
		// taken before the pass, so a policy that changes while it runs brings the next
		policyChanged := self.policyChanged()
		var sidecarChanged <-chan struct{}
		if self.sidecar != nil {
			_, sidecarChanged = self.sidecar.WatchMemberReplica()
		}
		wait := self.settings.CheckInterval
		// a wake's pass receives and leaves the rest: the next one comes as the person does
		woken := self.onlyWoken()
		var wokenChanged <-chan struct{}
		if woken {
			_, wokenChanged = self.sidecar.wakes.Get()
		}
		if verifyServer && run.env != nil && run.env.SidecarApi != nil {
			verifyServer = false
			_, _ = run.env.SidecarApi.CheckMailRecords(run.ctx)
		}
		bound := self.pass(run)
		if !bound {
			wait = self.settings.UnboundCheckInterval
		} else {
			// bound: what it works on tells of itself from here
			sidecarChanged = nil
		}
		if bound && !woken {
			run.wakeTrash()
			run.wakeIndexBuild()
			run.wakeListRules()
			run.wakeSpamModel()
			if retry := self.passMailBlocks(run); retry > 0 && retry < wait {
				wait = retry
			}
			if self.settings.Profile.MayIndex() && run.ctx.Err() == nil && (nextRecords.IsZero() || self.settings.RecordsCheckInterval > 0 && !self.clock.Now().Before(nextRecords)) {
				if dkim, receiver := self.mailRecordWorkers(); dkim != nil || receiver != nil {
					if _, err := self.mailRecordKeys(run.ctx, &mailRecordRepair{}); err == nil {
						nextRecords = self.clock.Now().Add(self.settings.RecordsCheckInterval)
					}
				}
			}
		}
		release()
		if run.ctx.Err() != nil {
			// a generation that ended as the pass ran asks the clock for nothing
			return
		}
		select {
		case <-run.ctx.Done():
		case <-changed:
		case <-policyChanged:
		case <-sidecarChanged:
		case <-wokenChanged:
		case <-run.receiverWake:
		case <-run.verifyRecords:
			verifyServer = true
			nextRecords = time.Time{}
		case <-recordsWake:
			nextRecords = time.Time{}
			if self.sidecar != nil {
				self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventMailRecords})
			}
		case <-self.clock.After(wait):
		}
	}
}

// Stops what run started: its MTA-STS publish, its sender, its group repos' goroutines, which it joins, its ingestor
// and its receiver, whose parts close after.
func (self *MailClient) stopRun(run *mailComponentRun) {
	self.stopMtaSts(run)
	self.replaceSmtp(run, nil)
	self.stopGroupInboxes(run)
	ingestCancel, receiverCancel, receiverClose := func() (context.CancelFunc, context.CancelFunc, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		ingestCancel, receiverCancel, receiverClose := run.ingestCancel, run.receiverCancel, run.receiverClose
		run.ingestCancel, run.receiverCancel, run.receiverClose, run.receiver, run.ingestor = nil, nil, nil, nil, nil
		return ingestCancel, receiverCancel, receiverClose
	}()
	if ingestCancel != nil {
		ingestCancel()
	}
	if receiverCancel != nil {
		receiverCancel()
	}
	if receiverClose != nil {
		receiverClose()
	}
	self.setReceiverStatus(run, MailClientReceiverStatus{})
	self.setSenderStatus(run, MailClientSenderStatus{})
}

// One pass: see the file header. False while the client has nothing to work on yet.
func (self *MailClient) pass(run *mailComponentRun) bool {
	ctx := run.ctx
	passBound := self.bindFromSidecar(ctx, run.env)
	binding, _, err := self.bound()
	if err != nil || !passBound {
		self.replaceSmtp(run, nil)
		self.setReceiverStatus(run, MailClientReceiverStatus{Starting: true, Problem: "mail has nothing to work on yet"})
		self.setSenderStatus(run, MailClientSenderStatus{Problem: "mail has nothing to work on yet"})
		return false
	}
	if binding.Api != nil {
		// one that can't be read leaves mail as it was
		self.networkStatus(ctx, binding.Api)
	}
	self.passSmtp(run, binding)
	self.passIngest(run, binding)
	self.passReceive(run, binding)
	self.passGroupInboxes(run, binding)
	if self.onlyWoken() {
		return true
	}
	self.passMtaSts(run, binding)
	self.passOutcomes(run)
	self.passRepoAdmin(run)
	if err := self.giveBackReceiving(ctx); err != nil && ctx.Err() == nil {
		self.log.Warningf("[mail]mail is off, but the permission to receive still stands in the log: %v", err)
	}
	// a rotated label past its end burns on the owner's first device to pass it (§15.9's Rotation)
	if _, err := self.EndRotatedBurners(ctx); err != nil {
		self.log.Warningf("[mail]rotated labels did not all burn at their end yet: %v", err)
	}
	if err := self.purgeTrashedLogins(ctx); err != nil && ctx.Err() == nil {
		self.log.Warningf("[mail]logins whose time in Trash ended aren't all deleted yet: %v", err)
	}
	if binding.BurnerSelectors != nil {
		// a burn another device made retires this device's selectors for the label too (MAIL-M9-03)
		if _, err := self.RetireBurnedSelectors(ctx); err != nil {
			self.log.Warningf("[mail]burned labels' selectors did not all retire: %v", err)
		}
	}
	// a burn made offline, by another device or at a rotation's end has DNS refuse its label's mail (mail_burner_bounce.go)
	if _, err := self.PublishBurnedLabels(ctx); err != nil && ctx.Err() == nil {
		self.log.Warningf("[mail]burned labels are not all refused in dns yet: %v", err)
	}
	// and one that nobody burned, refused at another device's word, takes mail again
	if _, err := self.TakeBackUnburnedLabels(ctx); err != nil && ctx.Err() == nil {
		self.log.Warningf("[mail]labels refused in dns by mistake do not all take mail again yet: %v", err)
	}
	return true
}

// Whether the phone's app runs for a wake alone, which receives mail, and sends, deletes and publishes nothing.
func (self *MailClient) onlyWoken() bool {
	return self.sidecar != nil && self.sidecar.onlyWoken()
}

// Whether this device explicitly enabled mail, and it is on for the network. Only such a device may fetch proof
// transcripts.
func (self *MailClient) smtpEnabledLocally() bool {
	self.loadEnabled()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.enabledLocally && !self.networkOff
}

// Starts the sending workers only for a consented member device with a prover and its own mailbox, and keeps why none
// run where they do not (MailClientSenderStatus): the gate this device does not pass, or the error the composition
// answered, which the next pass asks again.
func (self *MailClient) passSmtp(run *mailComponentRun, binding *MailBinding) {
	if self.sidecar == nil || self.sidecar.settings == nil || self.sidecar.settings.Connect == nil || mailSidecarSenderFactory == nil {
		self.setSenderStatus(run, MailClientSenderStatus{Problem: "this host composes no sender"})
		return
	}
	if self.onlyWoken() {
		self.replaceSmtp(run, nil)
		self.setSenderStatus(run, MailClientSenderStatus{Problem: "the app was woken: mail is sent once the person opens it"})
		return
	}
	if self.sidecar.settings.Connect.SmtpProver == nil {
		self.setSenderStatus(run, MailClientSenderStatus{
			Problem: "this device is no prover host: its internet mail waits in the member's outbox for one", NoProver: true,
		})
		return
	}
	memberId, mailboxId, why := func() (Id, Id, string) {
		state := binding.Engine.State()
		if state == nil {
			return Id{}, Id{}, "mail has nothing to work on yet"
		}
		if !self.smtpEnabledLocally() {
			if !self.Enabled() {
				return Id{}, Id{}, "mail is off"
			}
			return Id{}, Id{}, "mail was enabled on another device: ur mail enable on this one sends from it"
		}
		memberId, ok := mailMemberOf(state, self.sidecarId)
		if !ok {
			return Id{}, Id{}, "this device sends for no member: it is tagged, or the verified state does not admit it"
		}
		if !state.ConsentedFor(self.sidecarId, memberId) {
			return Id{}, Id{}, "this device is not a consented device of its member"
		}
		mailboxId, err := self.mailboxId()
		if err != nil {
			return Id{}, Id{}, err.Error()
		}
		return memberId, mailboxId, ""
	}()
	if why != "" {
		self.replaceSmtp(run, nil)
		self.setSenderStatus(run, MailClientSenderStatus{Problem: why})
		return
	}
	if run.smtp != nil && run.smtp.mailboxId == mailboxId && run.smtp.memberId == memberId {
		self.setSenderStatus(run, MailClientSenderStatus{Running: true})
		return
	}
	self.replaceSmtp(run, nil)
	smtp, err := mailSidecarSenderFactory(self, run, memberId, mailboxId)
	if err != nil {
		if run.ctx.Err() == nil && self.log.V(1).Enabled() {
			self.log.Infof("[mail]SMTP sender is waiting for its dependencies: %v", err)
		}
		self.setSenderStatus(run, MailClientSenderStatus{Problem: err.Error()})
		return
	}
	self.replaceSmtp(run, smtp)
	self.setSenderStatus(run, MailClientSenderStatus{Running: true})
}

// Replaces the generation-owned binding and joins the old workers without holding the client lock.
func (self *MailClient) replaceSmtp(run *mailComponentRun, next *mailComponentSmtp) {
	self.stateLock.Lock()
	previous := run.smtp
	run.smtp = next
	if self.binding != nil && (previous != nil && self.binding.Sender == previous.sender || next != nil && self.componentRun == run) {
		current := *self.binding
		if previous != nil && current.Sender == previous.sender {
			current.Sender, current.BurnerSelectors = nil, nil
		}
		if next != nil && self.componentRun == run {
			current.Sender, current.BurnerSelectors = next.sender, next.dkim
		}
		self.binding = &current
	}
	self.stateLock.Unlock()
	if previous != nil {
		previous.close()
	}
}

// The runner of this device's own sending, nil where it sends nothing itself.
func (self *MailClient) outboxRunner() *SmtpOutboxRunner {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, _ := self.componentRun.(*mailComponentRun)
	if run == nil || run.smtp == nil {
		return nil
	}
	return run.smtp.runner
}

// Whether this device itself still has mail to hand over (Sidecar.EndingStopsMail).
func (self *MailClient) sendingHere() bool {
	runner := self.outboxRunner()
	return runner != nil && runner.Sending()
}

// Binds what the client's Sidecar holds as it stands. A pass that raced a fill's read bind keeps its normal wait.
func (self *MailClient) bindFromSidecar(ctx context.Context, env *SidecarEnv) bool {
	sidecar := self.sidecar
	if sidecar == nil {
		return true
	}
	var prior *MailBinding
	appPass := env != nil && sidecar.workBoundaryOf() != nil
	if appPass {
		self.stateLock.Lock()
		prior = self.binding
		self.stateLock.Unlock()
	}
	binding := &MailBinding{Gate: sidecar}
	if evs := sidecar.EvsClient(); evs != nil {
		binding.Evs = evs
		binding.Gkm = evs.args.Gkm
		binding.FileStatement = evs.args.FileStatement
	}
	if follower := sidecar.ConfigFollower(); follower != nil {
		binding.Engine = follower.AclEngine()
	}
	if env != nil && env.SidecarApi != nil {
		binding.Api = env.SidecarApi
		binding.ServerTime = env.SidecarApi.serverTime
		// internet mail's send gate reads the standing before anything is queued (D-SMTP-14)
		binding.Standing = env.SidecarApi.AbuseStatus
	}
	// an outbox entry is signed by this device's identity key (plan-SMTP-wire-gaps#4)
	binding.Sign = func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return sidecar.Sign(purpose, signedType, body, nil)
	}
	if env != nil && env.SidecarApi != nil {
		binding.PublishBurned = mailBurnedPublisher(env.SidecarApi, self.networkId, self.sidecarId, binding.Sign)
	}
	binding.RunTainted = sidecar.RunTainted
	// a downgrade's grace keeps the hosted mail repos read-only until they move (mail_grace.go)
	binding.Grace = func() *MailGrace {
		limits, _ := sidecar.StorageLimits()
		evs := sidecar.EvsClient()
		return MailGraceOf(limits, evs != nil && evs.ReachesHostedStore())
	}
	binding.HostedStorage = func() (bool, bool) { return sidecar.mailStorageHosted(sidecar.EvsClient()) }
	// a mail search and IMAP SEARCH run on the Sidecar's engine, which answers unavailable until a host installs one
	binding.Search = sidecar.Search
	if zone, row, err := sidecar.networkLabelZoneRow(ctx); zone != nil {
		// the label, the alias and each alias in its 90 days of retiring, which networkRow leaves out from its
		// tombstone time on (§12.5); a zone that makes no row leaves the one read before
		if err == nil {
			self.setNetworkRow(row)
		}
		// what a burner label must not shadow, as this pass read it
		publishedHosts := mailBurnerPublishedLabels(zone)
		binding.PublishedHosts = func() []string { return publishedHosts }
		binding.BouncingLabels = mailBouncingLabels(zone)
	}
	binding.Network = self.networkRow
	binding.Config = sidecar.configState
	binding.Designator = sidecar
	if gkm := binding.Gkm; gkm != nil {
		binding.ConfigKey = func(ctx context.Context) (*EvsRepoKey, error) {
			state, err := sidecar.configState()
			if err != nil {
				return nil, err
			}
			acl, err := state.Acl()
			if err != nil {
				return nil, err
			}
			configRepoId, ok := acl.ConfigRepoId()
			if !ok {
				return nil, errors.New("no config repo in the verified state")
			}
			return gkm.CurrentRepoKey(ctx, configRepoId)
		}
	}
	binding.Event = sidecar.emitEvent
	// a designation's services open with the config repo's keys the evs component's GkmClient holds, under the network
	// id and the nonce its row carries (owner decision 634), so coverage, the prompt, the undesignated-receiver alarm
	// and a tag:mail device's registration read them; with no key client none open, and the designations stay unknown
	// (mail_indexer.go)
	binding.IndexerServices = mailIndexerServicesOver(ctx, binding.Gkm, binding.Config, self.settings.IndexerKeyTimeout)
	binding.MailIndexer = func() (bool, error) {
		state, err := sidecar.configState()
		if err != nil {
			return false, err
		}
		return mailIndexerCovers(state, self.sidecarId, binding.IndexerServices)
	}
	self.bindWhen(binding, func(current *MailBinding) bool {
		if env == nil {
			return true
		}
		run, ok := self.componentRun.(*mailComponentRun)
		if !ok || run.env != env || run.ctx.Err() != nil {
			return false
		}
		// The network label read can overlap a fill's verified read bind. A stale snapshot must not put Mail back
		// into its pre-standing state while that generation and follower still hold the verified readers.
		if fill := run.fillBinding; fill != nil && fill == self.binding && fill != prior && (current.Evs == nil || current.Engine == nil) {
			if follower := sidecar.ConfigFollower(); follower != nil {
				engine, _ := follower.StandingPolicy()
				if engine != nil && engine == fill.Engine {
					current.Evs, current.Engine = fill.Evs, engine
					current.Gkm, current.FileStatement = fill.Gkm, fill.FileStatement
				}
			}
		}
		if run.smtp != nil {
			current.Sender, current.BurnerSelectors = run.smtp.sender, run.smtp.dkim
		}
		return true
	})
	return !appPass || (binding.Evs != nil && binding.Engine != nil)
}

// Starts the member's mailbox's ingestor, or moves it to a new mailbox, once the mailbox stands.
func (self *MailClient) passIngest(run *mailComponentRun, binding *MailBinding) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return
	}
	_, parts, err := self.bound()
	if err != nil {
		return
	}
	running := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return run.ingestCancel != nil && run.ingestRepoId == mailboxId
	}()
	if running {
		return
	}
	args := self.ingestArgs(run, binding, mailboxId)
	args.ResumeDeletions = self.resumeVaultDeletions
	// Used at (§15.8) is the member's own entries', so a group's inbox notes none
	args.UsedAt = self.noteVaultUsedAt
	ingestor, err := parts.ingestor(mailboxId, args)
	if err != nil {
		self.log.Warningf("[mail]no ingestor for the mailbox: %v", err)
		return
	}
	ingestCtx, ingestCancel := context.WithCancel(run.ctx)
	previous := func() context.CancelFunc {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous := run.ingestCancel
		run.ingestCancel = ingestCancel
		run.ingestRepoId = mailboxId
		run.ingestor = ingestor
		return previous
	}()
	if previous != nil {
		previous()
	}
	go ingestor.Run(ingestCtx)
}

// The passes over repoId, the personal inbox or a group repository: both judge deposits at their signed pins.
func (self *MailClient) ingestArgs(run *mailComponentRun, binding *MailBinding, repoId Id) *MailIngestArgs {
	root := self.networkRow().Root
	// a message from the internet leaves its line in the record, as sent mail does (mail_component_smtp.go): a receive
	// under the grant of the device that took it in, with that device, the count and the size, and nothing of who sent
	// it, to which address or what it says (§16.8), but for a Team member's own mailbox, which leaves none
	// (ingestReachGrant). A client of no Sidecar has no record.
	var reach func(note *RecordReachNote) error
	if sidecar := self.sidecar; sidecar != nil {
		reach = func(note *RecordReachNote) error {
			record, err := sidecar.Record()
			if err != nil {
				return err
			}
			return record.Reach().Note(note)
		}
	}
	return &MailIngestArgs{
		blockDelivery: self.mailBlockIngest,
		Reach:         reach,
		ReachGrant: func(address string, depositorId Id) *MailIngestGrant {
			return self.ingestReachGrant(repoId, address, depositorId)
		},
		SidecarId: self.sidecarId,
		Root:      root,
		Authority: &MailIngestAclAuthority{
			Engine: binding.Engine,
			Root:   root,
			OwnZone: func(zone MailZone) bool {
				return zone.OfNetwork(self.networkRow())
			},
			CustomFrom: func(address string) (MailRecipient, bool) {
				from, _, err := mailVerifiedCustomFrom(run.ctx, binding.Api, self.networkRow(), address)
				return from, err == nil
			},
			Mailbox: self.addressMailbox,
			Clock:   self.clock,
		},
		Message: func(message *MailMessage) {
			self.invalidateMonth(message.RepoId, message.Month)
			if message.Merged {
				// a merge's message is no new mail: nothing to judge or forward (mail_merge.go)
				return
			}
			// new mail for the member: its paired devices' closed apps are woken (mail_remote_wake.go)
			self.notePairedMail()
			self.judgeReceiver(binding, message)
			// an opted-in burner's mail forwarded, and a reply to a reverse alias relayed (MAIL-M9-04)
			if _, err := self.considerForward(run.ctx, message); err != nil {
				self.log.Warningf("[mail]a forward was not queued: %v", err)
			}
		},
		Alarm: func(alarm *MailIngestAlarm) {
			self.log.Warningf("[mail]ingest alarm %s on %s", alarm.Kind, alarm.RepoId)
			self.raiseReceiverAlarm(SidecarMailReceiverAlarmDeposit, alarm.DepositorId, alarm.RepoId)
		},
		// read-only in a downgrade's grace until the mail repos move (mail_grace.go)
		Waits:     self.mailWaits,
		Clock:     self.clock,
		FlagClock: self.flagClock(repoId),
		Log:       self.log,
		Settings:  self.settings.Ingest,
	}
}

// The grant a message received into repoId came in under, at the verified policy position: what lets the depositing
// device listen for the mail of the address's zone, the network's or a Team scope's (AclState.mayReceive), which a person
// gave it once (§15.5). Nil where that is no filed grant, as it is under a rule of the policy document, whose id no
// receipt takes (RecordReach.Note), or no longer stands. Nil too for a Team member's own mailbox: a Team's receives go
// to the team record, which its admins read, and when one person gets mail is about that person, so only its group and
// admin inboxes leave the line (owner decision 1470).
func (self *MailClient) ingestReachGrant(repoId Id, address string, depositorId Id) *MailIngestGrant {
	binding, _, state, err := self.state()
	if err != nil {
		return nil
	}
	if state.teamNetwork() {
		repo := state.repos[repoId]
		if repo == nil || !AclRepoIsInbox(repo.row) {
			return nil
		}
	}
	recipient, ok := MailReceiverRecipient(self.networkRow().Root, address)
	if !ok {
		return nil
	}
	scope := AclScope{}
	if label := recipient.Zone.Scope; label != "" {
		config, ok := state.View().(*ConfigState)
		if !ok || config == nil {
			return nil
		}
		if scope, ok = config.TeamScope(label); !ok {
			return nil
		}
	}
	decision := state.mayReceive(AclSidecarSubject(depositorId), scope, self.clock.Now())
	if !decision.Allowed || state != binding.Engine.State() || len(decision.Rule.GetRuleId()) != sha256.Size {
		return nil
	}
	return &MailIngestGrant{GrantId: bytes.Clone(decision.Rule.GetRuleId()), PolicyVersion: state.Pin().GetVersion()}
}

// Drops the view's kept month where the mailbox's ingest wrote, so the next list reads it afresh, and raises IDLE's
// hint.
func (self *MailClient) invalidateMonth(repoId Id, month MailYearMonth) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if view := self.views[repoId]; view != nil {
			view.InvalidateMonth(month)
		}
	}()
	self.invalidateSearchJoin()
	// a message written here is IDLE's hint (mail_imap.go)
	self.imapHints.Update(func(revision uint64) uint64 { return revision + 1 })
}

// Whether policy grants this device the receiver's listen on smtp/25/mx at the installed state.
func (self *MailClient) mayReceive(binding *MailBinding) bool {
	if seams := self.seams(); seams != nil && seams.mayReceive != nil {
		return seams.mayReceive()
	}
	state := binding.Engine.State()
	if state == nil {
		return false
	}
	return state.MayListen(AclSidecarSubject(self.sidecarId), AclSocketName{PublicName: aclMailReceiverName}, self.clock.Now()).Allowed
}

// Whether policy lets this device ask to receive, and a person chose it to: the listen's own request under a requests
// rule that takes it, for however long that gives (MatchAclRequest). Chosen is the device mail was turned on from
// or that was chosen to receive (Enable, ChooseReceiverHere), a designated mail indexer, or on Community the holder of
// its store, whose receiver holds itself to the one that has the mail repos before it asks. Mail on for the network
// chooses no device by itself, so a person with four devices is not asked four times. An enclave is asked for where it
// is set up, never by itself.
func (self *MailClient) mayAskToReceive(binding *MailBinding) bool {
	if seams := self.seams(); seams != nil && seams.mayReceive != nil {
		return false
	}
	state := binding.Engine.State()
	if state == nil || !self.chosenToReceive(binding) {
		return false
	}
	now := self.clock.Now()
	return !self.askLapsed(now) && self.mayRequestToReceive(state, now)
}

// Whether a requests rule of the network takes this device's request to receive, whoever chose the device.
func (self *MailClient) mayRequestToReceive(state *AclState, now time.Time) bool {
	ask := &AclGrantAsk{
		Subject: self.sidecarId, Dst: []*protocol.AclTarget{{PublicName: aclMailReceiverName}},
		Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN},
	}
	_, err := MatchAclRequest(state, ask, now)
	return err == nil
}

// How long a request to receive waits for an answer.
func (self *MailClient) unansweredAskTimeout() time.Duration {
	if receive := self.settings.Receive; receive != nil && receive.Receiver != nil {
		return receive.Receiver.UnansweredAskTimeout
	}
	return DefaultMailReceiverSettings().UnansweredAskTimeout
}

// Whether ur.io's page asked and nobody answered in time (mail_receiver_ask.go).
func (self *MailClient) askLapsed(now time.Time) bool {
	return self.receiverAsks.lapsed(mailReceiverHost, now, self.unansweredAskTimeout())
}

// Whether a person chose this device to receive the network's mail (mayAskToReceive).
func (self *MailClient) chosenToReceive(binding *MailBinding) bool {
	var config *ConfigState
	if binding.Config != nil {
		state, err := binding.Config()
		if err != nil || state == nil {
			return false
		}
		if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(self.sidecarId)); enclave {
			return false
		}
		config = state
	}
	if storage := self.storageState(); mailCommunityStorage(storage) {
		return storage.HolderThis
	}
	if self.smtpEnabledLocally() {
		return true
	}
	if config == nil {
		return false
	}
	receivers, _ := MailDesignatedReceivers(config, binding.IndexerServices)
	return slices.ContainsFunc(receivers, func(receiver MailDesignatedReceiver) bool { return receiver.SidecarId == self.sidecarId })
}

// The same signed designation selects the receiver and gates every serve.
func (self *MailClient) indexerServingGate(binding *MailBinding) *EnclaveIndexerServingGate {
	settings := DefaultEnclaveSettings()
	if self.sidecar != nil {
		settings = self.sidecar.settings.Enclave
	}
	return &EnclaveIndexerServingGate{
		SidecarId: self.sidecarId, State: binding.Config, Services: binding.IndexerServices, Settings: settings,
		MayListen: func() bool { return self.mayReceive(binding) }, Storage: self.storageState,
	}
}

// Whether this device registers a receiver's listener by its own choice at the bound config (MailReceiverEligible):
// a host that binds no config gates nothing here, policy's grant of the listen deciding alone.
func (self *MailClient) receiverEligible(binding *MailBinding) bool {
	if seams := self.seams(); seams != nil && seams.eligible != nil {
		return seams.eligible()
	}
	if binding.Config == nil {
		return true
	}
	state, err := binding.Config()
	if err != nil {
		return false
	}
	if state != nil {
		if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(self.sidecarId)); enclave {
			ok, _ := self.indexerServingGate(binding).eligible(state, self.clock.Now())
			return ok
		}
	}
	return MailReceiverEligible(state, self.sidecarId, binding.IndexerServices)
}

// Starts the receiver where mail is on, receive is set and the listen is granted or may be asked for; ends it where any
// of those stops.
func (self *MailClient) passReceive(run *mailComponentRun, binding *MailBinding) {
	why := ""
	switch {
	case !self.Enabled():
		why = "mail is off"
	case self.settings.Receive == nil || !self.settings.Receive.Enabled:
		why = "this device does not receive"
	case !self.mayReceive(binding) && !self.mayAskToReceive(binding):
		why = "policy grants this device no listen on smtp/25/mx"
	case !self.receiverEligible(binding):
		why = "under team_mail: indexers a tag:mail device registers no listener until an IndexerSet designates it for mail"
	case self.inBackground():
		why = "an app listens only while it is open"
	}
	receiver := func() *MailReceiver {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return run.receiver
	}()
	if why != "" {
		if receiver != nil {
			self.stopReceiver(run)
		}
		self.setReceiverStatus(run, MailClientReceiverStatus{NotReceiver: true, Lapsed: self.Enabled() && !self.mayReceive(binding) && self.askLapsed(self.clock.Now()), Problem: why})
		return
	}
	if receiver == nil {
		var err error
		receiver, err = self.startReceiver(run, binding)
		if err != nil {
			self.setReceiverStatus(run, MailClientReceiverStatus{Problem: err.Error()})
			return
		}
	}
	status := receiver.Status()
	approvalEndTime := time.Time{}
	if status.ApprovalId != nil {
		approvalEndTime = self.receiverAsks.lapseTime(mailReceiverHost, self.unansweredAskTimeout())
	}
	self.setReceiverStatus(run, MailClientReceiverStatus{
		Running:      true,
		Listening:    status.Listening,
		Serving:      status.Serving,
		ServeTime:    status.ServeTime,
		GrantEndTime: status.GrantEndTime,
		ApprovalId:   status.ApprovalId,
		Refused:      status.Refused,
		Problem:      status.Problem,

		ApprovalEndTime: approvalEndTime,
	})
}

// Builds and starts the receiver for run. Its first listen's waiting on a person is no error here: the receiver asks
// again itself, and Status says what it waits on.
func (self *MailClient) startReceiver(run *mailComponentRun, binding *MailBinding) (*MailReceiver, error) {
	factory := mailReceiverFactory(nil)
	if seams := self.seams(); seams != nil && seams.factory != nil {
		factory = seams.factory
	} else if self.sidecar != nil && mailSidecarReceiverFactory != nil {
		factory = mailSidecarReceiverFactory(self.sidecar)
	}
	if factory == nil {
		return nil, errors.New("this host builds no receiver")
	}
	if binding.Api == nil {
		return nil, errors.New("no api to read the network's limits through")
	}
	config, err := self.mailConfig()
	if err != nil {
		return nil, err
	}
	args := &mailReceiverFactoryArgs{
		recordsWake:       run.recordsWake,
		receiverWake:      run.receiverWake,
		YieldsToIdleLock:  self.Profile().YieldsToIdleLock(),
		YieldsToReceivers: self.Profile().YieldsToReceivers(),
		Evs:               binding.Evs,
		Config:            config,
		Api:               binding.Api,
		Store:             self.store,
		Asks:              self.receiverAsks,
		Settings:          self.settings.Receive,
		Clock:             self.clock,
		Log:               self.log,
	}
	if binding.Config != nil {
		state, err := binding.Config()
		if err != nil || state == nil {
			return nil, errors.New("mail receiver needs the current network configuration")
		}
		if _, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(self.sidecarId)); enclave {
			args.Indexer = self.indexerServingGate(binding)
		}
	}
	if self.Profile().MayIndex() && binding.Config != nil {
		args.DirectMxEligible = func() bool {
			state, err := binding.Config()
			if err != nil || state == nil {
				return false
			}
			receivers, _ := MailDesignatedReceivers(state, binding.IndexerServices)
			return slices.Contains(mailNetworkIndexers(state, receivers), self.sidecarId)
		}
	}
	receiver, closeParts, err := factory(args)
	if err != nil {
		return nil, err
	}
	receiverCtx, receiverCancel := context.WithCancel(run.ctx)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.disabledLocally || self.networkOff {
			// turned off while this pass built it: Start below finds its context ended
			receiverCancel()
		}
		run.receiver = receiver
		run.receiverCancel = receiverCancel
		run.receiverClose = func() {
			<-receiver.done
			if closeParts != nil {
				closeParts()
			}
		}
	}()
	var pending *ApprovalPendingError
	if err := receiver.Start(receiverCtx); err != nil && !errors.As(err, &pending) && self.log.V(1).Enabled() {
		self.log.Infof("[mail]the receiver's first listen did not go through; it asks again: %T", err)
	}
	return receiver, nil
}

// Ends the running generation's receiver now, ahead of the pass that would.
func (self *MailClient) stopComponentReceiver() {
	self.stateLock.Lock()
	run, _ := self.componentRun.(*mailComponentRun)
	if run != nil {
		self.receiverStatus = MailClientReceiverStatus{NotReceiver: true, Problem: "mail is off"}
	}
	self.stateLock.Unlock()
	if run != nil {
		self.stopReceiver(run)
	}
}

// Ends run's receiver, and with it its MTA-STS publish, and closes its parts.
func (self *MailClient) stopReceiver(run *mailComponentRun) {
	self.stopMtaSts(run)
	receiverCancel, receiverClose := func() (context.CancelFunc, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		receiverCancel, receiverClose := run.receiverCancel, run.receiverClose
		run.receiver, run.receiverCancel, run.receiverClose = nil, nil, nil
		return receiverCancel, receiverClose
	}()
	if receiverCancel != nil {
		receiverCancel()
	}
	if receiverClose != nil {
		receiverClose()
	}
}

// An app's wake (§15.6 step 5; owner decision 197): the mailbox's ingest runs now, and nothing listens for it, so a
// wake only resyncs mail a receiver took; the send watch reads or/ now too (mail_send_result.go), and the pass it
// brings wakes each group repo's goroutine. Nothing while no generation runs them.
func (self *MailClient) Resync() {
	ingestor := func() *MailIngestor {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if run, ok := self.componentRun.(*mailComponentRun); ok {
			self.notifyWithLock()
			return run.ingestor
		}
		return nil
	}()
	if ingestor != nil {
		ingestor.Wake()
	}
	self.wakeSends()
}
