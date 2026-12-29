//go:build !ios_extension && !sidecar_http

// The Harness on a Sidecar (DESIGN-COMPUTE §3.3, §20.7, Appendix D's §5.8 row): one Harness per sidecar host, built as
// a compute component (compute_sidecar.go) over the Sidecar's router, run store, gate and approvals, and the seams its
// owners fill through RegisterHarnessSources: the sidecar skill (SKILL), the context journal (CTXH, wired by
// HARN-M11-08), the acknowledgment store (CTRUST), the purchase rights, kind 21's builder and the run budgets' ledger
// (BAL), SAFE's verdicts, and the host's foreground state (HARN-M11-10). A seam no owner fills leaves the Harness
// failing closed where it is needed (harness.go).
//
// HarnessComponent is the Harness as one of the Sidecar's components, named harness, Active while it holds an open
// run, so the daemon does not idle out while an agent waits for its inbox (§20.7), with no edit to daemon_idle.go.
// Sidecar.Harness adds it to the Sidecar at first use, as Sidecar.Mail adds mail's.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// The name the Harness's compute component and its Sidecar component take.
const harnessComponentName = "harness"

// The seams a Sidecar's Harness is built on beside the Sidecar's own, each filled by its owner's installer.
type HarnessSources struct {
	Skill        HarnessSkill
	Journal      HarnessContextJournal
	Acks         HarnessDisclosureAcks
	Purchases    HarnessPurchases
	BudgetRaiser HarnessBudgetRaiser
	// BAL's ledger of run budgets (harness_run_budget.go).
	RunBudgets   HarnessRunBudgets
	AutoVerdicts HarnessAutoVerdicts
	Foreground   HarnessForeground
	// SKILL's delivery of a reopened agent's untaken messages (harness_reopen.go).
	Untaken HarnessUntaken
	// PROG's record of a new session's prompt program (program_session.go).
	Programs HarnessPrograms
	// Attached session or managed Harness resolver for confirmed Finish calls.
	ThreadRunner ThreadFinishRunner
}

// An owner's installer: sets its own sources, reading the Sidecar at use, never while it installs.
type HarnessSourcesInstaller func(sidecar *Sidecar, sources *HarnessSources) error

// One installer.
type harnessSourcesRegistration struct {
	name    string
	install HarnessSourcesInstaller
}

// Every installer, in the order the files' init functions registered them. Written only during the package's init.
var harnessSourcesRegistrations = []*harnessSourcesRegistration{}

// Registers an owner's installer of Harness sources under name, from an init function in its own file. An empty name,
// a nil installer or a name registered twice is a build error, which panics.
func RegisterHarnessSources(name string, install HarnessSourcesInstaller) {
	registered := slices.ContainsFunc(harnessSourcesRegistrations, func(registration *harnessSourcesRegistration) bool {
		return registration.name == name
	})
	if name == "" || install == nil || registered {
		panic(fmt.Sprintf("harness sources %q registered twice or without an installer", name))
	}
	harnessSourcesRegistrations = append(harnessSourcesRegistrations, &harnessSourcesRegistration{name: name, install: install})
}

// The sources each installer filled. An installer that fails, or one that replaces a source another set, leaves its
// sources out, logged, so what it would fill stays failing closed.
func installHarnessSources(sidecar *Sidecar, registrations []*harnessSourcesRegistration) *HarnessSources {
	sources := &HarnessSources{}
	for _, registration := range registrations {
		attempt := *sources
		if err := registration.install(sidecar, &attempt); err != nil {
			sidecar.log.Warningf("[harness]sources %s did not install: %v", registration.name, err)
			continue
		}
		replaced := []string{}
		for _, field := range []struct {
			name  string
			was   any
			isNow any
		}{
			{name: "Skill", was: sources.Skill, isNow: attempt.Skill},
			{name: "Journal", was: sources.Journal, isNow: attempt.Journal},
			{name: "Acks", was: sources.Acks, isNow: attempt.Acks},
			{name: "Purchases", was: sources.Purchases, isNow: attempt.Purchases},
			{name: "BudgetRaiser", was: sources.BudgetRaiser, isNow: attempt.BudgetRaiser},
			{name: "RunBudgets", was: sources.RunBudgets, isNow: attempt.RunBudgets},
			{name: "AutoVerdicts", was: sources.AutoVerdicts, isNow: attempt.AutoVerdicts},
			{name: "Foreground", was: sources.Foreground, isNow: attempt.Foreground},
			{name: "Untaken", was: sources.Untaken, isNow: attempt.Untaken},
			{name: "Programs", was: sources.Programs, isNow: attempt.Programs},
			{name: "ThreadRunner", was: sources.ThreadRunner, isNow: attempt.ThreadRunner},
		} {
			if field.was != nil && field.was != field.isNow {
				replaced = append(replaced, field.name)
			}
		}
		if 0 < len(replaced) {
			sidecar.log.Warningf("[harness]sources %s replaced %s, which another set", registration.name, strings.Join(replaced, ", "))
			continue
		}
		*sources = attempt
	}
	return sources
}

// Registers the Harness's component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(harnessComponentName, newSidecarHarness, func(component *sidecarHarness) {
		component.close()
	})
}

// The router as the Harness reaches it on a Sidecar: the infer component's, read at use.
type harnessSidecarRouter struct {
	sidecar *Sidecar
}

// The infer component's router, or its error.
func (self *harnessSidecarRouter) router() (InferRouter, error) {
	return self.sidecar.InferRouter()
}

// The catalog, through the Sidecar's router.
func (self *harnessSidecarRouter) Catalog(ctx context.Context) (*InferCatalog, error) {
	router, err := self.router()
	if err != nil {
		return nil, err
	}
	return router.Catalog(ctx)
}

// The catalog needed to resolve model, through the Sidecar's router.
func (self *harnessSidecarRouter) catalogForModel(ctx context.Context, model string) (*InferCatalog, error) {
	router, err := self.router()
	if err != nil {
		return nil, err
	}
	return inferCatalogForModel(ctx, router, model)
}

// The form a model's route speaks, as the Sidecar's router reaches it.
func (self *harnessSidecarRouter) apiForm(_ string, entry *InferCatalogEntry) InferApiForm {
	component, err := sidecarComputeComponent[sidecarInfer](self.sidecar, computeInferComponentName)
	if err != nil {
		return inferApiFormOf(entry)
	}
	return component.router.remotePaths.apiForm(entry)
}

// A call, through the Sidecar's router.
func (self *harnessSidecarRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	router, err := self.router()
	if err != nil {
		return nil, err
	}
	return router.Infer(ctx, request)
}

// Opens a native Harness request, admitted only under expected where given, with a private observation of the actual
// dispatch where asked (harnessSelectionRouter).
func (self *harnessSidecarRouter) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	component, err := sidecarComputeComponent[sidecarInfer](self.sidecar, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	return component.router.inferObserved(ctx, request, expected, observed)
}

// A call with the exact model selection that shaped its Harness context.
func (self *harnessSidecarRouter) infer(ctx context.Context, request *InferRequest, expected *InferCatalogResolution) (<-chan *InferEvent, error) {
	if expected == nil {
		return nil, newInferError(InferErrorModelRefused, "the Harness call is missing its selected model")
	}
	component, err := sidecarComputeComponent[sidecarInfer](self.sidecar, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	return component.router.infer(ctx, request, expected)
}

// A check, through the Sidecar's router.
func (self *harnessSidecarRouter) Check(ctx context.Context, request *InferRequest) error {
	router, err := self.router()
	if err != nil {
		return err
	}
	return router.Check(ctx, request)
}

// The run store as the Harness reaches it on a Sidecar: Sidecar.Runs, read at use, failing every call before enrollment.
type harnessSidecarRuns struct {
	sidecar *Sidecar
}

// The store, or why there is none.
func (self *harnessSidecarRuns) store() (*RunStore, error) {
	return self.sidecar.Runs()
}

// Create, on the network's store.
func (self *harnessSidecarRuns) Create(ctx context.Context, run *RunFile) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.Create(ctx, run)
}

// Get, on the network's store.
func (self *harnessSidecarRuns) Get(runId Id) (*RunFile, error) {
	runs, err := self.store()
	if err != nil {
		return nil, err
	}
	return runs.Get(runId)
}

// Taint, on the network's store.
func (self *harnessSidecarRuns) Taint(ctx context.Context, runId Id, reason RunTaintReason) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.Taint(ctx, runId, reason)
}

// Tainted, true where there is no store.
func (self *harnessSidecarRuns) Tainted(runId Id) bool {
	runs, err := self.store()
	if err != nil {
		return true
	}
	return runs.Tainted(runId)
}

// TaintReasons, none where there is no store.
func (self *harnessSidecarRuns) TaintReasons(runId Id) []RunTaintReason {
	runs, err := self.store()
	if err != nil {
		return nil
	}
	return runs.TaintReasons(runId)
}

// Mark, on the network's store.
func (self *harnessSidecarRuns) Mark(ctx context.Context, runId Id, mark string) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.Mark(ctx, runId, mark)
}

// AddGap, on the network's store: a gap counted against the run's coverage.
func (self *harnessSidecarRuns) AddGap(ctx context.Context, runId Id, code string) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.AddGap(ctx, runId, code)
}

// CountFind, on the network's store.
func (self *harnessSidecarRuns) CountFind(ctx context.Context, runId Id, found *FileFindResult) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.CountFind(ctx, runId, found)
}

// CountFile, on the network's store.
func (self *harnessSidecarRuns) CountFile(ctx context.Context, runId Id, action string) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.CountFile(ctx, runId, action)
}

// CountPrivate, on the network's store.
func (self *harnessSidecarRuns) CountPrivate(ctx context.Context, runId Id, count func(tally *RunPrivateTally)) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.CountPrivate(ctx, runId, count)
}

// Marks, unread where there is no store.
func (self *harnessSidecarRuns) Marks(runId Id) ([]string, error) {
	runs, err := self.store()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRunMarksUnread, err)
	}
	return runs.Marks(runId)
}

// FlagAuto, on the network's store.
func (self *harnessSidecarRuns) FlagAuto(ctx context.Context, runId Id) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.FlagAuto(ctx, runId)
}

// AutoFlagged, true where there is no store.
func (self *harnessSidecarRuns) AutoFlagged(runId Id) (bool, error) {
	runs, err := self.store()
	if err != nil {
		return true, err
	}
	return runs.AutoFlagged(runId)
}

// The approvals as the Harness reaches them on a Sidecar: the installed gate's, read at use.
type harnessSidecarApprovals struct {
	sidecar *Sidecar
}

// The installed gate's approvals, or why there are none.
func (self *harnessSidecarApprovals) approvals() (HarnessApprovals, error) {
	return newHarnessGateApprovals(self.sidecar)
}

// The installed gate's update callbacks; with none, a removal that removes nothing.
func (self *harnessSidecarApprovals) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	approvals, err := self.approvals()
	if err != nil {
		return func() {}
	}
	return approvals.AddUpdateCallback(callback)
}

// The installed gate's status of the approval.
func (self *harnessSidecarApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	approvals, err := self.approvals()
	if err != nil {
		return nil, err
	}
	return approvals.Status(approvalId)
}

// See harnessAwayApprovals. Without a gate nobody approved anything.
func (self *harnessSidecarApprovals) approvedAway(approvalId Id, since time.Time) bool {
	approvals, err := self.approvals()
	if err != nil {
		return false
	}
	away, ok := approvals.(harnessAwayApprovals)
	return ok && away.approvedAway(approvalId, since)
}

// The installed gate's render of the approval.
func (self *harnessSidecarApprovals) Render(approvalId Id) (*ApprovalRender, error) {
	approvals, err := self.approvals()
	if err != nil {
		return nil, err
	}
	return approvals.Render(approvalId)
}

// The installed gate's approvals as a call that waited over a restart asks them.
func (self *harnessSidecarApprovals) actions() (harnessApprovalActions, error) {
	approvals, err := self.approvals()
	if err != nil {
		return nil, err
	}
	actions, ok := approvals.(harnessApprovalActions)
	if !ok {
		return nil, ErrHarnessApprovalUnavailable
	}
	return actions, nil
}

// See harnessApprovalActions.
func (self *harnessSidecarApprovals) Action(approvalId Id) (*StoredCanonicalAction, error) {
	approvals, err := self.actions()
	if err != nil {
		return nil, err
	}
	return approvals.Action(approvalId)
}

// See harnessApprovalActions.
func (self *harnessSidecarApprovals) UsedFor(approvalId Id, payloadSha256 []byte) (ApprovalOutcomeState, error) {
	approvals, err := self.actions()
	if err != nil {
		return "", err
	}
	return approvals.UsedFor(approvalId, payloadSha256)
}

// The installed gate's withdrawal; without a gate nothing was asked.
func (self *harnessSidecarApprovals) WithdrawRun(runId Id, agentId Id, person bool) error {
	approvals, err := self.approvals()
	if err != nil {
		return nil
	}
	return approvals.WithdrawRun(runId, agentId, person)
}

// See WithdrawRun.
func (self *harnessSidecarApprovals) Withdraw(runId Id, agentId Id, approvalId Id, person bool) error {
	approvals, err := self.approvals()
	if err != nil {
		return nil
	}
	return approvals.Withdraw(runId, agentId, approvalId, person)
}

// By this device's approver, which needs no gate: the request is another device's.
func (self *harnessSidecarApprovals) CancelAsked(ctx context.Context, asked *ApprovalAsked, origin SidecarActOrigin) (func(ctx context.Context) error, error) {
	approver, err := self.sidecar.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	return approver.CancelAsked(ctx, asked, origin)
}

// The Harness's compute component on a Sidecar.
type sidecarHarness struct {
	sidecar   *Sidecar
	harness   *Harness
	component *HarnessComponent
	addOnce   sync.Once
	addErr    error
	stopOnce  sync.Once
	stopped   chan struct{}
	// The program finish notices that watch this Harness (program_progress_notifications.go), and the end of that
	// watch.
	finishes        *ProgramFinishNotifier
	unwatchFinishes func()
	// What ends here is written down for the person's phones (sidecar_wake_ends.go) until this is called.
	unwatchEnds            func()
	unregisterContinuation func()
	removeDeliveryLookup   func()
}

// Set only by the native kind 24 continuation host.
var registerHarnessContinuationLookup func(*Sidecar) func()

// The Harness over sidecar's settings, log, router, run store, gate and approvals, and the registered sources.
func newSidecarHarness(sidecar *Sidecar) (*sidecarHarness, error) {
	settings := sidecar.settings.Harness
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	sources := installHarnessSources(sidecar, harnessSourcesRegistrations)
	var support func() (*SupportClient, error)
	if sidecar.settings.Support != nil && sidecar.settings.Support.ServiceEnabled {
		// the release's support switch (§28.21): off, no agent lists the support tools or their skill
		support = sidecar.Support
	}
	clock := settings.clock
	if clock == nil {
		clock = sidecar.settings.ClockOrReal()
	}
	// the session journal's recorder observes the Harness's events (harness_record.go)
	var observer func(agentId Id, event *HarnessEvent)
	observed, hasObserver := sources.Journal.(harnessObservedJournal)
	if hasObserver {
		observer = observed.observe
	}
	notice := &harnessFirstPassNotice{devices: sidecar.otherDevices, timeout: settings.Deadline.NoticeTimeout,
		wakeInterval: sidecar.settings.ProtocolSettings.WakeInterval, clock: clock, log: sidecar.log,
		publish: func(ctx context.Context) error {
			record, err := sidecar.Record()
			if err != nil {
				return err
			}
			return record.Flush(ctx)
		}}
	harness, err := NewHarness(&HarnessArgs{
		Container:    settings.container,
		Settings:     settings,
		Log:          sidecar.log,
		Clock:        clock,
		Documents:    sidecar.settings.FileDocuments,
		Router:       &harnessSidecarRouter{sidecar: sidecar},
		Journal:      sources.Journal,
		Skill:        sources.Skill,
		Runs:         &harnessSidecarRuns{sidecar: sidecar},
		Gate:         sidecar,
		Approvals:    &harnessSidecarApprovals{sidecar: sidecar},
		AutoVerdicts: sources.AutoVerdicts,
		Acks:         sources.Acks,
		Purchases:    sources.Purchases,
		BudgetRaiser: sources.BudgetRaiser,
		RunBudgets:   sources.RunBudgets,
		Foreground:   sources.Foreground,
		Support:      support,
		Tune:         sidecar.harnessTuneHandler,
		Names:        sidecar.harnessNamesHandler,
		Network:      &harnessSidecarNetwork{sidecar: sidecar},
		Observer:     observer,
		OpenRuns: &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(harnessComponentName, harnessComponentName)
		}},
		FirstPassWake:   notice.send,
		RunReader:       &harnessSidecarRunReader{sidecar: sidecar},
		Left:            sidecar.leftNetwork,
		WorkspaceOwners: sidecar.workspaceOwners,
		WorkspaceState:  sidecar.instance.workspaceDirectory(),
		WorkspaceParent: sidecar.instance.temporaryDirectory(),
		Untaken:         sources.Untaken,
		SkillSettings:   sidecar.settings.Skill,
		Programs:        sources.Programs,
		Threads:         newHarnessSidecarThreads(sidecar, settings.Threads, clock),
		ThreadRunner:    sources.ThreadRunner,

		QuestionSafetyInputs: sidecar.SafetyInputs,
		// the person's list, where it applies, for the live check before every model call (scrub_sidecar.go)
		Redactions: sidecar.activeRedactions,
	})
	if err != nil {
		return nil, err
	}
	harness.openHosts = sidecar.harnessHostsOpener(harness)
	harness.sessionClaims = &harnessSessionClaims{open: sidecar.sessionClaimVault, makeVault: sidecar.makeSessionVault, clock: harness.clock,
		settings: settings, owner: sidecar.ctx, isRevoked: sidecar.isDeviceRevoked}
	if models, err := sidecar.models(); err == nil {
		harness.sessionClaims.silence = models.silence
	}
	if hasObserver {
		observed.bind(harness)
	}
	if owners := sidecar.workspaceOwners(); harness.workspacesPlaced() && owners != nil && 0 < len(owners.erased) {
		// a sign-out that a kill cut short is finished here, since no session of that network ever opens again
		go harness.sweepWorkspacesOf(sidecar.ctx, true)
	}
	// Resume the desktop's registered folders even if the person never opens the review.
	if settings.container == nil {
		if _, err := harness.ThreadMonitor(); err != nil {
			sidecar.log.Warningf("[harness]the local folder scanner is unavailable")
		}
	}
	component := &sidecarHarness{sidecar: sidecar, harness: harness, component: &HarnessComponent{harness: harness, notice: notice},
		unwatchFinishes: func() {}, unwatchEnds: func() {}}
	component.removeDeliveryLookup = sidecar.registerEffectLookup(SidecarActionDeliveryReview, harnessReviewLookup, true)
	if finishes, err := newSidecarProgramFinishNotifier(sidecar); err != nil {
		sidecar.log.Warningf("[harness]program finish notices are off: %v", err)
	} else {
		component.finishes, component.unwatchFinishes = finishes, finishes.Watch(harness)
	}
	if settings.container == nil {
		component.unwatchEnds = sidecar.watchWakeEnds(harness, component.finishes)
	}
	if registerHarnessContinuationLookup != nil {
		component.unregisterContinuation = registerHarnessContinuationLookup(sidecar)
	}
	return component, nil
}

// Whether this device signed out of its network or was removed from it, which a device that is only offline or locked
// was not. A sign-out that a kill cut short counts as one.
func (self *Sidecar) leftNetwork() bool {
	networkId := self.enrolledNetworkId()
	return networkId == nil || self.lifecycleState() == SidecarStateRevoked || self.instance != nil && self.instance.workspacesErased(*networkId)
}

// This installation and its networks as a workspace folder's lock file names them, nil while the installation isn't read.
func (self *Sidecar) workspaceOwners() *harnessWorkspaceOwners {
	if self.instance == nil {
		return nil
	}
	document := self.instance.currentDocument()
	if document == nil || document.InstanceId == (Id{}) {
		return nil
	}
	name := func(id Id) string { return workspaceOwnerName(document.InstanceId, id) }
	owners := &harnessWorkspaceOwners{owner: harnessWorkspaceOwner{Instance: name(Id{})}, networks: map[string]bool{}, kept: map[string]bool{}, erased: map[string]bool{}}
	for _, record := range document.NetworkRecords {
		owners.networks[name(record.NetworkId)] = true
	}
	for _, retained := range document.RetainedNetworks {
		// its sessions come back with it where the person takes the start over back, after the new device's login too
		owners.networks[name(retained.NetworkId)] = true
		owners.kept[name(retained.OldSidecarId)] = true
	}
	if networkId := self.enrolledNetworkId(); networkId != nil {
		owners.owner.Network, owners.owner.Device = name(*networkId), document.workspaceDevice(*networkId)
		owners.networks[owners.owner.Network] = true
	}
	// a file that doesn't read takes no folder away: fewer go, none more
	workspaces, err := self.instance.workspacesDocument()
	if err != nil {
		self.log.Warningf("[harness]what was signed out of here doesn't read: %v", err)
	}
	for _, erased := range workspaces.Erased {
		owners.erased[erased] = true
	}
	return owners
}

// Look up only the constructed component. Calling Harness would register
// a listener and start a reopen on a Sidecar that had never used it.
func (self *Sidecar) drainHarnessClaims(ctx context.Context) {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		return
	}
	claims := component.harness.sessionClaims
	drained := claims.seal()
	if drained == nil {
		return
	}
	// One budget for all agents. Close can interrupt this wait at any
	// time, including from a callback the agents are waiting for.
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := claims.clock.AfterFunc(claims.settings.SessionClaimTimeout, cancel)
	defer stop()
	component.stopHarness()
	select {
	case <-drained:
	case <-wait.Done():
	case <-self.ctx.Done():
	}
}

// An orderly shutdown and the run loop join the same teardown. Start the
// work outside the caller's goroutine so its deadline can still cancel it.
func (self *sidecarHarness) stopHarness() <-chan struct{} {
	self.stopOnce.Do(func() {
		self.stopped = make(chan struct{})
		go self.closeHarness()
	})
	return self.stopped
}

// Stop watching before cutting off any run so it gets no finish notice.
func (self *sidecarHarness) closeHarness() {
	defer close(self.stopped)
	if self.unregisterContinuation != nil {
		self.unregisterContinuation()
	}
	self.unwatchEnds()
	self.unwatchFinishes()
	if self.finishes != nil {
		self.finishes.close()
	}
	self.harness.Close()
}

// The run loop retires the lookup in the usual component order.
func (self *sidecarHarness) close() {
	<-self.stopHarness()
	if self.removeDeliveryLookup != nil {
		self.removeDeliveryLookup()
	}
}

// This Sidecar's Harness, its component added to the Sidecar at first use so an open run keeps the daemon up; an
// error wrapping ErrComputeComponentUnavailable where there is none.
func (self *Sidecar) Harness() (*Harness, error) {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		return nil, err
	}
	if self.isClosed() || component.harness.sessionClaims.stopping() {
		return nil, ErrHarnessClosed
	}
	component.addOnce.Do(func() {
		_, component.addErr = self.AddComponent(component.component)
		if component.addErr == nil {
			self.watchFileSaves()
			self.ReadSettingsAhead()
			// the runs a daemon held open when it stopped are taken up again (harness_reopen.go)
			go func() {
				if _, err := component.harness.reopenHosted(self.ctx, harnessLegHosted()); err != nil && self.ctx.Err() == nil {
					self.log.Warningf("[harness]runs were not reopened")
				}
			}()
		}
	})
	if component.addErr != nil {
		return nil, component.addErr
	}
	return component.harness, nil
}

// The Harness as one of a Sidecar's components (§5.4): it takes a client generation's api for the first pass's notice
// alone, and keeps the daemon up while it holds an open run.
type HarnessComponent struct {
	harness *Harness
	// The first pass's notice to the member's other devices, nil where nothing sends one.
	notice *harnessFirstPassNotice
}

var _ SidecarComponent = (*HarnessComponent)(nil)
var _ SidecarActiveComponent = (*HarnessComponent)(nil)
var _ SidecarWorkingComponent = (*HarnessComponent)(nil)

// harness.
func (self *HarnessComponent) Name() string {
	return harnessComponentName
}

// The Harness reaches the network through its tools' own clients. Only the first pass's notice goes from here.
func (self *HarnessComponent) Attach(env *SidecarEnv) error {
	if self.notice != nil && env != nil && env.SidecarApi != nil {
		self.notice.attach(env.Ctx, env.SidecarApi.WakeSidecar)
	}
	return nil
}

// Nothing to end here: the compute component closes the Harness with the Sidecar.
func (self *HarnessComponent) Close() {
}

// Whether the Harness holds an open run.
func (self *HarnessComponent) Active() bool {
	return self.harness.Active()
}

// See SidecarWorkingComponent.
func (self *HarnessComponent) Working() bool {
	return self.harness.Working()
}

// The person's thread store as the Harness reaches it on a Sidecar (DESIGN-COMPUTE §36.5): one store over the record,
// made at first use, so its own versions and listeners stay one; until the record opens, each call fails closed.
type harnessSidecarThreads struct {
	sidecar  *Sidecar
	settings *ThreadSettings
	// the Harness's own, so an age, a deadline and a sweep are told by one clock
	clock Clock

	stateLock sync.Mutex
	store     *ThreadStore
	// the repositories read through the person's connections (thread_host.go)
	hosts     *threadHosts
	listeners []func(*ThreadVersion)

	// holds a value once the store opened, and again when a Drop of another device's was read
	heardDrops chan struct{}
	// The vault and its revision whose schedules the templates' threads were last brought up to.
	templatesRead     bool
	templatesVault    Id
	templatesRevision uint64
}

var _ threadArrivals = (*harnessSidecarThreads)(nil)

// The Sidecar's threads under settings, nil taking the defaults, by the Harness's clock.
func newHarnessSidecarThreads(sidecar *Sidecar, settings *ThreadSettings, clock Clock) *harnessSidecarThreads {
	return &harnessSidecarThreads{sidecar: sidecar, settings: threadSettingsOr(settings), clock: clock, hosts: newThreadHosts(sidecar),
		heardDrops: make(chan struct{}, 1)}
}

// The store, made once the record opens.
func (self *harnessSidecarThreads) opened() (*ThreadStore, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.store != nil {
		return self.store, nil
	}
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrThreadVaultUnavailable, err)
	}
	store, err := NewThreadStore(record, self.settings, self.clock)
	if err != nil {
		return nil, err
	}
	for _, listener := range self.listeners {
		store.AddListener(listener)
	}
	heard := func() {
		select {
		case self.heardDrops <- struct{}{}:
		default:
		}
	}
	store.WatchDrops(heard)
	self.store = store
	heard()
	return store, nil
}

// Told when the store opens, and after each sync that brought a Drop of another device's.
func (self *harnessSidecarThreads) dropsHeard() <-chan struct{} {
	return self.heardDrops
}

// This device, the zero id while its record isn't open.
func (self *harnessSidecarThreads) Writer() Id {
	store, err := self.opened()
	if err != nil {
		return Id{}
	}
	return store.Writer()
}

// Cuts text for a thread of runId as the store does. With no store to open, none is filed either.
func (self *harnessSidecarThreads) Words(runId *Id, text string, maxCharCount int) string {
	store, err := self.opened()
	if err != nil {
		return threadTextCut(text, maxCharCount)
	}
	return store.Words(runId, text, maxCharCount)
}

// Files in the store, opening it first.
func (self *harnessSidecarThreads) File(ctx context.Context, args *ThreadFileArgs) (*ThreadFiling, error) {
	store, err := self.opened()
	if err != nil {
		return nil, err
	}
	return store.File(ctx, args)
}

// Lists the store's newest versions, opening it first.
func (self *harnessSidecarThreads) List(ctx context.Context) ([]*ThreadVersion, error) {
	store, err := self.opened()
	if err != nil {
		return nil, err
	}
	// The monitor may have run while the member vault was unavailable.
	// Retry here, keeping the ordinary review usable on a failed refresh.
	_ = self.reconcileRedactions(ctx)
	versions, err := store.List(ctx)
	if err != nil {
		return versions, err
	}
	// what a template's runs recorded since, read from the log this listing just synced; a failure waits for the next
	if wrote, err := self.reconcileTemplates(ctx); err != nil || !wrote {
		return versions, nil
	}
	return store.List(ctx)
}

// Changes a thread in the store, opening it first.
func (self *harnessSidecarThreads) Change(ctx context.Context, id Id, source RecordSource, change func(thread *Thread) error) (*ThreadVersion, error) {
	store, err := self.opened()
	if err != nil {
		return nil, err
	}
	return store.Change(ctx, id, source, change)
}

// Closes a thread in the store, opening it first.
func (self *harnessSidecarThreads) Close(ctx context.Context, id Id, state ThreadState, close *ThreadClose, source RecordSource) (*ThreadVersion, error) {
	store, err := self.opened()
	if err != nil {
		return nil, err
	}
	return store.Close(ctx, id, state, close, source)
}

// Adds listener to the store, now or once it is made. The Harness listens for its life, so no removal reaches a
// store made later.
func (self *harnessSidecarThreads) AddListener(listener func(*ThreadVersion)) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.store != nil {
		return self.store.AddListener(listener)
	}
	self.listeners = append(self.listeners, listener)
	return func() {}
}

// See threadArrivals.
func (self *harnessSidecarThreads) threadArrivals(arrived func()) (func(), error) {
	store, err := self.opened()
	if err != nil {
		return nil, err
	}
	log, ok := store.log.(*threadRecordLog)
	if !ok {
		return nil, ErrThreadVaultUnavailable
	}
	return log.arrivals(arrived)
}

// The thread settings the store opens with.
func (self *harnessSidecarThreads) Settings() *ThreadSettings {
	return self.settings
}

// The Harness's clock now.
func (self *harnessSidecarThreads) Now() time.Time {
	return self.clock.Now()
}
