//go:build !ios_extension && !sidecar_http

// A Sidecar's automatic approvals (DESIGN-COMPUTE §27, §3.3's automatic approvals row; SAFE-M13-04): SafetyComponent,
// registered as a compute component (compute_sidecar.go), holds the classifier's runtime, the release's files on this
// device and each run's inputs.
//
//   - The runtime (SafetyScorer) is the app's host on an app (SetSafetyClassifierHost, safety_host.go), and on a
//     desktop or in an enclave's daemon the engine helper's scorer, which the daemon sets with its own store of the
//     instance's engine and model directories (SetRuntime; SafetyEngineScorer, SafetyModelStore). With none set every
//     decision asks, unavailable.
//   - The files (SafetyModelStore) are checked against the release's pins at the first scoring, without the network,
//     and fetched by Fetch, which the component calls at the device's first tainted run in auto mode (§27.5's shipping,
//     SAFE-M13-10; safety_component_fetch.go), never at install; until the store verifies them every scoring is
//     unavailable.
//   - The model is loaded into the runtime at the first scoring, once its file is this device's verified one, and again
//     whenever the runtime or the verified file changes, the one before unloaded.
//   - The inputs (SafetyInputs) score off the turn's path through Scoring, and the decision reads them (SAFE-M13-06).
//   - The restart rule (safety_restore.go; SAFE-M13-12): a run tainted before this process saw it has its inputs read
//     again from the member's vault and scored again, at its first decision here (AutoOk) or when HARN and CTXH call
//     Restore as a run is reopened, continued or forked; the vault's record names a run's inputs only as its newest
//     verdict did, so such a run asks, inputs_unknown, until a source naming every input is set (SetRestoreRecord).
//   - AutoOk decides a taint-driven request over the component's sources (safety_auto_ok.go): its inputs, its limits
//     over the network's run files and sealed state, its classifier, the network's approvals switch through the
//     verified config head, this sidecar's auto_capable through its verified state (CACL-M13-01's
//     Sidecar.AutoCapable), the member's known destinations over its record's vault, and the person's approvals key
//     and acknowledgment (SafetyModes, SAFE-M13-10) over the member's vault as this Sidecar reads it, its native
//     replica or the daemon's follower. A calendar write's facts reach the decision from the calendar component
//     (calendar_safety.go).
//
// Safe for concurrent use. loadLock orders the check and the load of the model; stateLock is never held across one.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The name the component registers under.
const safetyComponentName = "safety"

// Registers the component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(safetyComponentName, newSafetyComponent, func(component *SafetyComponent) {
		component.Close()
	})
}

// A Sidecar's automatic approvals (see the file comment).
type SafetyComponent struct {
	sidecar  *Sidecar
	settings *SafetySettings
	clock    Clock
	log      Logger
	inputs   *SafetyInputs
	limits   *SafetyLimits
	known    *SafetyKnownDestinations
	// the person's approvals key and acknowledgment, nil where this leg reads none (js), which asks
	modes SafetyModeSource
	// what the person said should have been asked, nil where modes is
	marks SafetyMarkSource
	// the restart rule, over the member's vault unless SetRestoreRecord sets another record
	restoreLock sync.Mutex
	restore     *SafetyRestore

	// one check and load at a time
	loadLock sync.Mutex

	stateLock sync.Mutex
	// the runtime, nil while none
	scorer SafetyScorer
	// the release's files on this device, nil while none
	store *SafetyModelStore
	// the store was checked since it was set or fetched
	checked bool
	// the model loaded on scorer, nil while none
	loaded *safetyLoadedModel
	closed bool
	// a fetch the component started runs, and the next one starts no sooner than fetchAfter
	fetching   bool
	fetchAfter time.Time
	// that fetch brings files rather than looks whether to, what ends it, that the person did, how much of the files is
	// here, and why the last one ended without them
	fetchStarted     bool
	fetchStop        context.CancelFunc
	fetchStopped     bool
	fetchedByteCount int64
	fetchErr         error
	// why the verified model didn't start on the runtime, nil once it does
	loadErr error

	// the fetches the component starts: their lifetime, their end, and whether the check may decide here at all, which
	// a test sets
	fetchCtx    context.Context
	fetchCancel context.CancelFunc
	fetches     sync.WaitGroup
	wantsFetch  func(ctx context.Context) bool
}

// A model loaded on a runtime: which runtime, which file, and the handle.
type safetyLoadedModel struct {
	scorer SafetyScorer
	path   string
	handle int64
}

// The component for sidecar: its inputs' worker running on the Sidecar's lifetime, and no runtime or files until they
// are set.
func newSafetyComponent(sidecar *Sidecar) (*SafetyComponent, error) {
	settings := sidecar.settings.Safety
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	component := &SafetyComponent{sidecar: sidecar, settings: settings, clock: clockOrReal(sidecar.clock), log: loggerOrDefault(sidecar.log)}
	ctx := sidecar.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	component.fetchCtx, component.fetchCancel = context.WithCancel(ctx)
	component.wantsFetch = component.decidesAlone
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:     sidecar.Runs,
		Scoring:  component.scoringForRun,
		Settings: settings,
		Log:      component.log,
		Ctx:      ctx,
	})
	if err != nil {
		return nil, err
	}
	component.inputs = inputs
	limits, err := NewSafetyLimits(&SafetyLimitsArgs{
		Runs:     sidecar.Runs,
		Store:    func() (SidecarStore, error) { return sidecar.LocalStore(), nil },
		Settings: settings,
		Clock:    component.clock,
	})
	if err != nil {
		inputs.Close()
		return nil, err
	}
	component.limits = limits
	known, err := NewSafetyKnownDestinations(&SafetyKnownDestinationsArgs{
		Vault:    component.vault,
		Settings: settings,
		Clock:    component.clock,
	})
	if err != nil {
		inputs.Close()
		return nil, err
	}
	component.known = known
	component.modes = component.newModes()
	component.marks = component.newMarks()
	record, err := NewSafetyVaultRecord(&SafetyVaultRecordArgs{Record: sidecar.Record, Settings: settings})
	if err != nil {
		inputs.Close()
		return nil, err
	}
	if err := component.SetRestoreRecord(record); err != nil {
		inputs.Close()
		return nil, err
	}
	return component, nil
}

// Sets the record the restart rule reads a run's inputs from (SafetyRestoreRecord): the member's vault by default, or
// a source HARN and CTXH give that names every untrusted item of a run.
func (self *SafetyComponent) SetRestoreRecord(record SafetyRestoreRecord) error {
	restore, err := NewSafetyRestore(&SafetyRestoreArgs{Record: record, Inputs: self.inputs, Runs: self.sidecar.Runs, Log: self.log})
	if err != nil {
		return err
	}
	self.restoreLock.Lock()
	defer self.restoreLock.Unlock()
	self.restore = restore
	return nil
}

// The restart rule now.
func (self *SafetyComponent) restorer() *SafetyRestore {
	self.restoreLock.Lock()
	defer self.restoreLock.Unlock()
	return self.restore
}

// Classifies runId's inputs again from fromRunId's record (SafetyRestore.Restore): what reopening a run after a
// restart, with fromRunId the run itself, and continuing or forking one, with fromRunId the run it came from, calls.
func (self *SafetyComponent) Restore(ctx context.Context, runId Id, fromRunId Id) (*SafetyRestored, error) {
	return self.restorer().Restore(ctx, runId, fromRunId)
}

// The member's vault as this Sidecar's record reads it: its author's vault, a tagged sidecar's its sponsor's, so an
// agents' enclave's daemon reads its member's as their other devices do (CO-43).
func (self *SafetyComponent) vault() (*SafetyVault, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, err
	}
	approvals := record.Approvals()
	if approvals == nil || record.Reader() == nil {
		return nil, errors.New("this sidecar's record reads no vault")
	}
	route, err := approvals.route()
	if err != nil {
		return nil, err
	}
	auth := approvals.writer.auth()
	memberId, ok := auth.Member(approvals.writer.sidecarId)
	if !ok {
		memberId, ok = auth.Sponsor(approvals.writer.sidecarId)
	}
	if !ok {
		return nil, errors.New("this sidecar has no member whose vault it reads")
	}
	return &SafetyVault{Reader: record.Reader(), LogId: route.logId, MemberId: memberId}, nil
}

// The member's known destinations.
func (self *SafetyComponent) Known() *SafetyKnownDestinations {
	return self.known
}

// §27.8's limits on this device.
func (self *SafetyComponent) Limits() *SafetyLimits {
	return self.limits
}

// What AutoOk decides over (see the file comment), each source not built yet left unset, which asks.
func (self *SafetyComponent) AutoSources() *SafetyAutoSources {
	return &SafetyAutoSources{
		AutoCapable: self.sidecar.AutoCapable,
		Mode:        self.modes,
		Marks:       self.marks,
		Policy:      &sidecarSafetyPolicy{sidecar: self.sidecar},
		Inputs:      self.inputs,
		Known:       self.known,
		Limits:      self.limits,
		Classifier:  self,
		Settings:    self.settings,
		Clock:       self.clock,
	}
}

// §27.9's auto_ok on args over the component's sources: the verdict the gate's automatic decision takes (SAFE-M13-09).
// A tainted request's run, tainted before this process saw it, is restored from the record first, once (SAFE-M13-12).
func (self *SafetyComponent) AutoOk(ctx context.Context, args *SafetyAutoArgs) *SafetyVerdict {
	if args != nil && args.Tainted {
		if _, err := self.restorer().restoreIfUnseen(ctx, args.RunId); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[safety]run %s was not restored: %s", args.RunId, err)
		}
	}
	return SafetyAutoOk(ctx, args, self.AutoSources())
}

// Why auto may no longer decide action for memberId in runId, nil where it may: read as the decision is signed
// (safetyAutoStands).
func (self *SafetyComponent) AutoStands(ctx context.Context, memberId Id, runId Id, action *protocol.CanonicalAction) error {
	return safetyAutoStands(ctx, memberId, runId, action, self.AutoSources())
}

// The network's approvals switch at the Sidecar's verified config head.
type sidecarSafetyPolicy struct {
	sidecar *Sidecar
}

// The network may require ask for every kind. An unread head or an ineligible kind always asks.
func (self *sidecarSafetyPolicy) ApprovalAutoAllowed(kind SidecarActionKind) bool {
	view, local, err := self.sidecar.computePolicy()
	return err == nil && ApprovalAutoAllowed(view, local, kind, nil)
}

// Recheck the installed head's switch and refuse actions governed by a requests rule.
func (self *sidecarSafetyPolicy) EvidenceAdmitsAuto(action *protocol.CanonicalAction) (bool, error) {
	return self.sidecar.EvidenceAdmitsAuto(action)
}

// This Sidecar's automatic approvals, or an error wrapping ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) Safety() (*SafetyComponent, error) {
	return sidecarComputeComponent[SafetyComponent](self, safetyComponentName)
}

// This Sidecar's runs' untrusted inputs (§27.6), where hooks register what enters a run: HARN's taint hook for the
// Harness's runs, the MCP server's untrusted results for an MCP or ur run's.
func (self *Sidecar) SafetyInputs() (*SafetyInputs, error) {
	component, err := self.Safety()
	if err != nil {
		return nil, err
	}
	return component.inputs, nil
}

// Each run's inputs.
func (self *SafetyComponent) Inputs() *SafetyInputs {
	return self.inputs
}

// The runtime set, nil while none.
func (self *SafetyComponent) Runtime() SafetyScorer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.scorer
}

// Sets the runtime and the store its files come from, either nil for none, replacing what was set: the model loaded on
// the runtime before is unloaded. A daemon sets its engine helper's scorer and its instance's store; an app's comes
// through SetSafetyClassifierHost.
func (self *SafetyComponent) SetRuntime(scorer SafetyScorer, store *SafetyModelStore) error {
	unload := func() *safetyLoadedModel {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		if store != self.store {
			self.checked = false
			self.fetchAfter = time.Time{}
			self.fetchErr, self.fetchedByteCount = nil, 0
		}
		self.scorer = scorer
		self.store = store
		self.loadErr = nil
		loaded := self.loaded
		self.loaded = nil
		return loaded
	}()
	if unload != nil {
		unload.scorer.Unload(unload.handle)
	}
	if self.isClosed() {
		return ErrSidecarClosed
	}
	return nil
}

// Whether the component has closed.
func (self *SafetyComponent) isClosed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// The store of an app's files: the release's pins for the device its local engine reports, fetched into
// <state>/models/safety, the app's runtime being in its bundle. The store set before is kept.
func (self *SafetyComponent) appModelStore() (*SafetyModelStore, error) {
	if store := func() *SafetyModelStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.store
	}(); store != nil {
		return store, nil
	}
	state, err := self.sidecar.inferStateDirectory()
	if err != nil {
		return nil, safetyUnavailable("no state directory to keep the classifier's files in: %s", err)
	}
	if self.sidecar.sidecarApi == nil {
		return nil, safetyUnavailable("no api client to fetch the classifier's files through")
	}
	return NewSafetyModelStore(&SafetyModelStoreArgs{
		Device:         self.appDevice,
		ModelDirectory: InferModelDirectory(state),
		ApiUrl:         self.sidecar.settings.ApiUrl,
		Transport:      self.sidecar.sidecarApi.Transport(),
		Settings:       self.settings,
		InferSettings:  self.sidecar.settings.Infer,
		Clock:          self.clock,
		Log:            self.log,
	})
}

// The app's device: as its local engine reports it, else as this build knows it, with no memory read, since the check
// runs where no local model does.
func (self *SafetyComponent) appDevice(ctx context.Context) (*InferDeviceCapabilities, error) {
	if device, err := self.sidecar.inferLocalDevice(ctx); err == nil {
		return device, nil
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	class := InferDeviceClassDesktop
	if slices.Contains(inferPhonePlatforms, platform) {
		class = InferDeviceClassPhone
	}
	return &InferDeviceCapabilities{Platform: platform, Class: class}, nil
}

// Fetches this device's files the release pins (§27.5's shipping), reporting progress to listener, which may be nil.
// ErrSafetyUnavailable with no store.
func (self *SafetyComponent) Fetch(ctx context.Context, listener func(*SafetyFetchProgress)) error {
	store := func() *SafetyModelStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.store
	}()
	if store == nil {
		return safetyUnavailable("no store for the classifier's files on this device")
	}
	err := store.Fetch(ctx, listener)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.store == store {
			self.checked = true
		}
	}()
	return err
}

// The classifier to score with now: the verified set, the runtime and its handle on the set's model, which it loads at
// need; or why there is none, matching ErrSafetyUnavailable, so the verdict asks.
func (self *SafetyComponent) Scoring(ctx context.Context) (*SafetyScoring, error) {
	self.loadLock.Lock()
	defer self.loadLock.Unlock()
	scorer, store, checked, loaded, closed := func() (SafetyScorer, *SafetyModelStore, bool, *safetyLoadedModel, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.scorer, self.store, self.checked, self.loaded, self.closed
	}()
	switch {
	case closed:
		return nil, safetyUnavailable("the classifier closed")
	case scorer == nil:
		return nil, safetyUnavailable("no classifier runtime on this device")
	case store == nil:
		return nil, safetyUnavailable("no store for the classifier's files on this device")
	}
	if !checked && !store.Ready() {
		self.verify(ctx, store)
	}
	set, err := store.Classifier()
	if err != nil {
		return nil, err
	}
	if loaded != nil && loaded.scorer == scorer && loaded.path == set.ModelPath {
		return &SafetyScoring{Set: set, Scorer: scorer, Handle: loaded.handle, Settings: self.settings}, nil
	}
	handle, err := scorer.Load(ctx, set.ModelPath)
	if err != nil {
		if !errors.Is(err, ErrSafetyUnavailable) {
			err = safetyUnavailable("the classifier did not load: %s", err)
		}
		if ctx.Err() == nil {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.scorer == scorer {
				self.loadErr = err
			}
		}
		return nil, err
	}
	current := &safetyLoadedModel{scorer: scorer, path: set.ModelPath, handle: handle}
	replaced, kept := func() (*safetyLoadedModel, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.scorer != scorer {
			return nil, false
		}
		replaced := self.loaded
		self.loaded, self.loadErr = current, nil
		return replaced, true
	}()
	if !kept {
		// the runtime changed or the component closed while it loaded
		scorer.Unload(handle)
		return nil, safetyUnavailable("the classifier's runtime changed while it loaded")
	}
	if replaced != nil {
		replaced.scorer.Unload(replaced.handle)
	}
	return &SafetyScoring{Set: set, Scorer: scorer, Handle: handle, Settings: self.settings}, nil
}

// Verifies what is in place of store's files, without the network, once: a store that fails stays failed until a fetch.
func (self *SafetyComponent) verify(ctx context.Context, store *SafetyModelStore) {
	if err := store.Check(ctx); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[safety]the classifier's files did not verify: %s", err)
	}
	if ctx.Err() != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.store == store {
		self.checked = true
	}
}

// text's score now, through Scoring (safety_score.go): the action's payload at a decision, which is never queued.
func (self *SafetyComponent) ScoreText(ctx context.Context, text string) (*SafetyScore, error) {
	scoring, err := self.Scoring(ctx)
	if err != nil {
		return nil, err
	}
	return SafetyScoreText(ctx, scoring, text)
}

// Ends the inputs' worker and a fetch under way, and lets the model go, at the Sidecar's end.
func (self *SafetyComponent) Close() {
	self.fetchCancel()
	self.inputs.Close()
	defer self.fetches.Wait()
	loaded := func() *safetyLoadedModel {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		loaded := self.loaded
		self.loaded = nil
		self.scorer = nil
		return loaded
	}()
	if loaded != nil {
		loaded.scorer.Unload(loaded.handle)
	}
}
