//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// One run of a tuning (DESIGN-THIRD-PASS entry 4, §55.3): the real loop, prompts and tool code on one model, in a
// throwaway folder, with settings on trial. It has none of the person's parts. Its Harness is its own, its journal and
// run store are in memory and end with it, and it holds six file tools and nothing that starts a program, opens a
// connection or reads outside its folder. Every call passes one gate, which knows one model and asks before it spends.
// In ur.io's page the folder is in memory (harness_workspace_js.go), under the same cap.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// The tools a trial has. No other is there to refuse.
var harnessTrialToolNames = []string{"read", "write", "edit", "ls", "find", "grep"}

// Args no trial can run on.
var ErrHarnessTrialInvalid = errors.New("invalid tuning run")

// Runs one trial on this Sidecar's models. An error is one of this computer's, never the model's.
func (self *Sidecar) RunHarnessTrial(ctx context.Context, args *HarnessTrialArgs) (*HarnessTrialResult, error) {
	settings := self.settings.Harness
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	if settings.container != nil {
		return nil, fmt.Errorf("%w: a tuning runs on a person's computer", ErrHarnessTrialInvalid)
	}
	if self.instance != nil {
		// a tuning takes hours, and the keychain locks after minutes that nobody used it
		held, release := self.instance.HoldProgress(ctx)
		defer release()
		ctx = held
	}
	return runHarnessTrial(ctx, &harnessSidecarRouter{sidecar: self}, settings, self.settings.ClockOrReal(), self.log, args)
}

// The router a trial's gate stands before.
type harnessTrialModels interface {
	InferRouter
	harnessSelectionRouter
}

// RunHarnessTrial over the parts it needs.
func runHarnessTrial(ctx context.Context, models harnessTrialModels, settings *HarnessSettings, clock Clock, log Logger, args *HarnessTrialArgs) (*HarnessTrialResult, error) {
	if args == nil || args.Model == "" || args.Prompt == "" || args.Parent == "" || args.Admit == nil || args.ByteCount <= 0 ||
		args.MaxTurnCount <= 0 || args.Timeout <= 0 {
		return nil, ErrHarnessTrialInvalid
	}
	clock = clockOrReal(clock)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	router, err := newHarnessTrialRouter(runCtx, cancel, models, clock, args)
	if err != nil {
		return nil, err
	}
	router.log = log
	journal, runs, err := newHarnessTrialJournal(clock)
	if err != nil {
		return nil, err
	}
	tools := map[string]*HarnessToolSpec{}
	for _, name := range harnessTrialToolNames {
		tools[name] = harnessToolSpecs[name]
	}
	trialSettings := args.Settings
	stopReason, turns := "", 0
	var eventLock sync.Mutex
	harness, err := NewHarness(&HarnessArgs{
		Settings: settings, Log: log, Clock: clock, Router: router, Journal: journal, Skill: harnessTrialSkill{}, Runs: runs,
		Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: args.Parent, WorkspaceByteCount: args.ByteCount,
		Observer: func(agentId Id, event *HarnessEvent) {
			eventLock.Lock()
			defer eventLock.Unlock()
			switch event.Type {
			case HarnessEventTurnStart:
				turns++
			case HarnessEventAgentSettled:
				event.Decode("stopReason", &stopReason)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	defer harness.Close()
	harness.trialSettings = &trialSettings
	agent, err := harness.startAgent(runCtx, &HarnessAgentSpec{Name: harnessTrialName, Model: args.Model, Tools: harnessTrialToolNames,
		MaxTurnCount: args.MaxTurnCount, SingleAttempt: true, Hedge: HarnessHedgeOff}, &harnessAgentStart{})
	if err != nil {
		return router.result(ctx, false, "", err)
	}
	defer agent.Close()
	for _, name := range harnessTrialFileNames(args.Files) {
		if _, err := agent.workspace.WriteFile(name, args.Files[name]); err != nil {
			return nil, err
		}
	}
	started := clock.Now()
	played := func() time.Duration { return clock.Now().Sub(started) - router.waitedTime() }
	timedOut := false
	watch := make(chan struct{})
	go func() {
		defer close(watch)
		for left := args.Timeout; 0 < left; left = args.Timeout - played() {
			// a wait for the limit moves the end, so what is left is worked out again
			select {
			case <-runCtx.Done():
				return
			case <-clock.After(left):
			}
		}
		eventLock.Lock()
		timedOut = true
		eventLock.Unlock()
		cancel()
	}()
	promptErr := agent.Prompt(runCtx, args.Prompt, nil)
	if promptErr == nil {
		// a prompt's run has a life of its own, so the trial's end aborts it, and then this wait ends too
		unwatch := context.AfterFunc(runCtx, agent.Abort)
		defer unwatch()
		if err := agent.WaitForIdle(context.WithoutCancel(ctx)); err != nil {
			return nil, err
		}
	}
	elapsed := played()
	ended := runCtx.Err() != nil
	cancel()
	<-watch
	router.relays.Wait()
	eventLock.Lock()
	reason, turnCount, ranOut := stopReason, turns, timedOut
	eventLock.Unlock()
	result, err := router.result(ctx, ended, reason, promptErr)
	if err != nil {
		return nil, err
	}
	if ranOut && result.End == HarnessTrialStopped && ctx.Err() == nil {
		result.End = HarnessTrialTime
	}
	result.Turns, result.Elapsed = turnCount, max(elapsed, time.Millisecond)
	result.Files, err = harnessTrialFiles(agent.workspace)
	return result, err
}

// The name a trial's agent goes by, in its own memory only.
const harnessTrialName = "tuning"

// The files' names in order, so two trials write them the same way.
func harnessTrialFileNames(files map[string][]byte) []string {
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// The folder's files. The workspace's cap bounds what this holds.
func harnessTrialFiles(workspace *harnessWorkspace) (map[string][]byte, error) {
	files := map[string][]byte{}
	tree := workspace.walkFS()
	err := fs.WalkDir(tree, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() {
			files[name] = nil
			return nil
		}
		data, err := fs.ReadFile(tree, name)
		if err != nil {
			return err
		}
		if data == nil {
			data = []byte{}
		}
		files[name] = data
		return nil
	})
	return files, err
}

// The one way out of a trial.
type harnessTrialRouter struct {
	ctx    context.Context
	cancel context.CancelFunc
	models harnessTrialModels
	clock  Clock
	// where a refusal's own words go, which a tuning's page has no room for; nil for nowhere
	log  Logger
	args *HarnessTrialArgs
	// the calls whose usage is still to come
	relays sync.WaitGroup

	stateLock sync.Mutex
	usage     HarnessTrialUsage
	// how long the calls admitted so far waited for it, and since when one waits now
	waited    time.Duration
	waitsFrom time.Time
	limited   bool
	// the newest call's failure, nil after a call that answered
	failure *InferError
}

// A gate before models for the model args names, which must be there.
func newHarnessTrialRouter(ctx context.Context, cancel context.CancelFunc, models harnessTrialModels, clock Clock, args *HarnessTrialArgs) (*harnessTrialRouter, error) {
	router := &harnessTrialRouter{ctx: ctx, cancel: cancel, models: models, clock: clock, args: args}
	catalog, err := router.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	resolution, err := catalog.Resolve(args.Model, "")
	if err != nil {
		return nil, err
	}
	if resolution.Name != args.Model {
		return nil, fmt.Errorf("%w: the model needs its effort", ErrHarnessTrialInvalid)
	}
	if args.Settings.Effort != "" && args.Settings.Effort != resolution.Effort {
		return nil, fmt.Errorf("%w: two efforts", ErrHarnessTrialInvalid)
	}
	return router, nil
}

// The model on trial alone, so nothing in the loop can pick another.
func (self *harnessTrialRouter) Catalog(ctx context.Context) (*InferCatalog, error) {
	catalog, err := inferCatalogForModel(ctx, self.models, self.args.Model)
	if err != nil {
		return nil, err
	}
	entry := catalog.nameEntries[self.args.Model]
	one := *catalog
	one.entries, one.nameEntries, one.modelEntries = nil, map[string]*InferCatalogEntry{}, map[string]*InferCatalogEntry{}
	if entry != nil {
		one.entries = []*InferCatalogEntry{entry}
		one.nameEntries[self.args.Model] = entry
		// a name is resolved by its model, then its effort
		one.modelEntries[HarnessTunedModel(entry)] = entry
	}
	return &one, nil
}

// Passes the check on, for the model on trial.
func (self *harnessTrialRouter) Check(ctx context.Context, request *InferRequest) error {
	if refused := self.refusal(request); refused != nil {
		return refused
	}
	return self.models.Check(ctx, self.request(request))
}

// A call without the selection its context was built from is refused, as the Sidecar's own adapter refuses it.
func (self *harnessTrialRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	return self.inferObserved(ctx, request, nil, nil)
}

// Asks, sends, and counts what came back.
func (self *harnessTrialRouter) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	if refused := self.refusal(request); refused != nil {
		return nil, refused
	}
	if expected == nil {
		return nil, newInferError(InferErrorModelRefused, "the call is missing its selected model")
	}
	worst, ok := harnessTrialWorstCase(expected.Entry, request)
	if !ok {
		refused := newInferError(InferErrorModelRefused, "the model's price does not read")
		self.failed(refused)
		return nil, refused
	}
	self.stateLock.Lock()
	self.waitsFrom = self.clock.Now()
	self.stateLock.Unlock()
	settle, err := self.args.Admit(ctx, worst)
	self.stateLock.Lock()
	self.waited += self.clock.Now().Sub(self.waitsFrom)
	self.waitsFrom = time.Time{}
	if err != nil && ctx.Err() == nil {
		self.limited = true
	}
	self.stateLock.Unlock()
	if err != nil {
		self.cancel()
		return nil, newInferError(InferErrorCanceled, "the tuning's limit admits no further call")
	}
	// the trial's end ends its calls, whatever the loop is doing with them
	callCtx, cancel := context.WithCancel(ctx)
	unwatch := context.AfterFunc(self.ctx, cancel)
	stop := func() {
		unwatch()
		cancel()
	}
	events, err := self.models.inferObserved(callCtx, self.request(request), expected, observed)
	if err != nil {
		stop()
		// refused before anything was sent
		settle(&InferUsage{})
		self.failed(inferErrorOf(err))
		return nil, err
	}
	relayed := make(chan *InferEvent)
	self.relays.Go(func() {
		defer stop()
		defer close(relayed)
		var usage *InferUsage
		failed, answered, unpaid, reading := false, false, false, true
		progressed := workProgressed(ctx)
		for event := range events {
			if event.Kind != InferEventError {
				progressed()
			}
			switch event.Kind {
			case InferEventStart, InferEventAttestation:
			case InferEventUsage:
				usage = event.Usage
			default:
				answered = true
			case InferEventError:
				failure := event.Error
				if failure == nil {
					failure = newInferError(InferErrorEngineFailed, "the call failed")
				}
				// A call that was refused before any of its answer took nothing. One that may be charged counts at its most,
				// also where the key's own month counts nothing for it.
				failed, unpaid = true, !failure.MaybeCharged() && (failure.unspent || !answered && failure.Code != InferErrorCanceled)
				// noted before the loop hears of it, so its end finds the reason
				self.failed(failure)
			}
			if !reading {
				// keep draining for the usage of a call that was paid for
				continue
			}
			select {
			case relayed <- event:
			case <-callCtx.Done():
				reading = false
			}
		}
		if usage == nil && unpaid {
			usage = &InferUsage{}
		}
		settle(usage)
		if expected.Entry.Kind == InferCatalogKindKey && usage != nil && usage.InputTokens == 0 && !unpaid {
			// a key's call always says its amount, at its most where the provider's counts never came
			usage = nil
		}
		self.stateLock.Lock()
		self.usage.add(usage)
		self.stateLock.Unlock()
		if !failed && callCtx.Err() == nil {
			self.failed(nil)
		}
	})
	return relayed, nil
}

// The request as it leaves: the trial's run is in no store of the person's, so no check looks for it there.
func (self *harnessTrialRouter) request(request *InferRequest) *InferRequest {
	sent := *request
	sent.trial = true
	return &sent
}

// Why a request isn't the trial's, or nil.
func (self *harnessTrialRouter) refusal(request *InferRequest) *InferError {
	if request == nil || request.Model != self.args.Model || request.alternate != nil {
		return newInferError(InferErrorModelRefused, "a tuning calls only the model it tunes")
	}
	return nil
}

// Notes how a call ended. A plan's or a key's limit, an empty balance, a refused model and the like end the trial at once, since
// no retry and no other model can help. The loop handles the rest as it does for a person.
func (self *harnessTrialRouter) failed(failure *InferError) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if failure != nil && failure.Code == InferErrorCanceled {
		return
	}
	self.failure = failure
	if !HarnessTrialFailureStays(failure) {
		return
	}
	if self.log != nil {
		self.log.Infof("[tuning]a run ends: %s %s: %s", failure.Code, failure.Reason, failure.Message)
	}
	self.cancel()
}

// Whether a call's failure stays until somebody does something about it, so that asking again helps nobody. A selection that
// changed before the call was sent is built again by the loop, another call's end frees what it held, and what this device
// could not read just now may read a moment later.
func HarnessTrialFailureStays(failure *InferError) bool {
	if failure == nil {
		return false
	}
	switch failure.Code {
	case InferErrorModelRefused:
		return !slices.Contains([]string{inferRefusedRuleSelectionChanged, InferRefusedRuleConnection, InferRefusedRuleSource, inferRefusedRuleKeyUnread}, failure.Reason)
	case InferErrorInsufficientQuota:
		return failure.Reason != InferQuotaReasonHeld
	case InferErrorPlanLimit, InferErrorPlanNotAllowed, InferErrorPaused, InferErrorDisclosureRequired, InferErrorServiceModel,
		InferErrorTeeUnverified, InferErrorKeyLimit, InferErrorKeyRefused, InferErrorKeyRegion, InferErrorModelUnavailable:
		return true
	}
	return false
}

// How long Admit held the trial up.
func (self *harnessTrialRouter) waitedTime() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.waitsFrom.IsZero() {
		return self.waited
	}
	return self.waited + self.clock.Now().Sub(self.waitsFrom)
}

// The trial's end from the loop's stop reason and what the gate saw. ended tells that the trial's own context was over
// before the loop was.
func (self *harnessTrialRouter) result(ctx context.Context, ended bool, stopReason string, err error) (*HarnessTrialResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	result := &HarnessTrialResult{Usage: self.usage}
	switch {
	case self.limited:
		result.End = HarnessTrialLimit
	case ctx.Err() != nil:
		result.End = HarnessTrialStopped
	case self.failure != nil:
		result.End, result.Failure = HarnessTrialModel, self.failure
	case ended, stopReason == HarnessStopBackgrounded:
		// the caller tells its own time limit from the rest, and a person who left the app isn't the model's failure
		result.End = HarnessTrialStopped
	case err != nil:
		var failure *InferError
		if !errors.As(err, &failure) {
			return nil, err
		}
		result.End, result.Failure = HarnessTrialModel, failure
	case stopReason == HarnessStopEnded:
		result.End = HarnessTrialDone
	case stopReason == HarnessStopMaxTurns:
		result.End = HarnessTrialTurns
	default:
		// the loop's own stops: repeating itself, or a check it couldn't pass
		result.End = HarnessTrialLoop
	}
	return result, nil
}

// The most a call can cost: a token is at least a byte of the request, and every token of input costs at most the
// dearest input price. Zero for a plan and a local model, which charge nothing, and for a key's model whose person entered
// that it costs nothing.
func harnessTrialWorstCase(entry *InferCatalogEntry, request *InferRequest) (uint64, bool) {
	if entry == nil {
		return 0, false
	}
	if entry.Kind == InferCatalogKindPlan || entry.Kind == InferCatalogKindLocal {
		return 0, true
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return 0, false
	}
	// what a provider's own template adds around the messages
	const templateTokens = 4096
	input := min(entry.ContextWindow, int64(len(encoded))+templateTokens)
	if entry.Kind == InferCatalogKindKey {
		if entry.Key == nil || entry.Key.Price == nil {
			return 0, false
		}
		return uint64(max(entry.Key.Price.worst(input, entry.MaxOutput), 0)), true
	}
	if entry.Remote == nil || entry.Remote.InputNanoUsdPerMillion > math.MaxInt64/2 {
		return 0, false
	}
	bounded, remote := *entry, *entry.Remote
	bounded.ContextWindow = input
	// a write to the cache costs at most twice the input price
	remote.InputNanoUsdPerMillion *= 2
	bounded.Remote = &remote
	return computeBudgetWorstCase(&bounded)
}

// The skill's text as an agent's on this device reads it, and a name that is registered nowhere.
type harnessTrialSkill struct{}

// See HarnessSkill.
func (self harnessTrialSkill) Text(profile HarnessProfile) (string, error) {
	skillProfile, err := SkillProfileForHarness(profile, false)
	if err != nil {
		return "", err
	}
	return SkillText(skillProfile)
}

// See HarnessSkill.
func (self harnessTrialSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	return harnessTrialName, nil
}

// A journal and a run store that live and end in memory.
func newHarnessTrialJournal(clock Clock) (*harnessSessionJournal, *RunStore, error) {
	store := &harnessTrialStore{state: &harnessTrialStoreState{nameContents: map[string][]byte{}}}
	runs, err := NewRunStore(store, defaultSidecarMcpSettings(), clock)
	if err != nil {
		return nil, nil, err
	}
	sessionStore, err := store.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		return nil, nil, err
	}
	redactor, err := NewRedactor(cryptorand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: &harnessTrialRecord{logId: NewId()}, Store: sessionStore,
		Redactor: redactor, Settings: DefaultSessionSettings(), Ingest: DefaultSidecarSettings().Ingest, Clock: clock})
	if err != nil {
		return nil, nil, err
	}
	return newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil }), runs, nil
}

// A record that keeps nothing. The loop needs only that each node was taken and has a place.
type harnessTrialRecord struct {
	logId Id

	stateLock sync.Mutex
	seq       uint64
}

// See SessionRecord.
func (self *harnessTrialRecord) Writer() RecordWriter {
	return self
}

// See SessionRecord.
func (self *harnessTrialRecord) ReleaseRides() {
}

// See SessionRecord.
func (self *harnessTrialRecord) SetRideInterval(interval time.Duration) {
}

// See RecordWriter.
func (self *harnessTrialRecord) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.seq++
	entryId := NewId()
	return []*RecordEntryRef{{LogId: self.logId, EntryId: entryId, Seq: self.seq, Commitment: sha256.Sum256(entryId[:])}}, nil
}

// One directory of a store in memory.
type harnessTrialStore struct {
	prefix string
	state  *harnessTrialStoreState
}

// The files every directory of one store shares.
type harnessTrialStoreState struct {
	stateLock    sync.Mutex
	nameContents map[string][]byte
}

var _ SidecarStore = (*harnessTrialStore)(nil)

// See SidecarStore.
func (self *harnessTrialStore) Open(name string) (io.ReadCloser, error) {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	content, ok := self.state.nameContents[self.prefix+name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	// a commit swaps in new bytes and never writes into these
	return io.NopCloser(bytes.NewReader(content)), nil
}

// See SidecarStore.
func (self *harnessTrialStore) Create(name string) (SidecarStoreWriter, error) {
	return &harnessTrialStoreWriter{store: self, name: self.prefix + name}, nil
}

// See SidecarStore.
func (self *harnessTrialStore) Remove(name string) error {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	delete(self.state.nameContents, self.prefix+name)
	return nil
}

// See SidecarStore.
func (self *harnessTrialStore) List(prefix string) ([]SidecarStoreEntry, error) {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	entries := []SidecarStoreEntry{}
	for name, content := range self.state.nameContents {
		if relative, ok := strings.CutPrefix(name, self.prefix); ok && strings.HasPrefix(relative, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: relative, ByteCount: int64(len(content))})
		}
	}
	slices.SortFunc(entries, func(a SidecarStoreEntry, b SidecarStoreEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

// See SidecarStore.
func (self *harnessTrialStore) Directory(name string, class string) (SidecarStore, error) {
	if name == "" {
		return self, nil
	}
	return &harnessTrialStore{prefix: self.prefix + name + "/", state: self.state}, nil
}

// A file on its way in.
type harnessTrialStoreWriter struct {
	bytes.Buffer
	store *harnessTrialStore
	name  string
}

// See SidecarStoreWriter.
func (self *harnessTrialStoreWriter) Commit() error {
	self.store.state.stateLock.Lock()
	defer self.store.state.stateLock.Unlock()
	self.store.state.nameContents[self.name] = bytes.Clone(self.Bytes())
	return nil
}

// See SidecarStoreWriter.
func (self *harnessTrialStoreWriter) Close() error {
	return nil
}
