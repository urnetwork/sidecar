//go:build !ios_extension && !sidecar_http

// The router (DESIGN-COMPUTE §6.4, R-INFER-3, R-INFER-4, D-INFER-1, CF-1, CF-3): the one way the Harness and the gateway
// reach a model, local or remote, through Sidecar.InferRouter, so both see one catalog and one set of checks. A call:
//
//  1. resolves its name against the catalog (§6.3): a full name runs at its own effort, never one the model does not
//     list, and an alias at the request's effort mapped to the nearest the model lists, else the model's default
//     (Q-INFER-5);
//  2. passes the checks before a route is chosen (infer_check.go), the same Check runs without dispatching for the
//     gateway before a retry joins or replays another call (§8.5) and for the Harness's agent_launch and SetModel;
//  3. dispatches by its entry's kind: local to the InferLocalEngine set on the Sidecar (INFER-M11-04's helper process on
//     a desktop, an app's host on a phone, INFER-M11-06), tee and direct to the InferRemotePath registered for the kind
//     (infer_remote.go), a kind with none answering model_refused naming it.
//
// It never changes the model, its provider or its label, on any error (R-INFER-3, Q-INFER-1): a local model that fails
// or lacks the memory answers its error, and the Harness offers the person the switch (§7.4). Its own files never name a
// path or a provider, so the remote paths only register.
//
// A refusal before dispatch is Infer's error, an *InferError, and nothing has been sent. A dispatched call is one stream:
// the engine's or path's events as they come, each holding only its kind's fields (inferEventEmitted), a start before
// any other, then exactly one end or error, after which the channel closes. A cancelled context answers canceled at
// once, whatever the engine has not yet said. A reader slower than the engine never blocks it: past the channel's buffer
// (InferSettings.EventBufferCount) the router holds the events, folding text, reasoning and argument deltas, and stops a
// call whose reader falls more than InferSettings.EventPendingMaxByteCount behind, answering canceled.
//
// The router is safe for concurrent use: its local engine and the local view built for it sit under stateLock, and the
// rest is fixed when it is built.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The model selection that shaped the Harness context changed before admission.
const inferRefusedRuleSelectionChanged = "model_selection_changed"

// The router's surface (§6.4, D-INFER-1), the same for the Harness and the gateway.
type InferRouter interface {
	// The catalog this device sees (§6.3): every local and remote model and search endpoint, each the checks refuse
	// listed unavailable with why. Errs only with ctx.
	Catalog(ctx context.Context) (*InferCatalog, error)
	// Resolves, checks and dispatches request. A refusal is an *InferError and sends nothing; otherwise the call's one
	// stream, which its reader reads until it closes after the end or error event, or abandons by ending ctx.
	Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error)
	// Resolves and checks request as Infer would, dispatching nothing: nil where Infer would dispatch it now, else the
	// *InferError Infer would answer.
	Check(ctx context.Context, request *InferRequest) error
}

// Recognize a task destination without consulting the broker or revealing whether a private session offers it.
func inferHarnessModelRefusal(name string) *InferError {
	rest, ok := strings.CutPrefix(name, "harness/")
	if !ok {
		return nil
	}
	binary, model, ok := strings.Cut(rest, "/")
	if !ok || attachedDisplayName(binary) == "" || strings.TrimSpace(model) == "" || strings.Contains(model, "/") ||
		checkAgentMessageSubject(model, len(model)) != nil {
		return nil
	}
	return newInferError(InferErrorHarnessModel, "a connected harness runs a whole task. Choose it with harness_models, "+
		"start with harness_run, then use harness_run_wait, harness_run_steer or harness_run_stop")
}

// Looks up a named model through routers that can narrow their catalog to its
// provider. Custom routers still supply their ordinary catalog.
func inferCatalogForModel(ctx context.Context, router InferRouter, model string) (*InferCatalog, error) {
	if refused := inferHarnessModelRefusal(model); refused != nil {
		return nil, refused
	}
	if named, ok := router.(interface {
		catalogForModel(context.Context, string) (*InferCatalog, error)
	}); ok {
		return named.catalogForModel(ctx, model)
	}
	return router.Catalog(ctx)
}

// The local engine (§6.5): ur-engine's process client on a desktop (INFER-M11-04), an app's host on a phone
// (INFER-M11-06). Its methods are safe for concurrent use.
type InferLocalEngine interface {
	// What this device can run a local model on, which judges the local catalog.
	Capabilities(ctx context.Context) (*InferDeviceCapabilities, error)
	// Runs one local call: emits start once the call has the engine, waiting its turn where another holds it (§6.5),
	// then its events, and returns nil at its end, or why it failed, an *InferError where it can say which, a crash or
	// a hostile model file answering engine_failed. Returns promptly once ctx ends.
	Generate(ctx context.Context, call *InferCall, emit InferEmit) error
}

// The checks every call passes before a route is chosen (infer_check.go). Safe for concurrent use.
type inferChecker interface {
	// Nil where call may be dispatched now; else an *InferError, nothing having left the device. Sets call.Policy to
	// the policy a remote call's checks read. A bound selection keeps the joined policy through admission.
	check(ctx context.Context, call *InferCall, selectionBound bool) error
	// The catalog, each entry the checks would refuse whatever the call listed unavailable with why (§6.3).
	limit(ctx context.Context, catalog *InferCatalog) *InferCatalog
}

// A checker whose budgets count what each call was charged.
type inferChargeChecker interface {
	// What counts a checked call's charge in the device's budgets, nil for a call that spends none here.
	charging(ctx context.Context, call *InferCall) *inferBudgetCharge
}

// What newInferRouter builds on.
type inferRouterArgs struct {
	// The member setting read before buying a longer lifetime.
	CacheLonger func(context.Context) string
	// Required.
	Settings *InferSettings
	// Nil logs nothing.
	Log Logger
	// The release manifest, nil to read this build's; ManifestErr says why the build's did not read.
	Manifest    *InferManifest
	ManifestErr error
	// The remote paths built for this router; nil has none.
	RemotePaths *inferRemotePaths
	// The remote catalog, nil for none; RemoteCatalogErr says why the registered one did not construct.
	RemoteCatalog    InferRemoteCatalog
	RemoteCatalogErr error
	// Required: the checks.
	Checker inferChecker
	// Nil for real time: the background's grants run on it (infer_background.go).
	Clock Clock
	// Nil counts nothing: else called with each dispatched call's usage as its engine or path emits it, before its
	// reader sees it (infer_cache_share.go's count).
	Usage func(call *InferCall, usage *InferUsage)
	// The account balance refused a remote call, once per failed stream.
	ComputeNeeded func(action string)
	// Where runs may start at another verified seller; nil where none may.
	Sellers *inferTeeSellers
}

// §6.4's router.
type inferRouter struct {
	tokenTimes  harnessTokenTimes
	cacheLonger func(context.Context) string
	// A single device's in-flight first tokens, independent of its admission checks.
	fanout           *inferCacheFanout
	settings         *InferSettings
	log              Logger
	manifest         *InferManifest
	manifestErr      error
	remotePaths      *inferRemotePaths
	remoteCatalog    InferRemoteCatalog
	remoteCatalogErr error
	checker          inferChecker

	// the app's lifecycle: calls in flight, and whether the app is in the background (infer_background.go)
	background *inferBackground
	// sees each call's usage, nil for none
	usage         func(call *InferCall, usage *InferUsage)
	computeNeeded func(action string)
	// each run's choice of a verified seller, nil where this build reads no seller's own price (infer_tee_seller_run.go)
	sellers *inferTeeSellers
	// whose budget every call is charged to in an import's enclave, nil elsewhere (program_import_billing.go)
	importBillingAgentId atomic.Pointer[Id]

	stateLock   sync.Mutex
	localEngine InferLocalEngine
	// the local view judged for localEngine's device, built at first need and kept until the engine changes
	localView *InferCatalog
	// the engine's trials when localView was judged (inferTriedEngine)
	localTrials uint64
}

// A router over args.
func newInferRouter(args *inferRouterArgs) (*inferRouter, error) {
	if args == nil || args.Settings == nil || args.Checker == nil {
		return nil, errors.New("inference router: settings and checks")
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	remotePaths := args.RemotePaths
	if remotePaths == nil {
		remotePaths = newInferRemotePaths(nil, args.Settings, nil)
	}
	if plans, ok := remotePaths.paths[InferCatalogKindPlan].(*planPath); ok {
		plans.checker, _ = args.Checker.(*inferSourceChecker)
	}
	if keys, ok := remotePaths.paths[InferCatalogKindKey].(*providerKeyPath); ok {
		if checker, ok := args.Checker.(*inferSourceChecker); ok {
			keys.checker, checker.keyPath = checker, keys
		}
	}
	manifest, manifestErr := args.Manifest, args.ManifestErr
	if manifest == nil && manifestErr == nil {
		manifest, manifestErr = InferReleaseManifest(args.Settings)
	}
	router := &inferRouter{
		settings:         args.Settings,
		log:              log,
		manifest:         manifest,
		manifestErr:      manifestErr,
		remotePaths:      remotePaths,
		remoteCatalog:    args.RemoteCatalog,
		remoteCatalogErr: args.RemoteCatalogErr,
		checker:          args.Checker,
		background:       newInferBackground(args.Settings, args.Clock),
		cacheLonger:      args.CacheLonger,
		fanout:           newInferCacheFanout(args.Settings.CacheFanout, args.Clock),
		usage:            args.Usage,
		computeNeeded:    args.ComputeNeeded,
		sellers:          args.Sellers,
	}
	router.background.freeLocal = router.freeLocal
	return router, nil
}

// Sets the local engine every later local call runs on, nil for none, and drops the local view judged for the last.
// The caller keeps the engine: the router never closes it.
func (self *inferRouter) setLocalEngine(engine InferLocalEngine) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.localEngine = engine
	self.localView = nil
}

// The local engine, or nil.
func (self *inferRouter) engine() InferLocalEngine {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.localEngine
}

// A catalog of no entry, saying why it lists no local one.
func (self *inferRouter) emptyCatalog(none InferLocalNone, localUnavailable string) *InferCatalog {
	// with no entry nothing can fail
	catalog, _ := newInferCatalog(nil, nil, localUnavailable, self.settings)
	catalog.localNone = none
	return catalog
}

// A local engine that tries itself before this device's models are offered: a desktop's helper process, which a system
// or a sandbox may refuse.
type inferTriedEngine interface {
	// Tries the engine where this version of it has not been tried here, and waits for the answer, as ctx allows.
	TryOnce(ctx context.Context)
	// counts its trials: a view judged before the last one is judged again
	trials() uint64
}

// Has the local engine tried before a list offers its models (§6.5). Nothing where it has no trial.
func (self *inferRouter) tryLocalEngine(ctx context.Context) {
	if engine, ok := self.engine().(inferTriedEngine); ok {
		engine.TryOnce(ctx)
	}
}

// The local view (§6.3, §6.5): the release manifest's models judged for the local engine's device, built once for an
// engine and kept until its next trial; with no engine, no manifest or no capabilities, a catalog of no local entry
// saying why. A browser tab, which has no engine, lists the release's models as the person's computers'.
func (self *inferRouter) local(ctx context.Context) *InferCatalog {
	engine, view, judged := func() (InferLocalEngine, *InferCatalog, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.localEngine, self.localView, self.localTrials
	}()
	trials := uint64(0)
	if tried, ok := engine.(inferTriedEngine); ok {
		trials = tried.trials()
	}
	if view != nil && judged == trials {
		return view
	}
	var capabilities *InferDeviceCapabilities
	switch {
	case self.manifestErr != nil:
		return self.emptyCatalog(InferLocalNoneUnsupported, "this build's release manifest does not read: "+self.manifestErr.Error())
	case engine != nil:
		var err error
		if capabilities, err = engine.Capabilities(ctx); err != nil {
			// not kept: a later call asks again
			return self.emptyCatalog(inferLocalNoneOf(err), "the local engine does not say what this device can run: "+err.Error())
		}
	case self.settings.BrowserTab:
		capabilities = &InferDeviceCapabilities{Platform: inferBrowserPlatform}
	default:
		return self.emptyCatalog(InferLocalNoneUnsupported, "no local engine runs on this host")
	}
	view, err := NewInferLocalCatalog(self.manifest, capabilities, self.settings)
	if err != nil {
		return self.emptyCatalog(InferLocalNoneUnread, "the local view does not build: "+err.Error())
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// kept only for the engine it was judged for
		if self.localEngine == engine {
			self.localView, self.localTrials = view, trials
		}
	}()
	return view
}

// The catalog before the checks: the local view, joined with the remote catalog's entries where there is one. A remote
// catalog that fails, is refused or lists no model leaves the local view, saying why no remote entry is offered.
func (self *inferRouter) brokerCatalog(ctx context.Context) *InferCatalog {
	local := self.local(ctx)
	switch {
	case self.remoteCatalogErr != nil:
		return inferCatalogWithRemoteUnavailable(local, "the remote catalog did not construct here: "+self.remoteCatalogErr.Error())
	case self.remoteCatalog == nil:
		return local
	}
	entries, err := self.remoteCatalog.Entries(ctx)
	if err != nil {
		return inferCatalogWithRemoteUnavailable(local, "the remote catalog does not read: "+err.Error())
	}
	joined, err := local.Join(entries)
	if err != nil {
		return inferCatalogWithRemoteUnavailable(local, "the remote catalog was refused: "+err.Error())
	}
	if !slices.ContainsFunc(entries, (*InferCatalogEntry).remote) {
		return inferCatalogWithRemoteUnavailable(joined, "the remote catalog lists no model")
	}
	return joined
}

// The release manifest owns the local provider, including its aliases. A
// broker catalog cannot add an entry under that provider.
func (self *inferRouter) baseForModel(ctx context.Context, model string) *InferCatalog {
	if strings.HasPrefix(model, computeLocalProvider+"-") {
		return self.local(ctx)
	}
	provider, _, _ := strings.Cut(model, "-")
	keys, _ := self.remotePaths.paths[InferCatalogKindKey].(*providerKeyPath)
	if ProviderKeySlug(provider) {
		// the broker is never told that a model of a person's own key is asked for
		if keys == nil {
			return self.local(ctx)
		}
		return keys.join(ctx, self.local(ctx), provider)
	}
	if model != "" && !planLoginIdKnown(provider) {
		return self.brokerCatalog(ctx)
	}
	base := self.local(ctx)
	if model == "" {
		base = self.brokerCatalog(ctx)
	}
	if plans, _ := self.remotePaths.paths[InferCatalogKindPlan].(*planPath); plans != nil {
		base = plans.join(ctx, base, provider)
	}
	if model == "" && keys != nil {
		base = keys.join(ctx, base, "")
	}
	return base
}

// catalog, its entries shared, saying why it offers no remote entry.
func inferCatalogWithRemoteUnavailable(catalog *InferCatalog, reason string) *InferCatalog {
	derived := catalog.derive(func(entry *InferCatalogEntry) *InferCatalogEntry {
		return entry
	})
	derived.remoteUnavailable = reason
	derived.remoteUnread = true
	return derived
}

// See InferRouter.
func (self *inferRouter) Catalog(ctx context.Context) (*InferCatalog, error) {
	return self.catalogForModel(ctx, "")
}

// The checked catalog needed to resolve model. An empty model asks for the
// app's complete list.
func (self *inferRouter) catalogForModel(ctx context.Context, model string) (*InferCatalog, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if model != "" {
		ctx = context.WithValue(ctx, inferCheckNamedKey{}, true)
	}
	return self.checker.limit(ctx, self.baseForModel(ctx, model)), nil
}

// See InferRouter.
func (self *inferRouter) Check(ctx context.Context, request *InferRequest) error {
	if request != nil {
		self.readFirst(ctx, request.Model)
	}
	err := self.checkOnce(ctx, request)
	refused := (*InferError)(nil)
	if errors.As(err, &refused) && refused.Reason == InferRefusedRulePolicy && refused.Message == inferPolicyChangedMessage {
		// A device's first remote work fetches the newest policy, here in the middle of the check. Nothing was sent, so the
		// model is resolved again under it, once.
		return self.checkOnce(ctx, request)
	}
	return err
}

// Before one answer about model: see inferRemoteCatalog.readFirst.
func (self *inferRouter) readFirst(ctx context.Context, model string) {
	if remote, ok := self.remoteCatalog.(*inferRemoteCatalog); ok && inferBrokerModel(model) {
		remote.readFirst(ctx)
	}
}

// Whether the broker's catalog names model: no local one, none of a person's own key and none of their plan.
func inferBrokerModel(model string) bool {
	provider, _, _ := strings.Cut(model, "-")
	return provider != computeLocalProvider && !ProviderKeySlug(provider) && !planLoginIdKnown(provider)
}

// One check of request, for a call that isn't sent.
func (self *inferRouter) checkOnce(ctx context.Context, request *InferRequest) error {
	call, err := self.prepareSelection(ctx, request, nil, true)
	if err != nil {
		return err
	}
	if _, err := self.source(call); err != nil {
		return err
	}
	if refused := call.confirmRemoteAdmission(ctx); refused != nil {
		return refused
	}
	return nil
}

// Consumes an ordinary remote call's final check. The provider never receives the callback.
func (self *InferCall) confirmRemoteAdmission(ctx context.Context) *InferError {
	pending := self.recheckRemoteAdmission
	self.recheckRemoteAdmission = nil
	if pending == nil {
		return nil
	}
	return pending.check(ctx)
}

// See InferRouter.
func (self *inferRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	return self.infer(ctx, request, nil)
}

// Runs request with the catalog resolution used to build its context, where supplied by the Harness.
func (self *inferRouter) infer(ctx context.Context, request *InferRequest, expected *InferCatalogResolution) (<-chan *InferEvent, error) {
	return self.inferObserved(ctx, request, expected, nil)
}

// The selected identity and logical request hash from one checked dispatch.
type inferDispatchedCall struct {
	warmHead      *harnessCacheHead
	name          string
	entry         *InferCatalogEntry
	requestSha256 [sha256.Size]byte
	requestHashed bool
	// The run chose this seller under Any verified seller.
	anySeller bool
	// The request as rendered, where the live check put a marker in it before the dispatch (§37.8).
	masked         bool
	renderedSha256 [sha256.Size]byte
}

// Notes the request that was rendered, where checked, the one dispatched, is the live check's masked form of it.
func (self *inferDispatchedCall) maskedFrom(rendered *InferRequest, checked *InferRequest) {
	if self == nil || rendered == checked {
		return
	}
	if hash, err := SessionRequestSha256Of(rendered); err == nil {
		self.masked, self.renderedSha256 = true, hash
	}
}

// Runs the existing call path and optionally captures its resolved identity and logical request before dispatch.
func (self *inferRouter) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	_, events, err := self.dispatchChecked(ctx, request, expected, observed)
	return events, err
}

// Returns the same resolution used at dispatch for the native receipt.
func (self *inferRouter) inferWithCall(ctx context.Context, request *InferRequest) (*InferCall, <-chan *InferEvent, error) {
	return self.dispatchChecked(ctx, request, nil, nil)
}

// Checks the requested catalog resolution and records the dispatched selection when an observer is present.
func (self *inferRouter) dispatchChecked(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (*InferCall, <-chan *InferEvent, error) {
	call, err := self.prepare(ctx, request, expected)
	if err != nil {
		return nil, nil, err
	}
	source, err := self.source(call)
	if err != nil {
		return call, nil, err
	}
	gpu := self.onGpu(ctx, call)
	var observation inferDispatchedCall
	if observed != nil {
		hash, err := SessionRequestSha256Of(call.Request)
		observation = inferDispatchedCall{name: call.Name, entry: call.Entry.clone(),
			requestSha256: hash, requestHashed: err == nil, anySeller: request.alternate != nil && request.alternate.seller != nil}
	}
	if observed != nil && self.fanout != nil && request.cacheWait != nil {
		observation.warmHead = self.fanout.candidate(call)
	}
	events, err := self.dispatch(ctx, call, source, gpu)
	if err != nil {
		return call, nil, err
	}
	if observed != nil {
		if observation.warmHead != nil {
			if call.cacheRetention > 0 {
				observation.warmHead = nil
			} else {
				observation.warmHead.start = call.cacheStart
			}
		}
		*observed = observation
	}
	return call, events, nil
}

// The call request makes, resolved and checked; else the *InferError Infer answers.
func (self *inferRouter) prepare(ctx context.Context, request *InferRequest, expected *InferCatalogResolution) (*InferCall, error) {
	return self.prepareSelection(ctx, request, expected, false)
}

// A check can run before the Harness assigns a run to an agent.
// Bind its distinction from dispatch to this one resolved call.
func (self *inferRouter) prepareSelection(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, checkOnly bool) (*InferCall, error) {
	if ctx.Err() != nil {
		return nil, newInferError(InferErrorCanceled, "the call's context ended before it was sent")
	}
	if request == nil {
		return nil, newInferError(InferErrorModelRefused, "no request")
	}
	if agentId := self.importBillingAgentId.Load(); agentId != nil {
		billed := *request
		billed.billingAgentId = agentId
		request = &billed
	}
	if refused := inferHarnessModelRefusal(request.Model); refused != nil {
		return nil, refused
	}
	if refused := self.background.refusal(request.Model); refused != nil {
		return nil, refused
	}
	if request.MaxOutput < 0 {
		return nil, &InferError{Code: InferErrorModelRefused, Model: request.Model, Message: "a negative maximum output"}
	}
	catalog := self.baseForModel(ctx, request.Model)
	name := request.Model
	if route := request.alternate; route != nil {
		// a run's own choice of a seller is checked with the call (inferTeeRunSeller.refusal)
		if route.seller == nil {
			if _, err := inferAlternateCall(catalog, name, route.name); err != nil {
				return nil, self.refusal(catalog, name, err)
			}
		}
		name = route.name
		ctx = inferCheckWithoutAsking(ctx)
	}
	resolution, err := catalog.Resolve(name, request.Reasoning)
	if err != nil {
		if refused := self.unlistedPlanRefusal(ctx, name, err); refused != nil {
			return nil, refused
		}
		return nil, self.refusal(catalog, request.Model, err)
	}
	call := &InferCall{
		Request: request,
		Entry:   resolution.Entry,
		Effort:  resolution.Effort,
		Name:    resolution.Name,
	}
	if expected != nil && !inferModelSelectionMatches(expected, resolution) {
		return nil, inferSelectionRefused(call)
	}
	if checkOnly {
		ctx = context.WithValue(ctx, programScheduledCheckKey{}, call)
	}
	if err := self.checker.check(ctx, call, expected != nil); err != nil {
		refused := inferErrorOf(err)
		if refused.Model == "" {
			refused.Model = call.Name
		}
		return nil, refused
	}
	return call, nil
}

// A bound request whose model selection must be resolved and rendered again.
func inferSelectionRefused(call *InferCall) *InferError {
	return inferRefused(call, inferRefusedRuleSelectionChanged,
		"the selected model changed before admission, so its context must be built again")
}

// Whether the router resolved the model and limits used when the Harness built its context.
func inferModelSelectionMatches(expected *InferCatalogResolution, resolved *InferCatalogResolution) bool {
	want, got := expected.Entry, resolved.Entry
	if want == nil || expected.Name != resolved.Name || expected.Effort != resolved.Effort ||
		want.Provider != got.Provider || want.Model != got.Model || want.Kind != got.Kind || want.Label != got.Label ||
		want.Family != got.Family || want.Amplifiers != got.Amplifiers ||
		!want.HarnessSettings.same(got.HarnessSettings) || want.HarnessStrength != got.HarnessStrength || want.Frontier != got.Frontier ||
		want.Measured != got.Measured || want.MeasuredOn != got.MeasuredOn || want.ContextWindow != got.ContextWindow || want.MaxOutput != got.MaxOutput ||
		want.Tools != got.Tools || want.ToolBudget != got.ToolBudget {
		return false
	}
	if got.Kind == InferCatalogKindPlan {
		return want.plan != nil && got.plan != nil && *want.plan == *got.plan
	}
	if got.Kind == InferCatalogKindKey {
		return want.key != nil && got.key != nil && *want.key == *got.key
	}
	if got.Kind == InferCatalogKindLocal {
		// Admission binds the release file set. The host chooses its accelerator and file within that set.
		if want.Local == nil || !slices.Equal(want.Local.Accelerators, got.Local.Accelerators) {
			return false
		}
		return slices.EqualFunc(want.Local.Files, got.Local.Files, func(wantFile, gotFile *InferManifestModelFile) bool {
			return wantFile != nil && wantFile.Sha256 == gotFile.Sha256 && wantFile.IndexSha256 == gotFile.IndexSha256 &&
				wantFile.ByteCount == gotFile.ByteCount && wantFile.Accelerator == gotFile.Accelerator &&
				slices.Equal(wantFile.Platforms, gotFile.Platforms)
		})
	}
	return want.matchesPolicyModel() && got.matchesPolicyModel() &&
		want.Remote.ProviderModelId == got.Remote.ProviderModelId && !want.policyChanged(got.policyModel.policy)
}

// model_refused for a name the catalog does not resolve, saying why: a local name on a host that lists no local model
// says why it lists none.
func (self *inferRouter) refusal(catalog *InferCatalog, model string, err error) *InferError {
	refused := &InferError{Code: InferErrorModelRefused, Model: model, Message: err.Error()}
	if errors.Is(err, ErrInferModelNameInvalid) {
		// a name outside the grammar is not repeated
		refused.Model = ""
	}
	parsed, parseErr := InferParseModelName(model, self.settings)
	if parseErr == nil && parsed.Provider == computeLocalProvider && errors.Is(err, ErrInferModelUnknown) &&
		catalog.LocalUnavailable() != "" {
		refused.Message = "no local model here: " + catalog.LocalUnavailable()
	} else if catalog.remoteUnread && errors.Is(err, ErrInferModelUnknown) && inferBrokerModel(model) {
		refused.Message = "no model of a provider can be used now: " + catalog.RemoteUnavailable()
	}
	return refused
}

// What runs call: the local engine for a local entry, the path registered for a remote one's kind; else model_refused
// naming why there is none. A search endpoint is no model, and Resolve never answers one.
func (self *inferRouter) source(call *InferCall) (func(ctx context.Context, call *InferCall, emit InferEmit) error, error) {
	refused := func(inferError *InferError) error {
		inferError.Model = call.Name
		return inferError
	}
	switch call.Entry.Kind {
	case InferCatalogKindLocal:
		engine := self.engine()
		if engine == nil {
			return nil, refused(newInferError(InferErrorModelRefused, "no local engine runs on this host"))
		}
		return func(ctx context.Context, call *InferCall, emit InferEmit) error {
			return inferLocalGenerate(ctx, engine, call, emit)
		}, nil
	case InferCatalogKindTee, InferCatalogKindDirect, InferCatalogKindPlan, InferCatalogKindKey:
		path, inferError := self.remotePaths.path(call.Entry.Kind)
		if inferError != nil {
			return nil, refused(inferError)
		}
		return path.Infer, nil
	}
	return nil, refused(newInferError(InferErrorModelRefused, "the catalog kind %s is no model's", call.Entry.Kind))
}

// Starts call on source once its final admission succeeds. The source and the stream relay run separately under
// the app lifecycle and the caller's context.
func (self *inferRouter) dispatch(ctx context.Context, call *InferCall, source func(ctx context.Context, call *InferCall, emit InferEmit) error, gpu bool) (<-chan *InferEvent, error) {
	callCtx, cancelCall := context.WithCancel(ctx)
	stream := newInferStream(self.settings, call.Name, cancelCall)
	if call.Entry.Kind == InferCatalogKindDirect || call.Entry.Kind == InferCatalogKindTee {
		stream.computeNeeded = self.computeNeeded
	}
	// tracked for the app's lifecycle until the source returns (infer_background.go)
	running := &inferBackgroundCall{cancel: cancelCall, local: call.Entry.Kind == InferCatalogKindLocal, gpu: gpu}
	tracked := self.background.track(running)
	testHookBarrier("infer.dispatch.before", string(call.Entry.Kind))
	release, err := self.fanout.enter(callCtx, call, call.Request.cacheFirstTokenP95)
	if err != nil {
		cancelCall()
		tracked()
		return nil, inferErrorOf(self.background.errorOf(running, call.Name, err))
	}
	if lead := call.Request.cacheLead; lead != nil {
		others := release
		release = func() {
			if others != nil {
				others()
			}
			lead.release()
		}
	}
	if call.Request != nil && call.Request.cachePing != nil {
		ping := call.Request.cachePing
		if !ping.admitted(callCtx, self, call) {
			if release != nil {
				release()
			}
			cancelCall()
			tracked()
			return nil, inferSelectionRefused(call)
		}
	} else {
		call.cacheRetention = self.fanout.retention(call, self.remotePaths.apiForm(call.Entry), self.cacheLonger, callCtx)
	}
	if refused := call.confirmRemoteAdmission(callCtx); refused != nil {
		if release != nil {
			release()
		}
		cancelCall()
		tracked()
		return nil, refused
	}
	if self.fanout != nil && call.Request != nil && call.Request.cacheWait != nil {
		call.cacheStart = self.fanout.clock.Now()
	}
	emit := stream.emit
	if checker, ok := self.checker.(inferChargeChecker); ok && harnessRunBudgetBinds(call.Entry) {
		call.charge = checker.charging(callCtx, call)
	}
	var charge *inferTurnCharge
	var burst *harnessCacheBurst
	if call.Request != nil {
		charge = call.Request.turnCharge
		burst = call.Request.cacheBurst
	}
	if self.usage != nil || charge != nil || call.charge != nil || burst != nil && self.fanout != nil {
		var start time.Time
		if burst != nil && self.fanout != nil {
			start = self.fanout.clock.Now()
		}
		emit = func(event *InferEvent) {
			if event != nil && event.Kind == InferEventUsage && event.Usage != nil {
				if !event.Usage.ChargeUnknown() {
					call.charge.record(event.Usage.ChargeNanoUsd)
				}
				if charge != nil {
					charge.record(event.Usage)
				}
				if burst != nil && self.fanout != nil {
					burst.used(call, start, event.Usage, self.fanout.settings.ActiveHeadCount)
				}
				if self.usage != nil {
					self.usage(call, event.Usage)
				}
			}
			stream.emit(event)
		}
	}
	go func() {
		defer tracked()
		defer cancelCall()
		if release != nil {
			defer release()
			downstream := emit
			emit = func(event *InferEvent) {
				if inferCacheFirstToken(event) {
					release()
				}
				downstream(event)
			}
		}
		// Final admission can wait on policy or an approval. A renewal
		// whose head expired while waiting is no longer a paid read.
		var err error
		if call.Request != nil && call.Request.cachePing != nil && !call.Request.cachePing.admitted(callCtx, self, call) {
			err = inferSelectionRefused(call)
		} else {
			err = self.background.errorOf(running, call.Name, source(callCtx, call, emit))
		}
		if charge != nil {
			charge.finish()
		}
		stream.finish(err)
	}()
	go stream.run(ctx)
	return stream.out, nil
}

// One call's stream (§6.4): what its engine or path emits, held until its reader takes it, then its one terminal event.
// emit and finish run on the engine's goroutines, run on its own; the fields below stateLock are its.
type inferStream struct {
	out      chan *InferEvent
	settings *InferSettings
	// the canonical name a terminal error names
	name string
	// ends the engine's or path's context
	cancelCall    context.CancelFunc
	computeNeeded func(action string)

	stateLock sync.Mutex
	// events not yet handed to out, in order, deltas folded
	pending []*inferPendingEvent
	// the bytes pending holds
	pendingByteCount int
	// whether a start is in pending or out already
	started bool
	// the stream's last event once decided; nil while the call runs
	terminal *InferEvent
	// closed and replaced at each change to the fields above, which run waits on
	changed chan struct{}
}

// One held event, its delta, text or arguments, in a builder, so folding many deltas copies each once.
type inferPendingEvent struct {
	event *InferEvent
	delta strings.Builder
	// what it counts toward the stream's pendingByteCount, every event folded into it included
	byteCount int
}

// The held event as it leaves: its delta in its field.
func (self *inferPendingEvent) materialize() *InferEvent {
	switch self.event.Kind {
	case InferEventText, InferEventReasoning:
		self.event.Text = self.delta.String()
	case InferEventToolCallArgs:
		self.event.ToolCall.Arguments = self.delta.String()
	}
	return self.event
}

// A held event for event, which inferEventEmitted made, so no one else holds it.
func newInferPendingEvent(event *InferEvent) *inferPendingEvent {
	pending := &inferPendingEvent{event: event, byteCount: inferEventByteCount(event)}
	switch event.Kind {
	case InferEventText, InferEventReasoning:
		pending.delta.WriteString(event.Text)
		event.Text = ""
	case InferEventToolCallArgs:
		pending.delta.WriteString(event.ToolCall.Arguments)
		event.ToolCall.Arguments = ""
	}
	return pending
}

// Folds event into this one where both are deltas of one thing, answering whether it did: text after text, reasoning
// after reasoning, one tool call's arguments after its arguments.
func (self *inferPendingEvent) fold(event *InferEvent) bool {
	if self.event.Kind != event.Kind {
		return false
	}
	switch event.Kind {
	case InferEventText, InferEventReasoning:
		self.delta.WriteString(event.Text)
		self.byteCount += len(event.Text)
		return true
	case InferEventToolCallArgs:
		if self.event.ToolCall.Id != event.ToolCall.Id {
			return false
		}
		self.delta.WriteString(event.ToolCall.Arguments)
		self.byteCount += len(event.ToolCall.Arguments)
		return true
	}
	return false
}

// A stream for one call. The channel holds EventBufferCount events, at least one, so the terminal always has a place
// once the relay has emptied it.
func newInferStream(settings *InferSettings, name string, cancelCall context.CancelFunc) *inferStream {
	return &inferStream{
		out:        make(chan *InferEvent, max(settings.EventBufferCount, 1)),
		settings:   settings,
		name:       name,
		cancelCall: cancelCall,
		changed:    make(chan struct{}),
	}
}

// Wakes run. Called with stateLock held, after a change.
func (self *inferStream) notifyWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// See InferEmit: holds the event for the reader, never blocking. An event after the terminal is dropped. A reader more
// than EventPendingMaxByteCount behind ends the call, canceled, and drops what it held.
func (self *inferStream) emit(event *InferEvent) {
	event = inferEventEmitted(event)
	if event == nil {
		return
	}
	behind := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.terminal != nil {
			return false
		}
		if event.Kind == InferEventStart {
			if self.started {
				return false
			}
		} else if !self.started {
			start := newInferPendingEvent(&InferEvent{Kind: InferEventStart})
			self.pending = append(self.pending, start)
			self.pendingByteCount += start.byteCount
		}
		self.started = true
		folded := false
		if last := len(self.pending) - 1; 0 <= last {
			before := self.pending[last].byteCount
			if folded = self.pending[last].fold(event); folded {
				self.pendingByteCount += self.pending[last].byteCount - before
			}
		}
		if !folded {
			held := newInferPendingEvent(event)
			self.pending = append(self.pending, held)
			self.pendingByteCount += held.byteCount
		}
		defer self.notifyWithLock()
		if self.pendingByteCount <= self.settings.EventPendingMaxByteCount {
			return false
		}
		self.pending = nil
		self.pendingByteCount = 0
		self.terminal = &InferEvent{Kind: InferEventError, Error: &InferError{
			Code:    InferErrorCanceled,
			Model:   self.name,
			Message: fmt.Sprintf("the reader fell more than %d bytes behind the model", self.settings.EventPendingMaxByteCount),
		}}
		return true
	}()
	if behind {
		self.cancelCall()
	}
}

// The engine or path returned err: the terminal is end for nil, else err's error, unless one was decided already.
func (self *inferStream) finish(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.terminal != nil {
		return
	}
	if err == nil {
		self.terminal = &InferEvent{Kind: InferEventEnd}
	} else {
		inferError := inferErrorOf(err)
		if inferError.Model == "" {
			inferError.Model = self.name
		}
		self.terminal = &InferEvent{Kind: InferEventError, Error: inferError}
	}
	self.notifyWithLock()
}

// Hands each held event to out in order, then the terminal, then closes out. Once ctx ends, it answers canceled at
// once: what out still holds and what is held is moot to a reader that ended its context, so it is dropped to make the
// terminal's place, and the call's context ends.
func (self *inferStream) run(ctx context.Context) {
	defer close(self.out)
	for {
		if ctx.Err() != nil {
			self.endCanceled()
			return
		}
		next, terminal, changed := func() (*InferEvent, *InferEvent, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if 0 < len(self.pending) {
				pending := self.pending[0]
				self.pending[0] = nil
				self.pending = self.pending[1:]
				self.pendingByteCount -= pending.byteCount
				return pending.materialize(), nil, self.changed
			}
			return nil, self.terminal, self.changed
		}()
		switch {
		case next != nil:
			select {
			case self.out <- next:
			case <-ctx.Done():
			}
		case terminal != nil:
			testHookBarrier("infer.terminal.before", string(terminal.Kind))
			if ctx.Err() != nil {
				self.endCanceled()
				return
			}
			select {
			case self.out <- terminal:
				// Native clients and gateway clients consume this same stream.
				if self.computeNeeded != nil && terminal.Kind == InferEventError && terminal.Error != nil &&
					terminal.Error.Code == InferErrorInsufficientQuota && terminal.Error.Reason == InferQuotaReasonBalance {
					self.computeNeeded(ComputeActionModel)
				}
				return
			case <-ctx.Done():
			}
		default:
			select {
			case <-changed:
			case <-ctx.Done():
			}
		}
	}
}

// Ends the stream canceled: drops what is held and what out holds, ends the call, and sends canceled, which cannot
// wait, since run is out's only sender and out was just emptied.
func (self *inferStream) endCanceled() {
	terminal := &InferEvent{Kind: InferEventError, Error: &InferError{
		Code:    InferErrorCanceled,
		Model:   self.name,
		Message: "the call's context ended",
	}}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.pending = nil
		self.pendingByteCount = 0
		self.terminal = terminal
		self.notifyWithLock()
	}()
	self.cancelCall()
	for drained := false; !drained; {
		select {
		case <-self.out:
		default:
			drained = true
		}
	}
	self.out <- terminal
}

// The name the router's component registers under (compute_sidecar.go).
const computeInferComponentName = "infer"

// Registers the router's component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(computeInferComponentName, newSidecarInfer, nil)
}

// Inference's component on a Sidecar: its one router, and the book of each model's cached share on this device the
// router counts every call's usage into (infer_cache_share.go), and that of each program's last runs
// (infer_program_usage.go).
type sidecarInfer struct {
	router   *inferRouter
	shares   *inferCacheShareBook
	programs *inferProgramUsageBook
}

// Counts one call's usage into both books.
func inferCountUsage(shares *inferCacheShareBook, programs *inferProgramUsageBook) func(call *InferCall, usage *InferUsage) {
	return func(call *InferCall, usage *InferUsage) {
		shares.count(call, usage)
		programs.count(call, usage)
	}
}

// The clock the device's model calls read, from a machine's evidence and first token to a cache's lifetime: the device's,
// always, outside a test.
func (self *Sidecar) inferClock() Clock {
	if infer := self.settings.Infer; infer != nil && infer.clock != nil {
		return infer.clock
	}
	return self.clock
}

// The router over sidecar's settings and log, with every registered remote path and the remote catalog built for it.
// Reads nothing of the network: each path and the checks read what they need at use.
func newSidecarInfer(sidecar *Sidecar) (*sidecarInfer, error) {
	settings := sidecar.settings.Infer
	if settings == nil {
		settings = DefaultInferSettings()
	}
	shares := newInferCacheShareBook(settings.CacheShare, sidecar.clock, func() (SidecarStore, error) {
		return sidecar.LocalStore().Directory(inferCacheShareDirectory, inferCacheShareClass)
	}, sidecar.log)
	programs := newSidecarProgramUsageBook(sidecar, settings)
	args := &inferRouterArgs{
		Settings:      settings,
		Log:           sidecar.log,
		Clock:         sidecar.inferClock(),
		RemotePaths:   newInferRemotePaths(sidecar, settings, inferRemotePathRegistrations),
		Checker:       newInferSidecarChecker(sidecar, settings),
		Usage:         inferCountUsage(shares, programs),
		ComputeNeeded: sidecarComputeNeeded(sidecar),
		CacheLonger:   sidecar.HarnessCacheLonger,
		Sellers: newInferTeeSellers(settings.teeOrDefault(), sidecar.clock,
			newInferTeeSellerPrice(settings.teeOrDefault(), &inferSidecarPolicy{sidecar: sidecar}, &attestSidecarDialer{sidecar: sidecar}, inferTeeSellerPriceReaders),
			func(provider string) {
				sidecar.log.Warningf("[infer]the price the catalog gives for %s is not the seller's own, so no run starts there", provider)
				SupportLogOrNone(sidecar.settings.SupportLog).Event(SupportLogCodeInferTeeSellerPrice)
			}),
	}
	if inferRemoteCatalogRegistration != nil {
		args.RemoteCatalog, args.RemoteCatalogErr = inferRemoteCatalogRegistration(sidecar, settings)
		if args.RemoteCatalog == nil && args.RemoteCatalogErr == nil {
			args.RemoteCatalogErr = errComputeComponentNil
		}
	}
	router, err := newInferRouter(args)
	if err != nil {
		return nil, err
	}
	return &sidecarInfer{router: router, shares: shares, programs: programs}, nil
}

// This Sidecar's router (D-INFER-1), the one the Harness and the gateway share, or an error wrapping
// ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) InferRouter() (InferRouter, error) {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	return infer.router, nil
}

// Sets the local engine this Sidecar's router runs local calls on: the daemon's ur-engine process client on a desktop
// (INFER-M11-04), an app's host on a phone (INFER-M11-06); nil for none, which leaves the catalog with no local entry.
// The caller keeps the engine and closes it. Errs where the router is not constructed, as before the Sidecar starts.
func (self *Sidecar) SetInferLocalEngine(engine InferLocalEngine) error {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return err
	}
	infer.router.setLocalEngine(engine)
	return nil
}

// The compute client is absent on the browser build, which also uses
// this router and the search client.
func sidecarComputeNeeded(sidecar *Sidecar) func(action string) {
	if host, ok := any(sidecar).(interface{ ComputeNeeded(string) }); ok {
		return host.ComputeNeeded
	}
	return nil
}
