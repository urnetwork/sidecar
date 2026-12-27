//go:build !ios_extension && !sidecar_http

// The direct path on the device (DESIGN-COMPUTE §6.6's direct path; R-INFER-3, R-INFER-4, R-INFER-5, R-PROV-3, R-PROV-7,
// R-CCTX-24, D-INFER-5, D-PROV-5, IC-2, IC-17, CF-15; INFER-M12-03): a call to a model labeled none, which no URnetwork
// server may read and no TEE key can seal, so the device calls the provider itself under the broker's per-request
// btauth/1 signature. It registers as the router's direct remote path (infer_remote.go), so it runs only after the
// router's checks passed (infer_check.go: the policy's cover, the floor, the providers, tee_only and allow, the device's
// budgets, the run's marks and the provider's disclosure), and asks the policy's remote-work gate again itself, since a
// ticket can lapse between that check and the send. Then, nothing reaching the broker or the provider before each step
// before it holds:
//
//  1. the body, from the policy's models map alone (§5.4): the provider's half (infer_provider.go) writes it with the
//     provider's model id, zero-retention flag and upstreams the policy pins, never the unsigned catalog's (R1-14), the
//     effort mapped by its table, 16 random bytes in the API's caller field so the hash confirms no guess, and the run's
//     cache salt as the system text's first line (infer_cache_salt.go), with the run's routing key derived from it where
//     the catalog says the model takes prompt_cache_key (entry 25 §50.6); its target must be one the policy's direct
//     line lists, its size within DirectBodyMaxByteCount, and it is hashed as btauth/1 hashes it, SHA-256
//     (infer_direct_send.go sends it);
//  2. the connection, TLS to the host the policy pins through the selected egress, opened before the ask and never reused, and
//     the upload's bound: a body the measured rate cannot deliver within DirectUploadMaxDuration is not sent,
//     context_length;
//  3. the authorization, POST compute/v1/infer/authorize, whose answer must sign the policy's receiver, the half's target
//     and the request's nonce;
//  4. the request, the six headers and the very bytes hashed, once, inside the nonce's window; a window missed asks again
//     with a new nonce on a new connection;
//  5. the stream, which the half parses into InferEvents and the path ends DirectCallMaxDuration after the nonce;
//  6. the receipt, checked on the device: its model one the policy's map gives the entry, its alias or its id, and zero
//     retention shown where the map requires it, else model_refused naming the receipt, the run's use of the model ended,
//     and a report filed with the request id (§6.6, §6.7);
//  7. the call's settlement material, InferDirectCall, to the settlement keeper (INFER-M12-05's), which sends it to the
//     broker until it answers that the call settled, the call's end waiting at most InferSettings.DirectSettleAnswerWait
//     for the first answer; then the usage event, with the charge, the part charged and what URnetwork covered where
//     that answer gave them (§9.7).
//
// Errors map onto §6.6's: model_refused naming a floor's or list's rule, capacity and held with their retry times,
// insufficient_quota with its reason, context_length for a body the window cannot carry; nothing moves to another
// model, provider or label (R-INFER-3). The broker sees the header fields and the hash alone; the provider sees the
// conversation, URnetwork's hotkey, an exit's address, a random caller value, the run's salt and the key derived from
// it, and no field naming the person, the device or the network (§2.8).
//
// The halves, the egress (FETCH-M13-01's), the settlement keeper (INFER-M12-05, infer_direct_settle.go) and the reporter
// (INFER-M12-06, infer_charge.go) are seams their owners fill: with none, a provider has no half and its calls are
// refused model_refused, no public host is reached, nothing is kept for settlement past the broker's own lookups, and a
// refused receipt is logged and not filed.
//
// Safe for concurrent use: a call's state is its own; the path keeps under stateLock only the last exit used, the
// measured upload rate's owner holds its own, and the runs' refused models.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The broker's route a direct call is authorized on (§14.3).
const inferDirectAuthorizePath = "/v1/infer/authorize"

// The 16 random bytes a call's caller field and request id each take (§6.6): the format's.
const inferDirectRandomByteCount = 16

// What the direct path asks the compute broker (§6.6's step 2): the Sidecar's compute service client over its remote
// catalog. Safe for concurrent use.
type InferDirectBroker interface {
	// POST compute/v1/infer/authorize for the request ask builds from the catalog version the remote catalog holds and
	// the broker's clock now; ask is called again with the version a fresh fetch gives where the broker answers
	// catalog_stale, once (§6.3). The answer, or the broker's refusal as a *ComputeServiceError.
	Authorize(ctx context.Context, ask func(version uint64, brokerNow time.Time) *protocol.InferAuthorizeRequest) (*protocol.InferAuthorizeAnswer, error)
}

// The policy's remote-work gate (§5.4): ATTEST's ComputePolicyGate.
type InferDirectGate interface {
	RemoteWork(ctx context.Context, operation ComputeRemoteOperation) error
}

// The salts of the direct path's calls (§6.6): a Sidecar's InferRunSalts (infer_cache_salt.go). Safe for concurrent use.
type InferDirectSalts interface {
	// The salt's line of request's call, and the request whose system text no longer holds that line, for the half to
	// write the line first. request is never changed.
	SaltRequest(request *InferRequest) (string, *InferRequest, error)
}

// The upload rate the direct path measures on its connections (§6.6), which bounds the body a call may send inside
// btauth/1's window. Safe for concurrent use.
type InferUploadMeter interface {
	// The bytes a second the latest sends measured, and whether any did.
	Rate() (float64, bool)
	// One send's byteCount bytes, written over duration.
	Observe(byteCount int64, duration time.Duration)
}

// What a direct call leaves for its settlement (§6.6's step 4), which the device keeps until the broker answers that it
// settled (INFER-M12-05) and checks the charge against (INFER-M12-06).
type InferDirectCall struct {
	// The route used, for the local call record only. The settlement request
	// never names a person's device or selected exit.
	Egress ModelEgress
	// The canonical name the call ran under, its provider, and the catalog version the authorization named.
	Name           string
	Provider       string
	CatalogVersion uint64
	// The device's request id, the operation's subject at the broker.
	RequestId Id
	// The broker's operation key, the btauth/1 nonce in Unix nanoseconds and the body's SHA-256.
	OpKey      Id
	Nonce      int64
	BodySha256 []byte
	// The settlement tag and the epoch of its key, which a settlement returns where the broker's cache lost the call.
	SettlementTag   []byte
	SettlementEpoch uint64
	// The provider's signed receipt as it sent it, nil where it sent none.
	Receipt []byte
	// The usage the provider reported to the device: the receipt's where one checked, else the stream's; nil for none.
	Usage *InferUsage
	// Whether the stream reached the provider's own end.
	Complete bool
	// When the call began on the device, and how long it took.
	StartedAt time.Time
	Duration  time.Duration
	// counts the charge in the device's budgets once the broker answers it, nil where none here counts it
	charge *inferBudgetCharge
}

// The call's model_call body (§6.8), route direct: InferModelCall's, with the catalog version and the device's request id.
func (self *InferDirectCall) ModelCall(call *InferCall) (*protocol.ModelCallBody, error) {
	return InferModelCall(&InferModelCallArgs{
		Call:           call,
		RequestId:      self.RequestId.String(),
		Usage:          self.Usage,
		CatalogVersion: self.CatalogVersion,
		StartedAt:      self.StartedAt,
		Duration:       self.Duration,
	})
}

// Keeps each direct call's settlement material until the broker answers that it settled (INFER-M12-05's
// InferDirectSettlementKeeper). Safe for concurrent use.
type InferDirectSettlement interface {
	// Keeps call, sending it at once where the provider served something and again until the broker answers: the
	// charge of the broker's first answer within ctx, nil where none came, it settled no charge to show, or nothing was
	// served.
	Keep(ctx context.Context, call *InferDirectCall) *InferDirectCharge
}

// A receipt the device refused (§6.6): what it reports with the request id, for the broker's review (§6.7).
type InferDirectReceiptReport struct {
	RequestId Id
	Name      string
	Provider  string
	// The model the receipt names, and whether it shows zero retention.
	ServedModelId      string
	ZeroRetentionShown bool
	// Why it was refused, the router's words.
	Reason string
}

// Files a refused receipt's report (INFER-M12-06's dispute route). Safe for concurrent use.
type InferDirectReporter interface {
	ReportReceipt(ctx context.Context, report *InferDirectReceiptReport)
}

// What NewInferDirectPath builds on.
type InferDirectPathArgs struct {
	// Required.
	Settings *InferSettings
	// Required: the broker's authorization.
	Broker InferDirectBroker
	// Required: the policy's remote-work gate.
	Gate InferDirectGate
	// Required: the cache salts.
	Salts InferDirectSalts
	// The device's route checks or, in tests, a single caller-supplied dialer.
	ModelEgress *ModelEgressDialer
	Egress      ServiceEgressDialer
	// Nil measures the rate itself, from each send.
	Meter InferUploadMeter
	// Nil keeps nothing: the broker's own lookups settle the call.
	Settlement InferDirectSettlement
	// Nil files nothing, logging the refusal.
	Reporter InferDirectReporter
	// The roots a provider's certificate must chain to; nil for the system's.
	RootCAs *x509.CertPool
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// Nil draws from crypto/rand.
	Random io.Reader
}

// §6.6's direct path. See the file header.
type InferDirectPath struct {
	settings   *InferSettings
	broker     InferDirectBroker
	gate       InferDirectGate
	salts      InferDirectSalts
	egress     *ModelEgressDialer
	meter      InferUploadMeter
	settlement InferDirectSettlement
	reporter   InferDirectReporter
	rootCAs    *x509.CertPool
	clock      Clock
	log        Logger
	random     io.Reader
	// each provider's half, by slug: the registered ones
	halves func(provider string, settings *InferSettings) (InferProviderHalf, error)

	stateLock sync.Mutex
	// the exit the last connection left by, which the next prefers not to (§6.6: a different exit per call where
	// possible); nil before any
	lastExit *Id
	// "<run id>/<provider>-<model>": a run whose receipt for the model failed, which uses it no more (§6.6)
	refusedRunModels map[string]bool
	// the order they were refused in, oldest first, bounded by DirectRefusedModelMaxCount
	refusedOrder []string
}

var _ InferRemotePath = (*InferDirectPath)(nil)

// The form entry's seller takes it in: its half's own word where it has one, else its kind's.
func (self *InferDirectPath) apiForm(entry *InferCatalogEntry) InferApiForm {
	if entry != nil && entry.Remote != nil {
		if half, err := self.halves(entry.Provider, self.settings); err == nil {
			if forms, ok := half.(inferProviderHalfForms); ok {
				return forms.ApiForm(entry.Remote.ProviderModelId)
			}
		}
	}
	return inferApiFormOf(entry)
}

// A direct path over args.
func NewInferDirectPath(args *InferDirectPathArgs) (*InferDirectPath, error) {
	if args == nil || args.Settings == nil || args.Broker == nil || args.Gate == nil || args.Salts == nil || (args.Egress == nil && args.ModelEgress == nil) {
		return nil, errors.New("direct path: settings, a broker, the gate, the salts and an egress")
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	random := args.Random
	if random == nil {
		random = cryptorand.Reader
	}
	meter := args.Meter
	if meter == nil {
		meter = newInferUploadRate(args.Settings)
	}
	egress := args.ModelEgress
	if egress == nil {
		settings := DefaultPlanSettings()
		settings.EgressWaitMax = 0
		egress = &ModelEgressDialer{clock: clock, settings: settings, route: func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error) {
			return args.Egress, "", nil
		}}
	}
	return &InferDirectPath{
		settings:         args.Settings,
		broker:           args.Broker,
		gate:             args.Gate,
		salts:            args.Salts,
		egress:           egress,
		meter:            meter,
		settlement:       args.Settlement,
		reporter:         args.Reporter,
		rootCAs:          args.RootCAs,
		clock:            clock,
		log:              log,
		random:           random,
		halves:           inferProviderHalfFor,
		refusedRunModels: map[string]bool{},
	}, nil
}

// One call's plan, made before anything leaves the device.
type inferDirectPlan struct {
	direct      *ComputePolicyDirect
	policyModel *ComputePolicyDirectModel
	half        InferProviderHalf
	request     *InferProviderRequest
	bodySha256  []byte
	requestId   Id
	// the run's key in refusedRunModels, empty for a call bound to no run
	runModelKey string
}

// model_refused for call, by rule, saying why.
func inferDirectRefused(call *InferCall, rule string, format string, a ...any) *InferError {
	return &InferError{Code: InferErrorModelRefused, Model: call.Name, Reason: rule, Message: fmt.Sprintf(format, a...)}
}

// See InferRemotePath: §6.6's direct path, the file header's steps.
func (self *InferDirectPath) Infer(ctx context.Context, call *InferCall, emit InferEmit) error {
	startedAt := self.clock.Now()
	plan, err := self.plan(ctx, call)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt += 1 {
		result, err := self.attempt(ctx, call, plan, emit)
		if err == nil {
			// the provider answered, so whatever is wrong with the answer, it may be charged
			return inferMaybeCharged(self.finish(ctx, call, plan, result, emit, startedAt))
		}
		if result != nil {
			// an authorized attempt holds the network's balance until it settles, whatever came of it
			self.keep(ctx, call, plan, result, nil, startedAt)
		}
		if !errors.Is(err, errInferDirectWindowMissed) {
			return err
		}
		if max(self.settings.DirectWindowRetryCount, 0) <= attempt {
			return newInferError(InferErrorCapacity, "every attempt missed btauth/1's window")
		}
	}
}

// Steps 1 and the checks before it: nothing has left the device when it returns, and an error refuses the call.
func (self *InferDirectPath) plan(ctx context.Context, call *InferCall) (*inferDirectPlan, error) {
	if call == nil || call.Entry == nil || call.Entry.Kind != InferCatalogKindDirect || call.Request == nil {
		return nil, newInferError(InferErrorModelRefused, "the direct path runs only a direct catalog entry")
	}
	if call.Policy == nil {
		return nil, inferDirectRefused(call, InferRefusedRulePolicy, "no compute policy came with the call")
	}
	direct := call.Policy.DirectProvider(call.Entry.Provider)
	if direct == nil || call.Policy.Provider(call.Entry.Provider) != nil {
		return nil, inferDirectRefused(call, InferRefusedRulePolicy, "the compute policy lists no direct provider %s", call.Entry.Provider)
	}
	policyModel := direct.Model(call.Entry.Model)
	if policyModel == nil || policyModel.ProviderModelId == "" || direct.ApiHost == "" || direct.ReceiverHotkey == "" {
		return nil, inferDirectRefused(call, InferRefusedRulePolicy, "the compute policy does not pin %s's model, host and receiver", call.Name)
	}
	plan := &inferDirectPlan{direct: direct, policyModel: policyModel}
	if call.Request.RunId != nil {
		plan.runModelKey = call.Request.RunId.String() + "/" + call.Entry.Provider + "-" + call.Entry.Model
		if self.runRefused(plan.runModelKey) {
			return nil, inferDirectRefused(call, InferRefusedRuleReceipt, "an earlier receipt for %s in this run failed the device's check", call.Name)
		}
	}
	if err := self.gate.RemoteWork(ctx, ComputeRemoteModelCallDirect); err != nil {
		return nil, inferDirectRefused(call, InferRefusedRulePolicy, "%s", err)
	}
	half, err := self.halves(call.Entry.Provider, self.settings)
	if err != nil {
		return nil, err
	}
	plan.half = half
	effortParameter, err := inferProviderEffort(half, call)
	if err != nil {
		return nil, err
	}
	saltLine, saltedRequest, err := self.salts.SaltRequest(call.Request)
	if err != nil {
		return nil, newInferError(InferErrorCapacity, "no cache salt for the call: %s", err)
	}
	// the call as the half writes it: the salt, which it writes first, apart from the system text
	saltedCall := *call
	saltedCall.Request = saltedRequest
	callerValue := make([]byte, inferDirectRandomByteCount)
	requestIdBytes := make([]byte, inferDirectRandomByteCount)
	if _, err := io.ReadFull(self.random, callerValue); err != nil {
		return nil, newInferError(InferErrorEngineFailed, "no random caller value: %s", err)
	}
	if _, err := io.ReadFull(self.random, requestIdBytes); err != nil {
		return nil, newInferError(InferErrorEngineFailed, "no random request id: %s", err)
	}
	if plan.requestId, err = IdFromBytes(requestIdBytes); err != nil {
		return nil, newInferError(InferErrorEngineFailed, "no request id: %s", err)
	}
	// the run's routing key, where the model's provider takes one (§50.6): derived from the salt the call carries
	routingKey, err := inferCacheRoutingKeyFor(call, saltLine)
	if err != nil {
		return nil, newInferError(InferErrorEngineFailed, "%s", err)
	}
	request, err := half.BuildRequest(&InferProviderRequestArgs{
		Call:             &saltedCall,
		ProviderModelId:  policyModel.ProviderModelId,
		EffortParameter:  effortParameter,
		ZeroRetention:    policyModel.ZeroRetention,
		Upstreams:        slices.Clone(policyModel.Upstreams),
		CacheSaltLine:    saltLine,
		CacheRoutingKey:  routingKey,
		CacheWriteOptOut: self.settings.CacheForm.optOut(saltedRequest, policyModel.ProviderModelId, self.clock.Now()),
		CallerValue:      callerValue,
	})
	if err != nil {
		return nil, err
	}
	if request == nil || !slices.ContainsFunc(direct.Targets, func(target *ComputePolicyDirectTarget) bool {
		return target != nil && target.Method == request.Method && target.Path == request.Path
	}) {
		return nil, inferDirectRefused(call, InferRefusedRulePolicy, "the provider's request goes to a target the policy does not list")
	}
	if self.settings.DirectBodyMaxByteCount < len(request.Body) {
		return nil, &InferError{Code: InferErrorContextLength, Model: call.Name, Message: fmt.Sprintf("a request of %d bytes is past the direct path's %d", len(request.Body), self.settings.DirectBodyMaxByteCount)}
	}
	plan.request = request
	bodySha256 := sha256.Sum256(request.Body)
	plan.bodySha256 = bodySha256[:]
	return plan, nil
}

// Whether key's run may no longer use its model.
func (self *InferDirectPath) runRefused(key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusedRunModels[key]
}

// Ends key's run's use of its model, forgetting the oldest past DirectRefusedModelMaxCount.
func (self *InferDirectPath) refuseRun(key string) {
	if key == "" {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refusedRunModels[key] {
		return
	}
	self.refusedRunModels[key] = true
	self.refusedOrder = append(self.refusedOrder, key)
	for max(self.settings.DirectRefusedModelMaxCount, 1) < len(self.refusedOrder) {
		delete(self.refusedRunModels, self.refusedOrder[0])
		self.refusedOrder = self.refusedOrder[1:]
	}
}

// An admitted broker operation whose provider receipt the device checked. This
// does not say that the operation settled and carries no settlement credential.
type inferDirectReceiptReference struct {
	requestId      Id
	opKey          Id
	catalogVersion uint64
	model          string
}

// Checks that the receipt identifies a request, operation and catalog version for the selected model.
func (self *inferDirectReceiptReference) validFor(model string) bool {
	return self != nil && self.requestId != (Id{}) && self.opKey != (Id{}) &&
		self.catalogVersion != 0 && model != "" && self.model == model
}

// The context key for a dispatch's optional receipt reference.
type inferDirectReceiptKey struct{}

// A gateway opts in for its one dispatch. A single immutable reference may
// cross to that call's recorder, independently of its budgeted stream events.
func withInferDirectReceiptCapture(ctx context.Context) context.Context {
	return context.WithValue(ctx, inferDirectReceiptKey{}, &atomic.Pointer[inferDirectReceiptReference]{})
}

// Returns the dispatch's receipt slot when the caller opted into capture.
func inferDirectReceiptSlot(ctx context.Context) *atomic.Pointer[inferDirectReceiptReference] {
	slot, _ := ctx.Value(inferDirectReceiptKey{}).(*atomic.Pointer[inferDirectReceiptReference])
	return slot
}

// Loads the captured reference once the direct dispatch has published it.
func inferDirectReceiptOf(ctx context.Context) *inferDirectReceiptReference {
	if slot := inferDirectReceiptSlot(ctx); slot != nil {
		return slot.Load()
	}
	return nil
}

// Steps 6 and 7: the receipt checked on the device, then the usage and the settlement material.
func (self *InferDirectPath) finish(ctx context.Context, call *InferCall, plan *inferDirectPlan, result *inferDirectResult, emit InferEmit, startedAt time.Time) error {
	end := result.end
	if end == nil {
		end = &InferProviderStreamEnd{}
	}
	usage := end.Usage
	checkedUsage := false
	var refused *InferError
	if end.Receipt != nil || (plan.policyModel.ZeroRetention && end.Complete) {
		receipt, err := self.checkReceipt(plan, end)
		switch {
		case err != nil:
			refused = inferErrorOf(err)
			refused.Model = call.Name
			if refused.Code == InferErrorModelRefused {
				refused.Reason = InferRefusedRuleReceipt
				self.refuseRun(plan.runModelKey)
				self.report(ctx, call, plan, receipt, refused.Message)
			}
		case receipt.Usage != nil:
			usage = receipt.Usage
			checkedUsage = true
		}
	}
	charge := self.keep(ctx, call, plan, result, usage, startedAt)
	if usage == nil && charge != nil {
		usage = charge.Usage
	}
	if usage != nil {
		shown := *usage
		shown.modelExit = call.Egress
		// the stream says how it ended, which neither the receipt's counts nor the broker's do
		shown.outputCut = end.CutByLength
		if charge != nil && charge.Usage != nil {
			shown.ChargeNanoUsd = charge.Usage.ChargeNanoUsd
			shown.ProviderChargeNanoUsd = charge.Usage.ProviderChargeNanoUsd
			shown.CoveredNanoUsd = charge.Usage.CoveredNanoUsd
			shown.OverrunNanoUsd = charge.Usage.OverrunNanoUsd
			shown.BindingBudget = charge.Usage.BindingBudget
			shown.ServedModel = inferDirectServedModel(plan, charge.ServedModelId)
		} else {
			shown.chargeUnknown = true
		}
		// the version the broker authorized the call under and the id it charges it under, which every recorder of the
		// usage names (§6.8)
		shown.catalogVersion, shown.requestId = result.catalogVersion, plan.requestId
		emit(&InferEvent{Kind: InferEventUsage, Usage: &shown})
	}
	if refused != nil {
		// the network pays for the answer it may not use, so its charge is shown first (§44.4)
		return refused
	}
	switch {
	case result.bounded:
		return newInferError(InferErrorEngineFailed, "the call reached its bound of %s from its nonce", self.settings.DirectCallMaxDuration)
	case !end.Complete:
		return newInferError(InferErrorEngineFailed, "%s", inferDirectLeftBy(call, "the provider's stream closed before its end"))
	}
	if checkedUsage && ctx.Err() == nil {
		if slot := inferDirectReceiptSlot(ctx); slot != nil {
			reference := &inferDirectReceiptReference{
				requestId: plan.requestId, opKey: result.opKey,
				catalogVersion: result.catalogVersion, model: call.Name,
			}
			if reference.validFor(call.Name) {
				slot.CompareAndSwap(nil, reference)
			}
		}
	}
	return nil
}

// The receipt as the half and the device's rule read it: nil and model_refused where it is missing though the policy
// requires zero retention, or fails either.
func (self *InferDirectPath) checkReceipt(plan *inferDirectPlan, end *InferProviderStreamEnd) (*InferProviderReceipt, error) {
	if end.Receipt == nil {
		return nil, newInferError(InferErrorModelRefused, "the provider sent no receipt, so the zero retention the policy requires of %s is not shown", plan.policyModel.Model)
	}
	receipt, err := plan.half.CheckReceipt(&InferProviderReceiptArgs{
		Receipt:  end.Receipt,
		BodyHash: plan.bodySha256,
		Provider: plan.direct,
		Model:    plan.policyModel,
	})
	if err != nil {
		if InferErrorCodeOf(err) == "" {
			err = newInferError(InferErrorModelRefused, "the provider's receipt does not verify")
		}
		return receipt, err
	}
	if err := inferProviderCheckReceiptModel(receipt, plan.policyModel); err != nil {
		return receipt, err
	}
	return receipt, nil
}

// Files the refused receipt's report, or logs it where no reporter is registered.
func (self *InferDirectPath) report(ctx context.Context, call *InferCall, plan *inferDirectPlan, receipt *InferProviderReceipt, reason string) {
	report := &InferDirectReceiptReport{
		RequestId: plan.requestId,
		Name:      call.Name,
		Provider:  call.Entry.Provider,
		Reason:    reason,
	}
	if receipt != nil {
		report.ServedModelId = receipt.ServedModelId
		report.ZeroRetentionShown = receipt.ZeroRetention
	}
	if self.reporter == nil {
		self.log.Warningf("[infer]a receipt from %s failed the device's check and no reporter is registered to file it: %s", call.Entry.Provider, reason)
		return
	}
	self.reporter.ReportReceipt(ctx, report)
}

// Hands the call's settlement material to the keeper, where one is registered: the charge of the broker's first answer
// within DirectSettleAnswerWait, nil for none.
func (self *InferDirectPath) keep(ctx context.Context, call *InferCall, plan *inferDirectPlan, result *inferDirectResult, usage *InferUsage, startedAt time.Time) *InferDirectCharge {
	if self.settlement == nil {
		return nil
	}
	choice := call.Egress
	if choice == "" {
		choice = ModelEgressAuto
	}
	directCall := &InferDirectCall{
		Egress:          choice,
		Name:            call.Name,
		Provider:        call.Entry.Provider,
		CatalogVersion:  result.catalogVersion,
		RequestId:       plan.requestId,
		OpKey:           result.opKey,
		Nonce:           result.nonce,
		BodySha256:      slices.Clone(plan.bodySha256),
		SettlementTag:   slices.Clone(result.settlementTag),
		SettlementEpoch: result.settlementEpoch,
		StartedAt:       startedAt,
		Duration:        self.clock.Now().Sub(startedAt),
		charge:          call.charge,
	}
	if result.end != nil {
		directCall.Receipt = slices.Clone(result.end.Receipt)
		directCall.Complete = result.end.Complete
	}
	if usage != nil {
		copied := *usage
		directCall.Usage = &copied
	}
	return self.settlement.Keep(ctx, directCall)
}

// A model_refused rule beside the router's: the run's earlier receipt for the model failed the device's check.
const InferRefusedRuleReceipt = "receipt"

// The direct path's registered settlement keeper and reporter (INFER-M12-05, INFER-M12-06), each nil until its owner
// registers. Written only during the package's init.
var (
	inferDirectSettlementRegistration func(sidecar *Sidecar) InferDirectSettlement
	inferDirectReporterRegistration   func(sidecar *Sidecar) InferDirectReporter
)

// Registers the direct path's settlement keeper, from INFER-M12-05's file at init. A second or a nil one panics.
func registerInferDirectSettlement(construct func(sidecar *Sidecar) InferDirectSettlement) {
	if construct == nil || inferDirectSettlementRegistration != nil {
		panic("direct settlement registered twice or without a constructor")
	}
	inferDirectSettlementRegistration = construct
}

// Registers the direct path's receipt reporter, from INFER-M12-06's file at init. A second or a nil one panics.
func registerInferDirectReporter(construct func(sidecar *Sidecar) InferDirectReporter) {
	if construct == nil || inferDirectReporterRegistration != nil {
		panic("direct receipt reporter registered twice or without a constructor")
	}
	inferDirectReporterRegistration = construct
}

// Registers the direct path, which every Sidecar's router then constructs.
func init() {
	registerInferRemotePath(InferCatalogKindDirect, newSidecarInferDirectPath)
}

// The direct path over sidecar's compute service client, remote catalog, policy gate and run salts, each looked up at
// use; its egress selected at admission and checked again when the window opens.
func newSidecarInferDirectPath(sidecar *Sidecar, settings *InferSettings) (InferRemotePath, error) {
	args := &InferDirectPathArgs{
		Settings:    settings,
		Broker:      &inferSidecarDirectBroker{sidecar: sidecar, settings: settings},
		Gate:        &inferSidecarDirectGate{sidecar: sidecar},
		Salts:       &inferSidecarDirectSalts{sidecar: sidecar},
		ModelEgress: sidecar.ModelEgressDialer(),
		Clock:       sidecar.clock,
		Log:         sidecar.log,
	}
	if inferDirectSettlementRegistration != nil {
		args.Settlement = inferDirectSettlementRegistration(sidecar)
	}
	if inferDirectReporterRegistration != nil {
		args.Reporter = inferDirectReporterRegistration(sidecar)
	}
	return NewInferDirectPath(args)
}

// The broker over a Sidecar's compute service client and remote catalog.
type inferSidecarDirectBroker struct {
	sidecar  *Sidecar
	settings *InferSettings
}

// See InferDirectBroker.
func (self *inferSidecarDirectBroker) Authorize(ctx context.Context, ask func(version uint64, brokerNow time.Time) *protocol.InferAuthorizeRequest) (*protocol.InferAuthorizeAnswer, error) {
	client, err := self.sidecar.ComputeServiceClient()
	if err != nil {
		return nil, err
	}
	catalog, err := self.sidecar.inferRemoteCatalog()
	if err != nil {
		return nil, err
	}
	return inferDirectAuthorizeWithCatalog(ctx, client, catalog, self.settings, ask)
}

// Asks under the device's current catalog version and the broker's clock.
func inferDirectAuthorizeWithCatalog(ctx context.Context, client *ComputeServiceClient, catalog *inferRemoteCatalog, settings *InferSettings, ask func(uint64, time.Time) *protocol.InferAuthorizeRequest) (*protocol.InferAuthorizeAnswer, error) {
	answer := &protocol.InferAuthorizeAnswer{}
	err := catalog.WithVersion(ctx, func(version uint64) error {
		brokerNow, _ := client.BrokerNow()
		return client.Post(ctx, inferDirectAuthorizePath, ask(version, brokerNow), answer, settings.ComputeServiceAnswerMaxByteCount)
	})
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// The gate over a Sidecar's ComputePolicyGate.
type inferSidecarDirectGate struct {
	sidecar *Sidecar
}

// See InferDirectGate.
func (self *inferSidecarDirectGate) RemoteWork(ctx context.Context, operation ComputeRemoteOperation) error {
	gate, err := self.sidecar.ComputePolicyGate()
	if err != nil {
		return err
	}
	return gate.RemoteWork(ctx, operation)
}

// The salts over a Sidecar's InferRunSalts.
type inferSidecarDirectSalts struct {
	sidecar *Sidecar
}

// See InferDirectSalts.
func (self *inferSidecarDirectSalts) SaltRequest(request *InferRequest) (string, *InferRequest, error) {
	salts, err := self.sidecar.InferRunSalts()
	if err != nil {
		return "", nil, err
	}
	return salts.SaltRequest(request)
}

// The broker's refusal as the call's error (§6.6's errors): its code and reason, and its retry time where it gave one.
func inferDirectBrokerError(call *InferCall, err error, now time.Time) *InferError {
	var refusal *ComputeServiceError
	if !errors.As(err, &refusal) {
		switch {
		case errors.Is(err, ErrInferCatalogStale):
			return &InferError{Code: InferErrorModelRefused, Model: call.Name, Reason: InferRefusedRulePolicy, Message: "the broker refused the catalog's version twice"}
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return inferErrorOf(err)
		}
		return &InferError{Code: InferErrorCapacity, Model: call.Name, Message: "the broker did not answer: " + err.Error()}
	}
	retryAtMs := int64(0)
	if 0 < refusal.RetryAfter {
		retryAtMs = now.Add(refusal.RetryAfter).UnixMilli()
	}
	switch refusal.Code {
	case ComputeRefusalPaused:
		return &InferError{Code: InferErrorPaused, Model: call.Name, RetryAtMs: retryAtMs, Message: "Paid models are paused. Choose a local model or your plan."}
	case "insufficient_quota":
		message := "the broker refused the hold: " + refusal.Reason
		if refusal.Budget != "" {
			message = inferBudgetRanOut(refusal.Budget, refusal.Period)
		}
		return &InferError{Code: InferErrorInsufficientQuota, Model: call.Name, Reason: refusal.Reason, RetryAtMs: retryAtMs,
			Budget: refusal.Budget, Period: refusal.Period, Message: message}
	case "held":
		if refusal.Reason == InferHeldNetworkCalls {
			return &InferError{Code: InferErrorInsufficientQuota, Model: call.Name, Reason: InferQuotaReasonHeld, HeldBy: InferHeldNetworkCalls,
				RetryAtMs: retryAtMs, Message: "Another call has to end first."}
		}
		return &InferError{Code: InferErrorInsufficientQuota, Model: call.Name, Reason: InferQuotaReasonHeld, RetryAtMs: retryAtMs,
			Message: "open holds stand in the way"}
	case "model_refused":
		return &InferError{Code: InferErrorModelRefused, Model: call.Name, Reason: refusal.Reason, Message: "the broker refused the model: " + refusal.Reason}
	case "catalog_stale":
		return &InferError{Code: InferErrorModelRefused, Model: call.Name, Reason: InferRefusedRulePolicy, Message: "the catalog's version is stale"}
	case "unauthenticated", "scope", "not_built", "upgrade_required":
		return &InferError{Code: InferErrorModelRefused, Model: call.Name, Reason: InferRefusedRuleSource, Message: "the broker serves no direct call here: " + refusal.Code}
	}
	return &InferError{Code: InferErrorCapacity, Model: call.Name, RetryAtMs: retryAtMs, Message: "the broker refused: " + strings.TrimSpace(refusal.Code+" "+refusal.Reason)}
}
