// The broker's private streaming TEE path (§6.6). The route, transport, billing authority and durable
// operation store are deliberately uninstalled. No grant can be spent on a process-local fallback.
package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Local resource limits, which ComputeEngineSettings.TeeBroker carries. Only the provider can establish the validity
// window of its one-use nonces.
type ComputeTeeBrokerSettings struct {
	// QD-1966 retention, after prepare expiry and after confirmed settlement respectively.
	UnusedGrantRetention time.Duration
	ReceiptRetention     time.Duration
	// The provider's instance list as prepare takes it: its instances, their ids, keys and nonces, and their bytes.
	Instances computePrepareInstanceLimits
	// The longest contract id, billing scope, recovery lookup id or provider request id the broker takes.
	IdMaxByteCount int
	// The longest Ur-Compute-Infer request header a TEE call may carry, its base64url text (broker_tee_routes.go).
	HeaderMaxByteCount int
	// The longest sealed envelope a TEE call may send, refused before its stream opens.
	EnvelopeMaxByteCount int
	// The longest event the relay passes on, and the most of the provider's answer it reads.
	FrameMaxByteCount  int
	AnswerMaxByteCount int64
	// The most beacon evidence one prepare's answer carries, its documents together (§5.6): 16 MiB, the most a device
	// takes of them (AttestSettings.ChutesEvidenceMaxByteCount). An instance past it is answered without its document.
	BeaconAnswerMaxByteCount int
	// How long a prepare, an invoke and a settlement may each take.
	PrepareTimeout time.Duration
	InvokeTimeout  time.Duration
	SettleTimeout  time.Duration
	// How often the host looks after the calls whose settlement did not finish, where it alone holds their counts.
	RecoverInterval time.Duration
	// How many calls that cost it nothing though they reached the provider one network may make within UnpaidCallWindow,
	// before it waits for the window's end (computeTeeUnpaid).
	UnpaidCallMaxCount int
	UnpaidCallWindow   time.Duration
	// What an answer costs that the provider itself broke off: false nothing, true what was made of it, as an answer that
	// the person, the call's deadline or a deployment cut off always does (owner decision 1283).
	ChargeBrokenOff bool
}

// Conservative ceilings for an inert broker. None supplies a missing provider deadline or authority.
func DefaultComputeTeeBrokerSettings() *ComputeTeeBrokerSettings {
	return &ComputeTeeBrokerSettings{
		UnusedGrantRetention: 24 * time.Hour,
		ReceiptRetention:     model.DefaultComputeLedgerSettings().ChargeRetention,
		Instances: computePrepareInstanceLimits{
			InstanceMaxCount:         256,
			InstanceIdMaxByteCount:   256,
			E2ePublicKeyMaxByteCount: 4096,
			NonceMaxCount:            32,
			NonceMaxByteCount:        256,
			ValueMaxByteCount:        1024 * 1024,
		},
		IdMaxByteCount:           512,
		HeaderMaxByteCount:       4 * 1024,
		EnvelopeMaxByteCount:     4 * 1024 * 1024,
		FrameMaxByteCount:        1024 * 1024,
		AnswerMaxByteCount:       64 * 1024 * 1024,
		BeaconAnswerMaxByteCount: 16 * 1024 * 1024,
		PrepareTimeout:           10 * time.Second,
		InvokeTimeout:            5 * time.Minute,
		SettleTimeout:            10 * time.Second,
		RecoverInterval:          time.Minute,
		UnpaidCallMaxCount:       5,
		UnpaidCallWindow:         time.Minute,
	}
}

// An error for settings no broker could serve under: an instance limit, a byte bound or a timeout that is not
// positive.
func (self *ComputeTeeBrokerSettings) Validate() error {
	if _, err := copyComputePrepareInstances(nil, self.Instances); err != nil {
		return fmt.Errorf("compute TEE broker: %w", err)
	}
	switch {
	case self.IdMaxByteCount <= 0 || self.HeaderMaxByteCount <= 0 || self.EnvelopeMaxByteCount <= 0 ||
		self.FrameMaxByteCount <= 0 || self.AnswerMaxByteCount <= 0 || self.BeaconAnswerMaxByteCount <= 0:
		return fmt.Errorf("compute TEE broker: a byte bound is not positive")
	case self.UnusedGrantRetention <= 0 || self.ReceiptRetention <= 0 || self.PrepareTimeout <= 0 || self.InvokeTimeout <= 0 || self.SettleTimeout <= 0 ||
		self.RecoverInterval <= 0:
		return fmt.Errorf("compute TEE broker: a timeout is not positive")
	case self.UnpaidCallMaxCount <= 0 || self.UnpaidCallWindow <= 0:
		return fmt.Errorf("compute TEE broker: the bound on calls that cost nothing is not positive")
	}
	return nil
}

// The TEE broker's settings, the defaults where none are set.
func (self *ComputeEngine) teeBrokerSettings() *ComputeTeeBrokerSettings {
	if self.settings == nil || self.settings.TeeBroker == nil {
		return DefaultComputeTeeBrokerSettings()
	}
	return self.settings.TeeBroker
}

var (
	errComputeTeeRefused  = errors.New("TEE request refused before dispatch")
	errComputeTeePending  = errors.New("TEE operation needs reconciliation")
	errComputeTeeUnserved = errors.New("TEE operation was not served")
)

// Internal resolved selection. Identity comes from the authenticated caller. Catalog and agent are
// broker-side admission inputs. This defines no prepare message or header carriage.
type computeTeeRequest struct {
	networkId, sidecarId, requestId, agentId sidecar.Id
	model                                    string
	catalogVersion                           uint64
}

// An adapter implements precisely this signed transport. The only supported form here is streaming
// Chutes with its four signed headers. Neither endpoint comes from the caller.
type computeTeeRoute struct {
	modelId   string
	instances sidecar.ComputePolicyTeeEndpoint
	invoke    sidecar.ComputePolicyTeeEndpoint
	envelope  string
}

// Immutable admission values. Each price is nano-USD per million tokens. Provider account units
// are separately quoted under the identified contract and billing scope.
type computeTeeTerms struct {
	memberId                             sidecar.Id
	tagged, policyNamesBudgets           bool
	nanoUsdPerUnit, priceRead            int64
	request                              computeTeeRequest
	policyVersion                        uint64
	route                                computeTeeRoute
	account                              computeUsdcAccountRef
	contractId, billingScope             string
	until                                time.Time
	contextWindow, maxOutput             int64
	inputPrice, cachedPrice, outputPrice int64
	reserveUnits                         computeUsdcUnits
}

// Trusted implementations must authenticate the caller and current grant, check policy, catalog,
// release eligibility and budgets, and return a stable snapshot with an exclusive deadline.
// Only the billing verifier can establish an outcome by the pre-dispatch recovery identity.
type computeTeeAuthority interface {
	authorize(context.Context, computeTeeRequest) (computeTeeTerms, error)
	canRecover(context.Context, computeTeeOperation) (computeTeeDispatch, error)
	authenticate(context.Context, computeTeeOperation) (computeTeeRecord, error)
	priceUnits(context.Context, computeTeeTerms, ComputeUsage) (computeUsdcUnits, error)
}

// One immutable, policy-bound adapter. Enforce the supplied bounds while decoding. Invoke once on
// exactly this route with no redirect, fallback or retry, checking the exclusive deadline at send.
// Close must interrupt a pending read. All dependencies must be concurrency-safe and honor ctx.
type computeTeeAdapter interface {
	route() computeTeeRoute
	instanceKeys(context.Context, computeTeeRoute, time.Time, computePrepareInstanceLimits) ([]*ComputeInstanceKey, time.Time, error)
	invoke(context.Context, computeTeeDispatch, time.Time, ComputeInvoke) (*ComputeInvokeStream, computeTeeDispatch, error)
}

// An adapter whose account limits what a call may cost, asked once the account's reservation stands.
type computeTeeSpendAdapter interface {
	permitSpend(context.Context, computeTeeDispatch) error
}

// An authority of a provider that says what a call used only in the answer's own stream, which the relay read whole:
// served gives it those counts for authenticate to answer.
type computeTeeServedAuthority interface {
	served(context.Context, computeTeeOperation, ComputeUsage) error
}

// Reads what a call used out of the answer's clear frames as the relay passes them on. For one answer.
type computeTeeMeter interface {
	// One whole frame as the provider sent it: an error where it may not reach the device, since the answer says or holds
	// more than the call was admitted for (errComputeInferPastLimits) or its text came before any count
	// (errComputeInferUncounted). Neither happens to an app of ours.
	frame(frame []byte, maxInput uint64, maxOutput uint64) error
	// What an answer that was read to its end used, by its last count: false where none came.
	counted() (ComputeUsage, bool)
	// What was made of an answer that was cut off (owner decision 1283): false where no count came, and so none of it.
	made() (ComputeUsage, bool)
}

// No clear provider nonce or key in a grant. The same nonce text on two instances is distinct.
type computeTeePick struct {
	terms     computeTeeTerms
	instance  string
	nonceHash [sha256.Size]byte
}

// The deadline is the earlier of provider and admission expiry. The key digest binds the exact
// public key issued in this prepare. No later prepare can replace a grant in place.
type computeTeeGrant struct {
	pick    computeTeePick
	keyHash [sha256.Size]byte
	issued  time.Time
	expires time.Time
}

// A confirmed customer hold and committed recovery mapping. The store draws a fresh random opKey.
// It doubles as the broker's account request id, independent of a device's untrusted request id.
type computeTeeOperation struct {
	grant       computeTeeGrant
	opKey       sidecar.Id
	lookupId    string
	holdNanoUsd int64
}

// Internal identity of one provider effect. The approved adapter must bind this identity to the
// submission before sending anything and confirm the same identity on the returned stream.
// No caller or network identifier is passed to the adapter. These are not wire fields.
type computeTeeDispatch struct {
	opKey        sidecar.Id
	lookupId     string
	account      computeUsdcAccountRef
	billingScope string
	route        computeTeeRoute
	instance     string
	keyHash      [sha256.Size]byte
	nonceHash    [sha256.Size]byte
	// The most the call can cost us, as reserved on the account; 0 outside an admitted operation.
	reserveNanoUsd int64
}

// The call's cost as K_P's signer judges it: nil for a dispatch no operation reserved.
func (self computeTeeDispatch) spend() *ComputeHotkeySpend {
	if self.opKey == (sidecar.Id{}) || self.reserveNanoUsd <= 0 {
		return nil
	}
	return &ComputeHotkeySpend{RequestId: self.opKey, NanoUsd: self.reserveNanoUsd}
}

// Project only the provider and account binding from the committed grant.
func (self computeTeeOperation) dispatch() computeTeeDispatch {
	pick := self.grant.pick
	return computeTeeDispatch{
		opKey: self.opKey, lookupId: self.lookupId, account: pick.terms.account,
		billingScope: pick.terms.billingScope, route: pick.terms.route, instance: pick.instance,
		keyHash: self.grant.keyHash, nonceHash: pick.nonceHash,
		reserveNanoUsd: int64(pick.terms.reserveUnits) * pick.terms.nanoUsdPerUnit,
	}
}

// Every operation is durable and shared across replicas. Issue commits all grants or none, refusing
// reissue by (provider, instance, nonce digest) even across requests. Consume validates the locked
// exact grant on the store clock, atomically spends it and the network's request id, and commits
// the §9.7 operation with its recovery identity. Return success only to the unique winner after
// confirmation of the balance and budget hold. A lost reply must never re-enable a send.
// BeginDispatch is a one-way fence against recovery, requiring the still-open operation and an
// unexpired grant on the store clock. A recovered or already dispatched operation always loses.
// Record fixes one outcome before account mutation. Its bool is true only for an identical,
// already finished decision. Finish commits that outcome to the customer ledger. Both refuse
// conflicting or unknown operations. No caller treats an error as a successful confirmation.
// Recorded reads that immutable decision and its entire admission from durable storage by opKey.
// It returns no decision for a missing or still undecided operation.
// Reopen gives the request id of a finished release back, never its nonce, for the device's next instance.
type computeTeeOperations interface {
	issue(context.Context, []computeTeeGrant) error
	consumeAndHold(context.Context, computeTeePick, int64, func(computeTeeGrant, time.Time) bool) (computeTeeOperation, error)
	beginDispatch(context.Context, computeTeeOperation) error
	record(context.Context, computeTeeOperation, computeTeeOutcome) (bool, error)
	recorded(context.Context, sidecar.Id) (computeTeeOperation, computeTeeOutcome, error)
	finish(context.Context, computeTeeOperation, computeTeeOutcome) error
	reopen(context.Context, computeTeeOperation, computeTeeOutcome) error
}

// The route assembles a broker from verified authorities for a single caller and signed model.
// The default installation is empty while K-112 remains open.
type computeTeeBroker struct {
	settings   ComputeTeeBrokerSettings
	now        func() time.Time
	account    *computeChutesUsdcAccount
	authority  computeTeeAuthority
	adapter    computeTeeAdapter
	operations computeTeeOperations
	// The window's beacon evidence of the route's model (broker_beacon.go), for the instances named; nil where this
	// broker serves none.
	beacon func(ctx context.Context, instanceIds []string) (*computeBeaconModelFetch, error)
}

// The private construction path installs no route and uses the engine's actual account and TEE settings.
func (self *ComputeEngine) teeBroker(authority computeTeeAuthority, adapter computeTeeAdapter,
	operations computeTeeOperations) (*computeTeeBroker, error) {
	if self == nil || self.deps == nil || self.clock == nil {
		return nil, errComputeTeeRefused
	}
	account, err := self.chutesUsdcAccount()
	if err != nil {
		return nil, errComputeTeeRefused
	}
	broker := &computeTeeBroker{settings: *self.teeBrokerSettings(), now: self.clock.Now, account: account,
		authority: authority, adapter: adapter, operations: operations}
	if !broker.ready() {
		return nil, errComputeTeeRefused
	}
	return broker, nil
}

// Keep private assembly fail closed even for a caller that bypasses the engine's constructor.
func (self *computeTeeBroker) ready() bool {
	return self != nil && self.adapter != nil && self.account != nil && self.account.policy != nil && self.canSettle()
}

// Recovery needs account history and a billing authority, never an adapter that can submit a call.
func (self *computeTeeBroker) canSettle() bool {
	if self == nil || self.now == nil || self.account == nil ||
		self.account.store == nil || self.account.settings == nil || self.authority == nil ||
		self.operations == nil {
		return false
	}
	if _, ok := self.account.store.(computeTeeAccountHistory); !ok {
		return false
	}
	return self.settings.Validate() == nil
}

// Compare with the account's newest verified policy, including during a policy rotation. A
// declaration missing any streaming field or naming another codec cannot use this adapter.
func (self *computeTeeBroker) authorized(ctx context.Context, request computeTeeRequest) (computeTeeTerms, bool) {
	var empty computeTeeTerms
	if ctx.Err() != nil || request.networkId == (sidecar.Id{}) || request.sidecarId == (sidecar.Id{}) ||
		request.requestId == (sidecar.Id{}) || request.catalogVersion == 0 {
		return empty, false
	}
	name, err := sidecar.InferParseModelName(request.model, sidecar.DefaultInferSettings())
	if err != nil || name.IsAlias() || name.Provider != string(ComputeProviderIdChutes) {
		return empty, false
	}
	terms, err := self.authority.authorize(ctx, request)
	if err != nil || terms.request != request || terms.account != self.account.account() || !terms.account.valid() ||
		!computePrepareTokenValid(terms.contractId, self.settings.IdMaxByteCount) ||
		!computePrepareTokenValid(terms.billingScope, self.settings.IdMaxByteCount) ||
		terms.contextWindow <= 0 || terms.maxOutput <= 0 || terms.cachedPrice < 0 ||
		terms.inputPrice < terms.cachedPrice || terms.outputPrice < 0 || terms.reserveUnits <= 0 ||
		terms.route != self.adapter.route() {
		return empty, false
	}
	policy := self.account.policy()
	if policy == nil || policy.Version == 0 || terms.policyVersion != policy.Version || terms.until.After(policy.NotAfter()) {
		return empty, false
	}
	provider := policy.Provider(name.Provider)
	if provider == nil {
		return empty, false
	}
	if route, ok := computeTeeRouteOf(provider, provider.ProviderModelId(name.Model)); !ok || route != terms.route {
		return empty, false
	}
	// Strip process-local monotonic readings from values compared after a durable round trip.
	terms.until = terms.until.UTC()
	now := self.now()
	return terms, ctx.Err() == nil && !now.IsZero() && now.Before(terms.until)
}

// The route provider's signed line pins for the model whose provider model id is modelId (Chutes: its chute_id): its
// instance list, its {model} segment that id, its invoke route and its envelope. False where the line has no transport,
// names another binding scheme or no envelope, lacks an endpoint or one of the streaming form's four invoke headers, or
// pins no model under modelId.
func computeTeeRouteOf(provider *sidecar.ComputePolicyProvider, modelId string) (computeTeeRoute, bool) {
	var none computeTeeRoute
	if provider == nil || provider.Transport == nil || modelId == "" ||
		!slices.ContainsFunc(provider.Models, func(model *sidecar.ComputePolicyModel) bool {
			return model != nil && model.ProviderModelId == modelId
		}) {
		return none, false
	}
	transport := provider.Transport
	list := transport.InstanceList
	list.Path = strings.Replace(list.Path, "{model}", modelId, 1)
	if transport.BindingScheme != sidecar.ComputePolicySchemeChutesE2e || transport.Envelope == "" || list.Host == "" ||
		list.Path == "" || transport.Invoke.Host == "" || transport.Invoke.Path == "" {
		return none, false
	}
	required := []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"}
	if len(transport.InvokeHeaders) != len(required) {
		return none, false
	}
	for _, header := range required {
		if !slices.Contains(transport.InvokeHeaders, header) {
			return none, false
		}
	}
	return computeTeeRoute{modelId: modelId, instances: list, invoke: transport.Invoke, envelope: transport.Envelope}, true
}

// What one prepare committed: the copied instances, the grants' common expiry on the broker's clock, and the signed
// policy version their admission read.
type computeTeePrepared struct {
	instances     []*ComputeInstanceKey
	expires       time.Time
	policyVersion uint64
}

// The broker never chooses the instance or infers coverage of the device's independently verified
// list. Publish no answer until the complete, bounded and copied batch is durably committed.
func (self *computeTeeBroker) prepare(ctx context.Context, request computeTeeRequest) (computeTeePrepared, error) {
	var refused computeTeePrepared
	if !self.ready() {
		return refused, errComputeTeeRefused
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.PrepareTimeout)
	defer cancel()
	terms, ok := self.authorized(ctx, request)
	if !ok {
		return refused, errComputeTeeRefused
	}
	deadline := self.sendUntil(ctx, terms, terms.until)
	if deadline.IsZero() {
		return refused, errComputeTeeRefused
	}
	raw, until, err := self.adapter.instanceKeys(ctx, terms.route, deadline, self.settings.Instances)
	if err != nil || len(raw) == 0 || ctx.Err() != nil || until.IsZero() {
		return refused, errComputeTeeRefused
	}
	instances, err := copyComputePrepareInstances(raw, self.settings.Instances)
	if err != nil {
		return refused, errComputeTeeRefused
	}
	if deadline.Before(until) {
		until = deadline
	}
	until = until.UTC()
	issued := self.now().UTC()
	if issued.IsZero() || !issued.Before(until) {
		return refused, errComputeTeeRefused
	}
	var grants []computeTeeGrant
	for _, instance := range instances {
		keyHash := sha256.Sum256(instance.E2ePublicKey)
		for _, nonce := range instance.Nonces {
			pick := computeTeePick{terms: terms, instance: instance.InstanceId, nonceHash: sha256.Sum256([]byte(nonce))}
			grants = append(grants, computeTeeGrant{pick: pick, keyHash: keyHash, issued: issued, expires: until})
		}
	}
	if current, ok := self.authorized(ctx, request); !ok || current != terms || self.operations.issue(ctx, grants) != nil {
		return refused, errComputeTeeRefused
	}
	current, ok := self.authorized(ctx, request)
	now := self.now()
	if !ok || current != terms || now.Before(issued) || !now.Before(until) {
		return refused, errComputeTeeRefused
	}
	return computeTeePrepared{instances: instances, expires: until, policyVersion: terms.policyVersion}, nil
}

// Bound both sends by the earliest live authority. A blocking admission check can outlast the gate
// that preceded it. Check the clock again and pass the resulting cutoff to the pinned adapter.
func (self *computeTeeBroker) sendUntil(ctx context.Context, terms computeTeeTerms, until time.Time) time.Time {
	policy := self.account.policy()
	if policy == nil || policy.Version != terms.policyVersion {
		return time.Time{}
	}
	start := self.now()
	gate := self.account.gate.eligibleUntil(ctx, policy, policy.Provider(string(ComputeProviderIdChutes)))
	if gate.IsZero() {
		return time.Time{}
	}
	if gate.Before(until) {
		until = gate
	}
	current, ok := self.authorized(ctx, terms.request)
	now := self.now()
	if !ok || current != terms || now.Before(start) || !now.Before(until) {
		return time.Time{}
	}
	return until
}

// Only a locked, matching grant may cross the durable consumption point. Every subsequent check
// samples the clock again before spending capacity or dispatching.
func (self computeTeePick) valid(grant computeTeeGrant, now time.Time) bool {
	return grant.pick == self && grant.keyHash != ([sha256.Size]byte{}) && !grant.issued.IsZero() &&
		!now.Before(grant.issued) && now.Before(grant.expires) && !grant.expires.After(self.terms.until)
}

// Guaranteed coverage of the full declared model, independent of device maxima.
func (self computeTeeTerms) hold() (int64, error) {
	return model.ComputeWorstCase(self.contextWindow, self.maxOutput, self.inputPrice, self.outputPrice)
}
