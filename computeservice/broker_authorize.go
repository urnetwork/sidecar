// POST compute/v1/infer/authorize (DESIGN-COMPUTE §6.6's step 2, IC-17, R-PROV-7, D-INFER-5, D-PROV-5, compute-1;
// INFER-M12-04): a direct call's btauth/1 headers, signed by the spending hotkey K_P for a body the broker never sees,
// only its hash. The device proposes a nonce from the broker's clock; the broker holds the declared model's worst case
// and signs once every check passes, in this order, so a refusal holds nothing and signs nothing:
//
//  1. the request whole: a canonical name of a remote provider, a 16-byte request id, an agent id of 16 bytes or none, a
//     32-byte body hash and a nonce (invalid, reason request);
//  2. the newest verified compute policy the broker holds (ComputeEngineDeps.Policy, ATTEST's fetcher on the block):
//     none is unavailable, since no direct line means no target to sign for;
//  3. the catalog version the request names, current or the previous within its grace (computeCatalogAt:
//     catalog_stale), and a direct model of that version at the name's effort (model_refused, reason catalog);
//  4. the provider's adapter, enabled and gated (capacity, reason provider), and the target, host and receiver the
//     policy's direct line pins for the model, which the adapter makes from the policy alone (model_refused, reason
//     policy): the broker signs for nothing else;
//  5. the network's assurance_floor and providers from the caller's verified projection, which a model labeled none
//     must meet (model_refused naming the rule, floor or provider); on Community, which has no projection, §16.5's
//     defaults, floor none and every provider, the network's compute block binding on its devices alone (D-CACL-9);
//  6. K_P's signer and hotkey (capacity, reason signer), and the provider's lookups: one that failed within
//     DirectLookupFailingHold gets no new call (capacity, reason lookup);
//  7. the nonce: within DirectNonceMaxSkew of the broker's clock (invalid, reason nonce), then unused under K_P in the
//     last DirectNonceReuseWindow, taken here once (invalid, reason nonce_reused);
//  8. a retry of the request, the same network's same request id: its earlier nonce's window must have passed (held,
//     with the time it passes) and the provider's lookup must answer it unknown, which releases its hold; in progress,
//     finished or charged already, a call since settled and forgotten among them, is invalid, reason served, and a
//     lookup that fails capacity, reason lookup (§6.6's retries);
//  9. the settlement key (unavailable where the vault's file does not read);
//  10. BAL's provider pause (§44.7), then its direct hold against the balance and a budget reservation
//     up to the provider's costliest worst case in every applicable budget, the exposure rule, and the operation row
//     committed (§9.7), refusals answered insufficient_quota (balance, budget, held) or capacity; until BAL-M12-21's
//     script lands the ledger refuses the path and every authorization answers capacity, reason ledger. On Community
//     the hold counts to the network's owner, untagged, under §16.5's default budgets alone (D-CACL-9);
//  11. the call's record in {cmpd_<k_p>} before anything is signed: its hash by nonce for DirectHashTtl, its operation
//     key, network, sidecar, request id, name and catalog version by nonce in the in-flight index compute_direct_settle
//     reads, and the request's newest nonce, for DirectCallTtl, so a broker stopped after signing leaves every
//     liability findable by nonce;
//  12. the signature over btauth/1's eight lines, and the settlement tag under the epoch's key; a signer that fails
//     releases the hold and forgets the record. One that refuses the nonce, which came within its skew and is past it
//     by now, answers as step 7 does (invalid, reason nonce), so the device asks once more under a new one.
//
// The answer carries the six headers, the method and target they sign, the operation key, the settlement tag and its
// epoch, and the broker's clock. The hash and the nonce live only in {cmpd_<k_p>}: never in a log line, a metric, an
// error or the operation row (compute-1). Q-BAL-16 is the owner's (a) (QD-1678, replacing QD-1260's (b)): a costlier
// model served past the reservation is charged to the network, past its budgets, and URnetwork absorbs nothing; BAL's
// script holds the network's exposure, how far its open direct calls may run past their reservations, within $5.
//
// Safe for concurrent use: the per-request work runs on the request's goroutine, the settlement keys are read under
// their source's lock, and every shared step is one Redis call or the ledger's script.

package computeservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The slug of this device's own models, which no remote path serves: the root's computeLocalProvider.
const computeLocalProviderSlug = "local"

// The reasons the route's refusals name, from closed sets: identifiers.
const (
	// invalid: the request is not whole.
	ComputeDirectInvalidRequest = "request"
	// invalid: the nonce is further from the broker's clock than DirectNonceMaxSkew.
	ComputeDirectInvalidNonce = "nonce"
	// invalid: K_P signed the nonce within DirectNonceReuseWindow.
	ComputeDirectInvalidNonceReused = "nonce_reused"
	// invalid: a retry of a request the provider is serving or served under its earlier nonce.
	ComputeDirectInvalidServed = "served"
	// model_refused: the catalog version names no direct model of that name and effort.
	ComputeDirectRefusedCatalog = "catalog"
	// model_refused: the policy's direct line pins no target, host or receiver for the model.
	ComputeDirectRefusedPolicy = "policy"
	// The broker distinguishes an unanswered pause from the signed stop (§44.6–7).
	ComputeDirectRefusedPaused  = "provider_paused"
	ComputeDirectRefusedStopped = "provider_stopped"
	// capacity: the provider's adapter is not enabled or gated here.
	ComputeDirectCapacityProvider = "provider"
	// capacity: K_P's signer is not installed, holds no hotkey for the provider, or did not sign.
	ComputeDirectCapacitySigner = "signer"
	// capacity: the provider's usage lookups are failing.
	ComputeDirectCapacityLookup = "lookup"
	// capacity: BAL's direct hold path has not landed (BAL-M12-21), or the provider's costliest worst case is not known.
	ComputeDirectCapacityLedger = "ledger"
	// held: the request's earlier nonce is still within the provider's window.
	ComputeDirectHeldWindow = "window"
)

// What BAL's ledger holds for one direct call (§9.7's direct row).
type ComputeDirectHoldRequest struct {
	NetworkId sidecar.Id
	// The device's request id, the operation's subject.
	RequestId sidecar.Id
	SidecarId sidecar.Id
	AgentId   *sidecar.Id
	// The member it counts to: an untagged sidecar's, on Community the network's owner (D-CACL-9), or an agents'
	// enclave's sponsor (§9.4); nil for any other tagged one.
	MemberId *sidecar.Id
	Tagged   bool
	// An agents' enclave's other incarnations this month, whose spend its own budget counts too; nil for any other
	// caller.
	IncarnationIds []sidecar.Id
	// The network's policy's budget rows that bind the caller (C§16.4).
	PolicyBudgets []*protocol.AclComputeBudgetRow
	// The model, <provider>-<model>, and the catalog version that priced it.
	CatalogId      string
	CatalogVersion int64
	Provider       ComputeProviderCode
	// When the provider's prices and aliases the hold read were read, Unix milliseconds: the catalog version's hourly
	// exposure read, which the row records so a later read counts only for later calls (§9.7).
	PriceRead int64
	// The balance hold: the declared model's worst case at the version's prices.
	HoldNanoUsd int64
	// The provider's costliest worst case over its whole list: the most a budget reservation takes, and what the
	// exposure rule charges each open direct call of the network at (§9.7).
	CostliestNanoUsd int64
}

// What the ledger answered.
type ComputeDirectHoldAnswer struct {
	// Held, its row committed and the hold confirmed: the headers may be signed now.
	Admitted bool
	// The call's operation key.
	OpKey sidecar.Id
	// Why not.
	Refusal *ComputeRefusal
}

// BAL's direct calls (§9.7, D-BAL-15; BAL-M12-21; Q-BAL-16 by the owner, QD-1678): the hold, its reservation and the
// exposure rule in the network's one script, the operation row before the headers, the release a retry's unknown
// lookup makes, and the settlement, which charges the network the provider's whole charge, the mismatch flags and the
// refusal of a flagged network's direct calls (§9.11). A refusal is an answer, never an error; an error means the
// ledger could not say, and nothing is signed. Safe for concurrent use.
type ComputeDirectLedger interface {
	Hold(ctx context.Context, request *ComputeDirectHoldRequest) (*ComputeDirectHoldAnswer, error)
	Release(ctx context.Context, networkId sidecar.Id, opKey sidecar.Id) (controller.ComputeReleaseState, error)
	// The settlement's calls (INFER-M12-05; broker_direct_settle.go).
	ComputeDirectSettleLedger
}

// BAL's ledger over an Env.
type envComputeDirectLedger struct {
	env      operator.Env
	settings *model.ComputeLedgerSettings
}

// The real ledger over env, under the ledger's settings.
func NewComputeDirectLedger(env operator.Env, settings *model.ComputeLedgerSettings) ComputeDirectLedger {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return &envComputeDirectLedger{env: env, settings: settings}
}

// See ComputeDirectLedger: controller.ComputeHold on the direct path, which BAL-M12-21's script takes; until it lands
// the ledger refuses the path (model.ErrComputeHoldPathUnbuilt), never holds it some other way.
func (self *envComputeDirectLedger) Hold(ctx context.Context, request *ComputeDirectHoldRequest) (*ComputeDirectHoldAnswer, error) {
	budgets := computeCountedBudgets(self.settings)
	lines, err := (&computeCallBudgets{
		networkId: request.NetworkId,
		caller: &model.ComputeBudgetCaller{
			SidecarId: request.SidecarId, AgentId: request.AgentId, Tagged: request.Tagged,
		},
		memberId:       request.MemberId,
		policy:         request.PolicyBudgets,
		incarnationIds: request.IncarnationIds,
	}).lines(self.settings)
	if err != nil {
		return nil, err
	}
	catalogId := request.CatalogId
	catalogVersion := request.CatalogVersion
	priceRead := request.PriceRead
	answer, err := controller.ComputeHold(self.env, ctx, self.settings, &controller.ComputeHoldRequest{
		NetworkId:      request.NetworkId,
		Kind:           model.ComputeChargeKindInference,
		Path:           model.ComputeHoldPathDirect,
		SubjectRef:     request.RequestId,
		SidecarId:      request.SidecarId,
		AgentId:        request.AgentId,
		MemberId:       request.MemberId,
		CatalogId:      &catalogId,
		CatalogVersion: &catalogVersion,
		Provider:       int16(request.Provider),
		PriceRead:      &priceRead,
		HoldNanoUsd:    request.HoldNanoUsd,
		ReserveNanoUsd: request.CostliestNanoUsd,
		Lines:          lines,
		Budgets:        budgets,
	})
	if err != nil {
		return nil, err
	}
	result := &ComputeDirectHoldAnswer{Admitted: answer.Admitted, OpKey: answer.OpKey}
	if answer.Refusal != nil {
		result.Refusal = computeLedgerRefusal(answer.Refusal)
	}
	return result, nil
}

// See ComputeDirectLedger.
func (self *envComputeDirectLedger) Release(ctx context.Context, networkId sidecar.Id, opKey sidecar.Id) (controller.ComputeReleaseState, error) {
	return controller.ComputeRelease(self.env, ctx, self.settings, networkId, opKey)
}

// Where the route reaches a provider's adapter: the engine's registry, or a test's.
type computeDirectProviders interface {
	Enabled(ctx context.Context, id ComputeProviderId) (ComputeProvider, error)
}

// A test's seams for the direct authorization, set on ComputeEngineDeps.testDirect.
type computeDirectTestDeps struct {
	// The providers' adapters in place of the registry's.
	providers computeDirectProviders
	// The caller's compute rows in place of its snapshot's; nil reads the snapshot.
	rows func(caller *ComputeCaller) (*protocol.AclComputeRows, bool)
	// The settlement key file in place of the vault's.
	settlementKeyFile []byte
}

// The direct authorization on one engine.
type computeDirectAuthorize struct {
	engine *ComputeEngine
	keys   *computeSettlementKeySource
}

// The engine's direct authorization.
func newComputeDirectAuthorize(engine *ComputeEngine) *computeDirectAuthorize {
	return &computeDirectAuthorize{engine: engine, keys: &computeSettlementKeySource{engine: engine}}
}

// The ledger: the deps', else BAL's over the engine's Env, read at use since the Env may be the process's global one.
func (self *computeDirectAuthorize) ledger() ComputeDirectLedger {
	if self.engine.deps.DirectLedger != nil {
		return self.engine.deps.DirectLedger
	}
	return NewComputeDirectLedger(self.engine.Env(), self.engine.brokerSettings().ledger())
}

// The adapters: a test's, else the engine's registry.
func (self *computeDirectAuthorize) providers() computeDirectProviders {
	if test := self.engine.deps.testDirect; test != nil && test.providers != nil {
		return test.providers
	}
	return self.engine.providers
}

// The caller's compute block rows as its verified projection holds them (nil before the network's compute_policy feature
// or without a block: §16.5's defaults), and false where the caller carries no projection to read. A Community caller
// has none to read and takes the defaults, whatever a test's rows say (D-CACL-9).
func (self *computeDirectAuthorize) rows(caller *ComputeCaller) (*protocol.AclComputeRows, bool) {
	if caller != nil && caller.Community {
		return nil, true
	}
	if test := self.engine.deps.testDirect; test != nil && test.rows != nil {
		return test.rows(caller)
	}
	if caller == nil || caller.Snapshot == nil || caller.Snapshot.Acl == nil {
		return nil, false
	}
	return caller.Snapshot.Acl.ComputeRows(), true
}

// The network's floor and providers for the model gate, §16.5's defaults where rows set none (CO-18).
func computeDirectNetworkModels(rows *protocol.AclComputeRows) *sidecar.ComputeNetworkModels {
	network := sidecar.DefaultComputeNetworkModels()
	if rows == nil {
		return network
	}
	switch rows.GetAssuranceFloor() {
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_NONE:
		network.Floor = sidecar.ComputeLabelNone
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_AP:
		network.Floor = sidecar.ComputeLabelAp
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_A1:
		network.Floor = sidecar.ComputeLabelA1
	case protocol.ComputeAssurance_COMPUTE_ASSURANCE_A2:
		network.Floor = sidecar.ComputeLabelA2
	}
	network.Tiers = sidecar.ComputeRowsTiers(rows)
	if rows.Providers != nil {
		network.Providers = slices.Clone(rows.GetProviders())
	}
	return network
}

// One authorization's request as checked.
type computeDirectCall struct {
	name       *sidecar.InferModelName
	requestId  sidecar.Id
	agentId    *sidecar.Id
	bodySha256 []byte
	nonce      int64
}

// The request whole, or invalid naming request.
func computeDirectParse(parsed *protocol.InferAuthorizeRequest, inferSettings *sidecar.InferSettings) (*computeDirectCall, *ComputeRefusal) {
	invalid := &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidRequest}
	name, err := sidecar.InferParseModelName(parsed.GetModel(), inferSettings)
	if err != nil || name.IsAlias() || name.Provider == computeLocalProviderSlug {
		return nil, invalid
	}
	requestId, err := sidecar.IdFromBytes(parsed.GetRequestId())
	if err != nil {
		return nil, invalid
	}
	var agentId *sidecar.Id
	if 0 < len(parsed.GetAgentId()) {
		id, err := sidecar.IdFromBytes(parsed.GetAgentId())
		if err != nil {
			return nil, invalid
		}
		agentId = &id
	}
	if len(parsed.GetBodySha256()) != sha256.Size || parsed.GetNonce() <= 0 {
		return nil, invalid
	}
	return &computeDirectCall{
		name:       name,
		requestId:  requestId,
		agentId:    agentId,
		bodySha256: slices.Clone(parsed.GetBodySha256()),
		nonce:      parsed.GetNonce(),
	}, nil
}

// The version's direct model of name at its effort, or nil.
func computeDirectCatalogModel(version *ComputeCatalogVersion, name *sidecar.InferModelName) *protocol.InferCatalogModel {
	for _, catalogModel := range version.Answer.GetModels() {
		if catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT ||
			catalogModel.GetProvider() != name.Provider || catalogModel.GetModel() != name.Model {
			continue
		}
		if !slices.Contains(catalogModel.GetEfforts(), string(name.Effort)) {
			return nil
		}
		return catalogModel
	}
	return nil
}

// The provider's costliest worst case: the newest version's hourly read where it names the provider, else the named
// version's, never below the declared model's; false where neither names it.
func (self *computeDirectAuthorize) costliest(ctx context.Context, named *ComputeCatalogVersion, provider ComputeProviderId, declared int64) (int64, int64, bool) {
	exposure, exposureTime := named.Exposure(provider), named.ExposureTime
	if versions, err := self.engine.catalog.newest(ctx, named.Version); err == nil && 0 < len(versions) {
		if newest := versions[0].Exposure(provider); newest != nil {
			exposure, exposureTime = newest, versions[0].ExposureTime
		}
	}
	if exposure == nil {
		return 0, 0, false
	}
	return max(exposure.WorstCaseNanoUsd, declared), exposureTime.UnixMilli(), true
}

// Registers the route.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteInferAuthorize: serveComputeInferAuthorize,
	})
}

// POST /v1/infer/authorize. See the file header.
func serveComputeInferAuthorize(request *ComputeRequest) {
	request.Engine().direct.serve(request)
}

// See the file header.
func (self *computeDirectAuthorize) serve(request *ComputeRequest) {
	engine := self.engine
	settings := engine.brokerSettings()
	caller := request.Caller
	if caller == nil {
		request.Unavailable()
		return
	}
	parsed := &protocol.InferAuthorizeRequest{}
	if !request.ReadMessage(parsed) {
		return
	}
	call, refusal := computeDirectParse(parsed, settings.infer())
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	if refusal := engine.paymentPause(request.Ctx); refusal != nil {
		request.Refuse(refusal)
		return
	}
	// 2: the policy, read once for the request
	var policy *sidecar.ComputePolicy
	if engine.deps.Policy != nil {
		policy = engine.deps.Policy()
	}
	if policy == nil {
		request.Unavailable()
		return
	}
	// 3: the catalog version and its direct model
	version, refusal := engine.computeCatalogAt(request.Ctx, parsed.GetCatalogVersion())
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	offer, refusal := self.offer(request.Ctx, caller, policy, version, call.name, parsed.GetModel())
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	target, signer, hotkey, flights := offer.target, offer.signer, offer.hotkey, offer.flights
	providerId, providerCode := offer.providerId, offer.providerCode
	// 7: the nonce, within its skew, then once
	now := request.Now()
	skew := time.Unix(0, call.nonce).Sub(now)
	if settings.DirectNonceMaxSkew < skew || skew < -settings.DirectNonceMaxSkew {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidNonce})
		return
	}
	taken, err := flights.takeNonce(request.Ctx, call.nonce)
	if err != nil {
		request.Unavailable()
		return
	}
	if !taken {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidNonceReused})
		return
	}
	// 8: a retry of the request
	if refusal := self.retire(request, flights, offer.adapter, caller.NetworkId, call, now); refusal != nil {
		request.Refuse(refusal)
		return
	}
	// 9: the settlement key
	keys, err := self.keys.current()
	if err != nil {
		engine.alarm("settlement_key", "the settlement key does not read, so no direct call is authorized")
		request.Unavailable()
		return
	}
	// 10: the hold, its input at a cache write's price where that passes the input's (entry 25 §50.11)
	hold, refusal := self.holdOf(request.Ctx, caller.NetworkId, version, offer)
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	incarnationIds, ok := computeEnclaveIncarnationIds(caller, now)
	if !ok {
		request.Unavailable()
		return
	}
	if refusal := engine.paymentPause(request.Ctx); refusal != nil {
		request.Refuse(refusal)
		return
	}
	held, err := self.ledger().Hold(request.Ctx, &ComputeDirectHoldRequest{
		NetworkId:        caller.NetworkId,
		RequestId:        call.requestId,
		SidecarId:        caller.SidecarId,
		AgentId:          call.agentId,
		MemberId:         caller.ChargedMemberId(),
		Tagged:           caller.Tagged(),
		IncarnationIds:   incarnationIds,
		PolicyBudgets:    computePolicyBudgets(caller, now),
		CatalogId:        call.name.Provider + "-" + call.name.Model,
		CatalogVersion:   int64(version.Version),
		Provider:         providerCode,
		PriceRead:        hold.priceRead,
		HoldNanoUsd:      hold.nanoUsd,
		CostliestNanoUsd: hold.costliestNanoUsd,
	})
	switch {
	case errors.Is(err, model.ErrComputeHoldPathUnbuilt):
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityLedger, RetryAfter: settings.DirectCapacityRetryAfter})
		return
	case err != nil:
		request.Unavailable()
		return
	case held.Refusal != nil:
		request.Refuse(held.Refusal)
		return
	case !held.Admitted:
		request.Unavailable()
		return
	}
	opKey := held.OpKey
	request.NoteRowIds(opKey)
	release := func() {
		// a failed release leaves the row open, which compute_op_recover releases at no charge
		self.ledger().Release(context.WithoutCancel(request.Ctx), caller.NetworkId, opKey)
	}
	// 11: the record, before anything is signed
	record := &computeDirectRecord{
		OpKey:          opKey.String(),
		NetworkId:      caller.NetworkId.String(),
		SidecarId:      caller.SidecarId.String(),
		RequestId:      call.requestId.String(),
		Provider:       string(providerId),
		Model:          parsed.GetModel(),
		CatalogVersion: version.Version,
	}
	barrierKey := sidecar.EvsKeyId(opKey)
	testHookBarrier(BarrierComputeDirectRecordBefore, barrierKey)
	err = flights.record(request.Ctx, call.nonce, call.bodySha256, record, caller.NetworkId, call.requestId)
	testHookBarrier(BarrierComputeDirectRecordAfter, barrierKey)
	if err != nil {
		release()
		request.Unavailable()
		return
	}
	// 12: the signature and the tag
	message, err := computeBtauthMessage(hotkey.Scheme, target.Method, target.Path, call.bodySha256, call.nonce, hotkey.Ss58, target.ReceiverHotkey)
	var signature []byte
	if err == nil {
		testHookBarrier(BarrierComputeDirectSignBefore, barrierKey)
		if refusal := engine.paymentPause(request.Ctx); refusal != nil {
			release()
			flights.forget(context.WithoutCancel(request.Ctx), call.nonce, caller.NetworkId, call.requestId)
			request.Refuse(refusal)
			return
		}
		signature, err = signer.SignBtauth(request.Ctx, providerId, message, &ComputeHotkeySpend{RequestId: opKey, NanoUsd: hold.nanoUsd})
		testHookBarrier(BarrierComputeDirectSignAfter, barrierKey)
	}
	var signed *computeBtauthSigned
	if err == nil {
		signed, err = computeBtauthHeaders(hotkey, target.ReceiverHotkey, call.nonce, signature)
	}
	epoch := keys.epoch(now)
	var tag []byte
	if err == nil {
		tag, err = keys.tag(epoch, opKey[:], call.bodySha256, call.nonce, hotkey.PublicKey)
	}
	if err != nil {
		release()
		flights.forget(context.WithoutCancel(request.Ctx), call.nonce, caller.NetworkId, call.requestId)
		if errors.Is(err, GammaSignerNonceRefused) {
			request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidNonce})
			return
		}

		engine.log.Warningf("[compute] a %s call was not signed, at no charge: %v", providerId, err)
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacitySigner, RetryAfter: settings.DirectCapacityRetryAfter})
		return
	}
	request.Reply(&protocol.InferAuthorizeAnswer{
		Headers: &protocol.InferBtauthHeaders{
			Version:   signed.version,
			Hotkey:    signed.hotkey,
			Receiver:  signed.receiver,
			Nonce:     signed.nonce,
			Crypto:    signed.crypto,
			Signature: signed.signature,
		},
		Method:          target.Method,
		Target:          target.Path,
		OpKey:           opKey.Bytes(),
		SettlementTag:   tag,
		SettlementEpoch: epoch,
		BrokerTimeMs:    request.Now().UnixMilli(),
	})
}

// One direct model as a caller may be let through to it now (steps 3 to 6 of the file header): what the steps after
// them hold, sign and record by.
type computeDirectOffer struct {
	catalogModel *protocol.InferCatalogModel
	providerId   ComputeProviderId
	providerCode ComputeProviderCode
	adapter      ComputeProvider
	target       *ComputeDirectTarget
	rows         *protocol.AclComputeRows
	signer       ComputeHotkeySigner
	hotkey       *ComputeHotkey
	flights      *computeDirectFlights
}

// Steps 3 to 6 for model, which name was read from, in version and under policy: the offer, else the refusal. It writes nothing, so
// the answer whether credit can be spent (inference_sales.go) asks it as a call does.
func (self *computeDirectAuthorize) offer(ctx context.Context, caller *ComputeCaller, policy *sidecar.ComputePolicy, version *ComputeCatalogVersion, name *sidecar.InferModelName, model string) (*computeDirectOffer, *ComputeRefusal) {
	engine := self.engine
	settings := engine.brokerSettings()
	catalogModel := computeDirectCatalogModel(version, name)
	if catalogModel == nil {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedCatalog}
	}
	providerId := ComputeProviderId(name.Provider)
	providerCode, known := ComputeProviderCodeOf(providerId)
	if !known {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedCatalog}
	}
	// 4: the adapter and the policy's target
	adapter, err := self.providers().Enabled(ctx, providerId)
	if err != nil {
		return nil, &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityProvider, RetryAfter: settings.DirectCapacityRetryAfter}
	}
	adapterTarget, err := adapter.DirectTarget(name.Model)
	if err != nil || adapterTarget == nil {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedPolicy}
	}
	// what is signed is the policy's: an adapter's method and path the policy does not list, or a host or receiver
	// other than the policy's, is signed for by no one
	target, err := computeDirectTargetFromPolicy(policy, providerId, name.Model, adapterTarget.Method, adapterTarget.Path)
	if err != nil || adapterTarget.Provider != providerId || adapterTarget.Host != target.Host ||
		adapterTarget.ReceiverHotkey != target.ReceiverHotkey {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedPolicy}
	}
	// 5: the network's floor and providers
	rows, ok := self.rows(caller)
	if !ok {
		return nil, NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if slices.Contains(rows.GetDirectStopped(), name.Provider) {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedStopped}
	}
	gate := sidecar.NewComputeModelGate(computeDirectNetworkModels(rows), nil, settings.infer())
	if err := gate.Allows(model, sidecar.ComputeLabelNone); err != nil {
		reason := string(sidecar.ComputeModelRuleFloor)
		var refused *sidecar.ComputeModelRefusedError
		if errors.As(err, &refused) {
			reason = string(refused.Rule)
		}
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: reason}
	}
	if !computeEnclaveInfers(caller, model, engine.clock.Now()) {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedRule}
	}
	// 6: K_P and the provider's lookups
	signer := engine.deps.HotkeySigner
	if signer == nil {
		return nil, &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacitySigner, RetryAfter: settings.DirectCapacityRetryAfter}
	}
	hotkey, err := signer.Hotkey(providerId)
	if err != nil || hotkey == nil || len(hotkey.PublicKey) == 0 || !slices.Contains(computeBtauthSchemes, hotkey.Scheme) ||
		!computeBtauthLineText(hotkey.Ss58) {
		return nil, &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacitySigner, RetryAfter: settings.DirectCapacityRetryAfter}
	}
	flights := &computeDirectFlights{engine: engine, hotkey: hotkey.PublicKey, settings: settings}
	failing, err := flights.lookupFailing(ctx)
	if err != nil {
		return nil, NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if failing {
		return nil, &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityLookup, RetryAfter: settings.DirectLookupFailingHold}
	}
	return &computeDirectOffer{
		catalogModel: catalogModel,
		providerId:   providerId,
		providerCode: providerCode,
		adapter:      adapter,
		target:       target,
		rows:         rows,
		signer:       signer,
		hotkey:       hotkey,
		flights:      flights,
	}, nil
}

// What one direct call of an offer holds.
type computeDirectHold struct {
	// the declared model's worst case, and the provider's costliest
	nanoUsd          int64
	costliestNanoUsd int64
	priceRead        int64
}

// Step 10 up to the hold itself: what a call of offer holds of networkId's balance, else the refusal, which a provider
// paused for the network answers too. It writes nothing.
func (self *computeDirectAuthorize) holdOf(ctx context.Context, networkId sidecar.Id, version *ComputeCatalogVersion, offer *computeDirectOffer) (*computeDirectHold, *ComputeRefusal) {
	settings := self.engine.brokerSettings()
	catalogModel := offer.catalogModel
	declared, err := model.ComputeWorstCase(catalogModel.GetContextWindow(), catalogModel.GetMaxOutput(),
		computeCatalogWorstInputPrice(catalogModel), catalogModel.GetOutputNanoUsdPerMillion())
	if err != nil {
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedCatalog}
	}
	costliest, priceRead, ok := self.costliest(ctx, version, offer.providerId, declared)
	if !ok {
		return nil, &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityLedger, RetryAfter: settings.DirectCapacityRetryAfter}
	}
	allowed, err := self.ledger().DirectAllowed(ctx, networkId, offer.providerCode)
	switch {
	case errors.Is(err, model.ErrComputeHoldPathUnbuilt):
		return nil, &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityLedger, RetryAfter: settings.DirectCapacityRetryAfter}
	case err != nil:
		return nil, NewComputeRefusal(ComputeRefusalUnavailable)
	case !allowed:
		return nil, &ComputeRefusal{Code: ComputeRefusalModelRefused, Reason: ComputeDirectRefusedPaused}
	}
	return &computeDirectHold{nanoUsd: declared, costliestNanoUsd: costliest, priceRead: priceRead}, nil
}

// Step 8 (see the file header): nil where no earlier authorization of the request stands or its hold was released;
// else the refusal.
func (self *computeDirectAuthorize) retire(request *ComputeRequest, flights *computeDirectFlights, adapter ComputeProvider, networkId sidecar.Id, call *computeDirectCall, now time.Time) *ComputeRefusal {
	settings := flights.settings
	earlierNonce, found, err := flights.requestNonce(request.Ctx, networkId, call.requestId)
	if err != nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if !found || earlierNonce == call.nonce {
		return nil
	}
	if earlierNonce == computeDirectServedNonce {
		return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidServed}
	}
	record, found, err := flights.call(request.Ctx, earlierNonce)
	if err == nil && !found {
		// one whose lookups failed is pending, its hold as open as one in flight
		record, found, err = flights.pendingCall(request.Ctx, earlierNonce)
	}
	if err != nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if !found {
		// a settlement or another retry of the request may have come between the two reads: what the pointer says now
		// is judged in its place
		named, stands, err := flights.requestNonce(request.Ctx, networkId, call.requestId)
		if err != nil {
			return NewComputeRefusal(ComputeRefusalUnavailable)
		}
		if stands && named != earlierNonce {
			return self.retire(request, flights, adapter, networkId, call, now)
		}
		// gone past its life: compute_op_recover and compute_direct_settle hold its row
		return nil
	}
	windowEnd := time.Unix(0, earlierNonce).Add(settings.DirectProviderWindow)
	if now.Before(windowEnd) {
		return &ComputeRefusal{Code: ComputeRefusalHeld, Reason: ComputeDirectHeldWindow, RetryAfter: windowEnd.Sub(now)}
	}
	bodySha256, _, err := flights.hash(request.Ctx, earlierNonce)
	if err != nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	lookupCtx, cancel := context.WithTimeout(request.Ctx, settings.DirectLookupTimeout)
	usage, err := adapter.DirectUsage(lookupCtx, []byte(strconv.FormatInt(earlierNonce, 10)), bodySha256)
	cancel()
	if err != nil || usage == nil {
		flights.markLookupFailing(request.Ctx)
		return &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityLookup, RetryAfter: settings.DirectLookupFailingHold}
	}
	switch usage.State {
	case ComputeUsageUnknown:
		opKey, err := sidecar.ParseId(record.OpKey)
		if err != nil {
			return NewComputeRefusal(ComputeRefusalUnavailable)
		}
		state, err := self.ledger().Release(request.Ctx, networkId, opKey)
		if err != nil {
			return NewComputeRefusal(ComputeRefusalUnavailable)
		}
		charged := state == controller.ComputeReleaseSettled
		if state == controller.ComputeReleaseGone {
			// booked, or released minutes ago by a broker that stopped before it forgot the call: the charge tells
			sidecarId, err := sidecar.ParseId(record.SidecarId)
			if err != nil {
				return NewComputeRefusal(ComputeRefusalUnavailable)
			}
			if charged, err = self.ledger().ChargedTo(request.Ctx, networkId, opKey, sidecarId); err != nil {
				return NewComputeRefusal(ComputeRefusalUnavailable)
			}
		}
		if charged {
			// a settlement charged it first: the lookup is behind, or the provider has forgotten the call, and signing
			// again would have the network pay for the request twice
			return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidServed}
		}
		flights.forget(request.Ctx, earlierNonce, networkId, call.requestId)
		flights.forgetPending(request.Ctx, earlierNonce)
		return nil
	case ComputeUsageInProgress, ComputeUsageFinished:
		return &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidServed}
	}
	flights.markLookupFailing(request.Ctx)
	return &ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacityLookup, RetryAfter: settings.DirectLookupFailingHold}
}

// One direct call's record in {cmpd_<k_p>} by nonce: ids, the name it was authorized under and its catalog version,
// never the hash, which has its own key and life.
type computeDirectRecord struct {
	OpKey     string `json:"op_key"`
	NetworkId string `json:"network_id"`
	SidecarId string `json:"sidecar_id"`
	RequestId string `json:"request_id"`
	Provider  string `json:"provider"`
	// The canonical name and the catalog version that priced its hold, which its charge reads (§9.6).
	Model          string `json:"model"`
	CatalogVersion uint64 `json:"catalog_version"`
}

// One K_P's {cmpd_<k_p>} and its {cmpp_<k_p>} keys, each under its family's one tag:
//
//	{cmpd_<k_p>}:n:<nonce>                   the nonce, taken once for DirectNonceReuseWindow
//	{cmpd_<k_p>}:h:<nonce>                   the body's hash, for DirectHashTtl
//	{cmpd_<k_p>}:q                           the calls in flight, a hash of nonce to record, each field for
//	                                         DirectCallTtl: what compute_direct_settle reads
//	{cmpd_<k_p>}:r:<network_id>:<request_id> the request's newest nonce, for DirectCallTtl; 0 for as long once its call
//	                                         was served and settled, so no nonce outlives its settlement
//	{cmpp_<k_p>}:f                           the provider's lookups failing, for DirectLookupFailingHold
//	{cmpp_<k_p>}:p                           the calls pending while the lookups fail, a hash of nonce to record, no
//	                                         hash, each field until DirectPendingMaxAge from its nonce
//	                                         (broker_direct_settle.go)
//	{cmpp_<k_p>}:d:<day>:c, :r, :o           a UTC day's settled calls, failed receipts and the provider's suspension
//	                                         for them, for DirectReceiptCountTtl (broker_direct_settle.go)
//
// The authorization holds it over its engine; compute_direct_settle, which runs on taskworker, over the Redis its
// process was given.
type computeDirectFlights struct {
	engine *ComputeEngine
	// the Redis for keys sharing one tag, where engine is nil
	redis    func(keys ...string) (sidecar.Redis, error)
	hotkey   []byte
	settings *ComputeBrokerSettings
}

// What a request's pointer holds in a nonce's place once its call was served and settled. A broker of an earlier build
// finds no call of it, and signs the request as one it knows nothing of.
const computeDirectServedNonce = 0

// The Redis for keys: the given source's, else the engine's main instance.
func (self *computeDirectFlights) mainRedis(keys ...string) (sidecar.Redis, error) {
	if self.redis != nil {
		return self.redis(keys...)
	}
	return self.engine.MainRedis(keys...)
}

// The nonce's key: {cmpd_<k_p>}:n:<nonce>.
func computeDirectNonceKey(hotkey []byte, nonce int64) string {
	return ComputeDirectInFlightRedisKey(hotkey) + ":n:" + strconv.FormatInt(nonce, 10)
}

// The hash's key: {cmpd_<k_p>}:h:<nonce>.
func computeDirectHashKey(hotkey []byte, nonce int64) string {
	return ComputeDirectInFlightRedisKey(hotkey) + ":h:" + strconv.FormatInt(nonce, 10)
}

// The calls in flight: {cmpd_<k_p>}:q, a hash of nonce to record.
func computeDirectCallsKey(hotkey []byte) string {
	return ComputeDirectInFlightRedisKey(hotkey) + ":q"
}

// A nonce as the in-flight and pending hashes name its field.
func computeDirectNonceField(nonce int64) string {
	return strconv.FormatInt(nonce, 10)
}

// A network's request's key: {cmpd_<k_p>}:r:<network_id>:<request_id>.
func computeDirectRequestKey(hotkey []byte, networkId sidecar.Id, requestId sidecar.Id) string {
	return ComputeDirectInFlightRedisKey(hotkey) + ":r:" + sidecar.EvsKeyId(networkId) + ":" + sidecar.EvsKeyId(requestId)
}

// The provider's lookups-failing flag: {cmpp_<k_p>}:f.
func computeDirectFailingKey(hotkey []byte) string {
	return ComputeDirectPendingRedisKey(hotkey) + ":f"
}

// Takes nonce under K_P: false where it was taken within DirectNonceReuseWindow.
func (self *computeDirectFlights) takeNonce(ctx context.Context, nonce int64) (bool, error) {
	nonceKey := computeDirectNonceKey(self.hotkey, nonce)
	redis, err := self.mainRedis(nonceKey)
	if err != nil {
		return false, err
	}
	return redis.SetIfAbsent(ctx, nonceKey, []byte{1}, self.settings.DirectNonceReuseWindow)
}

// Records the call by nonce in the in-flight index, its hash beside it, and the request's newest nonce. A broker
// stopped between the index's field and its expiry leaves a field with no life, which compute_direct_settle forgets
// once it settles or releases the call.
func (self *computeDirectFlights) record(ctx context.Context, nonce int64, bodySha256 []byte, record *computeDirectRecord, networkId sidecar.Id, requestId sidecar.Id) error {
	hashKey := computeDirectHashKey(self.hotkey, nonce)
	callsKey := computeDirectCallsKey(self.hotkey)
	requestKey := computeDirectRequestKey(self.hotkey, networkId, requestId)
	redis, err := self.mainRedis(hashKey, callsKey, requestKey)
	if err != nil {
		return err
	}
	recordJson, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := redis.Set(ctx, hashKey, bodySha256, self.settings.DirectHashTtl); err != nil {
		return err
	}
	field := computeDirectNonceField(nonce)
	if err := redis.HashSet(ctx, callsKey, map[string][]byte{field: recordJson}); err != nil {
		return err
	}
	if err := redis.HashExpire(ctx, callsKey, []string{field}, self.settings.DirectCallTtl); err != nil {
		return err
	}
	return redis.Set(ctx, requestKey, []byte(strconv.FormatInt(nonce, 10)), self.settings.DirectCallTtl)
}

// Forgets the call of nonce and the request's pointer at it. A failure leaves keys and fields that expire on their own.
func (self *computeDirectFlights) forget(ctx context.Context, nonce int64, networkId sidecar.Id, requestId sidecar.Id) {
	hashKey := computeDirectHashKey(self.hotkey, nonce)
	callsKey := computeDirectCallsKey(self.hotkey)
	requestKey := computeDirectRequestKey(self.hotkey, networkId, requestId)
	redis, err := self.mainRedis(hashKey, callsKey, requestKey)
	if err != nil {
		return
	}
	redis.Delete(ctx, []string{hashKey})
	redis.HashDelete(ctx, callsKey, []string{computeDirectNonceField(nonce)})
	redis.CompareAndDelete(ctx, requestKey, []byte(strconv.FormatInt(nonce, 10)))
}

// Forgets the call of nonce, which the provider served and a settlement ended, but not that its request was served: a
// device whose answer was lost asks for the same request again, and settling it may come first. The pointer goes over
// before the call goes, so a retry finds one or the other. Where Redis does not say that it went over, nothing is
// forgotten and false is answered: the call stands until the settlement's next run finds it charged.
func (self *computeDirectFlights) forgetServed(ctx context.Context, nonce int64, networkId sidecar.Id, requestId sidecar.Id) bool {
	requestKey := computeDirectRequestKey(self.hotkey, networkId, requestId)
	redis, err := self.mainRedis(requestKey)
	if err != nil {
		return false
	}
	if _, err := redis.CompareAndSet(ctx, requestKey, []byte(strconv.FormatInt(nonce, 10)),
		[]byte(strconv.FormatInt(computeDirectServedNonce, 10)), self.settings.DirectCallTtl); err != nil {
		return false
	}
	self.forget(ctx, nonce, networkId, requestId)
	return true
}

// The request's newest nonce, computeDirectServedNonce once its call was served and settled, false for none.
func (self *computeDirectFlights) requestNonce(ctx context.Context, networkId sidecar.Id, requestId sidecar.Id) (int64, bool, error) {
	requestKey := computeDirectRequestKey(self.hotkey, networkId, requestId)
	redis, err := self.mainRedis(requestKey)
	if err != nil {
		return 0, false, err
	}
	value, found, err := redis.Get(ctx, requestKey)
	if err != nil || !found {
		return 0, false, err
	}
	nonce, err := strconv.ParseInt(string(value), 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("compute direct: a request's nonce that is no number")
	}
	return nonce, true, nil
}

// The call of nonce, false for none.
func (self *computeDirectFlights) call(ctx context.Context, nonce int64) (*computeDirectRecord, bool, error) {
	callsKey := computeDirectCallsKey(self.hotkey)
	redis, err := self.mainRedis(callsKey)
	if err != nil {
		return nil, false, err
	}
	value, found, err := redis.HashGet(ctx, callsKey, computeDirectNonceField(nonce))
	if err != nil || !found {
		return nil, false, err
	}
	record, err := computeDirectRecordRead(value)
	if err != nil {
		return nil, false, err
	}
	return record, true, nil
}

// A record's JSON, refused where it does not read.
func computeDirectRecordRead(value []byte) (*computeDirectRecord, error) {
	record := &computeDirectRecord{}
	if err := json.Unmarshal(value, record); err != nil {
		return nil, fmt.Errorf("compute direct: a call record that does not read")
	}
	return record, nil
}

// The hash of nonce's call, false once gone.
func (self *computeDirectFlights) hash(ctx context.Context, nonce int64) ([]byte, bool, error) {
	hashKey := computeDirectHashKey(self.hotkey, nonce)
	redis, err := self.mainRedis(hashKey)
	if err != nil {
		return nil, false, err
	}
	return redis.Get(ctx, hashKey)
}

// Whether the provider's lookups failed within DirectLookupFailingHold.
func (self *computeDirectFlights) lookupFailing(ctx context.Context) (bool, error) {
	failingKey := computeDirectFailingKey(self.hotkey)
	redis, err := self.mainRedis(failingKey)
	if err != nil {
		return false, err
	}
	_, found, err := redis.Get(ctx, failingKey)
	return found, err
}

// Marks the provider's lookups failing for DirectLookupFailingHold. A failure to mark leaves the next retry to find it.
func (self *computeDirectFlights) markLookupFailing(ctx context.Context) {
	failingKey := computeDirectFailingKey(self.hotkey)
	redis, err := self.mainRedis(failingKey)
	if err != nil {
		return
	}
	redis.Set(ctx, failingKey, []byte{1}, self.settings.DirectLookupFailingHold)
}
