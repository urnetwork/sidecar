// POST compute/v1/infer/settle (DESIGN-COMPUTE §6.6's step 4 and its settlement tag; compute-plan-direct-settle-route,
// QD-1241; R-INFER-6, D-INFER-5, IC-17, compute-1; INFER-M12-05): a device's settlement of one direct call, which it
// sends with what it kept of the call, its nonce, hash, any receipt and the settlement tag, until the broker answers that
// the call settled. Idempotent by nonce: every delivery settles through computeDirectSettle, whose ledger moves are
// conditional, so a call is charged once however often its device or compute_direct_settle brings it.
//
//  1. the request whole: a canonical name of a remote provider, a 16-byte request id and operation key, a nonce, a
//     32-byte hash and a tag (invalid, reason request);
//  2. K_P's hotkey for the name's provider (capacity, reason signer);
//  3. the tag, which must check under its epoch's settlement key over the operation key, the hash, the nonce and K_P
//     (invalid, reason tag): the call this broker admitted, whose material the device returns, never another's, so a
//     receipt from another call is refused before it is read;
//  4. the call as the broker kept it: in flight by nonce, else pending by nonce, its record naming the caller's network,
//     the request id and the operation key, and the hash it kept, where it still holds it, equal to the device's
//     (invalid, reason tag), and an agents' enclave settles only what its own identity authorized; where the cache lost
//     it, the call the tag vouches for, in the caller's network, an enclave's by the call's committed row too, priced at
//     the version the device names (a reading: the tag binds no version, and the version a lying device names moves its
//     own network's charge between two of a day's prices at most);
//  5. computeDirectSettle (broker_direct_settle.go): the answer where the call stands, with its provider's usage, its
//     cache writes by lifetime among it (DESIGN-SECOND-PASS.md entry 25 §50.11), the model served and its charge, the provider's whole charge, which the network is charged past the call's budget
//     reservation where it runs over, so the part charged is the whole and what URnetwork covered is zero (Q-BAL-16 by
//     the owner, QD-1678; the field stays for the answer's shape), or the retry time of a pending one.
//
// The nonce, hash, tag and receipt reach no log line, metric or error (compute-1, IC-13): the route's service log line
// carries its operation key alone. Safe for concurrent use, as the settlement is.

package computeservice

import (
	"crypto/sha256"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A settlement's refusal reason beside the authorization's: the tag does not vouch for the call the request names, or
// the broker's record of it names another network, request or hash.
const ComputeDirectInvalidTag = "tag"

// Registers the route.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteInferSettle: serveComputeInferSettle,
	})
}

// One settlement's request as checked.
type computeSettleCall struct {
	name       *sidecar.InferModelName
	requestId  sidecar.Id
	opKey      sidecar.Id
	nonce      int64
	bodySha256 []byte
}

// The request whole, or invalid naming request.
func computeSettleParse(parsed *protocol.InferSettleRequest, inferSettings *sidecar.InferSettings) (*computeSettleCall, *ComputeRefusal) {
	invalid := &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidRequest}
	name, err := sidecar.InferParseModelName(parsed.GetModel(), inferSettings)
	if err != nil || name.IsAlias() || name.Provider == computeLocalProviderSlug {
		return nil, invalid
	}
	requestId, err := sidecar.IdFromBytes(parsed.GetRequestId())
	if err != nil {
		return nil, invalid
	}
	opKey, err := sidecar.IdFromBytes(parsed.GetOpKey())
	if err != nil {
		return nil, invalid
	}
	if len(parsed.GetBodySha256()) != sha256.Size || parsed.GetNonce() <= 0 || len(parsed.GetSettlementTag()) != sha256.Size {
		return nil, invalid
	}
	return &computeSettleCall{
		name:       name,
		requestId:  requestId,
		opKey:      opKey,
		nonce:      parsed.GetNonce(),
		bodySha256: slices.Clone(parsed.GetBodySha256()),
	}, nil
}

// POST /v1/infer/settle. See the file header.
func serveComputeInferSettle(request *ComputeRequest) {
	engine := request.Engine()
	settings := engine.brokerSettings()
	caller := request.Caller
	if caller == nil {
		request.Unavailable()
		return
	}
	parsed := &protocol.InferSettleRequest{}
	if !request.ReadMessage(parsed) {
		return
	}
	call, refusal := computeSettleParse(parsed, settings.infer())
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	request.NoteRowIds(call.opKey)
	providerId := ComputeProviderId(call.name.Provider)
	if _, known := ComputeProviderCodeOf(providerId); !known {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidRequest})
		return
	}
	// 2: K_P's hotkey, which names the call's keys
	signer := engine.deps.HotkeySigner
	if signer == nil {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacitySigner, RetryAfter: settings.DirectCapacityRetryAfter})
		return
	}
	hotkey, err := signer.Hotkey(providerId)
	if err != nil || hotkey == nil || len(hotkey.PublicKey) == 0 {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalCapacity, Reason: ComputeDirectCapacitySigner, RetryAfter: settings.DirectCapacityRetryAfter})
		return
	}
	// 3: the tag, which vouches for the operation key, the hash and the nonce under K_P
	keys, err := engine.direct.keys.current()
	if err != nil {
		engine.alarm("settlement_key", "the settlement key does not read, so no direct call's settlement is checked")
		request.Unavailable()
		return
	}
	if !keys.check(request.Now(), parsed.GetSettlementEpoch(), parsed.GetSettlementTag(), call.opKey[:], call.bodySha256, call.nonce, hotkey.PublicKey) {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidTag})
		return
	}
	// 4: the call as the broker kept it, else as the tag vouches for it
	flights := &computeDirectFlights{engine: engine, hotkey: hotkey.PublicKey, settings: settings}
	settleCall := &computeDirectSettleCall{
		provider:   providerId,
		hotkey:     hotkey.PublicKey,
		nonce:      call.nonce,
		bodySha256: call.bodySha256,
		receipt:    slices.Clone(parsed.GetReceipt()),
	}
	record, found, err := flights.call(request.Ctx, call.nonce)
	if err == nil && !found {
		record, found, err = flights.pendingCall(request.Ctx, call.nonce)
		settleCall.pending = found
	}
	if err != nil {
		request.Unavailable()
		return
	}
	if found {
		if record.NetworkId != caller.NetworkId.String() || record.RequestId != call.requestId.String() || record.OpKey != call.opKey.String() ||
			record.Provider != string(providerId) || caller.EnclaveIncarnation && record.SidecarId != caller.SidecarId.String() {
			request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidTag})
			return
		}
		kept, keptFound, err := flights.hash(request.Ctx, call.nonce)
		if err != nil {
			request.Unavailable()
			return
		}
		if keptFound && !computeDirectSameHash(kept, call.bodySha256) {
			request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidTag})
			return
		}
	} else {
		if caller.EnclaveIncarnation {
			own, err := engine.direct.ledger().HeldFor(request.Ctx, caller.NetworkId, call.opKey, caller.SidecarId)
			if err != nil {
				request.Unavailable()
				return
			}
			if !own {
				request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidTag})
				return
			}
		}
		record = &computeDirectRecord{
			OpKey:          call.opKey.String(),
			NetworkId:      caller.NetworkId.String(),
			SidecarId:      caller.SidecarId.String(),
			RequestId:      call.requestId.String(),
			Provider:       string(providerId),
			Model:          parsed.GetModel(),
			CatalogVersion: parsed.GetCatalogVersion(),
		}
	}
	settleCall.record = record
	// 5: the settlement
	result, err := newComputeEngineDirectSettler(engine).computeDirectSettle(request.Ctx, settleCall)
	if err != nil {
		request.Unavailable()
		return
	}
	// URnetwork covers nothing of a direct call (QD-1678): covered_nano_usd is answered zero
	answer := &protocol.InferSettleAnswer{
		State:                 result.state,
		ProviderChargeNanoUsd: result.chargeNanoUsd,
		ChargeNanoUsd:         result.amountNanoUsd,
		OverrunNanoUsd:        result.overrunNanoUsd,
		BindingBudget:         result.bindingBudget,
	}
	if usage := result.usage; usage != nil {
		answer.Usage = &protocol.InferSettleUsage{
			InputTokens:          usage.InputTokens,
			OutputTokens:         usage.OutputTokens,
			CachedTokens:         usage.CachedInputTokens,
			ReasoningTokens:      usage.ReasoningTokens,
			CacheWriteTokens:     usage.CacheWriteTokens,
			CacheWriteLongTokens: min(usage.CacheWriteLongTokens, usage.CacheWriteTokens),
		}
		answer.ServedModel = usage.ModelId
	}
	if result.state == protocol.InferSettleState_INFER_SETTLE_STATE_PENDING && 0 < result.retryAfter {
		answer.RetryAfterMs = result.retryAfter.Milliseconds()
	}
	request.Reply(answer)
}
