// POST compute/v1/infer/prepare and POST compute/v1/infer for TEE calls (DESIGN-COMPUTE §6.6's TEE path, steps 2 and
// 5; §14.3; R-INFER-3, R-INFER-5, compute-1; teep-m12b-broker-relay, the former INFER-M15-02): the registered entries
// to the broker's TEE path (broker_tee_prepare.go and broker_tee_settle.go), on the wire
// teep-m12b-broker-relay-prepare-invoke-wire recommends (protocol/infer.proto).
//
// prepare, after the guard:
//
//  1. the request whole: a canonical name, a positive catalog and policy version, a 16-byte request id and an agent id
//     empty or of 16 bytes (invalid, reason request);
//  2. the signed policy version the device admitted the selection under, the broker's newest verified one (catalog_stale,
//     reason policy), asked again once the grants are committed;
//  3. computeTeeBroker.prepare: the caller's admission of that exact selection, the provider's authenticated instance
//     list read through the pinned adapter within the earliest live authority, and every instance's nonces committed as
//     grants to this caller and request, all or none. A refusal is capacity with the account's retry time: nothing was
//     granted, and the broker does not say which authority refused. It is held, reason network_calls, where the
//     network's own open calls fill its share of the account (owner decision 1266);
//  4. where the request asks for it, the window's beacon evidence for the prepared instances (§5.6, broker_beacon.go),
//     one read of the provider for every device: a broker that serves none refuses capacity with reason beacon before it
//     grants anything, and one with none for any prepared instance refuses capacity, the grants lapsing unanswered;
//  5. the answer: every instance, unchosen, its key, its granted nonces and its load hint, the grants' lifetime from now
//     rounded down, and the nonce authority: the beacon's with that evidence where the device asked for it, else the
//     device's own with none.
//
// invoke, after the guard:
//
//  1. the body read whole under the route's bound before anything is answered (readComputeInferRequest), which also
//     refuses a host writer that cannot bound a frame's write and flush (unavailable);
//  2. the call's ComputeInferHeader from its one Ur-Compute-Infer request header, unpadded base64url of the header's
//     deterministic encoding within HeaderMaxByteCount, with prepare's fields, and the InferInvokeRequest body with a
//     non-empty envelope within EnvelopeMaxByteCount (invalid, reason request): a missing, repeated, padded,
//     non-canonical or oversized header refuses before it is decoded, and an oversized envelope before the stream
//     opens;
//  3. the caller's admission of the exact selection, one-use grant and both holds before the stream opens.
//     A short account answers capacity with the retry time, and a network whose open calls fill its share held, as
//     prepare does. A payment pause releases the holds before dispatch.
//  4. the stream: computeTeeBroker.invoke sends the envelope unread to the
//     signed invoke route alone, relays the provider's answer (a streamed call's frames byte for byte; a buffered
//     call's answer read whole within AnswerMaxByteCount as one e2e_buffered event of its unpadded base64url, QD-1832)
//     and settles from the provider's authenticated usage; then, and only then, the one ur_usage event with the
//     booked charge (computeInferUsageData).
//  5. a call that nothing ran for, since the provider refused it (a 4xx, a 503 or a 529) or it never went out, ends
//     with one ur_refused event in place of an answer, its data the status: both holds are back, and the request id
//     with them, so the device may send the same request to its next instance under that instance's own grant.
//
// Any other failure once the stream is open ends it with no ur_usage: invoke left its operation for reconciliation
// (§9.7), and the device's sealed answer decides what the person sees, with no charge shown. Where the provider answered
// a status after which the call may have run, one ur_provider_status event gives the device that status in decimal digits
// (QD-1831), the stream's only event. No failure here sends the call to another instance, route, model or provider
// (R-INFER-3). A device that leaves before the end is charged for what was made of the answer, which the provider is paid
// for (owner decision 1283): the broker reads on for the count.
//
// A deployment without a TEE installation answers 503 not_built on both routes. An incomplete
// installation refuses before any provider send. The service log line carries the call's operation key once invoke booked one, and nothing the
// header or the envelope holds (compute-1, IC-13).
//
// Safe for concurrent use, as the broker is.

package computeservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The refusal reasons the TEE routes add: identifiers.
const (
	// invalid: the request or its header is not whole.
	ComputeTeeInvalidRequest = "request"
	// catalog_stale: the device admitted the selection under another signed policy version than the broker's newest.
	ComputeTeeStalePolicy = "policy"
	// capacity: the device asked for beacon evidence and this broker serves none.
	ComputeTeeNoBeacon = "beacon"
)

// The wire's unit for a load hint: thousandths (InferPreparedInstance.load_hint_milli).
const computeTeeLoadHintMilli = 1000

// The request header that carries a TEE call's ComputeInferHeader: unpadded base64url of its deterministic encoding.
const ComputeInferHeaderName = "Ur-Compute-Infer"

// Registers the routes.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteInferPrepare: serveComputeInferPrepare,
		ComputeRouteInfer:        serveComputeInferTee,
	})
}

// The selection the caller names, its identity from its token: false for a name that is not canonical, a zero catalog
// version, a request id that is not 16 bytes or an agent id neither empty nor 16 bytes.
func computeTeeRequestOf(caller *ComputeCaller, model string, catalogVersion uint64, requestId []byte, agentId []byte) (computeTeeRequest, bool) {
	var refused computeTeeRequest
	if caller == nil || catalogVersion == 0 {
		return refused, false
	}
	name, err := sidecar.InferParseModelName(model, sidecar.DefaultInferSettings())
	if err != nil || name.IsAlias() {
		return refused, false
	}
	request := computeTeeRequest{networkId: caller.NetworkId, sidecarId: caller.SidecarId, model: model, catalogVersion: catalogVersion}
	if request.requestId, err = sidecar.IdFromBytes(requestId); err != nil {
		return refused, false
	}
	if len(agentId) != 0 {
		if request.agentId, err = sidecar.IdFromBytes(agentId); err != nil {
			return refused, false
		}
	}
	return request, true
}

// The broker's capacity refusal, with the account's retry time.
func (self *computeTeeBroker) capacity() *ComputeRefusal {
	return &ComputeRefusal{Code: ComputeRefusalCapacity, RetryAfter: self.account.settings.CapacityRetryAfter}
}

// The refusal of a call of a network whose last ones cost nothing (computeTeeUnpaid), nil where it need not wait.
func (self *computeTeeBroker) unpaidBefore(engine *ComputeEngine, networkId sidecar.Id) *ComputeRefusal {
	wait := engine.teeUnpaid.wait(networkId, self.now(), self.settings.UnpaidCallMaxCount)
	if wait <= 0 {
		return nil
	}
	return &ComputeRefusal{Code: ComputeRefusalCapacity, RetryAfter: wait}
}

// The refusal of a call that has to wait for another of its network's to end (computeChutesUsdcAccount.waits), nil
// where it need not or the broker does not admit it anyway.
func (self *computeTeeBroker) waits(ctx context.Context, request computeTeeRequest) *ComputeRefusal {
	if !self.ready() {
		return nil
	}
	terms, ok := self.authorized(ctx, request)
	if !ok {
		return nil
	}
	return self.account.waits(ctx, request.networkId, terms.reserveUnits)
}

// Whether the broker's newest verified policy is the version the device names.
func (self *computeTeeBroker) policyIs(version uint64) bool {
	policy := self.account.policy()
	return policy != nil && policy.Version != 0 && policy.Version == version
}

// POST /v1/infer/prepare. See the file header.
func serveComputeInferPrepare(request *ComputeRequest) {
	caller := request.Caller
	if caller == nil {
		request.Unavailable()
		return
	}
	engine := request.Engine()
	if engine.deps.Tee == nil && engine.deps.testTee == nil {
		request.RefuseCode(ComputeRefusalNotBuilt)
		return
	}
	parsed := &protocol.InferPrepareRequest{}
	if !request.ReadMessage(parsed) {
		return
	}
	tee, ok := computeTeeRequestOf(caller, parsed.GetModel(), parsed.GetCatalogVersion(), parsed.GetRequestId(), parsed.GetAgentId())
	if !ok || parsed.GetPolicyVersion() == 0 {
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeTeeInvalidRequest})
		return
	}
	stale := &ComputeRefusal{Code: ComputeRefusalCatalogStale, Reason: ComputeTeeStalePolicy}
	if refusal := engine.paymentPause(request.Ctx); refusal != nil {
		request.Refuse(refusal)
		return
	}
	broker := engine.teeRouteBroker(request.Ctx, caller, tee)
	if broker == nil {
		request.RefuseCode(ComputeRefusalCapacity)
		return
	}
	if !broker.policyIs(parsed.GetPolicyVersion()) {
		request.Refuse(stale)
		return
	}
	if refusal := broker.unpaidBefore(engine, tee.networkId); refusal != nil {
		request.Refuse(refusal)
		return
	}
	// a call that has to wait for another of its network's is told before its device spends a nonce
	if refusal := broker.waits(request.Ctx, tee); refusal != nil {
		request.Refuse(refusal)
		return
	}
	relays := parsed.GetNonceAuthority() == protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON
	if relays && broker.beacon == nil {
		refusal := broker.capacity()
		refusal.Reason = ComputeTeeNoBeacon
		request.Refuse(refusal)
		return
	}
	prepared, err := broker.prepare(request.Ctx, tee)
	if err != nil {
		request.Refuse(broker.capacity())
		return
	}
	var evidence []*protocol.InferBeaconEvidence
	if relays {
		if evidence = broker.beaconEvidence(request.Ctx, prepared.instances); len(evidence) == 0 {
			request.Refuse(broker.capacity())
			return
		}
	}
	// a policy that rotated while the grants were committed: they lapse unanswered
	if prepared.policyVersion != parsed.GetPolicyVersion() || !broker.policyIs(prepared.policyVersion) {
		request.Refuse(stale)
		return
	}
	lifetime := prepared.expires.Sub(broker.now())
	if lifetime < time.Millisecond {
		request.Refuse(broker.capacity())
		return
	}
	answer := &protocol.InferPrepareAnswer{
		NonceLifetimeMs: uint64(lifetime / time.Millisecond),
		NonceAuthority:  protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE,
	}
	if relays {
		answer.NonceAuthority = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON
		answer.BeaconEvidence = evidence
	}
	for _, instance := range prepared.instances {
		answer.Instances = append(answer.Instances, &protocol.InferPreparedInstance{
			InstanceId:    instance.InstanceId,
			E2EPublicKey:  instance.E2ePublicKey,
			Nonces:        instance.Nonces,
			LoadHintMilli: computeTeeLoadHintToMilli(instance.LoadHint),
		})
	}
	request.Reply(answer)
}

// The window's beacon evidence for the instances prepared, in their order, as far as BeaconAnswerMaxByteCount holds
// their documents; nil where the window has none for any of them.
func (self *computeTeeBroker) beaconEvidence(ctx context.Context, instances []*ComputeInstanceKey) []*protocol.InferBeaconEvidence {
	ctx, cancel := context.WithTimeout(ctx, self.settings.PrepareTimeout)
	defer cancel()
	instanceIds := make([]string, len(instances))
	for i, instance := range instances {
		instanceIds[i] = instance.InstanceId
	}
	fetch, err := self.beacon(ctx, instanceIds)
	if err != nil || fetch == nil || fetch.round == nil {
		return nil
	}
	remaining := self.settings.BeaconAnswerMaxByteCount
	var evidence []*protocol.InferBeaconEvidence
	for _, instanceId := range instanceIds {
		instanceEvidence := fetch.evidence[instanceId]
		if instanceEvidence == nil || remaining < len(instanceEvidence.Document) {
			continue
		}
		remaining -= len(instanceEvidence.Document)
		evidence = append(evidence, &protocol.InferBeaconEvidence{
			InstanceId:     instanceId,
			Round:          fetch.round.Round,
			RoundSignature: fetch.round.Signature,
			Document:       instanceEvidence.Document,
		})
	}
	return evidence
}

// A checked load hint (finite, not negative) in the wire's thousandths, rounded, the field's largest value past it.
func computeTeeLoadHintToMilli(loadHint float64) uint32 {
	milli := math.Round(loadHint * computeTeeLoadHintMilli)
	if !(0 < milli) {
		return 0
	}
	if math.MaxUint32 <= milli {
		return math.MaxUint32
	}
	return uint32(milli)
}

// POST /v1/infer for a TEE call. See the file header.
func serveComputeInferTee(request *ComputeRequest) {
	caller := request.Caller
	if caller == nil {
		request.Unavailable()
		return
	}
	engine := request.Engine()
	if engine.deps.Tee == nil && engine.deps.testTee == nil {
		request.RefuseCode(ComputeRefusalNotBuilt)
		return
	}
	body, downstream := readComputeInferRequest(request)
	if downstream == nil {
		return
	}
	invalid := &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeTeeInvalidRequest}
	settings := engine.teeBrokerSettings()
	if test := engine.deps.testTee; test != nil {
		settings = &test.settings
	}
	header, ok := computeInferHeaderOf(request.Http.Header, settings.HeaderMaxByteCount)
	parsed := &protocol.InferInvokeRequest{}
	if !ok || proto.Unmarshal(body, parsed) != nil || len(parsed.GetEnvelope()) == 0 ||
		settings.EnvelopeMaxByteCount < len(parsed.GetEnvelope()) {
		request.Refuse(invalid)
		return
	}
	tee, ok := computeTeeRequestOf(caller, header.GetModel(), header.GetCatalogVersion(), header.GetRequestId(), header.GetAgentId())
	if !ok || !tee.matches(header) {
		request.Refuse(invalid)
		return
	}
	if refusal := engine.paymentPause(request.Ctx); refusal != nil {
		request.Refuse(refusal)
		return
	}
	broker := engine.teeRouteBroker(request.Ctx, caller, tee)
	if broker == nil {
		request.RefuseCode(ComputeRefusalCapacity)
		return
	}
	if _, ok := broker.authorized(request.Ctx, tee); !ok {
		request.Refuse(broker.capacity())
		return
	}
	if refusal := broker.unpaidBefore(engine, tee.networkId); refusal != nil {
		request.Refuse(refusal)
		return
	}
	ctx, cancel := context.WithTimeout(request.Ctx, broker.settings.InvokeTimeout)
	defer cancel()
	admitted, refusal, err := broker.admitInvocation(ctx, tee, header, parsed.GetEnvelope(), request)
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	if err != nil {
		// Spent, unknown and ambiguous grants retain the same empty response, with no retry signal.
		_ = downstream.serve(func(*ComputeStream) error { return err })
		return
	}
	// An opening flush failure leaves both reservations with this handler. Once invoke takes
	// ownership, its durable dispatch record alone decides whether to release or reconcile.
	defer func() {
		if admitted != nil {
			_ = broker.beforeSend(ctx, admitted.op, true)
		}
	}()
	var charge *computeTeeCharge
	err = downstream.serve(func(stream *ComputeStream) error {
		attempt := admitted
		admitted = nil
		var err error
		charge, err = broker.invoke(ctx, attempt, stream)
		var refusal *computeTeeRefusal
		if errors.As(err, &refusal) {
			if computeTeeBodyRefused(refusal.status) {
				engine.teeUnpaid.note(tee.networkId, broker.now(), broker.settings.UnpaidCallWindow)
			}
			return stream.Send(computeInferRefusedEvent, []byte(strconv.Itoa(refusal.deviceStatus())))
		}
		if err != nil {
			return err
		}
		data, err := computeInferUsageData(tee, charge)
		if err != nil {
			return err
		}
		return stream.Send(computeInferUsageEvent, data)
	})
	if charge != nil {
		request.NoteRowIds(charge.opKey)
	}
	if err != nil {
		request.Engine().log.V(1).Info("[compute] a TEE call ended without its charge")
	}
}

// The call's header from its one Ur-Compute-Infer value: false for none or more than one, a value past maxByteCount,
// text that is not canonical unpadded base64url, and bytes that are not the header's own deterministic encoding.
func computeInferHeaderOf(httpHeader http.Header, maxByteCount int) (*protocol.ComputeInferHeader, bool) {
	values := httpHeader.Values(ComputeInferHeaderName)
	if len(values) != 1 || len(values[0]) == 0 || maxByteCount < len(values[0]) {
		return nil, false
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(values[0])
	if err != nil {
		return nil, false
	}
	header := &protocol.ComputeInferHeader{}
	if proto.Unmarshal(encoded, header) != nil {
		return nil, false
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(header)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return nil, false
	}
	return header, true
}

// The ur_usage event's data for a booked charge: unpadded base64url of deterministic InferInvokeUsage.
func computeInferUsageData(tee computeTeeRequest, charge *computeTeeCharge) ([]byte, error) {
	usage := &protocol.InferInvokeUsage{
		RequestId: tee.requestId[:],
		ChargeId:  charge.opKey[:],
		Usage: &protocol.InferSettleUsage{
			InputTokens:     charge.usage.InputTokens,
			OutputTokens:    charge.usage.OutputTokens,
			CachedTokens:    charge.usage.CachedInputTokens,
			ReasoningTokens: charge.usage.ReasoningTokens,
			// a seller that reports writes, charged as input where it prices none (entry 25 §50.11); Chutes reports none
			CacheWriteTokens:     charge.usage.CacheWriteTokens,
			CacheWriteLongTokens: min(charge.usage.CacheWriteLongTokens, charge.usage.CacheWriteTokens),
		},
		ChargeNanoUsd:  charge.chargeNanoUsd,
		CatalogVersion: tee.catalogVersion,
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(usage)
	if err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(encoded)), nil
}
