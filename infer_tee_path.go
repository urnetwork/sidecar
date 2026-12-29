//go:build !ios_extension && !sidecar_http

// The TEE path on the device (DESIGN-COMPUTE §5.3 to §5.8 and §6.6's TEE path; DESIGN-SECOND-PASS Entry 10's D-TEEP-3
// and D-TEEP-4; R-INFER-3, R-INFER-5, R-ATTEST-4, IC-1; INFER-M15-01 as M12b's teep-m12b-device-path builds it): one path
// for every TEE provider. It registers as the router's tee remote path (infer_remote.go), so it runs only after the
// router's checks passed and only with the signed selection they passed. What differs between providers comes from two
// places and is never named here: the signed policy's provider line and its transport descriptor
// (attest_provider_transport.go), which pin the provider's model id, the evidence and instance-list endpoints, the
// binding scheme, the envelope's format, the invoke headers and the TEE invoke route; and the provider's device half
// (infer_provider.go), which writes the body, holds the envelope and parses the opened stream.
//
// Nothing leaves the device before each step before it holds:
//
//  1. the gate: the policy's remote-work ticket for a TEE model call (§5.4), asked here again since a ticket can lapse
//     between the router's check and the call;
//  2. the plan: the signed selection resolved against the exact policy the checks read (inferTeeScopeOf); the provider's
//     half and its envelope, whose format must be the one the policy pins; the body, which the half writes from the
//     policy's provider model id alone with the run's cache salt as the system text's first line (infer_cache_salt.go),
//     to the signed invoke route and nowhere else, within BodyMaxByteCount;
//  3. the admission: the device's own TLS, through its evidence tunnel, reads the pinned evidence endpoint with a nonce
//     of its own (infer_tee_admission.go), or, once the endpoint refuses its reads for its rate, goes on with the
//     instances its last read verified and the broker's beacon evidence for them (infer_tee_assignment.go);
//  4. the prepare: the broker's instance keys and one-use nonces for the provider model, with their lifetime and the
//     nonce authority any evidence it relays answers to, the device's own or a drand round's (§5.6's beacon nonces,
//     infer_tee_admission_beacon.go), a request that carries the selection's names and no prompt;
//  5. the selection: instances the device's own evidence lists whose evidence passes §5.3's checks under the signed
//     binding scheme and binds the key prepare gave, at least half of the list, one chosen at random among them,
//     by independent chip and verified holder (§6.6.1), ignoring relayed load hints. Below
//     half, or a key no evidence binds, refuses tee_unverified naming the failed checks. A call of a run takes the
//     instance its run keeps first, where the selection verified it under the key it was kept with, and its admission
//     may have been fetched ahead, as the run's last call ended (the TEE pin, infer_tee_pin.go; entry 25 §50.6,
//     D-CACHE-20, D-CACHE-21);
//  6. the send: the gate, the exact signed policy, the instance's expiry and the selection's cover of half the list once
//     more; the instance's one-use nonce spent in the device's durable record (infer_tee_nonce_store.go), so no retry
//     or restart seals a second request under it; then the body sealed to the chosen instance's key under that nonce
//     and handed to the broker for the signed invoke route alone (§6.6's ComputeInferHeader names the instance and
//     the nonce), which relays it unread;
//  7. the answer: an answer from another route or one that does not open under the call's envelope is tee_unverified.
//     Once the answer opens, the attestation event precedes the first token. The provider half parses the opened stream
//     to the envelope's authenticated end, given the model id the policy pins; an answer that names another model is
//     tee_unverified. A completed answer without usage inside the ciphertext is tee_unverified.
//     The path shows the sealed usage with the broker's charge and compares their counts (inferCheckCharge, §6.7).
//     A difference past the tolerance raises charge_mismatch.
//
// Errors map onto §6.6's: tee_unverified for any failure of §5's checks, the signed transport or the envelope;
// capacity, held and insufficient_quota from the broker's refusals and the provider's status; context_length for a body
// past its bound. An instance at capacity (429, 503 or 529) moves the call to the other of its verified pair, then to a
// fresh pair of those not tried, up to CapacityMoveCount further tries, and then the call ends capacity (§6.6, §6.6.1).
// One that answers 404 was taken down after its admission, as a kept instance can be while its nonces for the run's next
// call live: it has left the provider's list, so the call draws a fresh pair within the same tries (D-TEE-8), and ends
// model_refused where every instance it was sent to was gone. Each try takes an admission of its own, under a request id
// of its own, since the broker spends a call's request id with its first send (§9.7), and is sealed afresh to its own
// verified key and one-use nonce. No failure moves the call to an instance its admission did not verify, another route,
// model or provider, or another path (R-INFER-3, D-TEEP-4).
//
// The path writes its codes to the support log (DESIGN-COMPUTE §28.7; support/registry/infer.yml): each refusal as
// tee_refused with the class of the step that refused it, each instance at capacity or gone, a call that ended at
// capacity, an answer that sealed no usage and a charge it could not check. A code and its enumerated fields are all it
// writes: never a name, a host, an id or a refusal's text.
//
// The broker's TEE routes, POST compute/v1/infer/prepare and POST compute/v1/infer (teep-m12b-broker-relay's), reach
// the path through inferTeeBroker, which the device client of those routes (infer_tee_broker_client.go) registers with
// registerInferTeeBroker. A build with no client registered does not construct the path on a Sidecar, and its router
// refuses every TEE model before any evidence read or prompt leaves.
//
// Safe for concurrent use: a call's state is its own.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"

	"errors"
	"fmt"
	"io"

	"net/http"
	"slices"
	"sync"
	"time"
)

// The TEE path's limits (QD-702): InferSettings.Tee, which the path reads from the settings it is built with.
type InferTeeSettings struct {
	// The largest body the path seals; a larger one refuses context_length before anything leaves the device.
	BodyMaxByteCount int
	// The most plaintext read past the half's end of stream on the way to the envelope's authenticated end; an answer
	// that goes on further fails engine_failed.
	AnswerTrailMaxByteCount int64
	// The most other verified instances a call moves to when the instance it sent to answers at capacity
	// (§6.6's 429), before it ends capacity.
	CapacityMoveCount int
	// Same-task score margin below the picked model, in percentage points.
	BenchMarginPoints int
	// The saving required before a price can move a run, as a whole percent.
	MinimumSavingPercent int
	// The latency margin over the fastest offer while a person waits.
	AttendedLatencyMargin time.Duration
	// The longest read, and the largest list, of a seller's own prices at a run's start. Past either the run stays with
	// the picked seller.
	SellerPriceTimeout      time.Duration
	SellerPriceMaxByteCount int
	// Longest retention of the device's own first-token measurement per instance.
	SampleLifetime time.Duration
	// Maximum target, model and prompt band measurements kept in memory.
	SampleCount int
	// Prompt token boundaries for the four latency bands of §34.9.
	PromptBandTokens [3]int64
	// Bytes of text per estimated prompt token.
	EstimateByteCount int
	// The most provider nonces the device's durable record holds at once, each until its call's deadline passes
	// (infer_tee_nonce_store.go): past it, a send waits for one to lapse and the call ends capacity.
	NonceRecordMaxCount int
	// The longest event of the broker's TEE stream the device's client of its routes reads (infer_tee_broker_client.go),
	// its lines and the blank line that ends it, a buffered call's answer event aside: 1 MiB, the broker's
	// FrameMaxByteCount, a format limit both ends read at one default. A longer one fails the answer's read.
	RelayFrameMaxByteCount int
	// The most of one relayed answer the client takes: a buffered call's answer decoded, or a streamed call's provider
	// frames together: 64 MiB, the broker's AnswerMaxByteCount. A longer one fails the answer's read.
	RelayAnswerMaxByteCount int64
	// How long the broker may give no sign of life while the call goes to it and while its answer comes: 90 s, six of the
	// broker's 15-second keep-alives, which it writes for as long as it holds the call, itself for five minutes at most.
	// Past it the connection is taken for dead and the call ends as one whose stream broke, so that the answer so far
	// stays and nothing repeats a call that may have been charged. 0 or less waits for good.
	RelayIdleTimeout time.Duration
	// The most runs whose TEE instance the path keeps in memory (the TEE pin, infer_tee_pin.go; DESIGN-SECOND-PASS.md
	// entry 25 §50.6, D-CACHE-20): past it, the run whose pin was used longest ago is forgotten, and its next call draws
	// anew. 0 or less keeps none, so every call draws.
	PinMaxCount int
	// The longest the device spends fetching a run's next admission ahead of its next call (D-CACHE-21): the evidence
	// read, prepare and the selection's verification. Past it nothing is held, and the next call fetches its own. 0 or
	// less fetches nothing ahead.
	AheadTimeout time.Duration
	// How long the instances the device's own evidence read verified are kept to hold the broker's beacon evidence to,
	// once the provider refuses the device's reads for its rate (infer_tee_assignment.go; §5.6): 1 hour, a reading. 0 or
	// less keeps none, so a refused read always ends the call capacity.
	AssignmentMaxAge time.Duration
	// The most provider models the path keeps those instances of: past it, the oldest read is forgotten. 0 or less keeps
	// none.
	AssignmentMaxCount int
	// The most of a prepare's answer the client reads where it asked for the broker's beacon evidence: 18 MiB, the
	// evidence a device takes (AttestSettings.ChutesEvidenceMaxByteCount) with room for the instances' keys and nonces.
	PrepareEvidenceMaxByteCount int
}

// The TEE path's defaults, which DefaultInferSettings takes as its Tee.
func DefaultInferTeeSettings() *InferTeeSettings {
	return &InferTeeSettings{
		BodyMaxByteCount:            32 * 1024 * 1024,
		AnswerTrailMaxByteCount:     64 * 1024,
		CapacityMoveCount:           2,
		BenchMarginPoints:           3,
		MinimumSavingPercent:        10,
		AttendedLatencyMargin:       100 * time.Millisecond,
		SellerPriceTimeout:          5 * time.Second,
		SellerPriceMaxByteCount:     1024 * 1024,
		SampleCount:                 4096,
		SampleLifetime:              24 * time.Hour,
		PromptBandTokens:            [3]int64{8192, 32768, 131073},
		EstimateByteCount:           4,
		NonceRecordMaxCount:         4096,
		RelayFrameMaxByteCount:      1024 * 1024,
		RelayAnswerMaxByteCount:     64 * 1024 * 1024,
		RelayIdleTimeout:            90 * time.Second,
		PinMaxCount:                 1024,
		AheadTimeout:                30 * time.Second,
		AssignmentMaxAge:            1 * time.Hour,
		AssignmentMaxCount:          256,
		PrepareEvidenceMaxByteCount: 18 * 1024 * 1024,
	}
}

// The settings' TEE limits, or the defaults where they have none.
func (self *InferSettings) teeOrDefault() *InferTeeSettings {
	if self == nil || self.Tee == nil {
		return DefaultInferTeeSettings()
	}
	return self.Tee
}

// What the path asks the broker's prepare for one admitted selection (§6.6's step 2): names alone, never the prompt.
type inferTeePrepareRequest struct {
	// The call's canonical name and its request id.
	Name      string
	RequestId Id
	// The signed policy's version the selection was admitted under, and the provider and model id it pins.
	PolicyVersion   uint64
	Provider        string
	ProviderModelId string
	// The signed instance-list endpoint, its model segment resolved, that the broker reads keys and nonces from.
	InstanceList ComputePolicyTeeEndpoint
	// The agent whose budget pays for the call, nil without an agent: the broker grants prepare's nonces to this
	// selection, so the invoke names the same one.
	AgentId *Id
	// The beacon's where the device asks for the broker's evidence with the answer; any other value asks for none.
	NonceAuthority inferTeeNonceAuthority
}

// One sealed call as the path hands it to the broker (§6.6's step 5): ComputeInferHeader's fields, the signed route and
// headers, and the envelope.
type inferTeeInvokeRequest struct {
	// The call's canonical name and its request id.
	Name      string
	RequestId Id
	// The catalog version prepare was asked under (inferTeePrepareAnswer.CatalogVersion), which the broker's grants are
	// bound to.
	CatalogVersion uint64
	// The signed policy's version, and the provider and model id it pins.
	PolicyVersion   uint64
	Provider        string
	ProviderModelId string
	// The chosen instance and the provider's one-use nonce prepare gave it.
	InstanceId string
	Nonce      string
	// Informational maxima: the broker holds the model's worst case (§9.7).
	MaxInputTokens  uint32
	MaxOutputTokens uint32
	// The agent whose budget pays for the call, nil without an agent.
	AgentId *Id
	// Whether the sealed body asks for a stream.
	Stream bool
	// The signed invoke route and the header fields the provider takes there: the only route the call may reach.
	Method  string
	Route   ComputePolicyTeeEndpoint
	Headers []string
	// The sealed request, which the broker relays unread.
	Envelope []byte
}

// The broker's relay of one sealed call's answer.
type inferTeeRelayedAnswer struct {
	// The route the broker relayed the call to, as it reports it.
	Method string
	Route  ComputePolicyTeeEndpoint
	// The provider's status and headers.
	StatusCode int
	Header     http.Header
	// Whether the broker says that the provider refused the call, or that it never went out: nothing ran, nothing is
	// charged, and StatusCode is why.
	Refused bool
	// The answer as the provider sealed it, the broker's own frames taken out. Close unblocks a Read; the path closes it.
	Body io.ReadCloser
	// The broker's charge from the provider's clear usage (§6.6's ur_usage), ready once Body has been read to its end;
	// nil, or nil from it, where the broker sent none.
	Charge func() *inferTeeCharge
}

// The broker's charge for one TEE call.
type inferTeeCharge struct {
	// True only for the relay's exact final usage and unclamped charge.
	exact bool
	// The call's operation key, the charge's charge_id; zero where the broker gave none.
	ChargeId Id
	// The usage the charge was made from, the provider's clear usage, with the charge.
	Usage *InferUsage
}

// The broker's TEE routes as the path asks them. Safe for concurrent use.
type inferTeeBroker interface {
	// POST compute/v1/infer/prepare: the instances' keys and one-use nonces, unchosen, with their lifetime and the
	// nonce authority of any evidence it relays (inferTeePrepareAnswer), or the broker's refusal as a
	// *ComputeServiceError.
	Prepare(ctx context.Context, request *inferTeePrepareRequest) (*inferTeePrepareAnswer, error)
	// POST compute/v1/infer: the sealed call relayed to the request's route and the answer relayed back, or the broker's
	// refusal as a *ComputeServiceError. One attempt, never retried and never redirected: the envelope's nonce is
	// one-use, and the path, not the client, moves a call to another instance.
	Invoke(ctx context.Context, request *inferTeeInvokeRequest) (*inferTeeRelayedAnswer, error)
}

// The policy's remote-work gate (§5.4): ATTEST's ComputePolicyGate.
type inferTeeGate interface {
	RemoteWork(ctx context.Context, operation ComputeRemoteOperation) error
}

// The run salts (infer_cache_salt.go's InferRunSalts).
type inferTeeSalts interface {
	// The salt's line of request's call, and the request whose system text no longer holds that line.
	SaltRequest(request *InferRequest) (string, *InferRequest, error)
}

// §6.7's check of a broker's charge against the usage inside the ciphertext: a Sidecar's InferChargeWatch.
type inferTeeChargeCheck interface {
	CheckCharge(requestId Id, name string, provider string, chargeId Id, device *InferUsage, charged *InferUsage) bool
}

// What newInferTeePath builds on.
type inferTeePathArgs struct {
	// Required: the inference settings, whose Tee the path's limits are; a nil Tee reads DefaultInferTeeSettings.
	Settings *InferSettings
	// Required: the broker's TEE routes.
	Broker inferTeeBroker
	// Required: the policy's remote-work gate.
	Gate inferTeeGate
	// Required: the cache salts.
	Salts inferTeeSalts
	// Required: the device's verifier, looked up at each call, whose policy source, evidence tunnel and clock the
	// admission uses.
	Verifier func() (*AttestVerifier, error)
	// Required: the device's durable record of the provider nonces it has sealed under (infer_tee_nonce_store.go).
	Nonces inferTeeNonceConsumer
	// Nil checks no charge, logging each it could not check.
	Charges inferTeeChargeCheck
	// Nil takes the registered halves.
	Halves func(provider string, settings *InferSettings) (InferProviderHalf, error)
	// Nil logs nothing.
	Log Logger
	// The process's support log; nil writes nothing.
	SupportLog SupportLogWriter
	// Nil draws from crypto/rand.
	Random io.Reader
	// Runs each fetch of a run's next admission ahead of its call (infer_tee_pin.go): nil runs each on a goroutine of
	// its own, bounded by AheadTimeout; a test may run it in place, before the call's stream ends.
	Ahead func(fetch func())
}

// §6.6's TEE path. See the file header.
type inferTeePath struct {
	settings    *InferSettings
	teeSettings *InferTeeSettings
	broker      inferTeeBroker
	gate        inferTeeGate
	salts       inferTeeSalts
	verifier    func() (*AttestVerifier, error)
	nonces      inferTeeNonceConsumer
	charges     inferTeeChargeCheck
	halves      func(provider string, settings *InferSettings) (InferProviderHalf, error)
	log         Logger
	supportLog  SupportLogWriter
	random      io.Reader
	ahead       func(fetch func())
	// each run's kept instance and its admission fetched ahead (infer_tee_pin.go)
	pins *inferTeePins
	// the instances the device's own evidence reads verified (infer_tee_assignment.go)
	assignments *inferTeeAssignments
}

var _ InferRemotePath = (*inferTeePath)(nil)

// A TEE path over args.
func newInferTeePath(args *inferTeePathArgs) (*inferTeePath, error) {
	if args == nil || args.Settings == nil || args.Broker == nil || args.Gate == nil || args.Salts == nil || args.Verifier == nil ||
		args.Nonces == nil {
		return nil, errors.New("TEE path: settings, a broker, the gate, the salts, a verifier and a nonce record")
	}
	teeSettings := args.Settings.Tee
	if teeSettings == nil {
		teeSettings = DefaultInferTeeSettings()
	}
	halves := args.Halves
	if halves == nil {
		halves = inferProviderHalfFor
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	random := args.Random
	if random == nil {
		random = cryptorand.Reader
	}
	ahead := args.Ahead
	if ahead == nil {
		ahead = func(fetch func()) {
			go fetch()
		}
	}
	return &inferTeePath{
		settings:    args.Settings,
		teeSettings: teeSettings,
		broker:      args.Broker,
		gate:        args.Gate,
		salts:       args.Salts,
		verifier:    args.Verifier,
		nonces:      args.Nonces,
		charges:     args.Charges,
		halves:      halves,
		log:         log,
		supportLog:  SupportLogOrNone(args.SupportLog),
		random:      random,
		ahead:       ahead,
		pins:        newInferTeePins(teeSettings),
		assignments: newInferTeeAssignments(teeSettings),
	}, nil
}

// One call's plan, made before anything leaves the device.
type inferTeePlan struct {
	verifier  *AttestVerifier
	scope     *inferTeeScope
	half      InferProviderHalf
	envelope  InferProviderEnvelope
	request   *InferProviderRequest
	requestId Id
	// the catalog version prepare's answer was asked under, which every send repeats; set once prepare answered
	catalogVersion uint64
}

// See InferRemotePath: §6.6's TEE path, the file header's steps. A refusal writes its class to the support log before
// the call answers it.
func (self *inferTeePath) Infer(ctx context.Context, call *InferCall, emit InferEmit) error {
	err := self.infer(ctx, call, emit)
	var refusal *inferTeeRefusal
	if errors.As(err, &refusal) {
		self.supportLog.Event(SupportLogCodeInferTeeRefused, SupportLogFieldTeeRefusal(refusal.class))
		return refusal.err
	}
	return err
}

// The file header's steps, a refusal classed for the support log. A call of a run keeps the run's instance, and takes
// the admission fetched ahead for it where one is held and current (infer_tee_pin.go).
func (self *inferTeePath) infer(ctx context.Context, call *InferCall, emit InferEmit) error {
	plan, err := self.plan(ctx, call)
	if err != nil {
		return err
	}
	pinKey, pinned := inferTeePinKeyOf(call, plan.scope)
	var invocation *inferTeeVerifiedInvocation
	if pinned && call.Request.teeHedge == nil {
		if err := self.pins.waitAhead(ctx, pinKey); err != nil {
			return inferErrorOf(err)
		}
		if ahead := self.pins.takeAhead(pinKey, plan.scope, plan.verifier.clock.Now()); ahead != nil &&
			bytes.Equal(inferTeeAgentBytes(ahead.agentId), inferTeeAgentBytes(call.Request.agentForBilling())) {
			// A child can keep the instance but cannot spend another agent's grant.
			invocation, plan.requestId, plan.catalogVersion = ahead.invocation, ahead.requestId, ahead.catalogVersion
		}
	}
	if invocation == nil {
		invocation, err = self.admit(ctx, call, plan)
		if err != nil {
			return err
		}
	}
	remaining, err := self.placeable(ctx, call, plan, invocation)
	if err != nil {
		return err
	}
	timing := self.pins.timing(call)
	sent := 0
	// how many of the instances it was sent to answered at capacity, the others being gone
	busyCount := 0
	limit := 1 + max(self.teeSettings.CapacityMoveCount, 0)
	// the instances that answered this call at capacity or were gone, which it does not try again
	tried := []inferTeeTarget{}
	for sent < limit && 0 < len(remaining) {
		var pair inferTeePair
		if hedge := call.Request.teeHedge; hedge != nil {
			if !pinned || call.Request.teeRace != nil {
				return newInferError(InferErrorTeeUnverified, "a TEE hedge requires the current run's pair")
			}
			pair.first = hedge.resolve(self.pins, pinKey, remaining)
			if pair.first == nil {
				return newInferError(InferErrorTeeUnverified, "the run's second TEE instance is no longer verified")
			}
			limit = 1
		} else {
			pair, err = self.pins.draw(pinKey, pinned, timing, plan.verifier.clock.Now(), remaining, self.random)
		}
		if err != nil {
			return inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorTeeUnverified, "the device could not choose a verified TEE instance"))
		}
		for attempt := pair.first; attempt != nil && sent < limit; {
			if !call.Request.teeRace.sending(pinKey, pair, attempt) {
				return newInferError(InferErrorCapacity, "the other instance already has this turn's hedge")
			}
			sent++
			start := plan.verifier.clock.Now()
			var first sync.Once
			err = self.send(ctx, call, plan, attempt, func(event *InferEvent) {
				if event != nil && (event.Kind == InferEventText || event.Kind == InferEventReasoning || event.Kind == InferEventToolCallStart) && inferEventEmitted(event) != nil {
					first.Do(func() { self.pins.observed(timing, attempt.target(), start, plan.verifier.clock.Now()) })
				}
				emit(event)
			})
			claimed := call.Request.teeRace.ended()
			gone := errors.Is(err, errInferTeeInstanceGone)
			if !gone && !errors.Is(err, errInferTeeInstanceBusy) {
				if pinned && err == nil && call.Request.teeHedge == nil {
					self.fetchAhead(pinKey, call)
				}
				if pinned && inferTeeInstanceRefused(err) {
					self.pins.refused(pinKey, attempt, nil)
				}
				if attempt.taken {
					return inferTeeTaken(err)
				}
				return err
			}
			if gone {
				self.supportLog.Event(SupportLogCodeInferTeeInstanceGone)
			} else {
				busyCount++
			}
			tried = append(tried, attempt.target())
			remaining = slices.DeleteFunc(remaining, func(candidate *inferTeeVerifiedInvocation) bool { return candidate == attempt })
			moves := sent < limit && 0 < len(remaining)
			// a gone instance's run draws a fresh pair, one at capacity moves to its second
			var next *inferTeeVerifiedInvocation
			if !gone && pair.first == attempt && (moves || claimed) {
				next = pair.second
			}
			if pinned {
				self.pins.refused(pinKey, attempt, next)
			}
			if claimed {
				return newInferError(InferErrorCapacity, "the other instance already has this turn's hedge")
			}
			if !moves {
				break
			}
			if !gone {
				self.supportLog.Event(SupportLogCodeInferTeeInstanceBusy)
			}
			remaining, err = self.readmit(ctx, call, plan, tried)
			if err != nil {
				return err
			}
			// the run's second under the fresh admission; none where that did not verify it, which draws a fresh pair
			if next != nil {
				next = next.target().resolve(remaining)
			}
			attempt, pair.second = next, next
		}
	}
	if 0 < sent && busyCount == 0 {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerStatus, inferDirectStatusError(call, http.StatusNotFound))
	}
	self.supportLog.Event(SupportLogCodeInferTeeCapacity, SupportLogFieldCount(int64(busyCount)))
	return newInferError(InferErrorCapacity, "every verified instance the call was sent to answered at capacity or was gone")
}

// Every instance of invocation's selection the call may go to as the vault and the policy stand now, invocation's own
// first. A warm pin cannot substitute for the current private mark: this filters before the draw, and each send checks
// again. The last refusal where the call may go to none.
func (self *inferTeePath) placeable(ctx context.Context, call *InferCall, plan *inferTeePlan, invocation *inferTeeVerifiedInvocation) ([]*inferTeeVerifiedInvocation, error) {
	current, err := call.placementNow(ctx)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, err)
	}
	verified := append([]*inferTeeVerifiedInvocation{invocation}, invocation.alternates...)
	var refusal error
	verified = slices.DeleteFunc(verified, func(inv *inferTeeVerifiedInvocation) bool {
		if err := call.allowsVerifiedPlacement(current, inv, plan.verifier.clock.Now()); err != nil {
			refusal = err
			return true
		}
		return false
	})
	if len(verified) == 0 {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, refusal)
	}
	for _, candidate := range verified {
		candidate.firstToken = call.Request.teeFirstToken
	}
	return verified, nil
}

// A moved call's own admission: the gate, a fresh request id, since the broker spent the last with its send, then the
// device's evidence read, prepare and verification again. The instances it may go to, without those tried.
func (self *inferTeePath) readmit(ctx context.Context, call *InferCall, plan *inferTeePlan, tried []inferTeeTarget) ([]*inferTeeVerifiedInvocation, error) {
	if err := self.gate.RemoteWork(ctx, ComputeRemoteModelCallTee); err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalTicket, inferRefused(call, InferRefusedRulePolicy, "%s", err))
	}
	requestId, err := self.newRequestId()
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorEngineFailed, "%s", err))
	}
	plan.requestId = requestId
	invocation, err := self.admit(ctx, call, plan)
	if err != nil {
		return nil, err
	}
	verified, err := self.placeable(ctx, call, plan, invocation)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(verified, func(inv *inferTeeVerifiedInvocation) bool {
		return slices.Contains(tried, inv.target())
	}), nil
}

// A refusal of the path's, with its class for the support log (support/registry/infer.yml's tee_refusal), which Infer
// writes before it answers the error the refusal holds.
type inferTeeRefusal struct {
	class SupportLogTeeRefusal
	err   error
}

// See error.
func (self *inferTeeRefusal) Error() string {
	return self.err.Error()
}

// The refusal's own error.
func (self *inferTeeRefusal) Unwrap() error {
	return self.err
}

// err as a refusal of class; one that is classed already keeps its class, which its own step gave it. Nil for nil.
func inferTeeRefuse(class SupportLogTeeRefusal, err error) error {
	if refusal := (*inferTeeRefusal)(nil); err == nil || errors.As(err, &refusal) {
		return err
	}
	return &inferTeeRefusal{class: class, err: err}
}

// The broker's refusal of a prepare or an invoke as the call's error (§6.6's errors), classed: a call its caller ended
// is no refusal.
func inferTeeBrokerRefusal(ctx context.Context, call *InferCall, class SupportLogTeeRefusal, err error, now time.Time) error {
	if ctx.Err() != nil {
		return inferErrorOf(ctx.Err())
	}
	return inferTeeRefuse(class, inferTeeBrokerError(call, err, now))
}

// Whether err says that the broker ran nothing: a refusal in its own words, or a request that never left the device. An
// invoke that no one answered, or a server error in nobody's words, may still have run and been charged.
func inferTeeInvokeRefused(err error) bool {
	var refusal *ComputeServiceError
	if errors.As(err, &refusal) {
		return refusal.Code != "unavailable"
	}
	return errors.Is(err, ErrComputeServiceRequest) || errors.Is(err, ErrComputeServiceUnconfigured) || errors.Is(err, errComputeServiceCredentials)
}

// Marks the error of a call that the broker took, in its class for the support log; nil for one that was answered.
func inferTeeTaken(err error) error {
	if err == nil {
		return nil
	}
	taken := inferErrorOf(err)
	taken.taken = true
	var refusal *inferTeeRefusal
	if errors.As(err, &refusal) {
		return &inferTeeRefusal{class: refusal.class, err: taken}
	}
	return taken
}

// The status some serving stacks answer at capacity with, which net/http does not name.
const inferTeeStatusOverloaded = 529

// The instance a send went to answered at capacity, before any of its answer reached the caller: the call may move to
// the next instance of its selection.
var errInferTeeInstanceBusy = errors.New("the TEE instance answered at capacity")

// The provider no longer has the instance a send went to, before any of its answer reached the caller: the call may
// move to a fresh pair.
var errInferTeeInstanceGone = errors.New("the provider no longer has the TEE instance")

// Steps 1 and 2: nothing has left the device when it returns, and an error refuses the call.
func (self *inferTeePath) plan(ctx context.Context, call *InferCall) (*inferTeePlan, error) {
	if call == nil || call.Entry == nil || call.Entry.Kind != InferCatalogKindTee || call.Request == nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorModelRefused, "the TEE path runs only a TEE catalog entry"))
	}
	if err := self.gate.RemoteWork(ctx, ComputeRemoteModelCallTee); err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalTicket, inferRefused(call, InferRefusedRulePolicy, "%s", err))
	}
	verifier, err := self.verifier()
	if err != nil || verifier == nil || verifier.settings == nil || verifier.clock == nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalVerifier, newInferError(InferErrorTeeUnverified, "this device has no TEE evidence verifier"))
	}
	scope, err := inferTeeScopeOf(call, verifier.settings)
	if err != nil {
		return nil, err
	}
	half, err := self.halves(call.Entry.Provider, self.settings)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalProvider, err)
	}
	if forms, ok := half.(InferProviderForms); ok {
		// which of the provider's forms the call takes is the signed policy's word
		if half = forms.Form(scope.envelope); half == nil {
			return nil, inferTeeRefuse(SupportLogTeeRefusalProvider,
				newInferError(InferErrorTeeUnverified, "the provider's half has no envelope of the format the signed TEE transport pins"))
		}
	}
	envelope := half.Envelope()
	if envelope == nil || envelope.Id() != scope.envelope {
		return nil, inferTeeRefuse(SupportLogTeeRefusalProvider,
			newInferError(InferErrorTeeUnverified, "the provider's half has no envelope of the format the signed TEE transport pins"))
	}
	effortParameter, err := inferProviderEffort(half, call)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, err)
	}
	saltLine, saltedRequest, err := self.salts.SaltRequest(call.Request)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorCapacity, "no cache salt for the call: %s", err))
	}
	// the call as the half writes it: the salt, which it writes first, apart from the system text
	saltedCall := *call
	saltedCall.Request = saltedRequest
	requestId, err := self.newRequestId()
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorEngineFailed, "%s", err))
	}
	// the run's routing key, where the model's provider takes one (§50.6); sealed with the body, as the salt is
	routingKey, err := inferCacheRoutingKeyFor(call, saltLine)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorEngineFailed, "%s", err))
	}
	request, err := half.BuildRequest(&InferProviderRequestArgs{
		Call:            &saltedCall,
		ProviderModelId: scope.providerModelId,
		ServedModel:     scope.servedModel,
		EffortParameter: effortParameter,
		CacheSaltLine:   saltLine,
		CacheRoutingKey: routingKey,
	})
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalRequest, err)
	}
	if request == nil || request.Method != http.MethodPost || request.Path != scope.invoke.Path {
		return nil, inferTeeRefuse(SupportLogTeeRefusalProvider,
			newInferError(InferErrorTeeUnverified, "the provider's request goes to a route the signed TEE transport does not pin"))
	}
	if self.teeSettings.BodyMaxByteCount < len(request.Body) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalTooLong, &InferError{
			Code:    InferErrorContextLength,
			Model:   call.Name,
			Message: fmt.Sprintf("a request of %d bytes is past the TEE path's %d", len(request.Body), self.teeSettings.BodyMaxByteCount),
		})
	}
	return &inferTeePlan{
		verifier:  verifier,
		scope:     scope,
		half:      half,
		envelope:  envelope,
		request:   request,
		requestId: requestId,
	}, nil
}

// A fresh request id, from the path's randomness.
func (self *inferTeePath) newRequestId() (Id, error) {
	requestIdBytes := make([]byte, inferDirectRandomByteCount)
	if _, err := io.ReadFull(self.random, requestIdBytes); err != nil {
		return Id{}, fmt.Errorf("no random request id: %w", err)
	}
	requestId, err := IdFromBytes(requestIdBytes)
	if err != nil {
		return Id{}, fmt.Errorf("no request id: %w", err)
	}
	return requestId, nil
}

// Both immediate and prefetched grants bind the same billing agent and signed model.
func (self *inferTeePath) prepare(ctx context.Context, scope *inferTeeScope, requestId Id, agentId *Id, authority inferTeeNonceAuthority) (*inferTeePrepareAnswer, error) {
	return self.broker.Prepare(ctx, &inferTeePrepareRequest{
		Name:            scope.name,
		RequestId:       requestId,
		PolicyVersion:   scope.policy.Version,
		Provider:        scope.provider,
		ProviderModelId: scope.providerModelId,
		InstanceList:    scope.instanceList,
		AgentId:         agentId,
		NonceAuthority:  authority,
	})
}

// Steps 3 to 5 for the call (infer_tee_assignment.go's verified), its request id and catalog version put on the plan.
func (self *inferTeePath) admit(ctx context.Context, call *InferCall, plan *inferTeePlan) (*inferTeeVerifiedInvocation, error) {
	admitted, err := self.verified(ctx, call, plan.verifier, plan.scope, plan.requestId, inferTeeSendRoute{
		method:   plan.request.Method,
		endpoint: ComputePolicyTeeEndpoint{Host: plan.scope.invoke.Host, Path: plan.request.Path},
		envelope: plan.envelope.Id(),
	})
	if err != nil {
		return nil, err
	}
	plan.requestId, plan.catalogVersion = admitted.requestId, admitted.catalogVersion
	return admitted.invocation, nil
}

// Steps 6 and 7 for one instance of the selection: the checks at the send, the sealed request through the broker to the
// signed route alone, and the opened answer; errInferTeeInstanceBusy where the instance answered at capacity and
// errInferTeeInstanceGone where the provider no longer has it.
func (self *inferTeePath) send(ctx context.Context, call *InferCall, plan *inferTeePlan, invocation *inferTeeVerifiedInvocation, emit InferEmit) error {
	scope := invocation.scope
	if err := self.gate.RemoteWork(ctx, ComputeRemoteModelCallTee); err != nil {
		return inferTeeRefuse(SupportLogTeeRefusalTicket, inferRefused(call, InferRefusedRulePolicy, "%s", err))
	}
	if err := scope.checkPolicy(plan.verifier); err != nil {
		return err
	}
	current, err := call.placementNow(ctx)
	if err != nil {
		return inferTeeRefuse(SupportLogTeeRefusalSelection, err)
	}
	// Reading the policy and vault may have taken time. Revalidate the
	// signed pin and sample the clock only after those reads.
	if err := scope.checkPolicy(plan.verifier); err != nil {
		return err
	}
	now := plan.verifier.clock.Now()
	if !clockBeforeEnd(now, invocation.expires) || invocation.selection == nil || !invocation.selection.covered(now) {
		return inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "the TEE selection expired before sealing"))
	}
	if err := call.allowsVerifiedPlacement(current, invocation, now); err != nil {
		return inferTeeRefuse(SupportLogTeeRefusalSelection, err)
	}
	if route := call.Request.alternate; route != nil && route.seller != nil {
		if err := route.seller.bind(call, invocation, now); err != nil {
			return inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "the seller this run started at no longer sells what it chose"))
		}
	}
	if invocation.attestation != nil && call.Entry.Remote != nil {
		invocation.attestation.RegionClaim = call.Entry.Remote.RegionClaim
	}
	// spent durably before anything is sealed under it, so no retry, second caller or restart seals another request
	if err := self.nonces.Consume(&inferTeeNonceUse{
		Provider: scope.provider, InstanceId: invocation.instanceId, Nonce: invocation.nonce, Expires: invocation.expires,
	}, now); err != nil {
		return err
	}
	sealed, opener, err := plan.envelope.Seal(invocation.publicKey, invocation.nonce, plan.request.Body)
	if err != nil || len(sealed) == 0 || opener == nil {
		return inferTeeRefuse(SupportLogTeeRefusalSealing,
			newInferError(InferErrorTeeUnverified, "the request could not be sealed to the verified instance's key"))
	}
	// the bytes sealed to the instance, for the caller's cache miss label (infer_cache_miss.go)
	inferObserveCacheBody(ctx, plan.request.Body)
	invoke := &inferTeeInvokeRequest{
		Name:            call.Name,
		RequestId:       plan.requestId,
		CatalogVersion:  plan.catalogVersion,
		PolicyVersion:   scope.policy.Version,
		Provider:        scope.provider,
		ProviderModelId: scope.providerModelId,
		InstanceId:      invocation.instanceId,
		Nonce:           invocation.nonce,
		MaxInputTokens:  inferDirectTokens(call.Entry.ContextWindow),
		MaxOutputTokens: inferDirectTokens(call.Entry.MaxOutput),
		AgentId:         call.Request.agentForBilling(),
		Stream:          plan.request.Stream,
		Method:          http.MethodPost,
		Route:           scope.invoke,
		Headers:         slices.Clone(scope.invokeHeaders),
		Envelope:        sealed,
	}
	if 0 < call.Request.MaxOutput && int64(call.Request.MaxOutput) < call.Entry.MaxOutput {
		invoke.MaxOutputTokens = inferDirectTokens(int64(call.Request.MaxOutput))
	}
	capture := inferTeeWaitCaptureOf(ctx)
	capture.begin(call, plan)
	relayed, err := self.broker.Invoke(ctx, invoke)
	invocation.taken = !inferTeeInvokeRefused(err) && (relayed == nil || !relayed.Refused)
	if err != nil {
		return inferTeeBrokerRefusal(ctx, call, SupportLogTeeRefusalInvoke, err, plan.verifier.clock.Now())
	}
	if relayed == nil || relayed.Body == nil {
		return inferTeeRefuse(SupportLogTeeRefusalInvoke, newInferError(InferErrorCapacity, "the broker relayed no answer"))
	}
	defer relayed.Body.Close()
	// a read the provider leaves hanging ends with the call
	stopClose := context.AfterFunc(ctx, func() {
		relayed.Body.Close()
	})
	defer stopClose()
	if relayed.Method != http.MethodPost || relayed.Route != scope.invoke {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerRoute,
			newInferError(InferErrorTeeUnverified, "the answer came from a route the signed TEE transport does not pin"))
	}
	switch relayed.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, inferTeeStatusOverloaded:
		return errInferTeeInstanceBusy
	case http.StatusNotFound:
		return errInferTeeInstanceGone
	default:
		return inferTeeRefuse(SupportLogTeeRefusalAnswerStatus, inferDirectStatusError(call, relayed.StatusCode))
	}
	opened, err := opener.Open(relayed.Body)
	if ctx.Err() != nil {
		return inferErrorOf(ctx.Err())
	}
	if err != nil || opened == nil {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerSealing, newInferError(InferErrorTeeUnverified, "the answer does not open under the call's envelope"))
	}
	emit(&InferEvent{Kind: InferEventAttestation, Attest: invocation.attestation, requestId: plan.requestId})
	reader := &inferTeeOpenedReader{opened: opened}
	end, err := plan.half.ReadStream(ctx, &InferProviderAnswer{
		StatusCode:      relayed.StatusCode,
		Header:          relayed.Header,
		Body:            reader,
		ProviderModelId: scope.providerModelId,
		ServedModel:     scope.servedModel,
		Request:         call.Request,
	}, emit)
	if ctx.Err() != nil {
		return inferErrorOf(ctx.Err())
	}
	if ended := reader.ended(); ended != nil {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerError, ended)
	}
	if reader.failed() {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerSealing,
			newInferError(InferErrorTeeUnverified, "the answer stopped opening under the call's envelope"))
	}
	if err != nil {
		if InferErrorCodeOf(err) == "" {
			return inferTeeRefuse(SupportLogTeeRefusalAnswerParse, newInferError(InferErrorEngineFailed, "the provider's opened answer did not parse"))
		}
		return inferTeeRefuse(SupportLogTeeRefusalAnswerError, err)
	}
	if end == nil {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerParse, newInferError(InferErrorEngineFailed, "the provider's opened answer did not parse"))
	}
	// the model pin: an opened answer that names a model names the one the policy pins, which its half also holds
	// before emitting anything where its answer arrives whole
	if end.ServedModelId != "" && !scope.serves(end.ServedModelId) {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerError,
			newInferError(InferErrorTeeUnverified, "the answer names another model than the one the signed policy pins"))
	}
	// the rest of the answer, to the envelope's authenticated end
	trail, err := io.Copy(io.Discard, io.LimitReader(reader, self.teeSettings.AnswerTrailMaxByteCount+1))
	if ctx.Err() != nil {
		return inferErrorOf(ctx.Err())
	}
	if err != nil || reader.failed() {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerSealing, newInferError(InferErrorTeeUnverified, "the answer did not reach its authenticated end"))
	}
	if self.teeSettings.AnswerTrailMaxByteCount < trail {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerParse,
			newInferError(InferErrorEngineFailed, "the answer went on more than %d bytes past its end", self.teeSettings.AnswerTrailMaxByteCount))
	}
	if end.Usage == nil {
		self.supportLog.Event(SupportLogCodeInferTeeUsageUnsealed)
		if end.Complete {
			return inferTeeRefuse(SupportLogTeeRefusalAnswerSealing,
				newInferError(InferErrorTeeUnverified, "the provider's answer sealed no usage"))
		}
	} else {
		sealed := *end.Usage
		sealed.outputCut = end.CutByLength
		charge := self.finish(call, plan, relayed, &sealed, emit)
		if end.Complete && scope.serves(end.ServedModelId) && ctx.Err() == nil {
			capture.end(call, plan, charge, end.Usage)
		}
	}
	if !end.Complete {
		return inferTeeRefuse(SupportLogTeeRefusalAnswerParse, newInferError(InferErrorEngineFailed, "the provider's stream closed before its end"))
	}
	return nil
}

// Shows the provider's sealed usage with the broker's charge and compares their counts (§6.7).
func (self *inferTeePath) finish(call *InferCall, plan *inferTeePlan, relayed *inferTeeRelayedAnswer, sealed *InferUsage, emit InferEmit) *inferTeeCharge {
	var charge *inferTeeCharge
	if relayed.Charge != nil {
		charge = relayed.Charge()
	}
	if charge != nil && charge.Usage == nil {
		charge = nil
	}
	// every count the sealed usage holds, cache writes among them (entry 25 §50.5), and only the broker's charge
	shown := *sealed
	shown.ChargeNanoUsd, shown.ProviderChargeNanoUsd, shown.CoveredNanoUsd, shown.CacheMiss = 0, 0, 0, nil
	if charge != nil {
		shown.ChargeNanoUsd = charge.Usage.ChargeNanoUsd
		shown.ProviderChargeNanoUsd = charge.Usage.ProviderChargeNanoUsd
		shown.CoveredNanoUsd = charge.Usage.CoveredNanoUsd
	} else {
		shown.chargeUnknown = true
	}
	shown.catalogVersion, shown.requestId = plan.catalogVersion, plan.requestId
	emit(&InferEvent{Kind: InferEventUsage, Usage: &shown})
	if charge == nil {
		self.log.Infof("[infer]the broker gave no charge for %s to check against the usage inside its ciphertext", call.Name)
		self.supportLog.Event(SupportLogCodeInferTeeChargeUnchecked, SupportLogFieldTeeCharge(SupportLogTeeChargeNoCharge))
		return nil
	}
	if self.charges == nil {
		self.log.Infof("[infer]no charge check on this device, so the charge for %s goes unchecked", call.Name)
		self.supportLog.Event(SupportLogCodeInferTeeChargeUnchecked, SupportLogFieldTeeCharge(SupportLogTeeChargeNoWatch))
		return nil
	}
	device := shown
	device.ChargeNanoUsd, device.ProviderChargeNanoUsd, device.CoveredNanoUsd = 0, 0, 0
	device.catalogVersion, device.requestId = 0, Id{}
	if watch, ok := self.charges.(*inferSidecarTeeCharges); ok {
		checked, mismatch := watch.check(plan.requestId, call.Name, call.Entry.Provider, charge.ChargeId, &device, charge.Usage)
		if checked && !mismatch {
			return charge
		}
		return nil
	}
	self.charges.CheckCharge(plan.requestId, call.Name, call.Entry.Provider, charge.ChargeId, &device, charge.Usage)
	return nil
}

// The opened answer as the half reads it, keeping the envelope's first failure: an error other than the end is the
// envelope's, which no half's reading can turn into the stream's.
type inferTeeOpenedReader struct {
	opened io.Reader

	stateLock sync.Mutex
	openErr   error
}

// See io.Reader.
func (self *inferTeeOpenedReader) Read(out []byte) (int, error) {
	count, err := self.opened.Read(out)
	if err != nil && !errors.Is(err, io.EOF) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.openErr == nil {
			self.openErr = err
		}
	}
	return count, err
}

// The error the envelope gave as the provider's own word that the call failed (Chutes' e2e_error); nil for none, and for
// an answer that stopped opening.
func (self *inferTeeOpenedReader) ended() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var ended *InferError
	if errors.As(self.openErr, &ended) {
		return ended
	}
	return nil
}

// Whether a read of the opened answer failed.
func (self *inferTeeOpenedReader) failed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.openErr != nil
}

// The broker's refusal as the call's error (§6.6's errors), as the direct path maps it, naming this path.
func inferTeeBrokerError(call *InferCall, err error, now time.Time) *InferError {
	refused := inferDirectBrokerError(call, err, now)
	var refusal *ComputeServiceError
	if errors.As(err, &refusal) && refused.Code == InferErrorModelRefused && refused.Reason == InferRefusedRuleSource {
		refused.Message = "the broker serves no TEE call here: " + refusal.Code
	}
	return refused
}

// The broker client's registration, nil until the device client of the broker's TEE routes registers one.
var inferTeeBrokerRegistration func(sidecar *Sidecar, settings *InferSettings) inferTeeBroker

// Registers the TEE path's broker client, from its own file at init. A second or a nil one panics.
func registerInferTeeBroker(construct func(sidecar *Sidecar, settings *InferSettings) inferTeeBroker) {
	if construct == nil || inferTeeBrokerRegistration != nil {
		panic("TEE broker client registered twice or without a constructor")
	}
	inferTeeBrokerRegistration = construct
}

// No client of the broker's TEE routes is registered in this build.
var errInferTeeNoBroker = errors.New("this build has no client of the broker's TEE prepare and invoke routes")

// Registers the TEE path, which every Sidecar's router then constructs.
func init() {
	registerInferRemotePath(InferCatalogKindTee, newSidecarInferTeePath)
}

// The TEE path over sidecar's registered broker client, policy gate, run salts, verifier, charge watch and its network's
// nonce record, each looked up at use, its limits settings' Tee, writing to the process's support log. With no broker
// client registered it does not construct, so the router refuses every TEE model before any evidence read or prompt
// leaves.
func newSidecarInferTeePath(sidecar *Sidecar, settings *InferSettings) (InferRemotePath, error) {
	if inferTeeBrokerRegistration == nil {
		return nil, errInferTeeNoBroker
	}
	broker := inferTeeBrokerRegistration(sidecar, settings)
	if broker == nil {
		return nil, errInferTeeNoBroker
	}
	supportLog := SupportLogOrNone(sidecar.settings.SupportLog)
	return newInferTeePath(&inferTeePathArgs{
		Settings:   settings,
		Broker:     broker,
		Gate:       &inferSidecarDirectGate{sidecar: sidecar},
		Salts:      &inferSidecarDirectSalts{sidecar: sidecar},
		Verifier:   sidecar.AttestVerifier,
		Nonces:     newSidecarInferTeeNonceStore(sidecar, settings),
		Charges:    &inferSidecarTeeCharges{sidecar: sidecar, supportLog: supportLog},
		Log:        sidecar.log,
		SupportLog: supportLog,
	})
}

// The charge check over a Sidecar's InferChargeWatch, looked up at each check.
type inferSidecarTeeCharges struct {
	sidecar    *Sidecar
	supportLog SupportLogWriter
}

// See inferTeeChargeCheck: false where the Sidecar has no watch, which logs.
func (self *inferSidecarTeeCharges) CheckCharge(requestId Id, name string, provider string, chargeId Id, device *InferUsage, charged *InferUsage) bool {
	_, mismatch := self.check(requestId, name, provider, chargeId, device, charged)
	return mismatch
}

// No watch and a successful check used to give the same answer.
// Only a completed independent charge check may support a saving.
func (self *inferSidecarTeeCharges) check(requestId Id, name string, provider string, chargeId Id, device *InferUsage, charged *InferUsage) (bool, bool) {
	watch, err := self.sidecar.InferChargeWatch()
	if err != nil {
		self.sidecar.log.Infof("[infer]no charge watch, so the charge for %s goes unchecked: %s", name, err)
		self.supportLog.Event(SupportLogCodeInferTeeChargeUnchecked, SupportLogFieldTeeCharge(SupportLogTeeChargeNoWatch))
		return false, false
	}
	return true, watch.CheckCharge(requestId, name, provider, chargeId, device, charged)
}
