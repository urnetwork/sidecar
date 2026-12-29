//go:build !ios_extension && !sidecar_http

// Prepares the device's evidence and one-use handoff for an admitted TEE call
// (DESIGN-COMPUTE §5.5–5.7 and §6.6). The device reads aggregate evidence
// through its tunnel. The broker's authenticated prepare supplies the instance
// keys and invocation nonces, with per-instance evidence in beacon mode.
// Broker serialization, response authentication and an active remote-work
// ticket at invoke are prerequisites for registering the remote path.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The immutable signed selection behind one admitted call. Resolved endpoint
// paths contain only the provider model ID pinned by that policy.
type inferTeeScope struct {
	policy          *ComputePolicy
	provider        string
	model           string
	name            string
	providerModelId string
	// the name the policy says the instances serve the model under, empty where it is providerModelId
	servedModel   string
	label         ComputeLabel
	floor         ComputeLabel
	binding       AttestScheme
	envelope      string
	evidence      ComputePolicyTeeEndpoint
	instanceList  ComputePolicyTeeEndpoint
	invoke        ComputePolicyTeeEndpoint
	invokeHeaders []string
}

// The most an instance of entry's model may prove: A2 where the policy pins a custody registry for its provider. The call's
// floor then holds each instance to that proof (allowsVerifiedPlacement).
func inferTeeReaches(policy *ComputePolicy, entry *InferCatalogEntry) ComputeLabel {
	if label, _, uncovered := inferPolicyCovers(policy, entry); uncovered == "" {
		return label
	}
	return entry.Label
}

// Resolves a router selection before any evidence or broker access.
func inferTeeScopeOf(call *InferCall, settings *AttestSettings) (*inferTeeScope, error) {
	if call == nil || call.Request == nil || call.Entry == nil || call.Entry.Kind != InferCatalogKindTee || settings == nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "TEE admission requires a TEE catalog call"))
	}
	entry := call.Entry
	policy := call.Policy
	if policy == nil || len(policy.signature) == 0 || len(policy.document) == 0 || entry.Unavailable != "" ||
		!entry.matchesPolicyModel() || entry.policyChanged(policy) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "the call has no matching signed TEE selection"))
	}
	if call.Name != entry.Name(call.Effort) || !slices.Contains(entry.Efforts, call.Effort) ||
		!entry.Label.Tee() || !inferTeeReaches(policy, entry).Meets(call.Floor) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "the call changes its TEE model or assurance floor"))
	}
	provider := policy.Provider(entry.Provider)
	if provider == nil || provider.Label != entry.Label {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "the policy pins no TEE transport for the selected provider"))
	}
	if provider.Transport == nil || policy.DirectProvider(entry.Provider) != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalTransport, newInferError(InferErrorTeeUnverified, "the policy pins no TEE transport for the selected provider"))
	}
	modelId := provider.ProviderModelId(entry.Model)
	if modelId == "" || modelId != entry.Remote.ProviderModelId {
		return nil, inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "the selected provider model differs from its policy pin"))
	}
	transport := provider.Transport
	if err := transport.check(provider, settings); err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalTransport, newInferError(InferErrorTeeUnverified, "the signed TEE transport cannot be used by this device"))
	}
	resolve := func(endpoint ComputePolicyTeeEndpoint) ComputePolicyTeeEndpoint {
		endpoint.Path = strings.Replace(endpoint.Path, "{model}", modelId, 1)
		return endpoint
	}
	return &inferTeeScope{
		policy:          policy,
		provider:        entry.Provider,
		model:           entry.Model,
		name:            call.Name,
		providerModelId: modelId,
		servedModel:     provider.Model(entry.Model).ServedModel,
		label:           entry.Label,
		floor:           call.Floor,
		binding:         AttestScheme(transport.BindingScheme),
		envelope:        transport.Envelope,
		evidence:        resolve(transport.Evidence),
		instanceList:    resolve(transport.InstanceList),
		invoke:          transport.Invoke,
		invokeHeaders:   slices.Clone(transport.InvokeHeaders),
	}, nil
}

// Whether an opened answer that names model is one of the model the policy pins: its provider id, or the name the policy
// says its instances serve it under.
func (self *inferTeeScope) serves(model string) bool {
	return model != "" && (model == self.providerModelId || model == self.servedModel)
}

// Requires the exact signed policy that admitted the call to remain current: another in its place refuses the selection,
// and its own not_after passed refuses it as expired.
func (self *inferTeeScope) checkPolicy(verifier *AttestVerifier) error {
	current, err := verifier.policy()
	if err != nil || current == nil || len(current.signature) == 0 || current.Version != self.policy.Version ||
		!bytes.Equal(current.document, self.policy.document) {
		return inferTeeRefuse(SupportLogTeeRefusalSelection, newInferError(InferErrorTeeUnverified, "the signed TEE selection is no longer current"))
	}
	if current.NotAfterMs <= verifier.clock.Now().UnixMilli() {
		return inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "the signed TEE selection is no longer current"))
	}
	return nil
}

// One independent evidence read. Copies of the admission share the same
// atomic slot, so one caller can finish this admission and take a nonce.
type inferTeeAdmission struct {
	scope *inferTeeScope
	state *atomic.Pointer[inferTeeAdmissionState]
	// Where a take of the device's own read keeps what it verified (infer_tee_assignment.go); nil keeps nothing.
	assignments *inferTeeAssignments
}

// An admission of scope that starts at state.
func newInferTeeAdmission(scope *inferTeeScope, state *inferTeeAdmissionState) *inferTeeAdmission {
	pointer := new(atomic.Pointer[inferTeeAdmissionState])
	pointer.Store(state)
	return &inferTeeAdmission{scope: scope, state: pointer}
}

// The source and scheme inputs owned by this evidence read, or by an
// admission on the device's earlier one, which has an assignment in place of
// evidence and a nonce of its own (infer_tee_assignment.go).
type inferTeeAdmissionState struct {
	verifier        *AttestVerifier
	evidence        *AttestChutesEvidence
	nonce           []byte
	assignment      *inferTeeAssignment
	began           time.Time
	evidenceExpires time.Time
}

// The signed selection of call and a verifier for one admission of it, before
// any evidence or broker access.
func newInferTeeAdmissionVerifier(call *InferCall, sharedVerifier *AttestVerifier) (*inferTeeScope, *AttestVerifier, error) {
	if sharedVerifier == nil || sharedVerifier.dialer == nil || sharedVerifier.policy == nil || sharedVerifier.clock == nil {
		return nil, nil, inferTeeRefuse(SupportLogTeeRefusalVerifier, newInferError(InferErrorTeeUnverified, "the TEE admission has no device evidence tunnel"))
	}
	scope, err := inferTeeScopeOf(call, sharedVerifier.settings)
	if err != nil {
		return nil, nil, err
	}
	// Keep verification passes in a private cache for this admission. The
	// trusted dependencies, the live policy source and the device's record of
	// where it saw each GPU are shared.
	passes := NewAttestPassCache(sharedVerifier.settings, sharedVerifier.clock)
	passes.gpus = sharedVerifier.passes.gpus
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Passes:     passes,
		Policy:     sharedVerifier.policy,
		Collateral: sharedVerifier.collateral,
		Gpus:       sharedVerifier.gpus,
		Dialer:     sharedVerifier.dialer,
		Name:       sharedVerifier.name,
		Settings:   sharedVerifier.settings,
		Clock:      sharedVerifier.clock,
		Log:        sharedVerifier.log,
	})
	if err != nil {
		return nil, nil, inferTeeRefuse(SupportLogTeeRefusalVerifier, newInferError(InferErrorTeeUnverified, "the device could not initialize admission-scoped TEE verification"))
	}
	if err := scope.checkPolicy(verifier); err != nil {
		return nil, nil, err
	}
	if verifier.settings.PassLifetime <= 0 {
		return nil, nil, inferTeeRefuse(SupportLogTeeRefusalVerifier, newInferError(InferErrorTeeUnverified, "the device has no TEE evidence lifetime"))
	}
	return scope, verifier, nil
}

// Reads the selected model's evidence over the device's own tunneled TLS.
// The signed instance-list endpoint stays available for the broker prepare.
func beginInferTeeAdmission(ctx context.Context, call *InferCall, sharedVerifier *AttestVerifier) (*inferTeeAdmission, error) {
	if ctx.Err() != nil {
		return nil, inferErrorOf(ctx.Err())
	}
	scope, verifier, err := newInferTeeAdmissionVerifier(call, sharedVerifier)
	if err != nil {
		return nil, err
	}
	began := verifier.clock.Now()
	evidenceExpires := began.Add(verifier.settings.PassLifetime)
	nonce, err := verifier.Nonce()
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorTeeUnverified, "the device could not create an evidence nonce"))
	}
	target := url.URL{Scheme: "https", Host: scope.evidence.Host, Path: scope.evidence.Path}
	target.RawQuery = url.Values{"nonce": []string{hex.EncodeToString(nonce)}}.Encode()
	wait := &HarnessWait{Row: "K-4", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
		On: "proof that the model runs in a TEE", Deadline: verifier.clock.Now().Add(verifier.settings.ChutesEvidenceTimeout)}
	document, err := waitForWork(ctx, verifier.clock, wait, func(ctx context.Context) ([]byte, error) {
		return attestTunnelGet(ctx, verifier.dialer, target.String(), verifier.settings.ChutesEvidenceTimeout, verifier.settings.ChutesEvidenceMaxByteCount)
	})
	if ctx.Err() != nil {
		return nil, inferErrorOf(ctx.Err())
	}
	if errors.Is(err, errHarnessWaitRunLimit) {
		// the run ended first: nothing was learned of the instances, and nothing is reported of them
		return nil, inferErrorOf(errHarnessWaitRunLimit)
	}
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalEvidenceUnreachable, inferTeeEvidenceError(call, err, verifier.clock.Now()))
	}
	evidence, err := ParseAttestChutesEvidence(document, scope.providerModelId, verifier.settings)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalEvidenceInvalid, newInferError(InferErrorTeeUnverified, "the device's TEE evidence did not decode"))
	}
	if err := scope.checkPolicy(verifier); err != nil {
		return nil, err
	}
	if !clockBeforeEnd(verifier.clock.Now(), evidenceExpires) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "the device's TEE evidence challenge expired"))
	}
	return newInferTeeAdmission(scope, &inferTeeAdmissionState{
		verifier: verifier, evidence: evidence, nonce: nonce, began: began, evidenceExpires: evidenceExpires,
	}), nil
}

// The call's error where its evidence read failed with err. A fetch refused for its rate, by the broker past §5.7's
// tunnels a minute for one sidecar or by the provider's own limit on its endpoint, says nothing of the instances: it
// backs off, the call failing capacity with the time to ask again, which a run waits out (D-TEEP-10). Any other failure
// leaves the instances unverified.
func inferTeeEvidenceError(call *InferCall, err error, now time.Time) *InferError {
	var broker *ComputeServiceError
	var host *attestHostRefusal
	retryAfter := time.Duration(0)
	switch {
	case errors.As(err, &broker) && broker.Code == "rate_limited":
		retryAfter = broker.RetryAfter
	case errors.As(err, &host) && host.status == http.StatusTooManyRequests:
		retryAfter = host.retryAfter
	default:
		return newInferError(InferErrorTeeUnverified, "the device could not read its pinned TEE evidence")
	}
	failure := &InferError{Code: InferErrorCapacity, Model: call.Name, Message: "the device's TEE evidence reads are past their rate"}
	if 0 < retryAfter {
		failure.RetryAtMs = now.Add(retryAfter).UnixMilli()
	}
	return failure
}

// A candidate whose key was verified under the same provider-model selection.
type inferTeeVerifiedCandidate struct {
	instance inferTeePreparedInstance
	pass     *AttestPass
	expires  time.Time
}

// The local handoff to sealing and the eventual broker invoke. The broker
// still needs to enforce the provider nonce's replay and lifetime rules.
// The wire sender must recheck the policy and the deadline before sending.
type inferTeeVerifiedInvocation struct {
	custody *inferTeeCustody
	// The verified hardware identity's local digest and a proved custodian only.
	chip        [sha256.Size]byte
	holder      string
	firstToken  time.Duration
	scope       *inferTeeScope
	instanceId  string
	nonce       string
	publicKey   []byte
	attestation *protocol.AttestationResult
	expires     time.Time
	// The broker took the request sealed to this instance, and did not refuse it.
	taken bool
	// the selection this instance came from, whose coverage every send holds again
	selection *inferTeeSelection
	// the selection's other verified instances in a random order, each with its own key, nonce and expiry: where the
	// chosen instance answers at capacity, the call moves to the next of them and never past them (§6.6)
	alternates []*inferTeeVerifiedInvocation
	// Untrusted transport telemetry. The placement draw never reads it.
	loadHint float64
}

// One selection's verified instances: each one's expiry, and how many of them must stay current for the selection to
// cover half the device's own list.
type inferTeeSelection struct {
	required int
	expires  []time.Time
}

// Whether the selection still covers the required count at now.
func (self *inferTeeSelection) covered(now time.Time) bool {
	current := 0
	for _, expires := range self.expires {
		if clockBeforeEnd(now, expires) {
			current += 1
		}
	}
	return self.required <= current
}

// Consumes the admission before checking an attempt. Only prepared records
// with independent model evidence can supply the key used for this invoke.
// The device's own nonce is the only authority, and prepare gave no lifetime of
// its nonces: the path takes prepare's whole answer through takePrepared.
func (self *inferTeeAdmission) takeInvocation(ctx context.Context, prepared []inferTeePreparedInstance, method string, endpoint ComputePolicyTeeEndpoint, envelope string) (*inferTeeVerifiedInvocation, error) {
	return self.takeScopedInvocation(ctx, prepared, time.Time{}, method, endpoint, envelope, nil)
}

// Spends the admission without taking it, so nothing can take it after a
// refusal of prepare's answer.
func (self *inferTeeAdmission) spend() {
	if self != nil && self.state != nil {
		self.state.Swap(nil)
	}
}

// One take of the admission: under the device's own nonce alone where beacon is
// nil, and under both authorities where it is not (infer_tee_admission_beacon.go).
// An admission on the device's earlier read takes the beacon's alone, for the
// instances that read assigned (infer_tee_assignment.go). A non-zero
// noncesExpire bounds the handoff with prepare's nonce lifetime.
func (self *inferTeeAdmission) takeScopedInvocation(ctx context.Context, prepared []inferTeePreparedInstance, noncesExpire time.Time, method string, endpoint ComputePolicyTeeEndpoint, envelope string, beacon *inferTeeBeaconPrepare) (*inferTeeVerifiedInvocation, error) {
	if self == nil || self.state == nil || self.scope == nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorTeeUnverified, "the invoke has no device TEE admission"))
	}
	state := self.state.Swap(nil)
	if state == nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorTeeUnverified, "the TEE admission has already been used"))
	}
	if ctx.Err() != nil {
		return nil, inferErrorOf(ctx.Err())
	}
	scope := self.scope
	if method != http.MethodPost || endpoint != scope.invoke || envelope != scope.envelope {
		return nil, inferTeeRefuse(SupportLogTeeRefusalProvider, newInferError(InferErrorTeeUnverified, "the invoke differs from the signed TEE transport"))
	}
	if err := scope.checkPolicy(state.verifier); err != nil {
		return nil, err
	}
	if !clockBeforeEnd(state.verifier.clock.Now(), state.evidenceExpires) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "the device's TEE evidence challenge expired"))
	}
	if !noncesExpire.IsZero() && !clockBeforeEnd(state.verifier.clock.Now(), noncesExpire) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "prepare's one-use nonces expired before the device verified them"))
	}
	relayed := state.assignment != nil
	if relayed && beacon == nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "the device has no evidence of its own for this call"))
	}
	listed := state.listed()
	candidates, err := inferTeePrepareCandidates(listed, prepared)
	if err != nil {
		return nil, err
	}
	var beacons *inferTeeBeaconEvidenceSet
	if beacon != nil {
		if scope.binding != AttestSchemeChutesE2e {
			return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "the signed TEE binding does not accept beacon evidence"))
		}
		beacons, err = beacon.evidenceSet(state.verifier.settings)
		if err != nil {
			return nil, err
		}
	}

	passing := make([]inferTeeVerifiedCandidate, 0, len(candidates))
	provider := scope.policy.Provider(scope.provider)
	scopeExpires := attestEarlier(state.evidenceExpires, time.UnixMilli(scope.policy.NotAfterMs))
	if !noncesExpire.IsZero() {
		scopeExpires = attestEarlier(scopeExpires, noncesExpire)
	}
	// The run's limit cut a read of the hardware makers' records, so what is missing says nothing of the instances.
	runEnded := false
	var failedChecks []string
	addFailedChecks := func(checks ...string) {
		for _, check := range checks {
			if !slices.Contains(failedChecks, check) {
				failedChecks = append(failedChecks, check)
			}
		}
	}
	verify := func(candidate inferTeePreparedInstance, document *AttestChutesEvidence, expected *AttestExpected) (*AttestPass, time.Time) {
		pass, err := state.verifier.Verify(ctx, &AttestEvidence{
			Provider: scope.provider, InstanceId: candidate.InstanceId, Chutes: document,
		}, scope.binding, expected)
		if err != nil {
			runEnded = runEnded || errors.Is(err, errHarnessWaitRunLimit)
			addFailedChecks(AttestChecksOf(err)...)
			return nil, time.Time{}
		}
		if !scope.matchesPass(pass, candidate) {
			return nil, time.Time{}
		}
		profile := provider.Profile(pass.Result.GetProfileId())
		if profile == nil {
			return nil, time.Time{}
		}
		return pass, attestEarlier(pass.Expires, time.UnixMilli(profile.ExpiresMs))
	}
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return nil, inferErrorOf(ctx.Err())
		}
		var relay *inferTeeBeaconCandidateEvidence
		if beacons != nil {
			var failedCheck string
			relay, failedCheck = beacons.candidate(state, candidate.InstanceId)
			if relay == nil {
				if failedCheck != "" {
					addFailedChecks(failedCheck)
				}
				continue
			}
		}
		var pass *AttestPass
		expires := scopeExpires
		if !relayed {
			// The independent challenge must bind the current envelope key even if
			// the VM's signing key survived a rotation of its envelope key.
			var passExpires time.Time
			pass, passExpires = verify(candidate, state.evidence, &AttestExpected{
				Nonce: state.nonce, Model: scope.model, E2ePublicKey: candidate.E2ePublicKey,
			})
			if pass == nil {
				continue
			}
			expires = attestEarlier(expires, passExpires)
		}
		if relay != nil {
			beaconPass, beaconExpires := verify(candidate, relay.document, &AttestExpected{
				Beacon: &relay.round, ListedInstanceIds: listed, Model: scope.model, E2ePublicKey: candidate.E2ePublicKey,
			})
			if beaconPass == nil {
				continue
			}
			expires = attestEarlier(expires, attestEarlier(beaconExpires, relay.expires))
			pass = beaconPass
			if !beacons.acceptDistinctKeys(relay.vmKey, pass.KeySha256) {
				addFailedChecks(AttestCheckInstance)
				continue
			}
		}
		passing = append(passing, inferTeeVerifiedCandidate{instance: candidate, pass: pass, expires: expires})
	}
	if ctx.Err() != nil {
		return nil, inferErrorOf(ctx.Err())
	}
	// A GPU that current evidence shows behind two machines is in one of them at most, and no check says which: none of
	// them gets the prompt.
	seenAt := state.verifier.clock.Now()
	passing = slices.DeleteFunc(passing, func(candidate inferTeeVerifiedCandidate) bool {
		if !state.verifier.passes.gpus.onAnotherChip(candidate.pass, seenAt) {
			return false
		}
		addFailedChecks(AttestCheckGpuHost)
		return true
	})
	required := len(listed)/2 + len(listed)%2
	passing = inferTeeCurrentCandidates(passing, state.verifier.clock.Now())
	if len(passing) < required {
		if runEnded {
			return nil, inferErrorOf(errHarnessWaitRunLimit)
		}
		if relayed && len(failedChecks) == 0 {
			return nil, errInferTeeRelayShort
		}
		if !relayed {
			// a newer read of the device's own that does not hold ends what an earlier one assigned
			self.assignments.forget(scope)
		}
		if len(failedChecks) > 0 {
			return nil, inferTeeRefuse(SupportLogTeeRefusalEvidenceInvalid, newInferError(InferErrorTeeUnverified,
				"verified %d of %d independently listed TEE instances, need %d (%s)", len(passing), len(listed), required, strings.Join(failedChecks, ", ")))
		}
		return nil, inferTeeRefuse(SupportLogTeeRefusalCoverage, newInferError(InferErrorTeeUnverified,
			"verified %d of %d independently listed TEE instances, need %d", len(passing), len(listed), required))
	}
	order, err := inferTeeOrderCandidates(passing)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorTeeUnverified, "the device could not choose a verified TEE instance"))
	}
	selected := order[0]
	selection := &inferTeeSelection{required: required}
	for _, candidate := range passing {
		selection.expires = append(selection.expires, candidate.expires)
	}
	invocations := make([]*inferTeeVerifiedInvocation, len(order))
	for i, candidate := range order {
		invocations[i] = &inferTeeVerifiedInvocation{
			chip:  sha256.Sum256([]byte(candidate.pass.ChipKind + ":" + candidate.pass.ChipId)),
			scope: scope, instanceId: candidate.instance.InstanceId, nonce: candidate.instance.Nonces[0],
			publicKey: candidate.instance.E2ePublicKey, attestation: candidate.pass.ResultCopy(), expires: candidate.expires,
			selection: selection, loadHint: candidate.instance.LoadHint,
		}
		if proof := candidate.pass.custody; proof != nil {
			// one that no longer holds is refused at the send, never taken for an anonymous holder's
			invocations[i].custody = proof
			invocations[i].holder = proof.name
		}
	}
	invocation := invocations[0]
	invocation.alternates = invocations[1:]
	if err := scope.checkPolicy(state.verifier); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, inferErrorOf(ctx.Err())
	}
	now := state.verifier.clock.Now()
	if !relayed {
		self.assignments.keep(scope, state.assign(listed, passing))
	}
	if !clockBeforeEnd(now, selected.expires) || len(inferTeeCurrentCandidates(passing, now)) < required {
		return nil, inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "the TEE selection expired before sealing"))
	}
	return invocation, nil
}

// Holds verification to the scope and key that the device admitted.
func (self *inferTeeScope) matchesPass(pass *AttestPass, candidate inferTeePreparedInstance) bool {
	if pass == nil || pass.Result == nil || pass.OneUse || pass.Scheme != self.binding {
		return false
	}
	result := pass.Result
	label := ComputeLabel(result.GetLabel())
	key := sha256.Sum256(candidate.E2ePublicKey)
	return result.GetPolicyVersion() == self.policy.Version && result.GetProvider() == self.provider &&
		result.GetProviderModelId() == self.providerModelId && result.GetInstanceId() == candidate.InstanceId &&
		result.GetScheme() == string(self.binding) && label == self.label && label.Meets(self.floor) &&
		pass.KeySha256 == key && bytes.Equal(result.GetKeySha256(), key[:])
}

// Drops candidates at the first expiry of their evidence, profile, pass, policy, beacon round or prepare's nonces.
func inferTeeCurrentCandidates(candidates []inferTeeVerifiedCandidate, now time.Time) []inferTeeVerifiedCandidate {
	return slices.DeleteFunc(candidates, func(candidate inferTeeVerifiedCandidate) bool {
		return !clockBeforeEnd(now, candidate.expires)
	})
}

// Give independent verified candidates a random order before grouping
// aliases of the same attested chip and drawing a pair on the device.
func inferTeeOrderCandidates(candidates []inferTeeVerifiedCandidate) ([]inferTeeVerifiedCandidate, error) {
	if len(candidates) == 0 {
		return nil, newInferError(InferErrorTeeUnverified, "no verified TEE instance to order")
	}
	order := slices.Clone(candidates)
	for i := len(order) - 1; 0 < i; i -= 1 {
		draw, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		j := draw.Int64()
		order[i], order[j] = order[j], order[i]
	}
	return order, nil
}
