//go:build !ios_extension && !sidecar_http

// The instance list a device keeps from its own evidence reads (DESIGN-COMPUTE §5.6, D-TEEP-10), and the admission that
// goes on with it where the provider refuses the device's reads for its rate.
//
//	kept     a read of the pinned evidence endpoint, over the device's own TLS and under its own nonce, whose instances
//	         the device then verified: every instance id it listed, and for each it verified the VM's signing key, the
//	         only name of an instance the provider signs. Under one signed policy, for AssignmentMaxAge
//	used     once the endpoint refused a read for its rate. The device asks the broker's prepare for its beacon evidence
//	         and counts an instance only where that evidence is signed by the VM key its own read gave that id, answers a
//	         beacon round the pinned chain verifies, and binds the key prepare gave: so a broker cannot hand over an
//	         instance of its own under a listed id. At least half of the kept list, as ever
//	order    from the refusal on, the broker's evidence is asked for first, which leaves the endpoint alone, and the
//	         device's own read follows where the broker relays none; at the kept list's age, or once the relayed evidence
//	         fails a check, only its own read serves again
//
// A device that keeps no list, since it never read one, takes no evidence from the broker alone: its call fails
// capacity with the endpoint's retry time, as does one whose broker relays none. Neither is a lesser check.
//
// inferTeeAssignments is safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"time"
)

// The broker's reason beside its capacity refusal where it serves no beacon evidence
// (computeservice.ComputeTeeNoBeacon): an identifier.
const inferTeeBrokerNoBeacon = "beacon"

// A relayed selection short of half the kept list with no check failed: the broker had too little to relay.
var errInferTeeRelayShort = errors.New("the broker relays beacon evidence for too few of the device's instances")

// What one of the device's own reads assigned. Never changed once kept.
type inferTeeAssignment struct {
	// Every instance the read listed, those it had no evidence for among them.
	listed []string
	// The SHA-256 of the VM signing key's SPKI of each instance the device verified, by instance id.
	vmKeys map[string][sha256.Size]byte
	// When the read began.
	read time.Time
}

// What an assignment is kept under: the signed policy, byte for byte, and the provider's model.
type inferTeeAssignmentKey struct {
	policySha256    [sha256.Size]byte
	provider        string
	providerModelId string
}

// One kept assignment, and whether the endpoint refused a read since.
type inferTeeAssigned struct {
	assignment *inferTeeAssignment
	limited    bool
}

// The assignments one path keeps, in this process's memory alone.
type inferTeeAssignments struct {
	settings  *InferTeeSettings
	stateLock sync.Mutex
	assigned  map[inferTeeAssignmentKey]*inferTeeAssigned
}

// No assignment yet.
func newInferTeeAssignments(settings *InferTeeSettings) *inferTeeAssignments {
	return &inferTeeAssignments{settings: settings, assigned: map[inferTeeAssignmentKey]*inferTeeAssigned{}}
}

// What an assignment is kept under: the policy it was judged by, the provider and the provider's name of the model.
func inferTeeAssignmentKeyOf(scope *inferTeeScope) inferTeeAssignmentKey {
	return inferTeeAssignmentKey{
		policySha256: sha256.Sum256(scope.policy.document), provider: scope.provider, providerModelId: scope.providerModelId,
	}
}

// Keeps assignment for scope in place of any earlier one, the oldest read forgotten past AssignmentMaxCount. A nil
// receiver, an admission outside a path's, keeps nothing.
func (self *inferTeeAssignments) keep(scope *inferTeeScope, assignment *inferTeeAssignment) {
	if self == nil || self.settings.AssignmentMaxAge <= 0 || self.settings.AssignmentMaxCount <= 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := inferTeeAssignmentKeyOf(scope)
	self.assigned[key] = &inferTeeAssigned{assignment: assignment}
	for self.settings.AssignmentMaxCount < len(self.assigned) {
		oldest := key
		for other, assigned := range self.assigned {
			if assigned.assignment.read.Before(self.assigned[oldest].assignment.read) {
				oldest = other
			}
		}
		delete(self.assigned, oldest)
	}
}

// Forgets scope's assignment: the device's own read, or evidence relayed for it, did not hold.
func (self *inferTeeAssignments) forget(scope *inferTeeScope) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.assigned, inferTeeAssignmentKeyOf(scope))
}

// scope's assignment, nil for none or one past its age.
func (self *inferTeeAssignments) current(scope *inferTeeScope, now time.Time) *inferTeeAssignment {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	assigned := self.assigned[inferTeeAssignmentKeyOf(scope)]
	if assigned == nil || !clockBeforeEnd(now, assigned.assignment.read.Add(self.settings.AssignmentMaxAge)) {
		return nil
	}
	return assigned.assignment
}

// Records whether the endpoint last refused scope's reads for its rate, so the broker's evidence is asked for first.
func (self *inferTeeAssignments) limit(scope *inferTeeScope, limited bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if assigned := self.assigned[inferTeeAssignmentKeyOf(scope)]; assigned != nil {
		assigned.limited = limited
	}
}

// Whether scope's next admission asks the broker for its evidence before the endpoint.
func (self *inferTeeAssignments) limited(scope *inferTeeScope) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	assigned := self.assigned[inferTeeAssignmentKeyOf(scope)]
	return assigned != nil && assigned.limited
}

// An admission that reads nothing itself: it goes on with assignment, the device's own earlier read, and takes only
// prepare's beacon evidence (takePrepared).
func beginInferTeeRelayedAdmission(call *InferCall, sharedVerifier *AttestVerifier, assignment *inferTeeAssignment) (*inferTeeAdmission, error) {
	scope, verifier, err := newInferTeeAdmissionVerifier(call, sharedVerifier)
	if err != nil {
		return nil, err
	}
	return newInferTeeAdmission(scope, &inferTeeAdmissionState{
		verifier: verifier, assignment: assignment, evidenceExpires: verifier.clock.Now().Add(verifier.settings.PassLifetime),
	}), nil
}

// Every instance the device's own read listed: this admission's, or the kept one's.
func (self *inferTeeAdmissionState) listed() []string {
	if self.assignment != nil {
		return slices.Clone(self.assignment.listed)
	}
	listed := self.evidence.InstanceIds()
	// A failed evidence fetch leaves the instance in the provider's list and
	// cannot shrink the independent coverage denominator.
	listed = append(listed, self.evidence.FailedInstanceIds...)
	return append(listed, self.evidence.ExcludedInstanceIds...)
}

// The SHA-256 of the VM signing key the device's own read gave instanceId, false where it gave none.
func (self *inferTeeAdmissionState) vmKey(instanceId string) ([sha256.Size]byte, bool) {
	if self.assignment != nil {
		key, ok := self.assignment.vmKeys[instanceId]
		return key, ok
	}
	instance := self.evidence.Instance(instanceId)
	if instance == nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(instance.Certificates[0].RawSubjectPublicKeyInfo), true
}

// What this admission's own read assigned to the instances it verified.
func (self *inferTeeAdmissionState) assign(listed []string, verified []inferTeeVerifiedCandidate) *inferTeeAssignment {
	assignment := &inferTeeAssignment{
		listed: listed, vmKeys: make(map[string][sha256.Size]byte, len(verified)), read: self.began,
	}
	for _, candidate := range verified {
		if key, ok := self.vmKey(candidate.instance.InstanceId); ok {
			assignment.vmKeys[candidate.instance.InstanceId] = key
		}
	}
	return assignment
}

// Where an admitted call is sent: the method, the signed route and the envelope's format.
type inferTeeSendRoute struct {
	method   string
	endpoint ComputePolicyTeeEndpoint
	envelope string
}

// One verified admission: the request id and catalog version prepare granted its nonces under, which its send repeats.
type inferTeeAdmitted struct {
	scope          *inferTeeScope
	invocation     *inferTeeVerifiedInvocation
	requestId      Id
	catalogVersion uint64
}

// Steps 3 to 5 for one call or the admission ahead of one, in the order of the file header: the device's own evidence
// read, the broker's prepare under requestId and the device's selection. What leaves the device is the read's nonce and
// prepare's names; no prompt does, whatever fails.
func (self *inferTeePath) verified(ctx context.Context, call *InferCall, verifier *AttestVerifier, scope *inferTeeScope, requestId Id, route inferTeeSendRoute) (*inferTeeAdmitted, error) {
	relayedFirst := self.assignments.limited(scope)
	if relayedFirst {
		admitted, err := self.verifiedRelayed(ctx, call, verifier, scope, requestId, route)
		if admitted != nil || err != nil {
			return admitted, err
		}
		// the broker may have granted the last one's nonces
		if requestId, err = self.newRequestId(); err != nil {
			return nil, inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorEngineFailed, "%s", err))
		}
	}
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		if relayedFirst || !inferTeeEvidenceRateRefused(err) {
			return nil, err
		}
		self.assignments.limit(scope, true)
		admitted, relayErr := self.verifiedRelayed(ctx, call, verifier, scope, requestId, route)
		if admitted != nil || relayErr != nil {
			return admitted, relayErr
		}
		return nil, err
	}
	admission.assignments = self.assignments
	answer, err := self.prepare(ctx, scope, requestId, call.Request.agentForBilling(), inferTeeNonceAuthorityDevice)
	if err != nil {
		admission.spend()
		return nil, inferTeeBrokerRefusal(ctx, call, SupportLogTeeRefusalPrepare, err, verifier.clock.Now())
	}
	invocation, err := admission.takePrepared(ctx, answer, route.method, route.endpoint, route.envelope)
	if err != nil {
		return nil, err
	}
	return &inferTeeAdmitted{scope: scope, invocation: invocation, requestId: requestId, catalogVersion: answer.CatalogVersion}, nil
}

// verified on the device's kept list and the broker's beacon evidence; nil and no error where the device keeps no list
// or the broker relays too little, which decides nothing about the instances.
func (self *inferTeePath) verifiedRelayed(ctx context.Context, call *InferCall, verifier *AttestVerifier, scope *inferTeeScope, requestId Id, route inferTeeSendRoute) (*inferTeeAdmitted, error) {
	assignment := self.assignments.current(scope, verifier.clock.Now())
	if assignment == nil {
		self.assignments.limit(scope, false)
		return nil, nil
	}
	admission, err := beginInferTeeRelayedAdmission(call, verifier, assignment)
	if err != nil {
		return nil, err
	}
	answer, err := self.prepare(ctx, scope, requestId, call.Request.agentForBilling(), inferTeeNonceAuthorityBeacon)
	if err != nil {
		admission.spend()
		var refusal *ComputeServiceError
		if ctx.Err() == nil && errors.As(err, &refusal) && refusal.Code == string(InferErrorCapacity) {
			if refusal.Reason == inferTeeBrokerNoBeacon {
				self.assignments.limit(scope, false)
			}
			return nil, nil
		}
		return nil, inferTeeBrokerRefusal(ctx, call, SupportLogTeeRefusalPrepare, err, verifier.clock.Now())
	}
	if answer != nil && answer.NonceAuthority == inferTeeNonceAuthorityDevice && len(answer.Beacon) == 0 {
		// a broker from before it relayed any
		admission.spend()
		self.assignments.limit(scope, false)
		return nil, nil
	}
	invocation, err := admission.takePrepared(ctx, answer, route.method, route.endpoint, route.envelope)
	if errors.Is(err, errInferTeeRelayShort) {
		return nil, nil
	}
	if err != nil {
		// a call its caller or its run's limit ended says nothing of the instances
		if ctx.Err() == nil && InferErrorCodeOf(err) != InferErrorCanceled {
			self.assignments.forget(scope)
		}
		return nil, err
	}
	return &inferTeeAdmitted{scope: scope, invocation: invocation, requestId: requestId, catalogVersion: answer.CatalogVersion}, nil
}

// Whether err is the evidence endpoint's refusal of the device's read for its rate (inferTeeEvidenceError).
func inferTeeEvidenceRateRefused(err error) bool {
	var refusal *inferTeeRefusal
	var failure *InferError
	return errors.As(err, &refusal) && refusal.class == SupportLogTeeRefusalEvidenceUnreachable &&
		errors.As(err, &failure) && failure.Code == InferErrorCapacity
}
