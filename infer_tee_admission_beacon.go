//go:build !ios_extension && !sidecar_http

// Beacon nonces on the TEE path's admission (DESIGN-COMPUTE §5.6, D-TEEP-10, Q-TEEP-14; TEE-LAUNCH-M12B's
// teep-m12b-beacon-nonces and its "Implementation boundaries for the revised gate"). Two nonce authorities, each named
// where it is used and never inferred from what an answer carries:
//
//	device  the device's own nonce (AttestVerifier.Nonce), which its own read of the pinned evidence endpoint carries
//	        over its own TLS (infer_tee_admission.go): the instance list the coverage counts and, for every instance,
//	        evidence bound to that nonce and to the key prepare gave
//	beacon  a drand quicknet round the broker relays with its one fetch of an instance's evidence for that round's nonce
//	        (computeservice/broker_beacon.go), which the pinned chain verifies here (attest_beacon.go): the round's
//	        signature under the pinned key, its time from genesis and period, no older than BeaconMaxAge and no further
//	        ahead than BeaconFutureSkew
//
// Prepare's answer names its authority (inferTeePrepareAnswer). Under the device's, the device's own challenge is each
// instance's proof. Under the beacon's, each instance the coverage counts must pass both: the device's own challenge
// and the relayed beacon evidence, each verified by the shared verifier under its own nonce, both binding the same
// current envelope key prepare gave, the relayed one signed by the same VM key the device's own read assigned to that
// instance id, and each VM key and envelope key counted once whatever ids prepare used. An answer with no authority,
// one that relays beacon evidence under the device's, or one under the beacon's with no beacon evidence, refuses, and
// the admission is spent either way, so no refusal falls back to the other authority.
//
// Where the provider refused the device's own read for its rate, the device goes on with the VM keys an earlier read of
// its own assigned (infer_tee_assignment.go): it asks prepare for the beacon's evidence, and that evidence, held to the
// same VM key per instance id, the same round and the same envelope key, is then the instance's proof. The round is
// newer than the pass it renews, so the check is no lesser one; a device with no such read takes none of it.
//
// The handoff and every send hold the call to the first of its deadlines: the device's challenge, the signed policy,
// each pass and its profile, the beacon round's (its time plus BeaconMaxAge), and the provider's one-use nonces'
// lifetime as the broker's authenticated prepare relayed it, which can only shorten the others. The path then spends
// the chosen instance's nonce in the device's durable record (infer_tee_nonce_store.go) before anything is sealed under
// it.
//
// The broker's prepare route answers protocol.InferPrepareAnswer, which names the authority and the nonces' lifetime;
// inferTeePrepareAnswerOf reads it into the answer the admission takes, as the device client of the broker's TEE routes
// (infer_tee_broker_client.go) asks it, with the beacon evidence of its field 4. What stays open: a provider's own
// beacon layout and endpoints (K-104 to K-110).

package sidecar

import (
	"context"
	"crypto/sha256"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The authority the nonce of the evidence a prepare answer relays answers to (the file header): an identifier, which
// the answer names.
type inferTeeNonceAuthority string

const (
	// Prepare relays no evidence: each instance's proof is the device's own challenge alone.
	inferTeeNonceAuthorityDevice inferTeeNonceAuthority = "device"
	// Prepare relays the broker's beacon fetch for each instance (§5.6), verified besides the device's own challenge.
	inferTeeNonceAuthorityBeacon inferTeeNonceAuthority = "beacon"
)

// What the broker's prepare answers for one admitted selection (§6.6's step 2, §5.6). The broker's TEE client maps its
// wire answer to this (inferTeePrepareAnswerOf); every field is required as the comments say, and the admission refuses
// an answer that breaks one.
type inferTeePrepareAnswer struct {
	// The authority any relayed evidence answers to.
	NonceAuthority inferTeeNonceAuthority
	// The instances' keys and one-use nonces, unchosen.
	Instances []inferTeePreparedInstance
	// When the provider's one-use nonces in Instances stop being taken, on this device's clock: the lifetime the
	// provider's authenticated instance endpoint gave them, as the broker's authenticated prepare relayed it, from the
	// answer's arrival. Required; it bounds the handoff and every send besides the device's own deadlines.
	NoncesExpire time.Time
	// Under the beacon authority, the broker's beacon fetch of each instance it prepared; none under the device's.
	Beacon []inferTeeBeaconEvidence
	// The catalog version the broker client asked prepare under, which the call's invoke repeats, since the broker
	// grants the nonces to that selection; 0 where the client asked under none.
	CatalogVersion uint64
}

// Beacon evidence the authenticated prepare relays for one instance: the round as relayed, which the device verifies
// itself, and the provider's evidence document for that round's nonce as the broker fetched it.
type inferTeeBeaconEvidence struct {
	InstanceId string
	Round      AttestBeaconRound
	Document   []byte
}

// The wire's unit for a load hint, thousandths (protocol.InferPreparedInstance's load_hint_milli): an identifier of
// the format.
const inferTeeLoadHintMilli = 1000

// Prepare's answer as the broker's TEE route carries it, read on this device's clock at arrived, the answer's arrival:
// the authority the wire names, the nonces' lifetime counted from arrived, and the instances as given, which the
// admission checks. A wire authority this device does not take reads as none, and a zero lifetime or arrival as no
// lifetime, so takePrepared refuses either. Nil where wire is nil.
func inferTeePrepareAnswerOf(wire *protocol.InferPrepareAnswer, arrived time.Time) *inferTeePrepareAnswer {
	if wire == nil {
		return nil
	}
	answer := &inferTeePrepareAnswer{}
	switch wire.GetNonceAuthority() {
	case protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE:
		answer.NonceAuthority = inferTeeNonceAuthorityDevice
	case protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON:
		answer.NonceAuthority = inferTeeNonceAuthorityBeacon
	}
	if lifetimeMs := wire.GetNonceLifetimeMs(); 0 < lifetimeMs && !arrived.IsZero() {
		// a lifetime past what a Duration holds only ever loses to the call's other deadlines
		lifetime := time.Duration(math.MaxInt64)
		if lifetimeMs <= uint64(math.MaxInt64/int64(time.Millisecond)) {
			lifetime = time.Duration(lifetimeMs) * time.Millisecond
		}
		answer.NoncesExpire = arrived.Add(lifetime)
	}
	for _, instance := range wire.GetInstances() {
		answer.Instances = append(answer.Instances, inferTeePreparedInstance{
			InstanceId:   instance.GetInstanceId(),
			E2ePublicKey: slices.Clone(instance.GetE2EPublicKey()),
			Nonces:       slices.Clone(instance.GetNonces()),
			LoadHint:     float64(instance.GetLoadHintMilli()) / inferTeeLoadHintMilli,
		})
	}
	for _, evidence := range wire.GetBeaconEvidence() {
		answer.Beacon = append(answer.Beacon, inferTeeBeaconEvidence{
			InstanceId: evidence.GetInstanceId(),
			Round:      AttestBeaconRound{Round: evidence.GetRound(), Signature: slices.Clone(evidence.GetRoundSignature())},
			Document:   slices.Clone(evidence.GetDocument()),
		})
	}
	return answer
}

// The beacon records of one take of the admission.
type inferTeeBeaconPrepare struct {
	evidence []inferTeeBeaconEvidence
}

// Takes the admission with prepare's answer under the authority the answer names (the file header). The admission is
// spent whatever this answers.
func (self *inferTeeAdmission) takePrepared(ctx context.Context, answer *inferTeePrepareAnswer, method string, endpoint ComputePolicyTeeEndpoint, envelope string) (*inferTeeVerifiedInvocation, error) {
	refuse := func(message string) (*inferTeeVerifiedInvocation, error) {
		self.spend()
		return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "%s", message))
	}
	if answer == nil {
		return refuse("prepare gave no answer")
	}
	if answer.NoncesExpire.IsZero() {
		return refuse("prepare gave no lifetime for its one-use nonces")
	}
	switch answer.NonceAuthority {
	case inferTeeNonceAuthorityDevice:
		if len(answer.Beacon) != 0 {
			return refuse("prepare relays beacon evidence under the device's own nonce authority")
		}
		return self.takeScopedInvocation(ctx, answer.Instances, answer.NoncesExpire, method, endpoint, envelope, nil)
	case inferTeeNonceAuthorityBeacon:
		return self.takeScopedInvocation(ctx, answer.Instances, answer.NoncesExpire, method, endpoint, envelope,
			&inferTeeBeaconPrepare{evidence: answer.Beacon})
	default:
		return refuse("prepare names no nonce authority this device takes")
	}
}

// Consumes the same admission slot as the device-nonce take, with no nonce lifetime of prepare's: the path takes
// prepare's whole answer through takePrepared. Beacon mode is explicit, including when its prepare supplies no usable
// evidence.
func (self *inferTeeAdmission) takeBeaconInvocation(ctx context.Context, prepared []inferTeePreparedInstance, records []inferTeeBeaconEvidence, method string, endpoint ComputePolicyTeeEndpoint, envelope string) (*inferTeeVerifiedInvocation, error) {
	return self.takeScopedInvocation(ctx, prepared, time.Time{}, method, endpoint, envelope, &inferTeeBeaconPrepare{evidence: records})
}

// One take's beacon records by instance, the pinned chain, and the VM and envelope keys counted so far.
type inferTeeBeaconEvidenceSet struct {
	chain        *AttestBeacon
	byInstance   map[string]inferTeeBeaconEvidence
	vmKeys       map[[sha256.Size]byte]struct{}
	envelopeKeys map[[sha256.Size]byte]struct{}
}

// Bounds the total relayed document bytes by the same limit as an aggregate
// evidence answer. A caller must also enforce its wire limit before decoding.
func (self *inferTeeBeaconPrepare) evidenceSet(settings *AttestSettings) (*inferTeeBeaconEvidenceSet, error) {
	if settings.BeaconMaxAge <= 0 {
		return nil, inferTeeRefuse(SupportLogTeeRefusalVerifier, newInferError(InferErrorTeeUnverified, "the device has no beacon round lifetime"))
	}
	if len(self.evidence) == 0 || settings.ChutesEvidenceInstanceMaxCount < len(self.evidence) {
		return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare has no bounded, fresh beacon evidence"))
	}
	chain, err := NewAttestBeacon(settings)
	if err != nil {
		return nil, inferTeeRefuse(SupportLogTeeRefusalVerifier, newInferError(InferErrorTeeUnverified, "the device has no usable pinned beacon chain"))
	}
	byInstance := make(map[string]inferTeeBeaconEvidence, len(self.evidence))
	remainingBytes := settings.ChutesEvidenceMaxByteCount
	for _, record := range self.evidence {
		if record.InstanceId == "" || settings.ChutesInstanceIdMaxByteCount < len(record.InstanceId) ||
			len(record.Document) == 0 || remainingBytes < len(record.Document) {
			return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare has an invalid beacon evidence record or size"))
		}
		if _, exists := byInstance[record.InstanceId]; exists {
			return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare repeats an instance's beacon evidence"))
		}
		remainingBytes -= len(record.Document)
		byInstance[record.InstanceId] = record
	}
	return &inferTeeBeaconEvidenceSet{
		chain: chain, byInstance: byInstance,
		vmKeys: make(map[[sha256.Size]byte]struct{}), envelopeKeys: make(map[[sha256.Size]byte]struct{}),
	}, nil
}

// One instance's relayed proof, matched to the device's own read: its document, its round, the VM key the device's own
// read assigned to the instance, and the round's deadline.
type inferTeeBeaconCandidateEvidence struct {
	document *AttestChutesEvidence
	round    AttestBeaconRound
	vmKey    [sha256.Size]byte
	expires  time.Time
}

// Matches relayed evidence to a successful entry in the device's own TLS
// response, this admission's or the kept one's. The broker can rename the
// outer instance_id, so the relayed proof must carry the VM signing key the
// authenticated response assigned to that id. The shared verifier then checks
// both proofs with the same envelope key. The check that failed otherwise,
// none where a kept response says nothing of the instance or the broker
// relays nothing for it.
func (self *inferTeeBeaconEvidenceSet) candidate(state *inferTeeAdmissionState, id string) (*inferTeeBeaconCandidateEvidence, string) {
	vmKey, known := state.vmKey(id)
	record, ok := self.byInstance[id]
	if !known || !ok {
		if state.assignment != nil {
			return nil, ""
		}
		return nil, AttestCheckInstance
	}
	at, ok := self.chain.RoundTime(record.Round.Round)
	if !ok || len(record.Round.Signature) != attestBeaconSignatureByteCount {
		return nil, AttestCheckNonce
	}
	settings := state.verifier.settings
	document, err := ParseAttestChutesInstanceEvidence(record.Document, settings)
	if err != nil {
		return nil, AttestCheckInput
	}
	relayed := document.Instance(id)
	if relayed == nil || sha256.Sum256(relayed.Certificates[0].RawSubjectPublicKeyInfo) != vmKey {
		return nil, AttestCheckInstance
	}
	return &inferTeeBeaconCandidateEvidence{
		document: document,
		round:    AttestBeaconRound{Round: record.Round.Round, Signature: slices.Clone(record.Round.Signature)},
		vmKey:    vmKey,
		expires:  at.Add(settings.BeaconMaxAge),
	}, ""
}

// Counts a verified VM key and envelope key at most once, whatever outer
// instance ids prepare supplies.
func (self *inferTeeBeaconEvidenceSet) acceptDistinctKeys(vmKey, envelopeKey [sha256.Size]byte) bool {
	if _, counted := self.vmKeys[vmKey]; counted {
		return false
	}
	if _, counted := self.envelopeKeys[envelopeKey]; counted {
		return false
	}
	self.vmKeys[vmKey] = struct{}{}
	self.envelopeKeys[envelopeKey] = struct{}{}
	return true
}
