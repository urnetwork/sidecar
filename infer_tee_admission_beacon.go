//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"
)

// Beacon evidence the authenticated prepare relays for one instance. This is
// a typed device input for §5.6, with no broker serialization or endpoint.
type inferTeeBeaconEvidence struct {
	InstanceId string
	Round      AttestBeaconRound
	Document   []byte
}

type inferTeeBeaconPrepare struct {
	evidence []inferTeeBeaconEvidence
}

// Consumes the same admission slot as the device-nonce path. Beacon mode is
// explicit, including when its prepare supplies no usable evidence.
func (self *inferTeeAdmission) takeBeaconInvocation(ctx context.Context, prepared []inferTeePreparedInstance, records []inferTeeBeaconEvidence, method string, endpoint ComputePolicyTeeEndpoint, envelope string) (*inferTeeVerifiedInvocation, error) {
	return self.takeScopedInvocation(ctx, prepared, method, endpoint, envelope, &inferTeeBeaconPrepare{evidence: records})
}

type inferTeeBeaconEvidenceSet struct {
	chain        *AttestBeacon
	byInstance   map[string]inferTeeBeaconEvidence
	vmKeys       map[[sha256.Size]byte]struct{}
	envelopeKeys map[[sha256.Size]byte]struct{}
}

// Bounds the total relayed document bytes by the same limit as an aggregate
// evidence answer. A caller must also enforce its wire limit before decoding.
func (self *inferTeeBeaconPrepare) evidenceSet(settings *AttestSettings) (*inferTeeBeaconEvidenceSet, error) {
	if len(self.evidence) == 0 || settings.ChutesEvidenceInstanceMaxCount < len(self.evidence) || settings.BeaconMaxAge <= 0 {
		return nil, newInferError(InferErrorTeeUnverified, "prepare has no bounded, fresh beacon evidence")
	}
	chain, err := NewAttestBeacon(settings)
	if err != nil {
		return nil, newInferError(InferErrorTeeUnverified, "the device has no usable pinned beacon chain")
	}
	byInstance := make(map[string]inferTeeBeaconEvidence, len(self.evidence))
	remainingBytes := settings.ChutesEvidenceMaxByteCount
	for _, record := range self.evidence {
		if record.InstanceId == "" || settings.ChutesInstanceIdMaxByteCount < len(record.InstanceId) ||
			len(record.Document) == 0 || remainingBytes < len(record.Document) {
			return nil, newInferError(InferErrorTeeUnverified, "prepare has an invalid beacon evidence record or size")
		}
		if _, exists := byInstance[record.InstanceId]; exists {
			return nil, newInferError(InferErrorTeeUnverified, "prepare repeats an instance's beacon evidence")
		}
		remainingBytes -= len(record.Document)
		byInstance[record.InstanceId] = record
	}
	return &inferTeeBeaconEvidenceSet{
		chain: chain, byInstance: byInstance,
		vmKeys: make(map[[sha256.Size]byte]struct{}), envelopeKeys: make(map[[sha256.Size]byte]struct{}),
	}, nil
}

type inferTeeBeaconCandidateEvidence struct {
	document *AttestChutesEvidence
	round    AttestBeaconRound
	vmKey    [sha256.Size]byte
	expires  time.Time
}

// Matches relayed evidence to a successful entry in the device's own TLS
// response. The broker can rename the outer instance_id, so the relayed proof
// must carry the VM signing key the authenticated response assigned to that id.
// The shared verifier then checks the round, wrapper, TEE quote and envelope key.
func (self *inferTeeBeaconEvidenceSet) candidate(state *inferTeeAdmissionState, provider *ComputePolicyProvider, id string) (*inferTeeBeaconCandidateEvidence, string) {
	local := state.evidence.Instance(id)
	record, ok := self.byInstance[id]
	if local == nil || !ok {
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
	if relayed == nil || !bytes.Equal(relayed.Certificates[0].RawSubjectPublicKeyInfo, local.Certificates[0].RawSubjectPublicKeyInfo) {
		return nil, AttestCheckInstance
	}
	vmKey, failures := attestVerifyChutesInstance(&attestChutesArgs{
		Instance: local, Provider: provider, Nonce: state.nonce, Now: state.verifier.clock.Now(), Settings: settings,
	})
	if len(failures) != 0 {
		return nil, failures[0].Check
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
