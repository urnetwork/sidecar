//go:build !ios_extension && !sidecar_http

// The device's instance coverage check for TEE prepare (DESIGN-COMPUTE §5.5 and §6.6).
// The caller obtains the instance list independently of prepare and verifies an eligible instance's evidence before use.

package sidecar

import (
	"math"
	"slices"
	"strings"
	"unicode"
)

// One normalized prepare record, with the public key and one-use nonces for the same instance.
type inferTeePreparedInstance struct {
	InstanceId   string
	E2ePublicKey []byte
	Nonces       []string
	LoadHint     float64
}

// Matches distinct prepare records to the device's list. A valid prepare covers at least half the list,
// rounded up. The returned records are candidates for evidence verification, in the device's list order.
func inferTeePrepareCandidates(listedIds []string, prepared []inferTeePreparedInstance) ([]inferTeePreparedInstance, error) {
	if len(listedIds) == 0 {
		return nil, inferTeeRefuse(SupportLogTeeRefusalEvidenceInvalid, newInferError(InferErrorTeeUnverified, "the device's evidence lists no instances"))
	}

	usableToken := func(value string) bool {
		return value != "" && strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) < 0
	}
	listed := make(map[string]struct{}, len(listedIds))
	for _, id := range listedIds {
		if !usableToken(id) {
			return nil, inferTeeRefuse(SupportLogTeeRefusalEvidenceInvalid, newInferError(InferErrorTeeUnverified, "the device's evidence lists an invalid instance id"))
		}
		if _, exists := listed[id]; exists {
			return nil, inferTeeRefuse(SupportLogTeeRefusalEvidenceInvalid, newInferError(InferErrorTeeUnverified, "the device's evidence repeats an instance id"))
		}
		listed[id] = struct{}{}
	}

	byId := make(map[string]inferTeePreparedInstance, len(prepared))
	for _, instance := range prepared {
		if !usableToken(instance.InstanceId) || len(instance.E2ePublicKey) == 0 || len(instance.Nonces) == 0 {
			return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare supplied an incomplete or invalid instance record"))
		}
		if _, exists := byId[instance.InstanceId]; exists {
			return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare repeats an instance id"))
		}
		if math.IsNaN(instance.LoadHint) || math.IsInf(instance.LoadHint, 0) || instance.LoadHint < 0 {
			return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare supplied an invalid load hint"))
		}

		nonces := make(map[string]struct{}, len(instance.Nonces))
		for _, nonce := range instance.Nonces {
			if !usableToken(nonce) {
				return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare supplied an invalid instance nonce"))
			}
			if _, exists := nonces[nonce]; exists {
				return nil, inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "prepare repeats a nonce for one instance"))
			}
			nonces[nonce] = struct{}{}
		}
		byId[instance.InstanceId] = instance
	}

	candidates := make([]inferTeePreparedInstance, 0, min(len(listedIds), len(prepared)))
	for _, id := range listedIds {
		if instance, ok := byId[id]; ok {
			candidates = append(candidates, instance)
		}
	}
	required := len(listedIds)/2 + len(listedIds)%2
	if len(candidates) < required {
		return nil, inferTeeRefuse(SupportLogTeeRefusalCoverage, newInferError(InferErrorTeeUnverified,
			"prepare covers %d of %d instances, fewer than the required %d", len(candidates), len(listedIds), required))
	}

	for i := range candidates {
		candidates[i].E2ePublicKey = slices.Clone(candidates[i].E2ePublicKey)
		candidates[i].Nonces = slices.Clone(candidates[i].Nonces)
	}
	return candidates, nil
}
