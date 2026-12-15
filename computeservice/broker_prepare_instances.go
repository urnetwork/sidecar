package computeservice

import (
	"errors"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds the adapter's records before encoding a prepare answer. NonceMaxCount
// is per instance. ValueMaxByteCount counts the bytes in ids, keys and nonces,
// before any wire framing.
type computePrepareInstanceLimits struct {
	InstanceMaxCount         int
	InstanceIdMaxByteCount   int
	E2ePublicKeyMaxByteCount int
	NonceMaxCount            int
	NonceMaxByteCount        int
	ValueMaxByteCount        int
}

// Checks an adapter's InstanceKeys result and copies its records in order.
func copyComputePrepareInstances(instances []*ComputeInstanceKey, limits computePrepareInstanceLimits) ([]*ComputeInstanceKey, error) {
	if limits.InstanceMaxCount <= 0 || limits.InstanceIdMaxByteCount <= 0 || limits.E2ePublicKeyMaxByteCount <= 0 ||
		limits.NonceMaxCount <= 0 || limits.NonceMaxByteCount <= 0 || limits.ValueMaxByteCount <= 0 {
		return nil, errors.New("TEE prepare instance limits must be positive")
	}
	if len(instances) > limits.InstanceMaxCount {
		return nil, errors.New("TEE prepare returned too many instances")
	}
	if instances == nil {
		return nil, nil
	}

	remaining := limits.ValueMaxByteCount
	// Each instance needs at least one byte for its id, key and nonce.
	if len(instances) > remaining/3 {
		return nil, errors.New("TEE prepare exceeded the value byte limit")
	}
	takeBytes := func(byteCount int) bool {
		if byteCount > remaining {
			return false
		}
		remaining -= byteCount
		return true
	}
	ids := make(map[string]struct{}, len(instances))
	prepared := make([]*ComputeInstanceKey, len(instances))
	for i, instance := range instances {
		if instance == nil || !computePrepareTokenValid(instance.InstanceId, limits.InstanceIdMaxByteCount) {
			return nil, errors.New("TEE prepare returned an invalid instance id")
		}
		if _, found := ids[instance.InstanceId]; found {
			return nil, errors.New("TEE prepare repeated an instance id")
		}
		ids[instance.InstanceId] = struct{}{}
		if len(instance.E2ePublicKey) == 0 || len(instance.E2ePublicKey) > limits.E2ePublicKeyMaxByteCount {
			return nil, errors.New("TEE prepare returned an invalid public key size")
		}
		if len(instance.Nonces) == 0 || len(instance.Nonces) > limits.NonceMaxCount {
			return nil, errors.New("TEE prepare returned an invalid nonce count")
		}
		if math.IsNaN(instance.LoadHint) || math.IsInf(instance.LoadHint, 0) || instance.LoadHint < 0 {
			return nil, errors.New("TEE prepare returned an invalid load hint")
		}
		if !takeBytes(len(instance.InstanceId)) || !takeBytes(len(instance.E2ePublicKey)) {
			return nil, errors.New("TEE prepare exceeded the value byte limit")
		}

		// Each nonce needs at least one byte of the remaining budget.
		if len(instance.Nonces) > remaining {
			return nil, errors.New("TEE prepare exceeded the value byte limit")
		}
		nonces := make(map[string]struct{}, len(instance.Nonces))
		for _, nonce := range instance.Nonces {
			if !computePrepareTokenValid(nonce, limits.NonceMaxByteCount) {
				return nil, errors.New("TEE prepare returned an invalid instance nonce")
			}
			if _, found := nonces[nonce]; found {
				return nil, errors.New("TEE prepare repeated a nonce for one instance")
			}
			nonces[nonce] = struct{}{}
			if !takeBytes(len(nonce)) {
				return nil, errors.New("TEE prepare exceeded the value byte limit")
			}
		}

		copied := *instance
		copied.E2ePublicKey = slices.Clone(instance.E2ePublicKey)
		copied.Nonces = slices.Clone(instance.Nonces)
		prepared[i] = &copied
	}
	return prepared, nil
}

func computePrepareTokenValid(value string, maxByteCount int) bool {
	return len(value) != 0 && len(value) <= maxByteCount && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) < 0
}
