//go:build !ios_extension && !sidecar_http

// Minimums for placing TEE work, §5.3. These checks consume a report
// only after the matching certificate has authenticated its TCB.
package sidecar

import (
	"encoding/hex"
	"errors"
	"slices"
)

// A v4 quote has no service measurement. A profile naming one therefore
// requires v5 or newer. An absent pin admits only an all-zero measurement.
func attestServiceTd(body attestTdxQuoteBody, pin string) error {
	quote, ok := body.(interface{ GetMrServiceTd() []byte })
	if !ok {
		if pin != "" {
			return errors.New("the profile needs a service TD measurement")
		}
		return nil
	}
	value := quote.GetMrServiceTd()
	if len(value) != 48 || pin != "" && pin != hex.EncodeToString(value) || pin == "" && slices.ContainsFunc(value, func(b byte) bool { return b != 0 }) {
		return errors.New("SERVTD_HASH disagrees with the profile")
	}
	return nil
}

// A report that names a migration agent cannot be used even when the
// policy forbids migration. Accept only the empty or unavailable sentinel.
func attestNoMigrationAgent(value []byte) bool {
	return len(value) == 32 && (value[0] == 0 || value[0] == 0xff) && !slices.ContainsFunc(value, func(b byte) bool { return b != value[0] })
}

// Each generation's required vector independently of any stricter
// combination signed for this family in the compute policy.
func attestSnpRequiredMitigations(family string) uint64 {
	if family == ComputePolicyAmdMilan {
		return 1 << 8
	}
	return 1<<6 | 1<<12
}

// A legacy policy can be read but cannot certify an unknown floor.
// Apply both current and launch vectors for key-holding guests.
func attestSnpFloor(minimum *ComputePolicySnpFirmware, build, microcode uint8, current, launch uint64, enclave bool) error {
	if minimum == nil || minimum.Microcode == 0 || uint32(microcode) < minimum.Microcode {
		return errors.New("the certified microcode does not meet a signed floor")
	}
	var level uint32
	switch minimum.Family {
	case ComputePolicyAmdMilan:
		level = 0x1f
	case ComputePolicyAmdGenoa:
		level = 0x1e
	case ComputePolicyAmdTurin:
		level = 0x08
	default:
		return errors.New("no SNP floor for the certified family")
	}
	if uint32(build) < max(level, minimum.Build) {
		return errors.New("the certified SNP level is below its floor")
	}
	required := minimum.Mitigations | attestSnpRequiredMitigations(minimum.Family)
	if current&required != required || enclave && launch&required != required {
		return errors.New("the required SNP mitigations are not active")
	}
	return nil
}
