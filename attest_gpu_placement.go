//go:build !ios_extension && !sidecar_http

// GPU placement after vendor and CPU verification (§5.3, QD-2142).
// The source profile is signed. A provider inventory, unsigned mode flag
// or friendly release string cannot supply any of these facts.
package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// One exact mapping of the vendor's opaque BIOS version to the HGX
// release the policy reviewed for this model.
type ComputePolicyGpuVbiosRelease struct {
	Version string `json:"version"`
	Release string `json:"release"`
}

// Parse all three components strictly. A missing, shortened, signed or
// padded component cannot participate in the comparison.
func attestGpuVersion(value string) ([3]uint32, bool) {
	result := [3]uint32{}
	for i := range result {
		part, rest, more := strings.Cut(value, ".")
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != part || more != (i < len(result)-1) {
			return [3]uint32{}, false
		}
		result[i] = uint32(n)
		value = rest
	}
	return result, true
}

// A legacy profile can be decoded before it is replaced.
func (self *ComputePolicyProfile) hasGpuFloor() bool {
	return self.GpuTopology != "" || self.GpuDriverMin != "" || self.GpuVbiosReleases != nil
}

// The accepted topology must agree with both model and count. The
// release map is exact, so a duplicate vendor id is ambiguous.
func (self *ComputePolicyProfile) validGpuFloor(settings *AttestSettings) bool {
	switch self.GpuTopology {
	case "single":
		if self.GpuCount != 1 {
			return false
		}
	case "ppcie":
		if self.GpuCount != 8 || settings.GpuArchitectures[self.GpuModel] != "HOPPER" {
			return false
		}
	default:
		return false
	}
	if _, ok := attestGpuVbiosMinimum(self.GpuModel); !ok {
		return false
	}
	if _, ok := attestGpuVersion(self.GpuDriverMin); !ok || len(self.GpuVbiosReleases) == 0 {
		return false
	}
	found := map[string]bool{}
	for _, mapping := range self.GpuVbiosReleases {
		if mapping == nil || mapping.Version == "" || strings.TrimSpace(mapping.Version) != mapping.Version || found[mapping.Version] {
			return false
		}
		if _, ok := attestGpuVersion(mapping.Release); !ok {
			return false
		}
		found[mapping.Version] = true
	}
	return true
}

// §5.3 HGX VBIOS floors. A model outside those two families has no
// reviewed release floor and cannot be selected on this path.
func attestGpuVbiosMinimum(model string) ([3]uint32, bool) {
	switch model {
	case "h100", "h200", "h800":
		return [3]uint32{1, 8, 0}, true
	case "b100", "b200", "b300":
		return [3]uint32{1, 2, 1}, true
	}
	return [3]uint32{}, false
}

// Compare only the exact vendor version reported by the GPU verifier.
func (self *ComputePolicyProfile) permitsGpuVersion(gpu *AttestGpuClaims) bool {
	minDriver, pinned := attestGpuVersion(self.GpuDriverMin)
	driver, measured := attestGpuVersion(gpu.DriverVersion)
	floor, ok := attestGpuVbiosMinimum(self.GpuModel)
	if !pinned || !measured || !ok || slices.Compare(driver[:], minDriver[:]) < 0 {
		return false
	}
	for _, mapping := range self.GpuVbiosReleases {
		if mapping.Version == gpu.VbiosVersion {
			release, valid := attestGpuVersion(mapping.Release)
			return valid && slices.Compare(release[:], floor[:]) >= 0
		}
	}
	return false
}

// The scheme has already checked the CPU quote and the GPU verifier
// has checked the nonce, signatures, production RIMs and revocations.
// Require the actual evidence in the order the CPU report committed to.
// The absence of a committed report has no compatible fallback.
func (self *attestBinding) verifyGpuPlacement(profile *ComputePolicyProfile, settings *AttestSettings, evidence *AttestGpuEvidence, gpus []*AttestGpuClaims) error {
	if !profile.validGpuFloor(settings) {
		return errors.New("the profile has no verified GPU release and topology policy")
	}
	if len(self.gpuNonce) != sha256.Size || len(self.gpuReports) != int(profile.GpuCount) {
		return errors.New("the CPU report does not bind every GPU report for this session")
	}
	if evidence == nil || len(evidence.Items) != len(self.gpuReports) || len(gpus) != len(self.gpuReports) {
		return errors.New("the GPU count differs from the reviewed profile")
	}
	serials := map[string]bool{}
	digests := map[[sha256.Size]byte]bool{}
	for i, gpu := range gpus {
		item := evidence.Items[i]
		if item == nil || gpu == nil || gpu.Index != i || gpu.Model != profile.GpuModel || gpu.Serial == "" || serials[gpu.Serial] {
			return errors.New("missing, repeated or different GPU identity")
		}
		serials[gpu.Serial] = true
		raw, err := base64.StdEncoding.Strict().DecodeString(item.Evidence)
		hash := sha256.Sum256(raw)
		if err != nil || len(raw) == 0 || digests[hash] || self.gpuReports[i] != hash {
			return errors.New("the GPU report disagrees with its CPU report binding")
		}
		digests[hash] = true
		if gpu.topology != profile.GpuTopology {
			return errors.New("the GPU topology is unverified or differs from the profile")
		}
		if !profile.permitsGpuVersion(gpu) {
			return errors.New("the GPU driver or VBIOS does not meet the signed floor")
		}
	}
	return nil
}

// A local warning on an authenticated pass. The display must include
// this warning before a PPCIe device can be offered.
func (self *AttestPass) GpuWarning() string {
	if self != nil && len(self.Gpus) > 0 && self.Gpus[0] != nil && self.Gpus[0].topology == "ppcie" {
		return "This machine’s GPUs talk to each other unencrypted."
	}
	return ""
}

// Compare only current authenticated passes on this device. No serial
// or CPU identity goes into the result, the support log or a remote call.
func (self *AttestPassCache) gpuOnAnotherChipWithLock(next *AttestPass, now time.Time) bool {
	if next.ChipId == "" || len(next.Gpus) == 0 {
		return false
	}
	serials := map[string]bool{}
	for _, gpu := range next.Gpus {
		if gpu != nil && gpu.Serial != "" {
			serials[gpu.Serial] = true
		}
	}
	for _, other := range self.passes {
		if !clockBeforeEnd(now, other.Expires) || other.ChipId == "" || other.ChipId == next.ChipId && other.ChipKind == next.ChipKind {
			continue
		}
		for _, gpu := range other.Gpus {
			if gpu != nil && serials[gpu.Serial] {
				return true
			}
		}
	}
	return false
}
