//go:build !ios_extension && !sidecar_http

// GPU placement after vendor and CPU verification (§5.3, QD-2142).
// The source profile is signed. A provider inventory, unsigned mode flag
// or friendly release string cannot supply any of these facts.
//
// Chutes' CPU report data commits to no GPU report, so a sound GPU elsewhere
// could answer for a machine without one. The owner takes Chutes' word for
// that one point (owner decision 1684): the pass says so, and every other
// check stands. A scheme that commits to its reports is held to them.
package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	case attestGpuTopologySingle:
		if self.GpuCount != 1 {
			return false
		}
	case attestGpuTopologyPpcie:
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

// Whether the scheme's CPU report data has no place for the GPU reports'
// hashes, so that the provider's word alone puts the GPUs into the machine
// whose CPU signed. Only this code says which scheme that is: never the
// policy, the broker, the provider or an unsigned field. No enclave scheme
// is one, so an enclave's GPUs stay refused.
func (self AttestScheme) gpuPlacementByProvider() bool {
	return self == AttestSchemeChutesE2e
}

// Whether nothing the CPU signed ties the GPUs to its machine: the scheme
// has no place for it and none was given.
func (self *attestBinding) gpuPlacementUnproven() bool {
	return self.gpuPlacementByProvider && self.gpuReports == nil
}

// The scheme has already checked the CPU quote and the GPU verifier
// has checked the nonce, signatures, production RIMs and revocations.
// Require the actual evidence in the order the CPU report committed to.
// A missing commitment passes only for a scheme that has none by design.
func (self *attestBinding) verifyGpuPlacement(profile *ComputePolicyProfile, settings *AttestSettings, evidence *AttestGpuEvidence, gpus []*AttestGpuClaims) error {
	if !profile.validGpuFloor(settings) {
		return errors.New("the profile has no verified GPU release and topology policy")
	}
	count, unproven := int(profile.GpuCount), self.gpuPlacementUnproven()
	if len(self.gpuNonce) != sha256.Size || !unproven && len(self.gpuReports) != count {
		return errors.New("the CPU report does not bind every GPU report for this session")
	}
	if evidence == nil || len(evidence.Items) != count || len(gpus) != count {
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
		if err != nil || len(raw) == 0 || digests[hash] {
			return errors.New("a GPU report is missing, repeated or not readable")
		}
		if !unproven && self.gpuReports[i] != hash {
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

// The chip whose CPU signed for a machine.
type attestChip struct {
	kind string
	id   string
}

// Where this device's current passes saw each GPU: by its serial, the chips it stood behind and until when that pass
// counts. A verifier's cache keeps one, and the caches of single admissions share their device's, so a GPU that one call
// finds behind one machine and the next behind another is noticed. Nothing here goes into a result, the support log or a
// remote call. Safe for concurrent use.
type attestGpuPlaces struct {
	settings *AttestSettings

	stateLock sync.Mutex
	chips     map[string]map[attestChip]time.Time
}

// Places that know no GPU yet.
func newAttestGpuPlaces(settings *AttestSettings) *attestGpuPlaces {
	return &attestGpuPlaces{settings: settings, chips: map[string]map[attestChip]time.Time{}}
}

// Notes where pass, just verified, saw its GPUs. A pass without a chip's identity says nothing of a place.
func (self *attestGpuPlaces) note(pass *AttestPass, now time.Time) {
	if pass.ChipId == "" || !clockBeforeEnd(now, pass.Expires) {
		return
	}
	chip := attestChip{kind: pass.ChipKind, id: pass.ChipId}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, gpu := range pass.Gpus {
		if gpu == nil || gpu.Serial == "" {
			continue
		}
		chips := self.chips[gpu.Serial]
		if chips == nil {
			chips = map[attestChip]time.Time{}
			self.chips[gpu.Serial] = chips
		}
		if until, noted := chips[chip]; !noted || until.Before(pass.Expires) {
			chips[chip] = pass.Expires
		}
	}
	self.pruneWithLock(now)
}

// Whether a pass that is still current saw one of pass's GPUs behind another chip than pass's own.
func (self *attestGpuPlaces) onAnotherChip(pass *AttestPass, now time.Time) bool {
	if pass.ChipId == "" {
		return false
	}
	own := attestChip{kind: pass.ChipKind, id: pass.ChipId}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, gpu := range pass.Gpus {
		if gpu == nil || gpu.Serial == "" {
			continue
		}
		for chip, until := range self.chips[gpu.Serial] {
			if chip != own && clockBeforeEnd(now, until) {
				return true
			}
		}
	}
	return false
}

// Drops the places whose pass no longer counts, then those that end first while more than PassMaxCount remain.
func (self *attestGpuPlaces) pruneWithLock(now time.Time) {
	count := 0
	for serial, chips := range self.chips {
		for chip, until := range chips {
			if !clockBeforeEnd(now, until) {
				delete(chips, chip)
			}
		}
		if len(chips) == 0 {
			delete(self.chips, serial)
		}
		count += len(chips)
	}
	for ; max(self.settings.PassMaxCount, 0) < count; count -= 1 {
		var firstSerial string
		var firstChip attestChip
		var first time.Time
		for serial, chips := range self.chips {
			for chip, until := range chips {
				if first.IsZero() || until.Before(first) {
					firstSerial, firstChip, first = serial, chip, until
				}
			}
		}
		delete(self.chips[firstSerial], firstChip)
		if len(self.chips[firstSerial]) == 0 {
			delete(self.chips, firstSerial)
		}
	}
}
