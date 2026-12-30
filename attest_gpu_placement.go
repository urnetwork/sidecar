//go:build !ios_extension && !sidecar_http

// GPU placement after vendor and CPU verification (§5.3, QD-2142).
// The source profile is signed. A provider inventory, unsigned mode flag
// or friendly release string cannot supply any of these facts.
//
// A CPU report that commits to no GPU report refuses every GPU, whoever
// sells the machine: a sound GPU elsewhere could answer for one without.
package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// One exact mapping of the vendor's opaque BIOS version, a GPU's or an
// NVSwitch's, to the HGX release the policy reviewed for this model. A
// card for which NVIDIA publishes no such release has none here, and each
// of its versions is reviewed and named by itself.
type ComputePolicyGpuVbiosRelease struct {
	Version string `json:"version"`
	Release string `json:"release,omitempty"`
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

// NVIDIA's form of a Linux driver's version, whose last component always
// has two digits, as 595.91.07 has.
var attestGpuDriverPattern = regexp.MustCompile(`^([1-9][0-9]{2})\.([1-9][0-9]{0,2})\.([0-9]{2})$`)

// A driver's version in that form alone.
func attestGpuDriver(value string) ([3]uint32, bool) {
	result, parts := [3]uint32{}, attestGpuDriverPattern.FindStringSubmatch(value)
	if parts == nil {
		return result, false
	}
	for i := range result {
		n, err := strconv.ParseUint(parts[i+1], 10, 32)
		if err != nil {
			return [3]uint32{}, false
		}
		result[i] = uint32(n)
	}
	return result, true
}

// The first driver of each of NVIDIA's branches without CVE-2026-65152, by
// its bulletin 5950 of 2026-12-07. Through that hole a program with access
// to a card can take over the machine, and where several customers share
// one, read what the others' programs hold.
var attestGpuDriversRepaired = [][3]uint32{{580, 196, 11}, {595, 112, 13}, {620, 70, 10}}

// The driver with that hole that the owner lets Chutes' lines name as their
// lowest, until Chutes' machines have a repaired one (owner decision 1703).
// No other seller's line may, and a person is told (attest_gpu_notes.go).
var attestGpuDriverChutesMinimum = [3]uint32{595, 91, 7}

// Whether driver is one without the hole. A branch that the bulletin does
// not name has it unless it is newer than all that it names.
func attestGpuDriverRepaired(driver [3]uint32) bool {
	for _, first := range attestGpuDriversRepaired {
		if driver[0] == first[0] {
			return slices.Compare(driver[:], first[:]) >= 0
		}
	}
	return attestGpuDriversRepaired[len(attestGpuDriversRepaired)-1][0] < driver[0]
}

// A legacy profile can be decoded before it is replaced.
func (self *ComputePolicyProfile) hasGpuFloor() bool {
	return self.GpuTopology != "" || self.GpuDriverMin != "" || self.GpuVbiosReleases != nil || self.GpuSwitchBiosReleases != nil
}

// The accepted topology must agree with model and count, only a whole
// Hopper board has switches of its own to hold to a floor, and the lowest
// driver is a repaired one but for Chutes' machines. Those have no Hopper
// card but in a whole board, whose links between the cards are open.
func (self *ComputePolicyProfile) validGpuFloor(settings *AttestSettings, chutes bool) bool {
	hopper := settings.GpuArchitectures[self.GpuModel] == "HOPPER"
	if self.GpuCount < 1 || attestGpuBoardCount < self.GpuCount || attestGpuChips[self.GpuModel] == "" ||
		chutes && hopper && self.GpuTopology != attestGpuTopologyPpcie {
		return false
	}
	switches := self.GpuTopology == attestGpuTopologyPpcie
	switch self.GpuTopology {
	case attestGpuTopologySingle:
		if hopper && self.GpuCount != 1 {
			return false
		}
	case attestGpuTopologyMpt:
		if hopper || attestGpuBiosNamed(self.GpuModel) {
			return false
		}
	case attestGpuTopologyPpcie:
		if self.GpuCount != attestGpuBoardCount || !hopper {
			return false
		}
	default:
		return false
	}
	if !chutes && !self.permitsGpuCount(int(self.GpuCount)) {
		return false
	}
	driver, ok := attestGpuDriver(self.GpuDriverMin)
	if !ok || !attestGpuDriverRepaired(driver) && !(chutes && self.permitsChutesDriver(driver)) {
		return false
	}
	if !self.validGpuReleases(self.GpuVbiosReleases) {
		return false
	}
	if switches {
		return self.validGpuReleases(self.GpuSwitchBiosReleases)
	}
	return self.GpuSwitchBiosReleases == nil
}

// Whether driver, one with the hole, is one that Chutes' lines may name.
func (self *ComputePolicyProfile) permitsChutesDriver(driver [3]uint32) bool {
	return driver[0] == attestGpuDriverChutesMinimum[0] && slices.Compare(driver[:], attestGpuDriverChutesMinimum[:]) >= 0
}

// Whether the lowest driver this profile takes has the hole of
// CVE-2026-65152.
func (self *ComputePolicyProfile) takesUnrepairedDriver() bool {
	driver, ok := attestGpuDriver(self.GpuDriverMin)
	return ok && !attestGpuDriverRepaired(driver)
}

// Whether an instance that holds count of the machine's GPUs can show the
// profile's topology: a whole Hopper board alone, any of a Blackwell
// machine's GPUs, and several that each run alone only where the card has
// no links to others.
func (self *ComputePolicyProfile) permitsGpuCount(count int) bool {
	if count < 1 || int(self.GpuCount) < count {
		return false
	}
	switch self.GpuTopology {
	case attestGpuTopologySingle:
		return count == 1 || attestGpuChips[self.GpuModel] == attestChipBlackwellRtx
	case attestGpuTopologyMpt:
		return true
	case attestGpuTopologyPpcie:
		return count == int(self.GpuCount)
	}
	return false
}

// The GPUs that the evidence of a machine under profile must show.
func (self *attestBinding) gpuCountOf(profile *ComputePolicyProfile) int {
	if self.gpuCount != 0 {
		return self.gpuCount
	}
	return int(profile.GpuCount)
}

// A release map is exact, so a duplicate vendor id is ambiguous. A card
// with a floor names each version's release, and one without names none.
func (self *ComputePolicyProfile) validGpuReleases(releases []*ComputePolicyGpuVbiosRelease) bool {
	found := map[string]bool{}
	for _, mapping := range releases {
		if mapping == nil || mapping.Version == "" || strings.TrimSpace(mapping.Version) != mapping.Version || found[mapping.Version] {
			return false
		}
		if _, ok := attestGpuVersion(mapping.Release); ok == attestGpuBiosNamed(self.GpuModel) || !ok && mapping.Release != "" {
			return false
		}
		found[mapping.Version] = true
	}
	return 0 < len(releases)
}

// §5.3 HGX floors, one release for a board's VBIOS and its NVSwitches'
// BIOS (CVE-2025-23301 and CVE-2025-23302), for the cards on such a board.
func attestGpuVbiosMinimum(model string) ([3]uint32, bool) {
	switch model {
	case "h100", "h200", "h800":
		return [3]uint32{1, 8, 0}, true
	case "b100", "b200", "b300":
		return [3]uint32{1, 2, 1}, true
	}
	return [3]uint32{}, false
}

// Whether a card has no published floor, so that a device takes only the
// VBIOS versions that the policy names, each reviewed by itself.
func attestGpuBiosNamed(model string) bool {
	return attestGpuChips[model] == attestChipBlackwellRtx
}

// Compare only the exact vendor version reported by the GPU verifier. A
// driver above the lowest has the repair, or is of the lowest one's branch:
// the versions of two branches do not say which has it.
func (self *ComputePolicyProfile) permitsGpuVersion(gpu *AttestGpuClaims) bool {
	minDriver, pinned := attestGpuDriver(self.GpuDriverMin)
	driver, measured := attestGpuDriver(gpu.DriverVersion)
	if !pinned || !measured || slices.Compare(driver[:], minDriver[:]) < 0 || driver[0] != minDriver[0] && !attestGpuDriverRepaired(driver) {
		return false
	}
	return self.permitsBios(self.GpuVbiosReleases, gpu.VbiosVersion)
}

// Whether releases names version, and maps it to a release at the board's
// floor or above where the card has one.
func (self *ComputePolicyProfile) permitsBios(releases []*ComputePolicyGpuVbiosRelease, version string) bool {
	floor, ok := attestGpuVbiosMinimum(self.GpuModel)
	for _, mapping := range releases {
		if mapping.Version == version {
			release, valid := attestGpuVersion(mapping.Release)
			return ok && valid && slices.Compare(release[:], floor[:]) >= 0 || attestGpuBiosNamed(self.GpuModel) && mapping.Release == ""
		}
	}
	return false
}

// The scheme has already checked the CPU quote and the GPU verifier
// has checked the nonce, signatures, production RIMs and revocations.
// Require the actual evidence in the order the CPU report committed to.
func (self *attestBinding) verifyGpuPlacement(provider *ComputePolicyProvider, profile *ComputePolicyProfile, settings *AttestSettings, evidence *AttestGpuEvidence, verdict *attestGpuVerdict) error {
	count := self.gpuCountOf(profile)
	if !profile.validGpuFloor(settings, provider.chutes()) || !profile.permitsGpuCount(count) {
		return errors.New("the profile has no verified GPU release and topology policy")
	}
	if len(self.gpuNonce) != sha256.Size || len(self.gpuReports) != count {
		return errors.New("the CPU report does not bind every GPU report for this session")
	}
	if evidence == nil || verdict == nil || len(evidence.Items) != count || len(verdict.gpus) != count {
		return errors.New("the GPU count differs from the reviewed one")
	}
	serials := map[string]bool{}
	digests := map[[sha256.Size]byte]bool{}
	for i, gpu := range verdict.gpus {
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
		if self.gpuReports[i] != hash {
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
	switches := 0
	if profile.GpuTopology == attestGpuTopologyPpcie {
		switches = attestGpuBoardSwitchCount
	}
	if len(verdict.switches) != switches {
		return errors.New("the NVSwitch count differs from the reviewed profile")
	}
	for _, device := range verdict.switches {
		if device == nil || !profile.permitsBios(profile.GpuSwitchBiosReleases, device.VbiosVersion) {
			return errors.New("an NVSwitch's BIOS does not meet the signed floor")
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
