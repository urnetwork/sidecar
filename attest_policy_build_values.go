//go:build !ios_extension && !sidecar_http

// The values a person fills into the compute policy, held to what can be told of them without asking anybody: the
// pipeline signs no policy with one that is missing or made up, a staging policy no more than a production one, and no
// setting lets one through. A device takes each of these by its form alone, so an empty line left as zeros, or a value
// copied from a test, would be signed and then believed or refused without a word.
//
//	roots      at least one maker's; Intel's for a provider on TDX, AMD's for one on SEV-SNP, NVIDIA's attestation
//	           service's for one with a GPU, each being what a device holds that provider's evidence to
//	firmware   no lowest firmware of 0 and no lowest TCB evaluation data number of 0, which let every one in
//	hashes     every root, measurement, digest, chip id and key: not all zeros, not one short pattern repeated, not
//	           counting up or down, and none of the values this repository's own vectors carry
//	time       no measurement profile and no enclave image whose end has passed
//	cathedral  at least one image to start, and the text enclave:cathedral that describes the rooms as offered, without
//	           which no device starts one
//	lines      the search and services lines as their own readers take them
//	search     no engine a device would leave out unsaid, for its name or its rail, and the text search:<engine> of each,
//	           without which no device asks that engine
//	services   the text of each, such as connect:google, without which nobody can connect it
//	cards      none without the floors that a device holds it to, and no VBIOS version whose release is below the floor every device holds that card to (§5.3)
//	driver     no NVIDIA driver with the hole of CVE-2026-65152 but in Chutes' own lines (owner decision 1703)
//	chutes     no machine on AMD's chips, whose proof no device reads (owner decision 1685), and no model with more cards
//	           than any listed machine would give it
//
// A revocation is held to none of this: taking something away must never wait for a better value. What only looks right
// can't be told here, so each value is still compared with its source by a person. Every fault is said at once, each
// naming its line and what belongs there, for the person who fills in the change set.

package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A value is missing, made up or past its end.
var errComputePolicyBuildValue = errors.New("a value is missing or made up")

// The hashes, measurements and chip ids in testdata/attest/policy/policy.json, which anybody can copy from there. No
// maker, provider or chip has them. TestPolicyBuilderKnowsItsOwnVectors holds this list to that file.
var computePolicyVectorValues = []string{
	// roots
	"f2cba730408d1a3b1e4a3898e1951a5b3552f7e5751153c8e29729abfd41cc4d",
	"4dde42ad3d7fb30f6f896ad343444dec7fbcbc807b1d741400e6e4ffbecfc9ee",
	"c06af4164be01caf635aafc7613ded387a15e31cc55adb3d5cc6090f4e1496cd",
	"c3191d1af6dc6b2336f6104536383bcd7e53e68fb6e0d1e972f3862db4a3cba0",
	"a28a46a2020e0c6493bee8952600407cd3c17112da303cc451c532d57fa85fc5",
	"de515c1684d2232120814f75c56a88f2ef20aeb9ed0aaedda1dadb54d9de3fd9",
	// measurements
	"aef5956966b09b1c42fb8464b6146f7b23542e90f689579b86386dd6b616985ea43cc021496f9a428e3669fe6f2cfebb",
	"fa838c3c01bce4691af878fb648e6b333ca9c97eb0824b1a7a5e7ccff4a9124a77b01b76e69d58816a67d1ea3775f2f4",
	"04a82b18337a768f3dcb9b772003376e4487cd62641895318f39ea7ef6e376ca4a273966b8dc33e0e8a49482c7ee78ef",
	"36fe8ba486cb4456f40452b6ce9626ec71ede78a4ea06e7deaa6a9da4a9c68cc6e0e215d444a08b38dd06d1ae6969a84",
	"711029a6cf8e542d2bd77c2434862ec59fb88d86c5e29ec67e14c752abd037b70ae877c426500a875bd1c212a02c371f",
	"332ce86683cd076e9e700743d36a8cc4125c3269dc76282ac2ac290fdabaffb3844cb83f2a17b733e36bb7cdd574afe4",
	"f5deb23a5b22acfcd60e56169e498b2f0246b397ec86fd74282031aa3e7b40a2",
	"4d2e755c1e721cc46ef5ac07afa42edc9880995fe1aae95679700434f801aa77",
	"14c795baef1229956e39c6d81c0c511bb3800a180133f0ef5ca866f102a1d12e",
	"c719eaa28d2b8d1a97bfca10b38c7454f4042e029d57e79e6dd6d58c83e9f6f9",
	// chips
	"dfb1282eb3c4b12850ccab641091f186",
	"822bc2599c25fcec77a2acc809e4847def98af03db058ea43019a959b838aae7a1a9cdb477300b6b19d593955d3c2d4f69b9a3ea266f7a56f36b2d2b7c2b00d7",
}

// The longest pattern whose repetition is a made-up value, in bytes.
const computePolicyMadeUpPatternByteCount = 8

// How text, a hash, a measurement, an id or a key in hex, shows that nobody measured it; "" where nothing shows it. An
// absent value and one that is no hex are the format's to refuse.
func computePolicyMadeUp(text string) string {
	value, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil || len(value) == 0 {
		return ""
	}
	if !slices.ContainsFunc(value, func(b byte) bool { return b != 0 }) {
		return "is all zeros"
	}
	for size := 1; size <= computePolicyMadeUpPatternByteCount && 4*size <= len(value); size += 1 {
		if slices.Equal(value[size:], value[:len(value)-size]) {
			return "repeats one short pattern"
		}
	}
	// at least 8 bytes, each the same step from the one before, as 00 01 02 03 is
	if 8 <= len(value) {
		counts := true
		for i := 2; i < len(value) && counts; i += 1 {
			counts = value[i]-value[i-1] == value[1]-value[0]
		}
		if counts {
			return "counts from byte to byte"
		}
	}
	if slices.Contains(computePolicyVectorValues, text) {
		return "is a value from our own tests"
	}
	return ""
}

// The faults found, each a sentence naming its line.
type computePolicyValueFaults struct {
	faults []string
}

// Notes one fault.
func (self *computePolicyValueFaults) add(format string, args ...any) {
	self.faults = append(self.faults, fmt.Sprintf(format, args...))
}

// Holds the value text at line to one that somebody measured; wanted says what belongs there.
func (self *computePolicyValueFaults) measured(line string, text string, wanted string) {
	if how := computePolicyMadeUp(text); how != "" {
		self.add("%s %s: put in %s", line, how, wanted)
	}
}

// Refuses policy, as every device parses it, where a value a person fills in is missing, made up or past its end at at:
// see the file header.
func (self *ComputePolicyBuilder) checkValues(policy *ComputePolicy, at time.Time) error {
	faults := &computePolicyValueFaults{}
	faults.roots(policy)
	faults.firmware(policy)
	for _, provider := range policy.Providers {
		faults.provider(provider, at)
	}
	for _, custody := range policy.Custody {
		for _, chip := range custody.Chips {
			faults.measured("custody."+custody.Provider+".chips", chip.Id, "the chip's own id, as its maker's tool reads it")
		}
	}
	faults.enclaves(policy, at)
	faults.search(policy)
	faults.services(policy)
	if len(faults.faults) == 0 {
		return nil
	}
	return computePolicyBuildError(errComputePolicyBuildValue, "%s", strings.Join(faults.faults, "; "))
}

// The makers' roots: one at least, those the listed providers' evidence needs, and each a real one's.
func (self *computePolicyValueFaults) roots(policy *ComputePolicy) {
	roots := &policy.Roots
	if len(roots.IntelSgx) == 0 && len(roots.AmdArks) == 0 && len(roots.NvidiaDevice) == 0 && len(roots.NvidiaNras) == 0 {
		self.add("roots is empty: put in the SHA-256 of the chip makers' root certificates")
	}
	for _, provider := range policy.Providers {
		if slices.Contains(provider.Cpus, ComputePolicyCpuTdx) && len(roots.IntelSgx) == 0 {
			self.add("roots.intel_sgx is empty and %s runs on Intel's chips: put in the SHA-256 of Intel's root certificate", provider.Id)
		}
		if slices.Contains(provider.Cpus, ComputePolicyCpuSnp) && len(roots.AmdArks) == 0 {
			self.add("roots.amd_arks is empty and %s runs on AMD's chips: put in the SHA-256 of AMD's root certificates", provider.Id)
		}
		if slices.ContainsFunc(provider.Profiles, func(profile *ComputePolicyProfile) bool { return profile.GpuCount != 0 }) && len(roots.NvidiaNras) == 0 {
			self.add("roots.nvidia_nras is empty and %s has NVIDIA's cards: put in the SHA-256 of the certificate of NVIDIA's attestation service", provider.Id)
		}
	}
	for _, hash := range roots.IntelSgx {
		self.measured("roots.intel_sgx", hash, "the SHA-256 of Intel's root certificate")
	}
	for _, ark := range roots.AmdArks {
		self.measured("roots.amd_arks, "+ark.Family, ark.Sha256, "the SHA-256 of AMD's root certificate for that family")
	}
	for _, hash := range roots.NvidiaDevice {
		self.measured("roots.nvidia_device", hash, "the SHA-256 of NVIDIA's root certificate for its cards")
	}
	for _, hash := range roots.NvidiaNras {
		self.measured("roots.nvidia_nras", hash, "the SHA-256 of the certificate of NVIDIA's attestation service")
	}
}

// The lowest firmware, which 0 leaves open.
func (self *computePolicyValueFaults) firmware(policy *ComputePolicy) {
	if policy.Tcb.Tdx.MinTcbEvaluationDataNumber == 0 {
		self.add("tcb.tdx.min_tcb_evaluation_data_number is 0 or missing: put in the lowest number of Intel's that is still safe")
	}
	for _, firmware := range policy.Tcb.Snp.MinFirmware {
		if firmware.Build == 0 {
			self.add("tcb.snp.min_firmware, %s, has build 0, which takes every firmware: put in the lowest build of AMD's that is still safe", firmware.Family)
		}
	}
}

// A TEE provider's own roots and key, and each of its profiles.
func (self *computePolicyValueFaults) provider(provider *ComputePolicyProvider, at time.Time) {
	line := "providers." + provider.Id
	for _, root := range provider.Roots {
		self.measured(line+".roots, "+root.Name, root.Sha256, "the SHA-256 of that root certificate")
	}
	self.measured(line+".price_key", provider.PriceKey, "the key the provider signs its prices with")
	if slices.Contains(provider.Schemes, string(AttestSchemeChutesE2e)) && slices.Contains(provider.Cpus, ComputePolicyCpuSnp) {
		self.add("%s.cpus holds snp, and no device reads the proof of a machine of Chutes' on AMD's chips: take snp and every profile on it out", line)
	}
	for _, model := range provider.Models {
		if model.GpuCount != 0 && !slices.ContainsFunc(provider.Profiles, func(profile *ComputePolicyProfile) bool { return profile.permitsGpuCount(int(model.GpuCount)) }) {
			self.add("%s.models, %s uses %d cards, and no listed machine would give it that many: put in the machine's profile, or the right gpu_count", line, model.Model, model.GpuCount)
		}
	}
	for _, profile := range provider.Profiles {
		name := line + ", profile " + profile.Id
		if provider.Id != inferChutesProvider && profile.takesUnrepairedDriver() {
			self.add("%s, gpu_driver_min is %q, which has the hole of CVE-2026-65152, and only the lines of %s may name such a driver: put in one that has the repair, such as 595.112.13", name, profile.GpuDriverMin, inferChutesProvider)
		}
		self.cards(name, profile)
		if !at.Before(time.UnixMilli(profile.ExpiresMs)) {
			self.add("%s ended on %s: take it out, or put in the profile that follows it", name, computePolicyDate(profile.ExpiresMs))
		}
		for _, value := range []struct {
			name string
			text string
		}{
			{name: "mrtd", text: profile.Mrtd},
			{name: "rtmr0", text: profile.Rtmr0},
			{name: "rtmr1", text: profile.Rtmr1},
			{name: "rtmr2", text: profile.Rtmr2},
			{name: "rtmr3", text: profile.Rtmr3},
			{name: "measurement", text: profile.Measurement},
			{name: "service_td", text: profile.ServiceTd},
			{name: "payload_root_sha256", text: profile.PayloadRootSha256},
			{name: "review_list_sha256", text: profile.ReviewListSha256},
		} {
			self.measured(name+", "+value.name, value.text, "the value measured from the provider's published image")
		}
		for _, replay := range profile.Replayed {
			for _, event := range replay.Events {
				self.measured(name+", replayed "+replay.Register, event, "the event measured from the provider's published image")
			}
		}
	}
}

// A profile's cards, each with what a device holds it to, and each VBIOS version of a release that a device takes: a
// profile without them, and a version below the floor, would sign and then open no machine, without a word.
func (self *computePolicyValueFaults) cards(name string, profile *ComputePolicyProfile) {
	if profile.GpuCount != 0 && !profile.hasGpuFloor() {
		self.add("%s has %d cards and not what a device holds them to, so none takes it: put in gpu_topology, gpu_driver_min and gpu_vbios_releases", name, profile.GpuCount)
	}
	floor, ok := attestGpuVbiosMinimum(profile.GpuModel)
	if !ok {
		// a card without a floor is the format's to refuse
		return
	}
	for _, mapping := range profile.GpuVbiosReleases {
		if release, valid := attestGpuVersion(mapping.Release); valid && slices.Compare(release[:], floor[:]) < 0 {
			self.add("%s, gpu_vbios_releases, %s belongs to release %s, and a device takes no %s below %d.%d.%d: take that version out",
				name, mapping.Version, mapping.Release, profile.GpuModel, floor[0], floor[1], floor[2])
		}
	}
}

// The services line as the devices' own reader takes it, and the text that a person reads before connecting each.
func (self *computePolicyValueFaults) services(policy *ComputePolicy) {
	services, err := ParseServiceDefinitions(policy.Services, policy.Version, nil)
	if err != nil {
		self.add("services is no line a device can read: %s", err)
		return
	}
	for _, service := range services.definitions {
		if policy.Disclosure(service.Disclosure) == nil {
			self.add("services, %s has no text for people to read, so nobody could connect it: put in the disclosure %s", service.Id, service.Disclosure)
		}
	}
}

// Cathedral's host, chip and images, where the policy pins them.
func (self *computePolicyValueFaults) enclaves(policy *ComputePolicy, at time.Time) {
	if len(policy.Enclaves) == 0 {
		return
	}
	read, err := ParseEnclavePolicyLine(policy.Enclaves, nil)
	if err != nil {
		// a line that doesn't read is the format's to refuse (checkEnclaves)
		self.add("enclaves is no line a device can read: %s", err)
		return
	}
	pinned, line := read.Cathedral, "enclaves."+EnclaveProviderCathedral
	self.measured(line+".amd_chip_id", pinned.AmdChipId, "the id of the chip of our host, which Cathedral gives")
	rooms := false
	for _, image := range pinned.RoomImages {
		name := line + ".room_images, version " + image.Version
		self.measured(name+", sha256", image.Sha256, "the SHA-256 of our published image")
		if image.PayloadRootSha256 == "" {
			// it reads, and no device makes a room of it
			continue
		}
		rooms = true
		self.measured(name+", payload_root_sha256", image.PayloadRootSha256, "the payload root that the image's build printed")
		if !at.Before(time.UnixMilli(image.ExpiresMs)) {
			self.add("%s, ended on %s: take it out, or put in the image that follows it", name, computePolicyDate(image.ExpiresMs))
		}
	}
	if !rooms {
		self.add("%s.room_images names no payload_root_sha256, so no cloud computer could start: put in the version, SHA-256, payload root and end of our image", line)
	}
	if disclosure := policy.Disclosure(EnclaveCathedralDisclosureId); disclosure == nil {
		self.add("%s has no text for people to read, so no cloud computer could start: put in the disclosure %s", line, EnclaveCathedralDisclosureId)
	} else if disclosure.Version < enclaveCathedralOfferedVersion {
		self.add("%s has the text %s at version %d, which doesn't describe our rooms, so no cloud computer could start: put in version %d or a later one",
			line, EnclaveCathedralDisclosureId, disclosure.Version, enclaveCathedralOfferedVersion)
	}
}

// The search line as the device that pays through it reads it, its addresses and key real ones, and each of its engines
// one that a device asks: a device leaves out an engine or a rail it doesn't know, so a misspelt name would sign and
// then be gone without a word.
func (self *computePolicyValueFaults) search(policy *ComputePolicy) {
	if len(policy.Search) == 0 {
		return
	}
	line, err := ParseWebSearchPolicyLine(policy.Search, DefaultWebSearchSettings())
	if err != nil {
		self.add("search is no line a device can read, which needs asset, payer, signer_key and engines, each with its engine, host and ceiling_amount: %s", err)
		return
	}
	self.measured("search.asset.contract", line.Asset.Hex(), "the address of the coin's contract")
	self.measured("search.payer", line.Payer.Hex(), "the address of our payer")
	self.measured("search.signer_key", hex.EncodeToString(line.SignerKey.Bytes()), "the public key of our search signer")
	for _, entry := range line.Engines {
		for _, payee := range entry.Payees {
			self.measured("search.engines, "+entry.Engine+", payees", payee.Hex(), "the address that "+entry.Engine+" names in its own offer")
		}
		if id := WebSearchDisclosureId(entry.Engine); policy.Disclosure(id) == nil {
			self.add("search.engines, %s has no text for people to read, so no device would ask it: put in the disclosure %s", entry.Engine, id)
		}
	}
	listed := &struct {
		Engines []struct {
			Engine string `json:"engine"`
			Rail   string `json:"rail"`
		} `json:"engines"`
	}{}
	if err := json.Unmarshal(policy.Search, listed); err != nil {
		self.add("search.engines does not read: %s", err)
		return
	}
	for _, entry := range listed.Engines {
		if line.Engine(entry.Engine) == nil {
			self.add("search.engines holds an engine that devices leave out, %q on rail %q: they know %s, on rail %s or with none named",
				entry.Engine, entry.Rail, strings.Join(WebSearchEngines, " and "), webSearchRailX402)
		}
	}
}

// The day of an end in Unix milliseconds, UTC.
func computePolicyDate(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.DateOnly)
}
