//go:build !ios_extension && !sidecar_http && !js

// What the pipeline never signs (attest_policy_build_values.go): each kind of missing or made-up value refused in a
// build and in a document made elsewhere, for staging and for production, with a sentence that names its line; all of
// them said at once; and what must go through all the same, a revocation above all.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A change set with a value on every line the checks look at, each as good as a real one: the first changes, a second
// provider on AMD's chips with a card, Cathedral, web search, a service and custody.
func testAttestWholeChanges(t *testing.T) *ComputePolicyChangeSet {
	t.Helper()
	changes := testAttestFirstChanges()
	changes.Roots = &ComputePolicyRoots{
		IntelSgx:     []string{testAttestMeasured("intel root", 32)},
		AmdArks:      []*ComputePolicyAmdArk{{Family: ComputePolicyAmdMilan, Sha256: testAttestMeasured("milan root", 32)}},
		NvidiaDevice: []string{testAttestMeasured("nvidia root", 32)},
		NvidiaNras:   []string{testAttestMeasured("nras certificate", 32)},
	}
	changes.Tcb.Snp.MinFirmware = []*ComputePolicySnpFirmware{{Family: ComputePolicyAmdMilan, Build: 31}}
	changes.Providers[0].PriceKey = testAttestMeasured("price key", 32)
	changes.Providers[0].Profiles[0].Replayed = []*ComputePolicyReplayed{{Register: "rtmr3", Events: []string{testAttestMeasured("event", 48)}}}
	changes.Providers = append(changes.Providers, &ComputePolicyProvider{
		Id: "snptest", Cpus: []string{ComputePolicyCpuSnp}, Schemes: []string{ComputePolicySchemeEnclave}, Label: ComputeLabelAp,
		Profiles: []*ComputePolicyProfile{{
			Id: "snptest-1", GuestVersion: "test-1", Cpu: ComputePolicyCpuSnp, Measurement: testAttestMeasured("measurement", 48),
			GpuModel: "b200", GpuCount: 1, GpuTopology: attestGpuTopologySingle, GpuDriverMin: "595.112.13",
			GpuVbiosReleases:  []*ComputePolicyGpuVbiosRelease{{Version: "97.00.00.00.00", Release: "1.2.1"}},
			PayloadRootSha256: testAttestMeasured("payload", 32),
			ExpiresMs:         testAttestNow.AddDate(1, 0, 0).UnixMilli(), Review: ComputePolicyReviewListed, ReviewListSha256: testAttestMeasured("review list", 32),
		}},
	})
	changes.Providers[1].Roots = []*ComputePolicyProviderRoot{{Name: "test-root-ca", Sha256: testAttestMeasured("provider root", 32)}}
	changes.Custody = []*ComputePolicyCustody{{Provider: "teetest", Registry: "test-registry", Chips: []*ComputePolicyChip{
		{Kind: ComputePolicyChipIntelPpid, Id: testAttestMeasured("chip", 16)}}}}
	changes.Search, changes.Services = testAttestSearchLine(t), testAttestServicesLine(t)
	changes.Disclosures = append(append(changes.Disclosures, testAttestSearchDisclosures(t)...), testAttestServiceDisclosures()...)
	changes.Enclaves = json.RawMessage(testEnclavePolicyLineUntil(testAttestNow.Add(48 * time.Hour).UnixMilli()))
	changes.Disclosures = append(changes.Disclosures, testAttestCathedralDisclosure(2))
	return changes
}

// The text of Cathedral's rooms at a version, without which their line isn't signed.
func testAttestCathedralDisclosure(version uint32) *ComputePolicyDisclosureChange {
	return &ComputePolicyDisclosureChange{
		Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure(EnclaveCathedralDisclosureId, version, 0, 0, "cathedral one"),
	}
}

// Gives profile one b200 with a VBIOS version of each release.
func testAttestGiveCard(profile *ComputePolicyProfile, releases ...string) {
	profile.GpuModel, profile.GpuCount, profile.GpuTopology, profile.GpuDriverMin = "b200", 1, attestGpuTopologySingle, "595.112.13"
	profile.GpuVbiosReleases = nil
	for i, release := range releases {
		profile.GpuVbiosReleases = append(profile.GpuVbiosReleases,
			&ComputePolicyGpuVbiosRelease{Version: "97.00.00.00.0" + strconv.Itoa(i), Release: release})
	}
}

// Cathedral's line with one text in place of another.
func testAttestEnclavesEdit(t *testing.T, changes *ComputePolicyChangeSet, old string, replacement string) {
	t.Helper()
	line := string(changes.Enclaves)
	if strings.Count(line, old) != 1 {
		t.Fatalf("the enclaves line holds %q %d times", old, strings.Count(line, old))
	}
	changes.Enclaves = json.RawMessage(strings.Replace(line, old, replacement, 1))
}

func TestPolicyBuilderRefusesMissingAndMadeUpValues(t *testing.T) {
	zeros := func(byteCount int) string { return strings.Repeat("00", byteCount) }
	vectorRoot, vectorChip := computePolicyVectorValues[0], computePolicyVectorValues[len(computePolicyVectorValues)-1]
	cases := []struct {
		name string
		edit func(t *testing.T, changes *ComputePolicyChangeSet)
		// what the refusal says
		says []string
	}{
		{name: "no roots", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots = &ComputePolicyRoots{} },
			says: []string{"roots is empty", "roots.intel_sgx is empty and teetest runs on Intel's chips", "roots.amd_arks is empty and snptest runs on AMD's chips"}},
		{name: "no root of Intel's", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.IntelSgx = nil },
			says: []string{"roots.intel_sgx is empty and teetest"}},
		{name: "no root of AMD's", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.AmdArks = nil },
			says: []string{"roots.amd_arks is empty and snptest"}},
		{name: "no certificate of NVIDIA's service", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.NvidiaNras = nil },
			says: []string{"roots.nvidia_nras is empty and snptest has NVIDIA's cards"}},
		{name: "Intel's root of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.IntelSgx = []string{zeros(32)} },
			says: []string{"roots.intel_sgx is all zeros: put in the SHA-256 of Intel's root certificate"}},
		{name: "AMD's root of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.AmdArks[0].Sha256 = zeros(32) },
			says: []string{"roots.amd_arks, milan is all zeros"}},
		{name: "NVIDIA's root of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.NvidiaDevice[0] = zeros(32) },
			says: []string{"roots.nvidia_device is all zeros"}},
		{name: "NVIDIA's service of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Roots.NvidiaNras[0] = zeros(32) },
			says: []string{"roots.nvidia_nras is all zeros"}},
		{name: "a root of the vectors", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Roots.IntelSgx = append(changes.Roots.IntelSgx, vectorRoot)
		}, says: []string{"roots.intel_sgx is a value from our own tests"}},
		{name: "no firmware build", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Tcb.Snp.MinFirmware[0].Build = 0 },
			says: []string{"tcb.snp.min_firmware, milan, has build 0, which takes every firmware"}},
		{name: "no TCB number", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Tcb.Tdx.MinTcbEvaluationDataNumber = 0 },
			says: []string{"tcb.tdx.min_tcb_evaluation_data_number is 0 or missing"}},
		{name: "a provider's root repeating", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[1].Roots[0].Sha256 = strings.Repeat("ab", 32)
		}, says: []string{"providers.snptest.roots, test-root-ca repeats one short pattern"}},
		{name: "a price key counting", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			counting := make([]byte, 32)
			for i := range counting {
				counting[i] = byte(i)
			}
			changes.Providers[0].PriceKey = hex.EncodeToString(counting)
		}, says: []string{"providers.teetest.price_key counts from byte to byte"}},
		{name: "an MRTD of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Providers[0].Profiles[0].Mrtd = zeros(48) },
			says: []string{"providers.teetest, profile teetest-2026.12.1, mrtd is all zeros"}},
		{name: "an RTMR3 of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[0].Profiles[0].Rtmr3 = zeros(48)
		},
			says: []string{"rtmr3 is all zeros"}},
		{name: "a service TD of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[0].Profiles[0].ServiceTd = zeros(48)
		}, says: []string{"service_td is all zeros"}},
		{name: "a replayed event of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[0].Profiles[0].Replayed[0].Events[0] = zeros(48)
		}, says: []string{"replayed rtmr3 is all zeros"}},
		{name: "a measurement of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[1].Profiles[0].Measurement = zeros(48)
		}, says: []string{"providers.snptest, profile snptest-1, measurement is all zeros"}},
		{name: "a payload root of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[1].Profiles[0].PayloadRootSha256 = zeros(32)
		}, says: []string{"payload_root_sha256 is all zeros"}},
		{name: "a review list of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[1].Profiles[0].ReviewListSha256 = zeros(32)
		}, says: []string{"review_list_sha256 is all zeros"}},
		{name: "a profile past its end", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[1].Profiles[0].ExpiresMs = testAttestNow.UnixMilli()
		}, says: []string{"providers.snptest, profile snptest-1 ended on 2026-12-01: take it out"}},
		{name: "a custody chip of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Custody[0].Chips[0].Id = zeros(16) },
			says: []string{"custody.teetest.chips is all zeros"}},
		{name: "Cathedral's chip of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestEnclavesEdit(t, changes, testAttestMeasured("chip", 32), zeros(64))
		}, says: []string{"enclaves.cathedral.amd_chip_id is all zeros: put in the id of the chip of our host, which Cathedral gives"}},
		{name: "Cathedral's chip of the vectors", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestEnclavesEdit(t, changes, testAttestMeasured("chip", 32), vectorChip)
		}, says: []string{"enclaves.cathedral.amd_chip_id is a value from our own tests"}},
		{name: "Cathedral's image of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestEnclavesEdit(t, changes, testAttestMeasured("image", 32), zeros(32))
		}, says: []string{"enclaves.cathedral.room_images, version 1.4.0, sha256 is all zeros"}},
		{name: "Cathedral's image past its end", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestEnclavesEdit(t, changes, strconv.FormatInt(testAttestNow.Add(48*time.Hour).UnixMilli(), 10), strconv.FormatInt(testAttestNow.Add(-48*time.Hour).UnixMilli(), 10))
		}, says: []string{"enclaves.cathedral.room_images, version 1.4.0, ended on 2026-11-29: take it out"}},
		{name: "Cathedral's image with a made-up payload root", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestEnclavesEdit(t, changes, testAttestMeasured("payload root", 32), strings.Repeat("ab", 32))
		}, says: []string{"enclaves.cathedral.room_images, version 1.4.0, payload_root_sha256 repeats one short pattern: put in the payload root that the image's build printed"}},
		{name: "Cathedral's image with no payload root", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestEnclavesEdit(t, changes, `, "payload_root_sha256": "`+testAttestMeasured("payload root", 32)+`", "expires_ms": `+
				strconv.FormatInt(testAttestNow.Add(48*time.Hour).UnixMilli(), 10), "")
		}, says: []string{"enclaves.cathedral.room_images names no payload_root_sha256, so no cloud computer could start"}},
		{name: "a word for a search line", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Search = json.RawMessage(`"parallel"`) },
			says: []string{"search is no line a device can read, which needs asset, payer, signer_key and engines"}},
		{name: "an empty search line", edit: func(t *testing.T, changes *ComputePolicyChangeSet) { changes.Search = json.RawMessage(`{}`) },
			says: []string{"search is no line a device can read"}},
		{name: "a payer of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			line := testAttestSearchEngines(t)
			changes.Search = json.RawMessage(strings.Replace(string(changes.Search), line.Payer.Hex(), "0x"+zeros(20), 1))
		}, says: []string{"search.payer is all zeros: put in the address of our payer"}},
		{name: "Brave's payment address of zeros", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestSearchEdit(t, changes, testAttestSearchEngines(t).Engine(WebSearchEngineBrave).Payees[0].Hex(), "0x"+zeros(20))
		}, says: []string{"search.engines, brave, payees is all zeros: put in the address that brave names in its own offer"}},
		{name: "a misspelt engine", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestSearchEdit(t, changes, `"engine":"brave"`, `"engine":"brvae"`)
		}, says: []string{`search.engines holds an engine that devices leave out, "brvae"`}},
		{name: "a rail no device pays on", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestSearchEdit(t, changes, `"engine":"parallel"`, `"engine":"parallel","rail":"tempo"`)
		}, says: []string{`search.engines holds an engine that devices leave out, "parallel" on rail "tempo"`}},
		{name: "a services line of something else", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Services = json.RawMessage(`[{"service": "test"}]`)
		}, says: []string{"services is no line a device can read"}},
		{name: "a VBIOS below the floor", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			testAttestGiveCard(changes.Providers[0].Profiles[0], "1.2.1", "1.2.0")
			for _, model := range changes.Providers[0].Models {
				model.GpuCount = 1
			}
		}, says: []string{"providers.teetest, profile teetest-2026.12.1, gpu_vbios_releases, 97.00.00.00.01 belongs to release 1.2.0, and a device takes no b200 below 1.2.1: take that version out"}},
		{name: "a machine of Chutes' on AMD's chips", edit: func(t *testing.T, changes *ComputePolicyChangeSet) {
			changes.Providers[0].Cpus = append(changes.Providers[0].Cpus, ComputePolicyCpuSnp)
		}, says: []string{"providers.teetest.cpus holds snp, and no device reads the proof of a machine of Chutes' on AMD's chips"}},
	}
	for _, staging := range []bool{false, true} {
		builder, _, _ := newTestAttestBuilder(t, staging, testAttestNow)
		good, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestWholeChanges(t)})
		if err != nil {
			t.Fatalf("staging %t: the whole change set: %v", staging, err)
		}
		if _, err := builder.CheckSignable(good.Document); err != nil {
			t.Fatalf("staging %t: the whole document: %v", staging, err)
		}
		for _, test := range cases {
			changes := testAttestWholeChanges(t)
			test.edit(t, changes)
			built, buildErr := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
			if built != nil {
				t.Errorf("staging %t, %s: built", staging, test.name)
			}
			// the same values in a document made elsewhere: the good policy with the edited lines in it
			changes.Disclosures = nil
			policy, checkErr := builder.CheckSignable(testAttestVectorNext(t, good.Policy, changes, testAttestNow))
			if policy != nil {
				t.Errorf("staging %t, %s: signable", staging, test.name)
			}
			for step, err := range map[string]error{"build": buildErr, "check": checkErr} {
				testAttestWantBuildRefused(t, test.name+", "+step, err, errComputePolicyBuildValue)
				for _, says := range test.says {
					if err != nil && !strings.Contains(err.Error(), says) {
						t.Errorf("staging %t, %s, %s: %q doesn't say %q", staging, test.name, step, err, says)
					}
				}
			}
		}
	}
}

// The search line with one text in place of another.
func testAttestSearchEdit(t *testing.T, changes *ComputePolicyChangeSet, old string, replacement string) {
	t.Helper()
	line := &bytes.Buffer{}
	if err := json.Compact(line, changes.Search); err != nil {
		t.Fatal(err)
	}
	if strings.Count(line.String(), old) != 1 {
		t.Fatalf("the search line holds %q %d times", old, strings.Count(line.String(), old))
	}
	changes.Search = json.RawMessage(strings.Replace(line.String(), old, replacement, 1))
}

// A search line signs only with the text of each of its engines, since no device asks an engine whose text it can't
// show; the refusal names the one that is missing, also when a later change takes it away.
func TestPolicyBuilderWantsATextForEachSearchEngine(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	good, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestWholeChanges(t)})
	if err != nil {
		t.Fatal(err)
	}
	engines := testAttestSearchEngines(t).Engines
	if len(engines) < 2 {
		t.Fatalf("the line has %d engines, want the default and one more", len(engines))
	}
	for _, entry := range engines {
		id := WebSearchDisclosureId(entry.Engine)
		without := testAttestWholeChanges(t)
		without.Disclosures = slices.DeleteFunc(without.Disclosures, func(change *ComputePolicyDisclosureChange) bool { return change.Disclosure.Id == id })
		_, missingErr := builder.Build(&ComputePolicyBuildArgs{Changes: without})
		_, removedErr := builder.Build(&ComputePolicyBuildArgs{
			Previous: good.Policy,
			Changes:  &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Disclosures: []string{id}}},
		})
		for step, err := range map[string]error{"never put in": missingErr, "taken away": removedErr} {
			testAttestWantBuildRefused(t, id+" "+step, err, errComputePolicyBuildValue)
			if err != nil && !strings.Contains(err.Error(), "put in the disclosure "+id) {
				t.Errorf("%s %s: %v doesn't name it", id, step, err)
			}
		}
	}

	// with the line gone the texts may go too
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: good.Policy, Changes: &ComputePolicyChangeSet{
		Remove: &ComputePolicyRemovals{Search: true, Disclosures: []string{WebSearchDisclosureId(engines[0].Engine)}},
	}}); err != nil {
		t.Fatal(err)
	}
}

// Cathedral's rooms sign only with the text that describes them as offered, since no device starts one without it or on
// the version before. The refusal names the text, also when a later change takes it away.
func TestPolicyBuilderWantsATextForCathedralsRooms(t *testing.T) {
	for _, staging := range []bool{false, true} {
		builder, _, _ := newTestAttestBuilder(t, staging, testAttestNow)
		good, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestWholeChanges(t)})
		if err != nil {
			t.Fatal(err)
		}
		without := testAttestWholeChanges(t)
		without.Disclosures = slices.DeleteFunc(without.Disclosures, func(change *ComputePolicyDisclosureChange) bool {
			return change.Disclosure.Id == EnclaveCathedralDisclosureId
		})
		older := testAttestWholeChanges(t)
		older.Disclosures = append(slices.Clone(without.Disclosures), testAttestCathedralDisclosure(1))
		removed := &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Disclosures: []string{EnclaveCathedralDisclosureId}}}
		for _, test := range []struct {
			name string
			args *ComputePolicyBuildArgs
			says string
		}{
			{name: "never put in", args: &ComputePolicyBuildArgs{Changes: without}, says: "put in the disclosure " + EnclaveCathedralDisclosureId},
			{name: "taken away", args: &ComputePolicyBuildArgs{Previous: good.Policy, Changes: removed}, says: "put in the disclosure " + EnclaveCathedralDisclosureId},
			{name: "the version before", args: &ComputePolicyBuildArgs{Changes: older}, says: EnclaveCathedralDisclosureId + " at version 1"},
		} {
			_, err := builder.Build(test.args)
			testAttestWantBuildRefused(t, test.name, err, errComputePolicyBuildValue)
			if err != nil && !strings.Contains(err.Error(), test.says) {
				t.Errorf("staging %t, %s: %v doesn't say %q", staging, test.name, err, test.says)
			}
		}

		// with the rooms gone the text may go too
		removed.Remove.Enclaves = true
		if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: good.Policy, Changes: removed}); err != nil {
			t.Errorf("staging %t: the rooms and their text taken away: %v", staging, err)
		}
	}
}

// A connected service without its text could be signed, and nobody could connect it: the build says so, for a service
// that comes and for a text that goes.
func TestPolicyBuilderWantsATextForEachService(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	good, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestWholeChanges(t)})
	if err != nil {
		t.Fatal(err)
	}
	without := testAttestWholeChanges(t)
	without.Disclosures = slices.DeleteFunc(without.Disclosures, func(change *ComputePolicyDisclosureChange) bool {
		return change.Disclosure.Id == "connect:google"
	})
	_, missingErr := builder.Build(&ComputePolicyBuildArgs{Changes: without})
	remove := &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Disclosures: []string{"connect:google"}}}
	_, removedErr := builder.Build(&ComputePolicyBuildArgs{Previous: good.Policy, Changes: remove})
	for step, err := range map[string]error{"never put in": missingErr, "taken away": removedErr} {
		testAttestWantBuildRefused(t, step, err, errComputePolicyBuildValue)
		if err != nil && !strings.Contains(err.Error(), "services, google has no text for people to read, so nobody could connect it: put in the disclosure connect:google") {
			t.Errorf("%s: %v", step, err)
		}
	}
	// with the service gone its text may go too
	remove.Remove.Services = true
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: good.Policy, Changes: remove}); err != nil {
		t.Fatal(err)
	}
}

// Every fault is said at once, so one reading of the refusal is enough to mend the change set.
func TestPolicyBuilderNamesEveryMadeUpValueAtOnce(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestWholeChanges(t)
	changes.Roots.IntelSgx[0] = strings.Repeat("00", 32)
	changes.Tcb.Tdx.MinTcbEvaluationDataNumber = 0
	changes.Search = json.RawMessage(`{}`)
	_, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	testAttestWantBuildRefused(t, "three faults", err, errComputePolicyBuildValue)
	for _, line := range []string{"roots.intel_sgx", "tcb.tdx.min_tcb_evaluation_data_number", "search is no line"} {
		if err != nil && !strings.Contains(err.Error(), line) {
			t.Errorf("%v names no %s", err, line)
		}
	}
}

// Taking something away waits for nothing: a revocation goes through whatever it names, and an image that ended since
// the last policy leaves in the same change set, the refusal having said so.
func TestPolicyBuilderRevokesPastAnImagesEnd(t *testing.T) {
	builder, _, clock := newTestAttestBuilder(t, false, testAttestNow)
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestWholeChanges(t)})
	if err != nil {
		t.Fatal(err)
	}
	revoke := &ComputePolicyRevoked{
		Profiles: []string{"snptest-1"},
		Chips:    []*ComputePolicyChip{{Kind: ComputePolicyChipAmdChipId, Id: strings.Repeat("00", 64)}},
	}
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Revoke: revoke}}); err != nil {
		t.Errorf("a revocation: %v", err)
	}
	clock.Set(testAttestNow.Add(72 * time.Hour))
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Revoke: revoke}})
	testAttestWantBuildRefused(t, "an image past its end carried on", err, errComputePolicyBuildValue)
	if err != nil && !strings.Contains(err.Error(), "ended on 2026-12-03: take it out") {
		t.Errorf("the refusal says no way on: %v", err)
	}
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{
		Revoke: revoke, Remove: &ComputePolicyRemovals{Enclaves: true},
	}}); err != nil {
		t.Errorf("a revocation that takes the ended image out: %v", err)
	}
}

// The values the pipeline knows as the vectors' own are exactly the hashes and ids of testdata/attest/policy/policy.json,
// so a vector written anew can't leave this list behind.
func TestPolicyBuilderKnowsItsOwnVectors(t *testing.T) {
	document, err := os.ReadFile(filepath.Join(testAttestVectorDirectory, "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	held := []string{}
	for _, match := range regexp.MustCompile(`"([0-9a-f]{32,})"`).FindAllSubmatch(document, -1) {
		held = append(held, string(match[1]))
	}
	for _, value := range held {
		if !slices.Contains(computePolicyVectorValues, value) {
			t.Errorf("the vector's %s is not in computePolicyVectorValues", value)
		}
	}
	for _, value := range computePolicyVectorValues {
		if !slices.Contains(held, value) {
			t.Errorf("computePolicyVectorValues holds %s, which the vector doesn't", value)
		}
		if computePolicyMadeUp(value) == "" {
			t.Errorf("%s is taken for a real value", value)
		}
	}
}

// What a maker or a chip really gives is never taken for made up: a hash, a chip id whose upper bytes are zero, as
// AMD's newer chips have, and a short id with one byte twice.
func TestComputePolicyMadeUpLeavesRealValues(t *testing.T) {
	for _, value := range []string{
		"",
		testAttestMeasured("a hash", 32),
		testAttestMeasured("a chip", 8) + strings.Repeat("00", 56),
		"0011223344556688",
	} {
		if how := computePolicyMadeUp(value); how != "" {
			t.Errorf("%q %s", value, how)
		}
	}
	for value, want := range map[string]string{
		strings.Repeat("00", 8):               "is all zeros",
		strings.Repeat("ff", 48):              "repeats one short pattern",
		strings.Repeat("deadbeef", 8):         "repeats one short pattern",
		strings.Repeat("0123456789abcdef", 4): "repeats one short pattern",
		"0001020304050607":                    "counts from byte to byte",
		"0x" + strings.Repeat("00", 20):       "is all zeros",
	} {
		if how := computePolicyMadeUp(value); how != want {
			t.Errorf("%q: %q, want %q", value, how, want)
		}
	}
}
