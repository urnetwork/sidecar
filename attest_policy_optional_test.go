//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A synthetic enclaves line, its one image expiring at expiresMs.
func testEnclavePolicyLineUntil(expiresMs int64) string {
	return `{"cathedral": {"host": "host-test-1", "amd_chip_id": "` + testAttestMeasured("chip", 32) + `", "images": [{"version": "1.4.0", "sha256": "` +
		testAttestMeasured("image", 32) + `", "expires_ms": ` + strconv.FormatInt(expiresMs, 10) + `}]}}`
}

// The vector policy with an optional member.
func testAttestPolicyOptional(t *testing.T, optional string) []byte {
	t.Helper()
	return testAttestPolicyEdit(t, "  \"custody\": [", "  \"optional\": "+optional+",\n  \"custody\": [")
}

// Records the warnings a store writes.
type testAttestWarnings struct {
	Logger
	lines []string
}

func (self *testAttestWarnings) Warningf(format string, args ...any) {
	self.lines = append(self.lines, format)
	for _, arg := range args {
		if text, ok := arg.(string); ok {
			self.lines = append(self.lines, text)
		}
	}
}

// A line this build doesn't know is ignored under optional and refuses the whole policy anywhere else; the policy's
// other lines, its revocations among them, stand, and the device names what it ignored.
func TestComputePolicyIgnoresAnOptionalLineItDoesNotKnow(t *testing.T) {
	policy, err := testAttestVerifyDocument(t, testAttestPolicyOptional(t, `{"later_line": {"offers": [1, {"any": "shape"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(policy.IgnoredOptionalLines(), []string{"later_line"}) {
		t.Errorf("ignored %q", policy.IgnoredOptionalLines())
	}
	plain, err := testAttestVerifyDocument(t, testAttestPolicyDocument(t))
	if err != nil || len(plain.IgnoredOptionalLines()) != 0 {
		t.Fatalf("a policy with no optional line: %q, %v", plain.IgnoredOptionalLines(), err)
	}
	if len(policy.Revoked.Profiles) != len(plain.Revoked.Profiles) || len(policy.Revoked.Chips) != len(plain.Revoked.Chips) {
		t.Errorf("the revocations: %+v", policy.Revoked)
	}
	testAttestWantFormatRefusal(t, "the same line outside optional", testAttestPolicyEdit(t, "  \"custody\": [", "  \"later_line\": {},\n  \"custody\": ["))
}

// No line of the policy itself can be written where a device may skip it, and the optional member keeps the format's
// other rules.
func TestComputePolicyRefusesAnOptionalLineThatHidesOne(t *testing.T) {
	for _, name := range []string{"revoked", "tcb", "roots", "custody", "featured_delistings", "disclosures", "not_after_ms", "optional"} {
		testAttestWantFormatRefusal(t, name, testAttestPolicyOptional(t, `{"`+name+`": {}}`))
	}
	for name, optional := range map[string]string{
		"null":                 `null`,
		"a list":               `[]`,
		"a null line":          `{"later_line": null}`,
		"a line twice":         `{"later_line": {}, "later_line": {}}`,
		"another case":         `{"Revoked": {}}`,
		"a space":              `{"revoked ": {}}`,
		"an empty name":        `{"": {}}`,
		"a member twice":       `{"later_line": {"a": 1, "a": 2}}`,
		"a long name":          `{"` + strings.Repeat("a", DefaultAttestSettings().PolicyMaxIdByteCount+1) + `": {}}`,
		"a line nested deeply": `{"later_line": ` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `}`,
	} {
		testAttestWantFormatRefusal(t, name, testAttestPolicyOptional(t, optional))
	}
}

// Every optional line this build reads says what stays refused without it, and none has a line's name.
func TestComputePolicyOptionalReadersOnlyOffer(t *testing.T) {
	for name, reader := range computePolicyOptionalReaders {
		if reader.refusedWithout == "" || reader.read == nil || computePolicyLineNames[name] || !computePolicyLinePattern.MatchString(name) {
			t.Errorf("%s: %+v", name, reader)
		}
	}
}

// The enclaves line pins the host, the chip and the first image that hasn't expired; with no line, one that doesn't
// read, a revoked chip or no image left, there are no pins, and the policy's other lines still stand.
func TestComputePolicyEnclavePins(t *testing.T) {
	line := testEnclavePolicyLineUntil(testAttestNow.Add(time.Hour).UnixMilli())
	policy, err := testAttestVerifyDocument(t, testAttestPolicyOptional(t, `{"enclaves": `+line+`}`))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := policy.EnclavePins(EnclaveProviderCathedral, testAttestNow)
	if err != nil || pins.Host != "host-test-1" || pins.AmdChipId != testAttestMeasured("chip", 32) || pins.Image.Version != "1.4.0" {
		t.Fatalf("%+v, %v", pins, err)
	}
	if root, err := pins.Image.PayloadRoot(); err != nil || hex.EncodeToString(root[:]) != testAttestMeasured("image", 32) {
		t.Errorf("the payload root %x, %v", root, err)
	}
	if len(policy.IgnoredOptionalLines()) != 0 {
		t.Errorf("ignored %q", policy.IgnoredOptionalLines())
	}
	for name, provider := range map[string]string{"another provider": "hippius", "no provider": ""} {
		if _, err := policy.EnclavePins(provider, testAttestNow); !errors.Is(err, ErrEnclavePinsAbsent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := policy.EnclavePins(EnclaveProviderCathedral, testAttestNow.Add(time.Hour)); !errors.Is(err, ErrEnclavePinsAbsent) {
		t.Errorf("an expired image: %v", err)
	}
	policy.Revoked.Chips = append(policy.Revoked.Chips, &ComputePolicyChip{Kind: ComputePolicyChipAmdChipId, Id: testAttestMeasured("chip", 32)})
	if _, err := policy.EnclavePins(EnclaveProviderCathedral, testAttestNow); !errors.Is(err, ErrEnclavePinsAbsent) {
		t.Errorf("a revoked chip: %v", err)
	}

	later, err := testAttestVerifyDocument(t, testAttestPolicyOptional(t, `{"enclaves": {"later_provider": {"any": 1}, "cathedral": `+
		strings.TrimSuffix(strings.TrimPrefix(line, `{"cathedral": `), "}")+`}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := later.EnclavePins(EnclaveProviderCathedral, testAttestNow); err != nil {
		t.Errorf("beside a provider this build doesn't know: %v", err)
	}

	for name, broken := range map[string]string{
		"not an object":     `[]`,
		"an unknown member": strings.Replace(line, `"host"`, `"region": "x", "host"`, 1),
		"another case":      strings.Replace(line, `"host"`, `"Host"`, 1),
		"no host":           strings.Replace(line, `"host-test-1"`, `""`, 1),
		"no chip":           strings.Replace(line, testAttestMeasured("chip", 32), "", 1),
		"a short digest":    strings.Replace(line, testAttestMeasured("image", 32), "cd", 1),
		"no version":        strings.Replace(line, `"1.4.0"`, `""`, 1),
		"no expiry":         testEnclavePolicyLineUntil(0),
	} {
		policy, err := testAttestVerifyDocument(t, testAttestPolicyOptional(t, `{"enclaves": `+broken+`}`))
		if err != nil {
			t.Errorf("%s: the policy is refused: %v", name, err)
			continue
		}
		if _, err := policy.EnclavePins(EnclaveProviderCathedral, testAttestNow); !errors.Is(err, ErrEnclavePinsAbsent) {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(policy.IgnoredOptionalLines(), []string{"enclaves"}) {
			t.Errorf("%s: ignored %q", name, policy.IgnoredOptionalLines())
		}
	}
}

// The pipeline puts, keeps and removes an optional line by its name, and signs none that this release has no reader for
// or whose reader refuses it, in a build and in a document made elsewhere.
func TestPolicyBuilderSignsOnlyOptionalLinesItReads(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	line := testEnclavePolicyLineUntil(testAttestNow.Add(time.Hour).UnixMilli())
	changes := testAttestFirstChanges()
	changes.Optional = ComputePolicyOptionalLines{EnclavePolicyLineName: json.RawMessage(line)}
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Policy.EnclavePins(EnclaveProviderCathedral, testAttestNow); err != nil {
		t.Error(err)
	}
	if _, err := builder.CheckSignable(first.Document); err != nil {
		t.Errorf("the document isn't signable: %v", err)
	}
	kept, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy})
	if err != nil || len(kept.Policy.Optional) != 1 {
		t.Fatalf("a reissue: %v", err)
	}
	removed, err := builder.Build(&ComputePolicyBuildArgs{Previous: kept.Policy, Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Optional: []string{EnclavePolicyLineName}}}})
	if err != nil || len(removed.Policy.Optional) != 0 {
		t.Fatalf("a removal: %v", err)
	}
	if _, err := removed.Policy.EnclavePins(EnclaveProviderCathedral, testAttestNow); !errors.Is(err, ErrEnclavePinsAbsent) {
		t.Errorf("after the removal: %v", err)
	}
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: removed.Policy, Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Optional: []string{EnclavePolicyLineName}}}})
	testAttestWantBuildRefused(t, "a removal of what isn't there", err, errComputePolicyBuildChange)
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{
		Optional: ComputePolicyOptionalLines{EnclavePolicyLineName: json.RawMessage(line)},
		Remove:   &ComputePolicyRemovals{Optional: []string{EnclavePolicyLineName}},
	}})
	testAttestWantBuildRefused(t, "put and removed", err, errComputePolicyBuildChange)

	for name, test := range map[string]struct {
		optional ComputePolicyOptionalLines
		reason   error
	}{
		"a line with no reader":     {optional: ComputePolicyOptionalLines{"later_line": json.RawMessage(`{}`)}, reason: errComputePolicyBuildOptional},
		"a line its reader refuses": {optional: ComputePolicyOptionalLines{EnclavePolicyLineName: json.RawMessage(`{"cathedral": {}}`)}, reason: errComputePolicyBuildFormat},
	} {
		changes := testAttestFirstChanges()
		changes.Optional = test.optional
		_, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
		testAttestWantBuildRefused(t, name, err, test.reason)
	}
	document := testAttestPolicyOptional(t, `{"later_line": {}}`)
	_, err = builder.CheckSignable(document)
	testAttestWantBuildRefused(t, "a document made elsewhere", err, errComputePolicyBuildOptional)
}

// A store that takes a policy with a line this build doesn't know says so in its log and to ur doctor.
func TestComputePolicyStoreNamesTheLinesItIgnores(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	warnings := &testAttestWarnings{Logger: NewNoopLogger()}
	store, err := NewComputePolicyStore(&ComputePolicyStoreArgs{
		Store: world.store, Verifier: world.verifier, Settings: DefaultAttestSettings(), Clock: world.clock, Log: warnings, releaseGiven: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.IgnoredOptionalLines() != nil {
		t.Errorf("no policy: %q", store.IgnoredOptionalLines())
	}
	document := testAttestPolicyOptional(t, `{"later_line": {}}`)
	if _, err := store.Offer(document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, document)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(store.IgnoredOptionalLines(), []string{"later_line"}) || !slices.Contains(warnings.lines, "later_line") {
		t.Errorf("ignored %q, logged %q", store.IgnoredOptionalLines(), warnings.lines)
	}
}

// Until their audits pass, a production policy's text for a direct provider and for an enclave says that they are
// pending, and once passed it doesn't; the enclaves line names no provider that isn't approved.
func TestPolicyBuilderProductionReleaseStatesEveryAudit(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	build := func(id string, line string) []byte {
		t.Helper()
		changes := testAttestReleaseChanges()
		disclosure := testAttestBuildDisclosure(id, 1, 0, 14, "synthetic one")
		if line != "" {
			disclosure.Locales[0].Exposed = append(disclosure.Locales[0].Exposed, line)
		}
		changes.Disclosures = append(changes.Disclosures, &ComputePolicyDisclosureChange{Change: ComputePolicyDisclosureFact, Disclosure: disclosure})
		built, err := legacy.Build(&ComputePolicyBuildArgs{Changes: changes})
		if err != nil {
			t.Fatal(err)
		}
		return built.Document
	}
	for _, test := range []struct {
		id    string
		line  string
		other string
	}{
		{id: "inference:directtest", line: ComputePolicyDirectAuditLine, other: ComputePolicyExternalAuditLine},
		{id: "enclave:directtest", line: ComputePolicyEnclaveAuditLine, other: ComputePolicyDirectAuditLine},
	} {
		pending := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: testAttestProductionRelease("FixtureOnlyAlias")})
		if _, err := pending.CheckSignable(build(test.id, test.line)); err != nil {
			t.Errorf("%s, pending, with its line: %v", test.id, err)
		}
		for name, line := range map[string]string{"no line": "", "another audit's line": test.other} {
			if _, err := pending.CheckSignable(build(test.id, line)); !errors.Is(err, errComputePolicyProductionAudit) {
				t.Errorf("%s, pending, with %s: %v", test.id, name, err)
			}
		}
	}
	passed := testAttestProductionRelease("FixtureOnlyAlias")
	passed.EnclaveAuditPassed = true
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: passed})
	if _, err := builder.CheckSignable(build("enclave:directtest", ComputePolicyEnclaveAuditLine)); !errors.Is(err, errComputePolicyProductionAudit) {
		t.Errorf("the enclave's line after its audit passed: %v", err)
	}
	if _, err := builder.CheckSignable(build("enclave:directtest", "")); err != nil {
		t.Errorf("no line after the enclave's audit passed: %v", err)
	}

	changes := testAttestReleaseChanges()
	changes.Optional = ComputePolicyOptionalLines{EnclavePolicyLineName: json.RawMessage(testEnclavePolicyLineUntil(testAttestNow.Add(time.Hour).UnixMilli()))}
	built, err := legacy.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	pending := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: testAttestProductionRelease("FixtureOnlyAlias")})
	if _, err := pending.CheckSignable(built.Document); !errors.Is(err, errComputePolicyProductionIdentity) {
		t.Errorf("an enclaves line for a provider that isn't approved: %v", err)
	}
}

// The drafts say which audit is pending, each in its own words: a TEE's check only where the device makes one.
func TestDisclosureDraftsNameTheirPendingAudit(t *testing.T) {
	want := map[string][]string{
		"inference:chutes": {ComputePolicyExternalAuditLine},
		"inference:engy":   {ComputePolicyDirectAuditLine},
		"inference:saygm":  {ComputePolicyDirectAuditLine},
		"enclave:gcp":      {ComputePolicyExternalAuditLine, ComputePolicyEnclaveAuditLine},
		"enclave:aws":      {ComputePolicyExternalAuditLine, ComputePolicyEnclaveAuditLine},
	}
	for _, disclosure := range testDisclosureFixture(t) {
		if lines, ok := want[disclosure.Id]; ok {
			if got := computePolicyCarriedAuditLines(disclosure); !slices.Equal(got, lines) {
				t.Errorf("%s says %q", disclosure.Id, got)
			}
			delete(want, disclosure.Id)
		}
	}
	if len(want) != 0 {
		t.Errorf("the fixture lacks %v", want)
	}
}
