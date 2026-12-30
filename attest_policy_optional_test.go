//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The name of an optional line that only these tests read.
const testAttestOptionalLineName = "test_offer"

// Has this build read an optional line, {"open": true}, until the test ends. This release reads none of its own.
func testAttestOptionalReader(t *testing.T) (read func(policy *ComputePolicy) bool) {
	t.Helper()
	readers := computePolicyOptionalReaders
	t.Cleanup(func() { computePolicyOptionalReaders = readers })
	opened := map[*ComputePolicy]bool{}
	computePolicyOptionalReaders = map[string]*computePolicyOptionalReader{testAttestOptionalLineName: {
		refusedWithout: "what the tests offer",
		read: func(policy *ComputePolicy, raw json.RawMessage, settings *AttestSettings) error {
			line := struct {
				Open bool `json:"open"`
			}{}
			if err := json.Unmarshal(raw, &line); err != nil || !line.Open {
				return computePolicyFormatError("%s does not open", testAttestOptionalLineName)
			}
			opened[policy] = true
			return nil
		},
	}}
	return func(policy *ComputePolicy) bool { return opened[policy] }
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

// A line that this build reads takes effect, and one that its reader refuses leaves the policy without it: the device
// names it among those it ignored, and the policy's other lines still stand.
func TestComputePolicyReadsItsOptionalLine(t *testing.T) {
	read := testAttestOptionalReader(t)
	policy, err := testAttestVerifyDocument(t, testAttestPolicyOptional(t, `{"later_line": {}, "`+testAttestOptionalLineName+`": {"open": true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !read(policy) || !slices.Equal(policy.IgnoredOptionalLines(), []string{"later_line"}) {
		t.Errorf("read %t, ignored %q", read(policy), policy.IgnoredOptionalLines())
	}
	broken, err := testAttestVerifyDocument(t, testAttestPolicyOptional(t, `{"`+testAttestOptionalLineName+`": {"open": false}}`))
	if err != nil {
		t.Fatal(err)
	}
	if read(broken) || !slices.Equal(broken.IgnoredOptionalLines(), []string{testAttestOptionalLineName}) {
		t.Errorf("read %t, ignored %q", read(broken), broken.IgnoredOptionalLines())
	}
}

// The pipeline puts, keeps and removes an optional line by its name, and signs none that this release has no reader for
// or whose reader refuses it, in a build and in a document made elsewhere.
func TestPolicyBuilderSignsOnlyOptionalLinesItReads(t *testing.T) {
	read := testAttestOptionalReader(t)
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	line := `{"open": true}`
	changes := testAttestFirstChanges()
	changes.Optional = ComputePolicyOptionalLines{testAttestOptionalLineName: json.RawMessage(line)}
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	if !read(first.Policy) {
		t.Error("the built policy's line isn't read")
	}
	if _, err := builder.CheckSignable(first.Document); err != nil {
		t.Errorf("the document isn't signable: %v", err)
	}
	kept, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy})
	if err != nil || len(kept.Policy.Optional) != 1 {
		t.Fatalf("a reissue: %v", err)
	}
	removed, err := builder.Build(&ComputePolicyBuildArgs{Previous: kept.Policy, Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Optional: []string{testAttestOptionalLineName}}}})
	if err != nil || len(removed.Policy.Optional) != 0 {
		t.Fatalf("a removal: %v", err)
	}
	if read(removed.Policy) {
		t.Error("read after its removal")
	}
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: removed.Policy, Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Optional: []string{testAttestOptionalLineName}}}})
	testAttestWantBuildRefused(t, "a removal of what isn't there", err, errComputePolicyBuildChange)
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{
		Optional: ComputePolicyOptionalLines{testAttestOptionalLineName: json.RawMessage(line)},
		Remove:   &ComputePolicyRemovals{Optional: []string{testAttestOptionalLineName}},
	}})
	testAttestWantBuildRefused(t, "put and removed", err, errComputePolicyBuildChange)

	for name, test := range map[string]struct {
		optional ComputePolicyOptionalLines
		reason   error
	}{
		"a line with no reader":     {optional: ComputePolicyOptionalLines{"later_line": json.RawMessage(`{}`)}, reason: errComputePolicyBuildOptional},
		"a line its reader refuses": {optional: ComputePolicyOptionalLines{testAttestOptionalLineName: json.RawMessage(`{}`)}, reason: errComputePolicyBuildFormat},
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
	changes.Enclaves = json.RawMessage(testEnclavePolicyLineUntil(testAttestNow.Add(time.Hour).UnixMilli()))
	changes.Disclosures = append(changes.Disclosures, testAttestCathedralDisclosure(2))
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
