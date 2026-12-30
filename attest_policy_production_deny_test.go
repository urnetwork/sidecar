//go:build !ios_extension && !sidecar_http && !js

// The production policy check on neutral synthetic text, without signing or publishing a policy.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Checks a classified refusal without logging an error that might carry the test identifier.
func testAttestWantProductionDeny(t *testing.T, scenario string, err error, reason error, identifier string) {
	t.Helper()
	if !errors.Is(err, ErrComputePolicyBuildRefused) || !errors.Is(err, reason) {
		t.Errorf("%s: expected a classified policy refusal", scenario)
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), strings.ToLower(identifier)) {
		t.Errorf("%s: policy refusal reflected an identifier", scenario)
	}
}

// A production release with the operator's list and the synthetic fixtures' display identities approved, the audit
// pending.
func testAttestProductionRelease(deny ...string) *ComputePolicyProductionRelease {
	return &ComputePolicyProductionRelease{
		DenyIdentifiers:    deny,
		ApprovedIdentities: []string{"teetest", "directtest"},
	}
}

// The first policy's change set with a GPU in the TEE provider's machines, all of it each model's.
func testAttestGpuChanges() *ComputePolicyChangeSet {
	changes := testAttestFirstChanges()
	changes.Roots.NvidiaNras = []string{testAttestMeasured("nras certificate", 32)}
	profile := changes.Providers[0].Profiles[0]
	testAttestGiveCard(profile, "1.2.1")
	for _, model := range changes.Providers[0].Models {
		model.GpuCount = 1
	}
	return changes
}

// The first policy's change set as a production release carries it: the TEE provider's disclosure says the external
// audit is pending.
func testAttestReleaseChanges() *ComputePolicyChangeSet {
	changes := testAttestGpuChanges()
	english := changes.Disclosures[0].Disclosure.Locales[0]
	english.Exposed = append(english.Exposed, ComputePolicyExternalAuditLine)
	return changes
}

// A configured production builder rejects protected text in a valid translation. Existing builders and staging
// still check the documented policy and lifetime without applying the production list.
func TestPolicyBuilderProductionDenySignableScope(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	clock := newTestAttestClock(testAttestNow)
	production := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Clock:             clock,
		ProductionRelease: testAttestProductionRelease(identifier),
	})
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	staging := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Clock:             clock,
		Staging:           true,
		ProductionRelease: testAttestProductionRelease(identifier),
	})
	clean, err := legacy.Build(&ComputePolicyBuildArgs{Changes: testAttestReleaseChanges()})
	if err != nil {
		t.Fatal("the synthetic policy did not build")
	}
	if _, err := production.CheckSignable(clean.Document); err != nil {
		t.Fatalf("a production policy without a match was refused: %v", err)
	}

	changes := testAttestReleaseChanges()
	disclosure := changes.Disclosures[0].Disclosure
	disclosure.Locales = append(disclosure.Locales, &ComputePolicyDisclosureText{
		Locale:  "es",
		Summary: "Synthetic translated text " + strings.ToUpper(identifier),
		Exposed: []string{"Synthetic exposed text."},
		Private: []string{"Synthetic private text."},
	})
	withMatch, err := legacy.Build(&ComputePolicyBuildArgs{
		Changes:  changes,
		NotAfter: testAttestNow.Add(time.Hour),
	})
	if err != nil {
		t.Fatal("the synthetic policy did not build")
	}
	policy, err := production.CheckSignable(withMatch.Document)
	if policy != nil {
		t.Error("the production builder returned a policy after refusing its text")
	}
	testAttestWantProductionDeny(t, "translation", err, errComputePolicyProductionDenyText, identifier)
	if !strings.Contains(err.Error(), "registry line 1") {
		t.Errorf("the refusal does not name the registry line that matched: %v", err)
	}
	if _, err := production.CheckProductionRelease(withMatch.Document); !errors.Is(err, errComputePolicyProductionDenyText) {
		t.Error("the publish check did not refuse what signing refuses")
	}
	if _, err := staging.CheckSignable(withMatch.Document); err != nil {
		t.Error("the staging builder did not accept the same text")
	}
	if _, err := legacy.CheckSignable(withMatch.Document); err != nil {
		t.Error("the builder without a list did not accept the same text")
	}
}

// Escapes, nested member names and duplicate occurrences are checked before the typed parser.
func TestPolicyBuilderProductionDenyChecksDecodedStrings(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		ProductionRelease: testAttestProductionRelease(identifier),
	})
	cases := []struct {
		name     string
		document string
	}{
		{name: "provider id", document: `{"providers":[{"id":"FIXTUREONLYALIAS"}]}`},
		{name: "escaped text", document: `{"support":{"note":"before FixtureOnlyAlias after"}}`},
		{name: "escaped raw member name", document: `{"services":{"nested":{"FixtureOnlyAlias":"clean"}}}`},
		{name: "duplicate value before clean value", document: `{"support":{"note":"FixtureOnlyAlias","note":"clean"}}`},
		{name: "fullwidth letters", document: `{"support":{"note":"ＦｉｘｔｕｒｅＯｎｌｙＡｌｉａｓ"}}`},
		{name: "invisible character inside", document: `{"support":{"note":"FixtureOnly​Alias"}}`},
	}
	for _, test := range cases {
		_, err := builder.CheckSignable([]byte(test.document))
		testAttestWantProductionDeny(t, test.name, err, errComputePolicyProductionDenyText, identifier)
	}
}

// An invalid document still produces a generic format refusal, including when a token after it contains a match.
func TestPolicyBuilderProductionDenyRefusesMalformedDocuments(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	settings := DefaultComputePolicyBuildSettings()
	settings.Attest.PolicyMaxByteCount = 128
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Settings:          settings,
		ProductionRelease: testAttestProductionRelease(identifier),
	})
	cases := []struct {
		name     string
		document string
	}{
		{name: "unterminated document", document: `{"support":{"note":"FixtureOnlyAlias"}`},
		{name: "trailing document", document: `{"version":1}{"note":"FixtureOnlyAlias"}`},
		{name: "oversize document", document: `{"support":{"note":"` + strings.Repeat("x", 128) + identifier + `"}}`},
		{name: "duplicate clean fields", document: `{"version":1,"version":2}`},
	}
	for _, test := range cases {
		_, err := builder.CheckSignable([]byte(test.document))
		testAttestWantProductionDeny(t, test.name, err, errComputePolicyBuildFormat, identifier)
	}
}

// The builder owns its list, and an explicitly invalid configuration cannot make production text signable.
func TestPolicyBuilderProductionDenyCopiesAndValidatesList(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	input := []string{identifier}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{ProductionRelease: testAttestProductionRelease(input...)})
	input[0] = "other"
	err := builder.CheckProductionPolicyText([]byte(`{"support":{"note":"FixtureOnlyAlias"}}`))
	testAttestWantProductionDeny(t, "caller changed its list", err, errComputePolicyProductionDenyText, identifier)

	cases := []struct {
		name  string
		input []string
	}{
		{name: "no list", input: nil},
		{name: "explicit empty list", input: []string{}},
		{name: "blank entry", input: []string{" "}},
		{name: "untrimmed entry", input: []string{identifier + " "}},
		{name: "duplicate normalized entries", input: []string{identifier, strings.ToLower(identifier)}},
		{name: "duplicate once separators fold", input: []string{"Fixture-Only Alias", "fixture_only.alias"}},
		{name: "no letter or digit", input: []string{"-- --"}},
		{name: "control character", input: []string{"Fixture\tAlias"}},
	}
	for _, test := range cases {
		builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{ProductionRelease: testAttestProductionRelease(test.input...)})
		err := builder.CheckProductionPolicyText([]byte(`{"version":1}`))
		testAttestWantProductionDeny(t, test.name, err, errComputePolicyProductionDenyConfig, identifier)
		if _, err := NewComputePolicyProductionDenyList(test.input); !IsComputePolicyProductionDenyConfig(err) {
			t.Errorf("%s: the list itself was not refused as a configuration", test.name)
		}
	}
}

// Text and entries fold alike: case, compatibility forms, separators and invisible characters do not hide an entry,
// and a match names the registry line, never the text.
func TestComputePolicyProductionDenyListFoldsReleaseText(t *testing.T) {
	list, err := NewComputePolicyProductionDenyList([]string{"Example Registry Word", "Fixture Only Alias"})
	if err != nil {
		t.Fatal(err)
	}
	matches := []string{
		"fixture-only-alias",
		"FIXTURE_ONLY_ALIAS in a sentence",
		"Fixture Only–Alias",
		"ＦＩＸＴＵＲＥ ONLY ALIAS",
		"fixture only al­ias",
		"Fixture.Only.Alias!",
		"(fixture  only\n alias)",
	}
	for _, text := range matches {
		if line := list.Line(text); line != 2 {
			t.Errorf("%q: line %d, want 2", text, line)
		}
		err := list.CheckReleaseText(text)
		if !IsComputePolicyProductionDenyText(err) || !strings.Contains(err.Error(), "registry line 2") {
			t.Errorf("%q: %v; want a refusal naming registry line 2", text, err)
		}
		if strings.Contains(strings.ToLower(err.Error()), "alias") {
			t.Errorf("%q: the refusal repeats the text", text)
		}
	}
	for _, text := range []string{"fixture only", "fixtureonlyalias", "Example Registry", "", "fixture-onlyalias"} {
		if line := list.Line(text); line != 0 {
			t.Errorf("%q: line %d, want none", text, line)
		}
		if err := list.CheckReleaseText(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	if line := list.Line("an example registry word first"); line != 1 {
		t.Errorf("the first entry's line is %d", line)
	}
}

// A production policy names only approved display identities: its TEE and direct providers, its custody lines and the
// providers its inference, enclave and search disclosures name. Nil takes this build's list: exactly the providers whose
// terms the owner decided, so the signer refuses Partner P under any name, a provider without such a decision and an
// unknown one.
func TestPolicyBuilderProductionReleaseRefusesUnapprovedIdentity(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	build := func(changes *ComputePolicyChangeSet) []byte {
		t.Helper()
		built, err := legacy.Build(&ComputePolicyBuildArgs{Changes: changes})
		if err != nil {
			t.Fatalf("the synthetic policy did not build: %v", err)
		}
		return built.Document
	}
	production := func(approved []string) *ComputePolicyBuilder {
		release := testAttestProductionRelease("FixtureOnlyAlias")
		release.ApprovedIdentities = approved
		return NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: release})
	}
	document := build(testAttestReleaseChanges())
	if _, err := production([]string{"teetest", "directtest"}).CheckSignable(document); err != nil {
		t.Fatalf("approved identities were refused: %v", err)
	}
	if approved := ComputePolicyProductionApprovedIdentities(); !slices.Equal(approved, []string{"chutes", "cathedral", "gcp", "aws", "parallel", "brave"}) {
		t.Fatalf("this build approves %q; each name waits for the owner's decision on its terms", approved)
	}
	// this build's own list, by an enclave's disclosure, which every one of these names can have
	enclaveNamed := func(slug string) []byte {
		disclosure := testAttestBuildDisclosure("enclave:"+slug, 1, 0, 14, "enclave one")
		disclosure.Locales[0].Exposed = append(disclosure.Locales[0].Exposed, ComputePolicyEnclaveAuditLine)
		changes := testAttestFirstChanges()
		changes.Providers, changes.Direct = nil, nil
		changes.Disclosures = []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact, Disclosure: disclosure}}
		return build(changes)
	}
	for _, slug := range ComputePolicyProductionApprovedIdentities() {
		if _, err := production(nil).CheckSignable(enclaveNamed(slug)); err != nil {
			t.Errorf("%s was refused: %v", slug, err)
		}
	}
	// web search's engines, as a policy names them
	searchNamed := func(slug string) []byte {
		changes := testAttestFirstChanges()
		changes.Providers, changes.Direct = nil, nil
		changes.Disclosures = []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("search:"+slug, 1, 0, 14, "search one")}}
		return build(changes)
	}
	for _, slug := range []string{"brave", "parallel"} {
		if _, err := production(nil).CheckSignable(searchNamed(slug)); err != nil {
			t.Errorf("web search's %s was refused: %v", slug, err)
		}
	}
	if _, err := production(nil).CheckSignable(searchNamed("parallel2")); !errors.Is(err, errComputePolicyProductionIdentity) || !strings.Contains(err.Error(), "parallel2") {
		t.Errorf("an unknown search provider: %v; want an unapproved identity refusal", err)
	}
	for _, slug := range []string{"partner-p", "partnerp", "engy", "saygm", "hippius", "lium", "chutes2", "unknown"} {
		_, err := production(nil).CheckSignable(enclaveNamed(slug))
		if !errors.Is(err, errComputePolicyProductionIdentity) || !strings.Contains(err.Error(), slug) {
			t.Errorf("%s: %v; want an unapproved identity refusal", slug, err)
		}
	}
	refusals := []struct {
		name     string
		approved []string
		document []byte
		named    string
	}{
		{name: "this build's list", approved: nil, document: document, named: "teetest"},
		{name: "explicitly none", approved: []string{}, document: document, named: "teetest"},
		{name: "direct provider", approved: []string{"teetest"}, document: document, named: "directtest"},
		{name: "near miss", approved: []string{"teetest", "directtest-2"}, document: document, named: "directtest"},
	}
	searchChanges := testAttestReleaseChanges()
	searchChanges.Disclosures = append(searchChanges.Disclosures,
		&ComputePolicyDisclosureChange{Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("search:searchtest", 1, 0, 14, "search one")},
		&ComputePolicyDisclosureChange{Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:local", 1, 0, 0, "local one")},
	)
	refusals = append(refusals, struct {
		name     string
		approved []string
		document []byte
		named    string
	}{name: "search disclosure", approved: []string{"teetest", "directtest"}, document: build(searchChanges), named: "searchtest"})
	for _, test := range refusals {
		_, err := production(test.approved).CheckSignable(test.document)
		if !errors.Is(err, ErrComputePolicyBuildRefused) || !errors.Is(err, errComputePolicyProductionIdentity) {
			t.Errorf("%s: %v; want an unapproved identity refusal", test.name, err)
			continue
		}
		if !strings.Contains(err.Error(), test.named) {
			t.Errorf("%s: the refusal does not name %s: %v", test.name, test.named, err)
		}
	}
	// inference:local is the person's own device, and support:urnetwork names no provider
	if _, err := production([]string{"teetest", "directtest", "searchtest"}).CheckSignable(build(searchChanges)); err != nil {
		t.Errorf("approved identities with local and support disclosures were refused: %v", err)
	}
	// staging carries what production refuses (Q-TEEP-8)
	staging := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, Staging: true, ProductionRelease: testAttestProductionRelease("FixtureOnlyAlias")})
	stagingDocument, err := staging.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges()})
	if err != nil {
		t.Fatal(err)
	}
	stagingRelease := testAttestProductionRelease("FixtureOnlyAlias")
	stagingRelease.ApprovedIdentities = []string{}
	staging = NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, Staging: true, ProductionRelease: stagingRelease})
	if _, err := staging.CheckSignable(stagingDocument.Document); err != nil {
		t.Errorf("the staging builder applied the production release: %v", err)
	}
}

// While the external audit is pending each TEE provider's disclosure says so, and a TEE provider serving models carries
// its disclosure; once it has passed, none says it is pending.
func TestPolicyBuilderProductionReleaseCarriesThePendingAuditLine(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	build := func(changes *ComputePolicyChangeSet) []byte {
		t.Helper()
		built, err := legacy.Build(&ComputePolicyBuildArgs{Changes: changes})
		if err != nil {
			t.Fatalf("the synthetic policy did not build: %v", err)
		}
		return built.Document
	}
	release := func(passed bool) *ComputePolicyBuilder {
		production := testAttestProductionRelease("FixtureOnlyAlias")
		production.ExternalAuditPassed = passed
		return NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: production})
	}
	withLine := build(testAttestReleaseChanges())
	withoutLine := build(testAttestGpuChanges())
	noDisclosure := testAttestReleaseChanges()
	noDisclosure.Disclosures = noDisclosure.Disclosures[1:]
	withoutDisclosure := build(noDisclosure)
	inTranslationOnly := testAttestFirstChanges()
	inTranslationOnly.Disclosures[0].Disclosure.Locales = append(inTranslationOnly.Disclosures[0].Disclosure.Locales, &ComputePolicyDisclosureText{
		Locale:  "es",
		Summary: "Synthetic translated text.",
		Exposed: []string{ComputePolicyExternalAuditLine},
		Private: []string{"Synthetic private text."},
	})

	if ComputePolicyExternalAuditPassed {
		t.Fatal("this build records the external audit as passed, which waits for K-111")
	}
	if _, err := release(false).CheckSignable(withLine); err != nil {
		t.Errorf("pending, with the line: %v", err)
	}
	if _, err := release(true).CheckSignable(withoutLine); err != nil {
		t.Errorf("passed, without the line: %v", err)
	}
	for _, test := range []struct {
		name     string
		passed   bool
		document []byte
	}{
		{name: "pending, without the line", passed: false, document: withoutLine},
		{name: "pending, the line in a translation alone", passed: false, document: build(inTranslationOnly)},
		{name: "passed, with the line", passed: true, document: withLine},
		{name: "a TEE provider's models without its disclosure", passed: false, document: withoutDisclosure},
		{name: "a TEE provider's models without its disclosure, passed", passed: true, document: withoutDisclosure},
	} {
		_, err := release(test.passed).CheckSignable(test.document)
		if !errors.Is(err, ErrComputePolicyBuildRefused) || !errors.Is(err, errComputePolicyProductionAudit) {
			t.Errorf("%s: %v; want an audit refusal", test.name, err)
		}
		if _, err := release(test.passed).CheckProductionRelease(test.document); !errors.Is(err, errComputePolicyProductionAudit) {
			t.Errorf("%s: the publish check did not refuse it", test.name)
		}
	}
}

// A TEE provider's disclosure says what is true of its machines' GPUs in the words that the apps show beside its models,
// the driver's hole and that others have cards in the same machine, and neither once it isn't true. A machine of Chutes'
// that names no GPU is not signed at all, whatever the others and the text say: nothing would check the GPU its models
// run on.
func TestPolicyBuilderProductionReleaseSaysWhatIsTrueOfTheGpus(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	production := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: testAttestProductionRelease("FixtureOnlyAlias")})
	// what the one place that builds may do, without the rule that only Chutes' own lines name an old driver
	document := func(says []string, driver string, modelCount uint32, gpuCounts ...uint32) []byte {
		t.Helper()
		changes := testAttestReleaseChanges()
		provider := changes.Providers[0]
		provider.Profiles = nil
		for index, gpuCount := range gpuCounts {
			profile := testAttestBuildProfile(fmt.Sprintf("teetest-2026.12.%d", index+1), ComputePolicyReviewReproduced, "")
			if 0 < gpuCount {
				testAttestGiveCard(profile, "1.2.1")
				profile.GpuCount, profile.GpuTopology = gpuCount, attestGpuTopologyMpt
			}
			provider.Profiles = append(provider.Profiles, profile)
		}
		for _, model := range provider.Models {
			model.GpuCount = modelCount
		}
		english := changes.Disclosures[0].Disclosure.Locales[0]
		english.Exposed = append(english.Exposed, says...)
		built, err := legacy.Build(&ComputePolicyBuildArgs{Changes: changes})
		if err != nil {
			t.Fatalf("the synthetic policy did not build: %v", err)
		}
		for _, profile := range built.Policy.Providers[0].Profiles {
			if 0 < profile.GpuCount {
				profile.GpuDriverMin = driver
			}
		}
		encoded, err := computePolicyCanonical(built.Policy)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	const repaired, old = "595.112.13", "595.91.07"
	driver, shared := attestGpuDriverNote("teetest").Text, attestGpuSharedNote().Text
	for name, whole := range map[string][]byte{
		"nothing to say":        document(nil, repaired, 8, 8),
		"an old driver":         document([]string{driver + " Synthetic text."}, old, 8, 8),
		"others' cards":         document([]string{shared}, repaired, 1, 8),
		"both":                  document([]string{shared, driver}, old, 1, 8),
		"one of two shared out": document([]string{shared}, repaired, 1, 1, 8),
	} {
		if _, err := production.CheckProductionRelease(whole); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, test := range []struct {
		name     string
		document []byte
		says     string
	}{
		{name: "an old driver, unsaid", document: document(nil, old, 8, 8), says: "does not say what is true of its machines"},
		{name: "another provider's driver", document: document([]string{attestGpuDriverNote("chutes").Text}, old, 8, 8), says: "does not say what is true of its machines"},
		{name: "a driver that has the repair", document: document([]string{driver}, repaired, 8, 8), says: "says what is not true of its machines"},
		{name: "others' cards, unsaid", document: document([]string{driver}, old, 1, 8), says: "Other customers may use other graphics cards"},
		{name: "others' cards in no machine", document: document([]string{shared}, repaired, 8, 8), says: "says what is not true of its machines"},
		{name: "one machine with a GPU and one with none", document: document(nil, repaired, 1, 1, 0), says: "teetest-2026.12.2 names no GPU"},
		{name: "no GPU", document: document(nil, repaired, 0, 0), says: "teetest-2026.12.1 names no GPU"},
	} {
		if policy, err := production.CheckProductionRelease(test.document); policy != nil || !errors.Is(err, errComputePolicyProductionGpu) || !errors.Is(err, ErrComputePolicyBuildRefused) ||
			!strings.Contains(err.Error(), test.says) {
			t.Errorf("%s: %v, wanted %q", test.name, err, test.says)
		}
	}
	// signing asks the same
	if _, err := production.CheckSignable(document(nil, repaired, 1, 8)); !errors.Is(err, errComputePolicyProductionGpu) {
		t.Errorf("signed without the sentence: %v", err)
	}
	for _, disclosure := range testDisclosureFixture(t) {
		if disclosure.Id == "inference:chutes" && !computePolicyExposes(disclosure, attestGpuDriverNote("chutes").Text) {
			t.Error("Chutes' own draft leaves the driver's sentence out")
		}
	}
}

// The audit's line comes and goes only with a new version of its disclosure: when the audit passes, the next policy
// drops it in version 2, which the passed release signs and the pending one refuses.
func TestPolicyBuilderAuditLineChangesTakeANewVersion(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	first, err := legacy.Build(&ComputePolicyBuildArgs{Changes: testAttestReleaseChanges()})
	if err != nil {
		t.Fatal(err)
	}
	dropped := func(change string, version uint32, revision uint32) *ComputePolicyChangeSet {
		disclosure := testAttestBuildDisclosure("inference:teetest", version, revision, 14, "teetest one")
		disclosure.Locales[0].Summary = "Synthetic test text, teetest audited."
		return &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{Change: change, Disclosure: disclosure}}}
	}
	_, err = legacy.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: dropped(ComputePolicyDisclosureWords, 1, 1)})
	testAttestWantBuildRefused(t, "the line dropped by a revision of words", err, errComputePolicyBuildDisclosure)

	second, err := legacy.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: dropped(ComputePolicyDisclosureFact, 2, 0)})
	if err != nil {
		t.Fatalf("the line dropped in a new version: %v", err)
	}
	if got := second.Policy.Disclosure("inference:teetest"); got.Version != 2 || got.SinceMs != second.SignedAt.UnixMilli() {
		t.Errorf("the audit's version is %d since %d", got.Version, got.SinceMs)
	}
	passed := testAttestProductionRelease("FixtureOnlyAlias")
	passed.ExternalAuditPassed = true
	passedBuilder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: passed})
	if _, err := passedBuilder.CheckSignable(second.Document); err != nil {
		t.Errorf("the passed audit's version was refused: %v", err)
	}
	if _, err := passedBuilder.CheckSignable(first.Document); !errors.Is(err, errComputePolicyProductionAudit) {
		t.Errorf("the pending line signed after the audit passed: %v", err)
	}
	pendingBuilder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: testAttestProductionRelease("FixtureOnlyAlias")})
	if _, err := pendingBuilder.CheckSignable(second.Document); !errors.Is(err, errComputePolicyProductionAudit) {
		t.Errorf("the line dropped while the audit is pending: %v", err)
	}

	// and back: the line put in by a revision of words is refused too
	restored := testAttestBuildDisclosure("inference:teetest", 2, 1, 14, "teetest one")
	restored.Locales[0].Exposed = append(restored.Locales[0].Exposed, ComputePolicyExternalAuditLine)
	_, err = legacy.Build(&ComputePolicyBuildArgs{
		Previous: second.Policy,
		Changes:  &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureWords, Disclosure: restored}}},
	})
	testAttestWantBuildRefused(t, "the line put in by a revision of words", err, errComputePolicyBuildDisclosure)
}

// A TEE provider's label is a fact its disclosure states in its header: moving it between AP and A1 takes a new
// version of the disclosure, and the header the device renders follows the policy's label.
func TestPolicyBuilderLabelMovesTakeANewVersion(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	first, err := legacy.Build(&ComputePolicyBuildArgs{Changes: testAttestReleaseChanges()})
	if err != nil {
		t.Fatal(err)
	}
	header := func(policy *ComputePolicy) string {
		id := ComputeDisclosureId{Family: ComputeDisclosureFamilyInference, Slug: "teetest"}
		_, label := computeDisclosureAsks(id, policy)
		return computeDisclosureLabelText(&ComputeDisclosure{Id: id, Label: label})
	}
	if got := header(first.Policy); got != "AP: in a TEE, teetest trusted" {
		t.Errorf("the AP header reads %q", got)
	}

	relabeled := func() *ComputePolicyChangeSet {
		provider := testAttestReleaseChanges().Providers[0]
		provider.Label = ComputeLabelA1
		return &ComputePolicyChangeSet{Providers: []*ComputePolicyProvider{provider}}
	}
	_, err = legacy.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: relabeled()})
	testAttestWantBuildRefused(t, "a label moved with no disclosure change", err, errComputePolicyBuildDisclosure)

	words := relabeled()
	wordsText := testAttestBuildDisclosure("inference:teetest", 1, 1, 14, "teetest measured")
	wordsText.Locales[0].Exposed = append(wordsText.Locales[0].Exposed, ComputePolicyExternalAuditLine)
	words.Disclosures = []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureWords, Disclosure: wordsText}}
	_, err = legacy.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: words})
	testAttestWantBuildRefused(t, "a label moved with a revision of words", err, errComputePolicyBuildDisclosure)

	fact := relabeled()
	factText := testAttestBuildDisclosure("inference:teetest", 2, 0, 14, "teetest measured")
	factText.Locales[0].Exposed = append(factText.Locales[0].Exposed, ComputePolicyExternalAuditLine)
	fact.Disclosures = []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact, Disclosure: factText}}
	second, err := legacy.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: fact})
	if err != nil {
		t.Fatalf("a label moved with a new version: %v", err)
	}
	if got := header(second.Policy); got != "A1: in a TEE that measures all it runs" {
		t.Errorf("the A1 header reads %q", got)
	}
	production := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock, ProductionRelease: testAttestProductionRelease("FixtureOnlyAlias")})
	if _, err := production.CheckSignable(second.Document); err != nil {
		t.Errorf("the relabeled policy is not signable: %v", err)
	}

	// a provider whose label stays, or one new to the policy, needs no disclosure change
	unchanged := testAttestReleaseChanges().Providers[0]
	unchanged.Models = append(unchanged.Models, &ComputePolicyModel{Model: "test-model-8b", ProviderModelId: "chute-test-0002", GpuCount: unchanged.Models[0].GpuCount})
	if _, err := legacy.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Providers: []*ComputePolicyProvider{unchanged}}}); err != nil {
		t.Errorf("a provider replaced at its own label: %v", err)
	}
}
