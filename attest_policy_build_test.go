//go:build !ios_extension && !sidecar_http && !js

// The policy pipeline (ATTEST-M12-02): a policy built from the one before it and a change set, held to the pipeline's
// rules and taken by the devices' own verifier once the tests' release keys sign it; each refusal the plan names
// in its own test; the canonical bytes; a sitting's batches, plain and a revocation's; the staging policy under its
// own namespace; the horizon; the signer's checks; and the support line, kept verbatim and read from the store. Off
// the js test leg, as the store's tests are, since the store's case reads a Sidecar fixture.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A builder pinning the test release key, on a clock at at.
func newTestAttestBuilder(t *testing.T, staging bool, at time.Time) (*ComputePolicyBuilder, *testAttestKeys, *testAttestClock) {
	t.Helper()
	keys := newTestAttestKeys(t)
	clock := newTestAttestClock(at)
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Staging:     staging,
		ReleaseKeys: keys.releaseKeys(),
		Clock:       clock,
	})
	return builder, keys, clock
}

// The batch's ticket files, signed in one sitting at the batch's own time.
func testAttestSignBatch(t *testing.T, keys *ComputePolicySigningKeys, namespace string, batch *ComputeTicketBatchBuild) [][]byte {
	t.Helper()
	documents, err := batch.Documents()
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := keys.Sign(testAttestRandom("batch sign"), namespace, batch.Batch.SignedAt, documents...)
	if err != nil {
		t.Fatal(err)
	}
	files, err := batch.Files(signatures)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// A TDX profile of id, every register synthetic, expiring a year after testAttestNow, with review.
func testAttestBuildProfile(id string, review string, listSha256 string) *ComputePolicyProfile {
	register := testAttestMeasured("register", 48)
	return &ComputePolicyProfile{
		Id:               id,
		GuestVersion:     "test-1",
		Cpu:              ComputePolicyCpuTdx,
		Mrtd:             register,
		Rtmr0:            register,
		Rtmr1:            register,
		Rtmr2:            register,
		Rtmr3:            register,
		ExpiresMs:        testAttestNow.AddDate(1, 0, 0).UnixMilli(),
		Replayed:         []*ComputePolicyReplayed{},
		Review:           review,
		ReviewListSha256: listSha256,
	}
}

// A disclosure of id at version and revision with grace, its English text naming words.
func testAttestBuildDisclosure(id string, version uint32, revision uint32, grace uint32, words string) *ComputePolicyDisclosure {
	return &ComputePolicyDisclosure{
		Id:        id,
		Version:   version,
		Revision:  revision,
		GraceDays: grace,
		Locales: []*ComputePolicyDisclosureText{{
			Locale:  "en",
			Summary: "Synthetic test text, " + words + ".",
			Exposed: []string{"What could be exposed, " + words + "."},
			Private: []string{"What stays private, " + words + "."},
		}},
	}
}

// The support line the tests sign: a synthetic host and one subprocessor.
const testAttestSupportLine = `{"host": "feedback.test.example", "subprocessors": [{"name": "Test triage", "purpose": "reads support's entries for triage", "retention": "30 days", "hosts": ["model.test.example"]}]}`

// The first policy's change set: a TEE provider with a model and a reproduced profile, a direct provider, two
// disclosures, the support line and the TCB rules.
func testAttestFirstChanges() *ComputePolicyChangeSet {
	return &ComputePolicyChangeSet{
		Roots: &ComputePolicyRoots{IntelSgx: []string{testAttestMeasured("intel root", 32)}},
		Tcb: &ComputePolicyTcb{
			Tdx: ComputePolicyTdxTcb{Statuses: []string{ComputePolicyTdxUpToDate}, MinTcbEvaluationDataNumber: 17},
		},
		Providers: []*ComputePolicyProvider{{
			Id:       "teetest",
			Cpus:     []string{ComputePolicyCpuTdx},
			Schemes:  []string{ComputePolicySchemeChutesE2e},
			Label:    ComputeLabelAp,
			Models:   []*ComputePolicyModel{{Model: "test-model-27b", ProviderModelId: "chute-test-0001"}},
			Profiles: []*ComputePolicyProfile{testAttestBuildProfile("teetest-2026.12.1", ComputePolicyReviewReproduced, "")},
		}},
		Direct: &ComputePolicyDirectLine{
			Providers: []*ComputePolicyDirect{{
				Slug:           "directtest",
				ApiHost:        "api.directtest.example",
				ReceiverHotkey: "5Ctestreceiver",
				Netuid:         4201,
				Targets:        []*ComputePolicyDirectTarget{{Method: "POST", Path: "/v1/chat/completions"}},
				Models:         []*ComputePolicyDirectModel{{Model: "test-model-35b", ProviderModelId: "test/test-model-35b", ZeroRetention: true}},
			}},
			LimitedUse: []string{"teetest-test-model-27b"},
		},
		Support: json.RawMessage(testAttestSupportLine),
		Disclosures: []*ComputePolicyDisclosureChange{
			{Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:teetest", 1, 0, 14, "teetest one")},
			{Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("support:urnetwork", 1, 0, 0, "support one, which Test triage keeps 30 days")},
		},
	}
}

// The synthetic line with Brave before Parallel, as a line may name both.
func testAttestSearchEngines(t *testing.T) *WebSearchPolicyLine {
	t.Helper()
	line, brave := testWebSearchLine(t), testWebSearchBraveEntry()
	payee := sha256.Sum256([]byte("test payee of brave"))
	brave.Payees = []WebSearchAddress{WebSearchAddress(payee[:len(WebSearchAddress{})])}
	line.Engines = append([]*WebSearchPolicyEngine{brave}, line.Engines...)
	return line
}

// A search line and a services line as their readers take them, synthetic.
func testAttestSearchLine(t *testing.T) json.RawMessage {
	t.Helper()
	line, err := WebSearchPolicyLineJson(testAttestSearchEngines(t))
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// The texts of the line's engines, without which it isn't signed.
func testAttestSearchDisclosures(t *testing.T) []*ComputePolicyDisclosureChange {
	t.Helper()
	changes := []*ComputePolicyDisclosureChange{}
	for _, entry := range testAttestSearchEngines(t).Engines {
		changes = append(changes, &ComputePolicyDisclosureChange{
			Change:     ComputePolicyDisclosureFact,
			Disclosure: testAttestBuildDisclosure(WebSearchDisclosureId(entry.Engine), 1, 0, 14, entry.Engine+" one"),
		})
	}
	return changes
}

// The text that testAttestServicesLine's service needs.
func testAttestServiceDisclosures() []*ComputePolicyDisclosureChange {
	return []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("connect:google", 1, 0, 14, "google one")}}
}

func testAttestServicesLine(t *testing.T) json.RawMessage {
	t.Helper()
	definition, err := os.ReadFile(filepath.Join("testdata", "oauth", "definitions", "google.json"))
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage("[" + string(definition) + "]")
}

// The first policy, built at the builder's clock.
func testAttestBuildFirst(t *testing.T, builder *ComputePolicyBuilder) *ComputePolicyBuild {
	t.Helper()
	build, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges()})
	if err != nil {
		t.Fatal(err)
	}
	return build
}

// A refusal for reason, wrapped in ErrComputePolicyBuildRefused.
func testAttestWantBuildRefused(t *testing.T, name string, err error, reason error) {
	t.Helper()
	if !errors.Is(err, ErrComputePolicyBuildRefused) || !errors.Is(err, reason) {
		t.Errorf("%s: %v; want a build refusal for %v", name, err, reason)
	}
}

// A first policy built from a change set is one the devices' own verifier takes once the certified test key signs it,
// with what the change set put, each new disclosure version in effect from the signing, and the support line as its
// client reads it.
func TestPolicyBuilderBuildsWhatADeviceTakes(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	build := testAttestBuildFirst(t, builder)
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, build.Document)
	policy, err := builder.Verify(build.Document, signature)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow); err != nil {
		t.Fatalf("a device's verifier: %v", err)
	}
	if policy.Version != 1 || !policy.NotAfter().Equal(testAttestNow.Add(90*24*time.Hour)) {
		t.Errorf("version %d, not_after %s", policy.Version, policy.NotAfter())
	}
	tee := policy.Provider("teetest")
	if tee == nil || tee.ProviderModelId("test-model-27b") != "chute-test-0001" || tee.Profile("teetest-2026.12.1") == nil {
		t.Errorf("teetest %+v", tee)
	}
	if !policy.LimitedUse("teetest", "test-model-27b") || policy.DirectProvider("directtest") == nil {
		t.Error("the direct line is not as put")
	}
	disclosure := policy.Disclosure("inference:teetest")
	if disclosure == nil || disclosure.Version != 1 || disclosure.SinceMs != testAttestNow.UnixMilli() {
		t.Errorf("disclosure %+v", disclosure)
	}
	line, err := ParseSupportPolicyLine(policy.Support)
	if err != nil || line.Host != "feedback.test.example" || len(line.Subprocessors) != 1 {
		t.Errorf("support line %+v, %v", line, err)
	}
	if len(build.Changes) < 6 || !strings.Contains(strings.Join(build.Changes, "\n"), "provider teetest added whole") {
		t.Errorf("the changes listed: %q", build.Changes)
	}
}

// A version not above the policy before it is refused; with none given, the one after it is built.
func TestPolicyBuilderRefusesLowerVersion(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	_, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Version: 1})
	testAttestWantBuildRefused(t, "the same version", err, errComputePolicyBuildVersion)
	next, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy})
	if err != nil || next.Policy.Version != 2 {
		t.Fatalf("the next version: %v, %v", next, err)
	}
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: next.Policy, Version: 1})
	testAttestWantBuildRefused(t, "a lower version", err, errComputePolicyBuildVersion)
	if skipped, err := builder.Build(&ComputePolicyBuildArgs{Previous: next.Policy, Version: 5}); err != nil || skipped.Policy.Version != 5 {
		t.Errorf("a higher version: %v, %v", skipped, err)
	}
}

// A profile without a review record is refused, put alone or with its provider whole: no review, listed without its
// list's SHA-256, and reproduced naming a list; listed with its list's SHA-256 is taken.
func TestPolicyBuilderRefusesUnreviewedProfile(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	listSha256 := testAttestMeasured("review list", 32)
	cases := []struct {
		name    string
		profile *ComputePolicyProfile
	}{
		{name: "no review", profile: testAttestBuildProfile("teetest-2026.12.2", "", "")},
		{name: "listed without its list", profile: testAttestBuildProfile("teetest-2026.12.2", ComputePolicyReviewListed, "")},
		{name: "listed with a list that is no hash", profile: testAttestBuildProfile("teetest-2026.12.2", ComputePolicyReviewListed, "a-list")},
		{name: "reproduced naming a list", profile: testAttestBuildProfile("teetest-2026.12.2", ComputePolicyReviewReproduced, listSha256)},
	}
	for _, c := range cases {
		_, err := builder.Build(&ComputePolicyBuildArgs{
			Previous: first.Policy,
			Changes:  &ComputePolicyChangeSet{Profiles: []*ComputePolicyProfileChange{{Provider: "teetest", Profile: c.profile}}},
		})
		testAttestWantBuildRefused(t, c.name, err, errComputePolicyBuildReview)
		provider := testAttestFirstChanges().Providers[0]
		provider.Profiles = append(provider.Profiles, c.profile)
		_, err = builder.Build(&ComputePolicyBuildArgs{
			Previous: first.Policy,
			Changes:  &ComputePolicyChangeSet{Providers: []*ComputePolicyProvider{provider}},
		})
		testAttestWantBuildRefused(t, c.name+", its provider put whole", err, errComputePolicyBuildReview)
	}
	listed, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes: &ComputePolicyChangeSet{Profiles: []*ComputePolicyProfileChange{{
			Provider: "teetest",
			Profile:  testAttestBuildProfile("teetest-2026.12.2", ComputePolicyReviewListed, listSha256),
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profile := listed.Policy.Provider("teetest").Profile("teetest-2026.12.2")
	if profile == nil || profile.Review != ComputePolicyReviewListed || profile.ReviewListSha256 != listSha256 {
		t.Errorf("the listed profile %+v", profile)
	}
}

// A disclosure whose fact changed keeps no version it had: a fact change at the same version is refused, as is one
// past the next version or not at revision 0; a change of words alone may not raise the version, change the grace,
// skip a revision or change no word; a new disclosure is a fact with a version. The changes that follow the rules are
// taken, a fact's version in effect from the signing and a revision keeping its version's instant, and a new disclosure
// at the version its draft reached, from which it then rises by one like any other.
func TestPolicyBuilderRefusesChangedFactWithoutVersion(t *testing.T) {
	builder, _, clock := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	refused := []struct {
		name   string
		change *ComputePolicyDisclosureChange
	}{
		{name: "a fact at the same version", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:teetest", 1, 0, 14, "teetest changed")}},
		{name: "a fact past the next version", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:teetest", 3, 0, 14, "teetest changed")}},
		{name: "a fact not at revision 0", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:teetest", 2, 1, 14, "teetest changed")}},
		{name: "words raising the version", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("inference:teetest", 2, 0, 14, "teetest clearer")}},
		{name: "words changing the grace", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("inference:teetest", 1, 1, 0, "teetest clearer")}},
		{name: "words skipping a revision", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("inference:teetest", 1, 2, 14, "teetest clearer")}},
		{name: "words changing no word", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("inference:teetest", 1, 1, 14, "teetest one")}},
		{name: "a new disclosure as words", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("enclave:teetest", 1, 0, 14, "enclave one")}},
		{name: "a new disclosure without a version", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("enclave:teetest", 0, 0, 14, "enclave one")}},
		{name: "a new disclosure past revision 0", change: &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("enclave:teetest", 3, 1, 14, "enclave one")}},
	}
	for _, c := range refused {
		_, err := builder.Build(&ComputePolicyBuildArgs{
			Previous: first.Policy,
			Changes:  &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{c.change}},
		})
		testAttestWantBuildRefused(t, c.name, err, errComputePolicyBuildDisclosure)
	}
	since := testAttestBuildDisclosure("inference:teetest", 2, 0, 14, "teetest changed")
	since.SinceMs = testAttestNow.UnixMilli()
	_, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes:  &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact, Disclosure: since}}},
	})
	testAttestWantBuildRefused(t, "a change setting since_ms", err, errComputePolicyBuildDisclosure)

	sitting := testAttestNow.Add(7 * 24 * time.Hour)
	clock.Set(sitting)
	fact, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes: &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:teetest", 2, 0, 0, "teetest changed"),
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if disclosure := fact.Policy.Disclosure("inference:teetest"); disclosure.Version != 2 || disclosure.GraceDays != 0 || disclosure.SinceMs != sitting.UnixMilli() {
		t.Errorf("the new version %+v", disclosure)
	}
	clock.Set(sitting.Add(7 * 24 * time.Hour))
	words, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: fact.Policy,
		Changes: &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("inference:teetest", 2, 1, 0, "teetest clearer"),
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if disclosure := words.Policy.Disclosure("inference:teetest"); disclosure.Version != 2 || disclosure.Revision != 1 || disclosure.SinceMs != sitting.UnixMilli() {
		t.Errorf("the revision %+v", disclosure)
	}
	if disclosure := words.Policy.Disclosure("support:urnetwork"); disclosure.Version != 1 || disclosure.SinceMs != testAttestNow.UnixMilli() {
		t.Errorf("a disclosure no change named moved: %+v", disclosure)
	}

	// a draft that reached version 3 before any policy carried it, then its next version and no later one
	enclave := func(previous *ComputePolicy, version uint32, text string) (*ComputePolicyBuild, error) {
		return builder.Build(&ComputePolicyBuildArgs{
			Previous: previous,
			Changes: &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{
				Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("enclave:teetest", version, 0, 14, text),
			}}},
		})
	}
	drafted, err := enclave(words.Policy, 3, "enclave three")
	if err != nil {
		t.Fatal(err)
	}
	if disclosure := drafted.Policy.Disclosure("enclave:teetest"); disclosure == nil || disclosure.Version != 3 || disclosure.SinceMs != clock.Now().UnixMilli() {
		t.Errorf("the draft at version 3: %+v", disclosure)
	}
	for _, version := range []uint32{1, 3, 5} {
		_, err := enclave(drafted.Policy, version, "enclave changed")
		testAttestWantBuildRefused(t, fmt.Sprintf("version %d after 3", version), err, errComputePolicyBuildDisclosure)
	}
	if next, err := enclave(drafted.Policy, 4, "enclave four"); err != nil || next.Policy.Disclosure("enclave:teetest").Version != 4 {
		t.Errorf("version 4 after 3: %v", err)
	}
}

// not_after past 90 days from the signing is refused, as is one at or before it; at 90 days it is taken, and with
// none given it is 90 days. The staging policy's bound is 7 days.
func TestPolicyBuilderRefusesNotAfterPastNinetyDays(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	refused := []time.Time{
		testAttestNow.Add(90*24*time.Hour + time.Millisecond),
		testAttestNow.AddDate(1, 0, 0),
		testAttestNow,
		testAttestNow.Add(-time.Hour),
	}
	for _, notAfter := range refused {
		_, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges(), NotAfter: notAfter})
		testAttestWantBuildRefused(t, notAfter.Format(time.RFC3339Nano), err, errComputePolicyBuildNotAfter)
	}
	at, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges(), NotAfter: testAttestNow.Add(90 * 24 * time.Hour)})
	if err != nil || !at.Policy.NotAfter().Equal(testAttestNow.Add(90*24*time.Hour)) {
		t.Fatalf("at 90 days: %v, %v", at, err)
	}
	earlier, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges(), NotAfter: testAttestNow.Add(30 * 24 * time.Hour)})
	if err != nil || !earlier.Policy.NotAfter().Equal(testAttestNow.Add(30*24*time.Hour)) {
		t.Fatalf("at 30 days: %v, %v", earlier, err)
	}

	staging, _, _ := newTestAttestBuilder(t, true, testAttestNow)
	_, err = staging.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges(), NotAfter: testAttestNow.Add(7*24*time.Hour + time.Millisecond)})
	testAttestWantBuildRefused(t, "staging past 7 days", err, errComputePolicyBuildNotAfter)
	weekly, err := staging.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges()})
	if err != nil || !weekly.Policy.NotAfter().Equal(testAttestNow.Add(7*24*time.Hour)) {
		t.Fatalf("the staging policy's default: %v, %v", weekly, err)
	}
}

// A change set's every kind applies to the policy before it: a listed profile, a model id replaced and one added, the
// direct line, the search and services lines, custody, revocations; then removals, a line withdrawn and a revocation
// withdrawn. What does not apply is refused: a removal of what is not there, a key named twice or both put and
// removed, a profile or model under a provider not there, and a revocation already in force.
func TestPolicyBuilderAppliesChanges(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	chip := &ComputePolicyChip{Kind: ComputePolicyChipIntelPpid, Id: testAttestMeasured("chip", 16)}
	listSha256 := testAttestMeasured("review list", 32)
	second, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes: &ComputePolicyChangeSet{
			Profiles: []*ComputePolicyProfileChange{{
				Provider: "teetest",
				Profile:  testAttestBuildProfile("teetest-2026.12.2", ComputePolicyReviewListed, listSha256),
			}},
			Models: []*ComputePolicyModelChange{
				{Provider: "teetest", Model: "test-model-27b", ProviderModelId: "chute-test-0002"},
				{Provider: "teetest", Model: "test-model-70b", ProviderModelId: "chute-test-0003"},
			},
			Search:      testAttestSearchLine(t),
			Disclosures: append(testAttestSearchDisclosures(t), testAttestServiceDisclosures()...),
			Services:    testAttestServicesLine(t),
			Custody:     []*ComputePolicyCustody{{Provider: "teetest", Registry: "test-registry", Chips: []*ComputePolicyChip{chip}}},
			Revoke: &ComputePolicyRevoked{
				Profiles:   []string{"teetest-2026.12.1"},
				Chips:      []*ComputePolicyChip{chip},
				GpuSerials: []string{"TEST-GPU-0001"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := second.Policy
	tee := policy.Provider("teetest")
	if tee.Profile("teetest-2026.12.2") == nil || tee.Profile("teetest-2026.12.1") == nil || tee.ProviderModelId("test-model-27b") != "chute-test-0002" ||
		tee.ProviderModelId("test-model-70b") != "chute-test-0003" {
		t.Errorf("teetest %+v", tee)
	}
	if !policy.ProfileRevoked("teetest-2026.12.1") || !policy.ChipRevoked(chip.Kind, chip.Id) || !policy.GpuSerialRevoked("TEST-GPU-0001") {
		t.Error("the revocations are not in force")
	}
	if len(policy.Custody) != 1 || policy.Search == nil || policy.Services == nil || policy.Support == nil {
		t.Errorf("custody %d, search %q, services %q, support %q", len(policy.Custody), policy.Search, policy.Services, policy.Support)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, second.Document)
	if _, err := keys.verifier(false).Verify(second.Document, signature, testAttestNow); err != nil {
		t.Fatalf("a device's verifier: %v", err)
	}

	third, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: policy,
		Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{
			Profiles:    []string{"teetest-2026.12.1"},
			Models:      []*ComputePolicyModelRef{{Provider: "teetest", Model: "test-model-70b"}},
			Disclosures: []string{"inference:teetest"},
			Custody:     []string{"teetest"},
			Search:      true,
			Revoked:     &ComputePolicyRevoked{GpuSerials: []string{"TEST-GPU-0001"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy = third.Policy
	if policy.Provider("teetest").Profile("teetest-2026.12.1") != nil || policy.Provider("teetest").ProviderModelId("test-model-70b") != "" ||
		policy.Disclosure("inference:teetest") != nil || len(policy.Custody) != 0 || policy.Search != nil || policy.Services == nil ||
		policy.GpuSerialRevoked("TEST-GPU-0001") || !policy.ProfileRevoked("teetest-2026.12.1") {
		t.Errorf("after the removals: %s", third.Document)
	}

	refused := []struct {
		name    string
		changes *ComputePolicyChangeSet
	}{
		{name: "a provider not there removed", changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Providers: []string{"absent"}}}},
		{name: "a profile not there removed", changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Profiles: []string{"absent"}}}},
		{name: "a line not there removed", changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Search: true}}},
		{name: "a revocation not in force withdrawn", changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Revoked: &ComputePolicyRevoked{Profiles: []string{"absent"}}}}},
		{name: "a profile under a provider not there", changes: &ComputePolicyChangeSet{Profiles: []*ComputePolicyProfileChange{{
			Provider: "absent", Profile: testAttestBuildProfile("absent-1", ComputePolicyReviewReproduced, "")}}}},
		{name: "a model under a provider not there", changes: &ComputePolicyChangeSet{Models: []*ComputePolicyModelChange{{
			Provider: "absent", Model: "test-model-27b", ProviderModelId: "chute-test-0009"}}}},
		{name: "a profile put twice", changes: &ComputePolicyChangeSet{Profiles: []*ComputePolicyProfileChange{
			{Provider: "teetest", Profile: testAttestBuildProfile("teetest-2026.12.3", ComputePolicyReviewReproduced, "")},
			{Provider: "teetest", Profile: testAttestBuildProfile("teetest-2026.12.3", ComputePolicyReviewReproduced, "")},
		}}},
		{name: "a profile put and removed", changes: &ComputePolicyChangeSet{
			Profiles: []*ComputePolicyProfileChange{{Provider: "teetest", Profile: testAttestBuildProfile("teetest-2026.12.2", ComputePolicyReviewReproduced, "")}},
			Remove:   &ComputePolicyRemovals{Profiles: []string{"teetest-2026.12.2"}},
		}},
		{name: "a line put and removed", changes: &ComputePolicyChangeSet{
			Services: json.RawMessage(`[]`),
			Remove:   &ComputePolicyRemovals{Services: true},
		}},
		{name: "a revocation already in force", changes: &ComputePolicyChangeSet{Revoke: &ComputePolicyRevoked{Profiles: []string{"teetest-2026.12.1"}}}},
	}
	for _, c := range refused {
		_, err := builder.Build(&ComputePolicyBuildArgs{Previous: policy, Changes: c.changes})
		testAttestWantBuildRefused(t, c.name, err, errComputePolicyBuildChange)
	}
	// what the devices' parse refuses is refused, never written: a model's provider id empty
	_, err = builder.Build(&ComputePolicyBuildArgs{
		Previous: policy,
		Changes:  &ComputePolicyChangeSet{Models: []*ComputePolicyModelChange{{Provider: "teetest", Model: "test-model-27b"}}},
	})
	testAttestWantBuildRefused(t, "a model with no provider id", err, errComputePolicyBuildFormat)
	if !errors.Is(err, ErrComputePolicyRefused) {
		t.Errorf("the device's refusal is not carried: %v", err)
	}
}

// One content has one form: the same build twice gives the same bytes, a raw line written with other spacing gives
// the same bytes, the bytes parse back to a policy whose rebuild is themselves, every list is written [] where empty,
// and the document ends with one newline.
func TestPolicyBuilderBytesAreCanonical(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	again := testAttestBuildFirst(t, builder)
	if !bytes.Equal(first.Document, again.Document) {
		t.Error("the same build gave other bytes")
	}
	spaced := testAttestFirstChanges()
	spaced.Support = json.RawMessage("{\n\"host\":\"feedback.test.example\" ,  \"subprocessors\":[{\"name\":\"Test triage\",\"purpose\":\"reads support's entries for triage\",\"retention\":\"30 days\",\"hosts\":[\"model.test.example\"]}]}")
	respaced, err := builder.Build(&ComputePolicyBuildArgs{Changes: spaced})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Document, respaced.Document) {
		t.Errorf("a raw line's spacing changed the bytes:\n%s\n%s", first.Document, respaced.Document)
	}
	rebuilt, err := computePolicyCanonical(first.Policy)
	if err != nil || !bytes.Equal(rebuilt, first.Document) {
		t.Errorf("the parsed policy's rebuild differs: %v", err)
	}
	if !bytes.HasSuffix(first.Document, []byte("}\n")) || bytes.HasSuffix(first.Document, []byte("\n\n")) || bytes.Contains(first.Document, []byte("null")) {
		t.Errorf("the document's form:\n%s", first.Document)
	}
	if !bytes.Contains(first.Document, []byte(`"custody": []`)) || !bytes.Contains(first.Document, []byte(`"gpu_serials": []`)) {
		t.Errorf("an empty list is not written []:\n%s", first.Document)
	}
	if bytes.Contains(first.Document, []byte(`"search"`)) || bytes.Contains(first.Document, []byte(`"services"`)) {
		t.Error("a raw line the policy does not carry is written")
	}
	if bytes.Contains(first.Document, []byte(`"harness"`)) {
		t.Error("an unmeasured model changes the canonical policy bytes")
	}
	for _, row := range []struct {
		model any
		want  string
	}{
		{
			model: first.Policy.Provider("teetest").Model("test-model-27b"),
			want:  `{"model":"test-model-27b","provider_model_id":"chute-test-0001"}`,
		},
		{
			model: first.Policy.DirectProvider("directtest").Model("test-model-35b"),
			want:  `{"model":"test-model-35b","provider_model_id":"test/test-model-35b","aliases":[],"zero_retention":true,"upstreams":[]}`,
		},
	} {
		if data, err := json.Marshal(row.model); err != nil || string(data) != row.want {
			t.Errorf("legacy policy model bytes %s, want %s: %v", data, row.want, err)
		}
	}
	escaped, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes: &ComputePolicyChangeSet{Disclosures: []*ComputePolicyDisclosureChange{{
			Change: ComputePolicyDisclosureWords, Disclosure: testAttestBuildDisclosure("inference:teetest", 1, 1, 14, "teetest <one> & more"),
		}}},
	})
	if err != nil || !bytes.Contains(escaped.Document, []byte("teetest <one> & more")) {
		t.Errorf("HTML escaping in the bytes: %v", err)
	}
}

// A present harness strength must be one of the two enum values in either signed model row.
func TestComputePolicyHarnessStrengthRefusesMalformedValues(t *testing.T) {
	for _, field := range []string{`"provider_model_id": "chute-test-0001"`, `"provider_model_id": "test/model-35b"`} {
		for _, value := range []string{`""`, `"Weak"`, `"auto"`, `null`, `true`, `"strong", "harness": "weak", "measured": true`} {
			document := testAttestPolicyEdit(t, field, field+`, "harness": `+value)
			testAttestWantFormatRefusal(t, field+" with harness strength "+value, document)
		}
	}
}

// Cached broker rows take their strengths from the current verified policy on every join. A new pin needs its own
// measurement, and an older catalog snapshot keeps the strengths it resolved. A TEE row outside the policy is absent.
func TestRemoteCatalogHarnessStrengthUsesCurrentVerifiedPolicy(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	settings := DefaultInferSettings()
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		testInferCatalogAnswerModel("teetest", "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1"),
		testInferCatalogAnswerModel("directtest", "test-model-35b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
		testInferCatalogAnswerModel("teetest", "uncovered-model", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1"),
	}}
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx:     t.Context(),
		Fetcher: fetcher,
		Policy: func() (*ComputePolicy, error) {
			return world.gate.PolicyCurrent()
		},
		Settings: settings,
		Clock:    world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkStrengths := func(catalog *InferCatalog, teeStrength HarnessStrength, directStrength HarnessStrength) {
		t.Helper()
		for _, model := range []struct {
			name     string
			strength HarnessStrength
		}{
			{name: "teetest-test-model-27b-high", strength: teeStrength},
			{name: "directtest-test-model-35b", strength: directStrength},
		} {
			resolved, err := catalog.Resolve(model.name, "")
			if err != nil || resolved.Entry.HarnessStrength != model.strength {
				t.Fatalf("%s should resolve at strength %s, got %+v, %v", model.name, model.strength, resolved, err)
			}
		}
		if _, err := catalog.Resolve("teetest-uncovered-model-high", ""); !errors.Is(err, ErrInferModelUnknown) {
			t.Fatalf("an uncovered TEE model was present: %v", err)
		}
	}
	snapshot := func(teeStrength HarnessStrength, directStrength HarnessStrength) *InferCatalog {
		t.Helper()
		entries, err := catalog.Entries(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		joined, err := NewInferCatalog(entries, settings)
		if err != nil {
			t.Fatal(err)
		}
		checkStrengths(joined, teeStrength, directStrength)
		return joined
	}
	snapshot(HarnessStrengthStrong, HarnessStrengthStrong)

	legacy, legacySignature := world.policy(t, 4)
	measured := bytes.Replace(legacy, []byte(`"provider_model_id": "chute-test-0001"`),
		[]byte(`"provider_model_id": "chute-test-0001", "harness": "weak", "measured": true`), 1)
	measured = bytes.Replace(measured, []byte(`"provider_model_id": "test/model-35b"`),
		[]byte(`"provider_model_id": "test/model-35b", "harness": "strong", "measured": true`), 1)
	if _, err := world.policyStore.Offer(measured, legacySignature); !errors.Is(err, errComputePolicyDocument) {
		t.Fatalf("an edit outside the signature was accepted: %v", err)
	}
	snapshot(HarnessStrengthStrong, HarnessStrengthStrong)
	active, err := world.policyStore.Offer(measured, testAttestSign(t, world.keys.release, ComputePolicyNamespace, measured))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(active.Document(), measured) || active.DirectProvider("directtest").Model("test-model-35b").HarnessStrength != HarnessStrengthStrong {
		t.Fatal("the verified policy did not retain the signed bytes and explicit strong harness")
	}
	measuredSnapshot := snapshot(HarnessStrengthWeak, HarnessStrengthStrong)
	world.reopen(t)
	snapshot(HarnessStrengthWeak, HarnessStrengthStrong)

	direct, err := computePolicyJsonCopy(&active.Direct)
	if err != nil {
		t.Fatal(err)
	}
	direct.Providers[0].Model("test-model-35b").HarnessStrength = HarnessStrengthWeak
	// a policy of the tests' own, over the vectors' made-up values, which the pipeline builds for nobody
	next := testAttestVectorNext(t, active, &ComputePolicyChangeSet{
		Models: []*ComputePolicyModelChange{{Provider: "teetest", Model: "test-model-27b", ProviderModelId: "chute-test-0002", GpuCount: 8}},
		Direct: direct,
	}, world.clock.Now())
	if _, err := world.policyStore.Offer(next, testAttestSignAt(t, world.keys.release, ComputePolicyNamespace, next, world.clock.Now())); err != nil {
		t.Fatal(err)
	}
	snapshot(HarnessStrengthStrong, HarnessStrengthWeak)
	checkStrengths(measuredSnapshot, HarnessStrengthWeak, HarnessStrengthStrong)
	fetcher.stateLock.Lock()
	fetches := fetcher.fetches
	fetcher.stateLock.Unlock()
	if fetches != 1 {
		t.Fatalf("policy changes triggered %d broker fetches, want 1", fetches)
	}
}

// The support line is one support's client reads, or it is refused: no host, and a member the line does not declare.
func TestPolicyBuilderRefusesASupportLineItsClientCannotRead(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	for _, line := range []string{
		`{"subprocessors": []}`,
		`{"host": "feedback.test.example", "subprocessors": [], "other": 1}`,
		`{"host": "Not A Host"}`,
	} {
		changes := testAttestFirstChanges()
		changes.Support = json.RawMessage(line)
		_, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
		testAttestWantBuildRefused(t, line, err, errComputePolicyBuildFormat)
	}
}

// The builder sets, replaces and removes plans while keeping existing raw lines.
func TestPolicyBuilderPutsAndRemovesPlans(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	changes.Search = testAttestSearchLine(t)
	changes.Disclosures = append(append(changes.Disclosures, testAttestSearchDisclosures(t)...), testAttestServiceDisclosures()...)
	changes.Services = testAttestServicesLine(t)
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	put, err := ParseComputePolicyChangeSet([]byte(`{"plans":`+testPlansLine+`}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: put})
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, second.Document)
	signed, err := keys.verifier(false).Verify(second.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.Plans, second.Policy.Plans) || !bytes.Equal(signed.Document(), second.Document) {
		t.Fatal("the verifier did not preserve the builder's signed bytes")
	}
	definitions, err := ParsePlanDefinitions(signed.Plans, signed.Version, nil)
	if err != nil || len(definitions.List()) != 2 {
		t.Fatalf("the built plans: %+v, %v", definitions, err)
	}
	replacement := json.RawMessage("[" + testPlanGrokDefinition + "]")
	third, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: signed,
		Changes:  &ComputePolicyChangeSet{Plans: replacement},
	})
	if err != nil {
		t.Fatal(err)
	}
	definitions, err = ParsePlanDefinitions(third.Policy.Plans, third.Policy.Version, nil)
	if err != nil || len(definitions.List()) != 1 || definitions.Get(PlanIdGrok) == nil {
		t.Fatalf("the replaced plans: %+v, %v", definitions, err)
	}
	remove, err := ParseComputePolicyChangeSet([]byte(`{"remove":{"plans":true}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	fourth, err := builder.Build(&ComputePolicyBuildArgs{Previous: third.Policy, Changes: remove})
	if err != nil {
		t.Fatal(err)
	}
	if fourth.Policy.Plans != nil || bytes.Contains(fourth.Document, []byte(`"plans"`)) {
		t.Fatal("the removed plans line still appears")
	}
	for _, policy := range []*ComputePolicy{signed, third.Policy, fourth.Policy} {
		if !bytes.Equal(policy.Search, first.Policy.Search) || !bytes.Equal(policy.Services, first.Policy.Services) ||
			!bytes.Equal(policy.Support, first.Policy.Support) {
			t.Fatalf("changes to plans altered another raw line at version %d", policy.Version)
		}
	}

	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: second.Policy, Changes: &ComputePolicyChangeSet{
		Plans: put.Plans, Remove: remove.Remove,
	}})
	testAttestWantBuildRefused(t, "both put and remove plans", err, errComputePolicyBuildChange)
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: fourth.Policy, Changes: remove})
	testAttestWantBuildRefused(t, "remove absent plans", err, errComputePolicyBuildChange)
	invalid := json.RawMessage(`[{"on":true}]`)
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Plans: invalid}})
	testAttestWantBuildRefused(t, "build invalid plans", err, errComputePolicyBuildFormat)
	document := bytes.Replace(second.Document, second.Policy.Plans, invalid, 1)
	if bytes.Equal(document, second.Document) {
		t.Fatal("the signable-policy test did not change the plans")
	}
	_, err = builder.CheckSignable(document)
	testAttestWantBuildRefused(t, "sign invalid plans", err, errComputePolicyBuildFormat)
}

// The definition source uses the newest policy's verified plan line and exact lifetime, without a ticket.
func TestPlanOffUnlistsFromCurrentPolicy(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
		Store: store, Verifier: world.verifier, Settings: DefaultAttestSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	source := NewPlanPolicyDefinitionSource(gate, nil)
	if definitions, err := source.PlanDefinitions(); definitions != nil || !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("without any policy: %+v, %v", definitions, err)
	}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.clock})
	first := testAttestBuildFirst(t, builder)
	if _, err := store.Offer(first.Document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, first.Document)); err != nil {
		t.Fatal(err)
	}
	if definitions, err := source.PlanDefinitions(); err != nil || definitions.PolicyVersion != 1 || len(definitions.List()) != 0 {
		t.Fatalf("without a plans line: %+v, %v", definitions, err)
	}
	second, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes:  &ComputePolicyChangeSet{Plans: json.RawMessage(testPlansLine)},
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, world.keys.release, ComputePolicyNamespace, second.Document)
	if _, err := store.Offer(second.Document, signature); err != nil {
		t.Fatal(err)
	}
	if definitions, err := source.PlanDefinitions(); err != nil || definitions.PolicyVersion != 2 || len(definitions.List()) != 2 || gate.Ticket() != nil {
		t.Fatalf("active plans without a ticket: %+v, %v", definitions, err)
	}
	offLine := strings.Replace(testPlansLine, `"on": true`, `"on": false`, 1)
	offLine = strings.Replace(offLine, "api.device.example", "next-api.device.example", 1)
	expires := testAttestNow.Add(time.Hour)
	third, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: second.Policy,
		NotAfter: expires,
		Changes:  &ComputePolicyChangeSet{Plans: json.RawMessage(offLine)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Offer(third.Document, signature); !errors.Is(err, ErrComputePolicyRefused) {
		t.Fatalf("offered new plans with the previous signature: %v", err)
	}
	if definitions, err := source.PlanDefinitions(); err != nil || definitions.PolicyVersion != 2 || len(definitions.List()) != 2 {
		t.Fatalf("a refused offer changed the plans: %+v, %v", definitions, err)
	}
	if _, err := store.Offer(third.Document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, third.Document)); err != nil {
		t.Fatal(err)
	}
	world.clock.Set(expires.Add(-time.Millisecond))
	definitions, err := source.PlanDefinitions()
	if err != nil || definitions.PolicyVersion != 3 || len(definitions.List()) != 1 || definitions.Get(PlanIdChatGpt) != nil {
		t.Fatalf("a plan remains listed after it was turned off: %+v, %v", definitions, err)
	}
	device := definitions.Get(PlanIdGrok)
	if device == nil || device.AllowsUrl("https://api.device.example/test/models") ||
		!device.AllowsUrl("https://next-api.device.example/test/models") {
		t.Fatalf("the enabled plan did not pick up its new signed host: %+v", device)
	}
	world.clock.Set(expires)
	if definitions, err := source.PlanDefinitions(); definitions != nil || !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("at expiry with an older, longer-lived policy: %+v, %v", definitions, err)
	}
}

// A newer signed policy still takes effect when its plans line is beyond this device's plan reader.
func TestPlanDefinitionRefusalKeepsNewerPolicyCurrent(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
		Store: store, Verifier: world.verifier, Settings: DefaultAttestSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	source := NewPlanPolicyDefinitionSource(gate, nil)
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.clock})
	changes := testAttestFirstChanges()
	changes.Plans = json.RawMessage(testPlansLine)
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Offer(first.Document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, first.Document)); err != nil {
		t.Fatal(err)
	}
	if definitions, err := source.PlanDefinitions(); err != nil || definitions.PolicyVersion != 1 || definitions.Get(PlanIdGrok) == nil {
		t.Fatalf("the first policy's plans: %+v, %v", definitions, err)
	}
	if line, err := store.SupportLine(); err != nil || line.Host != "feedback.test.example" {
		t.Fatalf("the first policy's support line: %+v, %v", line, err)
	}

	const nextSupportHost = "next.feedback.test.example"
	support := strings.Replace(testAttestSupportLine, "feedback.test.example", nextSupportHost, 1)
	second, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy,
		Changes:  &ComputePolicyChangeSet{Support: json.RawMessage(support)},
	})
	if err != nil {
		t.Fatal(err)
	}
	plans := bytes.Replace(second.Policy.Plans, []byte(`"referrer":`), []byte(`"future_setting": true, "referrer":`), 1)
	document := bytes.Replace(second.Document, second.Policy.Plans, plans, 1)
	if bytes.Equal(document, second.Document) {
		t.Fatal("the newer policy needs a definition this device cannot read")
	}
	if _, err := builder.CheckSignable(document); !errors.Is(err, ErrPlanDefinitionRefused) {
		t.Fatalf("this builder's reading of the newer plans: %v", err)
	}
	signature := testAttestSign(t, world.keys.release, ComputePolicyNamespace, document)
	if _, err := store.Offer(document, signature); err != nil {
		t.Fatalf("accepting the newer signed policy: %v", err)
	}
	current, err := gate.PolicyCurrent()
	if err != nil || current.Version != 2 || !bytes.Equal(current.Plans, plans) || !bytes.Equal(current.Document(), document) {
		t.Fatalf("the current policy: %+v, %v", current, err)
	}
	if line, err := store.SupportLine(); err != nil || line.Host != nextSupportHost {
		t.Fatalf("the newer policy's support line: %+v, %v", line, err)
	}
	if definitions, err := source.PlanDefinitions(); definitions != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
		t.Fatalf("the unsupported plans must leave no plan available: %+v, %v", definitions, err)
	}
}

// A change set's JSON is read as strictly as the policy: an unknown member, one written twice and a null are refused.
func TestComputePolicyChangeSetParsesStrictly(t *testing.T) {
	good := `{"profiles": [{"provider": "teetest", "profile": {"id": "teetest-2026.12.2", "review": "reproduced"}}],
	          "remove": {"search": true}, "support": {"host": "feedback.test.example"}}`
	changes, err := ParseComputePolicyChangeSet([]byte(good), nil)
	if err != nil || len(changes.Profiles) != 1 || !changes.Remove.Search || len(changes.Support) == 0 {
		t.Fatalf("%+v, %v", changes, err)
	}
	for _, bad := range []string{
		`{"profiles": [], "other": 1}`,
		`{"remove": {"search": true, "search": false}}`,
		`{"roots": null}`,
		`{"profiles": [{"provider": "teetest", "profile": {"id": "x", "expires_ms": 1.5}}]}`,
		`{} {}`,
	} {
		if _, err := ParseComputePolicyChangeSet([]byte(bad), nil); !errors.Is(err, ErrComputePolicyBuildRefused) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// The builder's statement is for its own namespace at its clock's time, and what comes back from signing is checked as
// a device checks it: both release keys, this namespace. A document past its bounds is not signable.
func TestPolicyBuilderSignsAStatementAndVerifies(t *testing.T) {
	builder, keys, clock := newTestAttestBuilder(t, false, testAttestNow)
	build := testAttestBuildFirst(t, builder)
	if _, err := builder.CheckSignable(build.Document); err != nil {
		t.Fatal(err)
	}
	statement, salted, err := builder.Statement(testAttestRandom("statement"), build.Document)
	if err != nil {
		t.Fatal(err)
	}
	if statement.Namespace != ComputePolicyNamespace || !statement.SignedAt.Equal(testAttestNow) || len(statement.Documents) != 1 || len(salted) != 1 {
		t.Fatalf("statement %+v", statement)
	}
	sigLines, err := keys.release.SignLines(statement.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	policy, err := builder.Verify(build.Document, statement.Signature(salted[0].Salt, sigLines))
	if err != nil || !policy.NotAfter().Equal(testAttestNow.Add(90*24*time.Hour)) {
		t.Fatalf("the policy of the sitting's own second, ending 90 days after it: %v", err)
	}
	for name, signature := range map[string][]byte{
		"one key alone": statement.Signature(salted[0].Salt, sigLines[:1]),
		"no signature":  statement.Signature(salted[0].Salt, nil),
	} {
		if _, err := builder.Verify(build.Document, signature); !errors.Is(err, ErrComputePolicyRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = builder.Verify(build.Document, testAttestSign(t, keys.release, ComputePolicyStagingNamespace, build.Document))
	if !errors.Is(err, errComputePolicyNamespace) {
		t.Errorf("another namespace: %v", err)
	}
	if _, _, err := builder.Statement(testAttestRandom("statement")); err == nil {
		t.Error("a statement of no document")
	}
	clock.Set(build.Policy.NotAfter())
	_, err = builder.CheckSignable(build.Document)
	testAttestWantBuildRefused(t, "a document at its not_after", err, errComputePolicyBuildNotAfter)
}

// A sitting's batch holds one ticket for each UTC day from the day after the sitting until the batch's expiry, 35 days
// after it, each from 00:00 UTC for 72 hours cut to the expiry, every one verifying as a device verifies it once the
// certified key signs it, and each named for its day.
func TestTicketBatchCoversDayAfterSittingToExpires(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestSitting)
	batches := NewComputeTicketBatchBuilder(&ComputeTicketBatchBuilderArgs{Clock: newTestAttestClock(testAttestSitting), Random: testAttestRandom("batch")})
	batch, err := batches.Build(&ComputeTicketBatchArgs{PolicyVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	expires := testAttestSitting.Add(35 * 24 * time.Hour)
	if !batch.Batch.SignedAt.Equal(testAttestSitting) || !batch.Batch.Expires.Equal(expires) || batch.PolicyVersion != 3 || len(batch.Tickets) != 35 {
		t.Fatalf("batch %+v with %d tickets", batch.Batch, len(batch.Tickets))
	}
	for i, ticket := range batch.Tickets {
		start := testAttestDay(testAttestSitting).AddDate(0, 0, i+1)
		if !ticket.NotBefore.Equal(start) || !ticket.NotAfter.Equal(computePolicyMinTime(start.Add(72*time.Hour), expires)) || ticket.PolicyVersion != 3 {
			t.Errorf("ticket %d: %s to %s", i, ticket.NotBefore, ticket.NotAfter)
		}
	}
	if last := batch.Tickets[34]; !last.NotBefore.Equal(time.Date(2027, time.January, 5, 0, 0, 0, 0, time.UTC)) || !last.NotAfter.Equal(expires) {
		t.Errorf("the last ticket: %s to %s", last.NotBefore, last.NotAfter)
	}
	files := testAttestSignBatch(t, keys.release, ComputePolicyNamespace, batch)
	if _, err := batch.Files(make([][]byte, 34)); err == nil {
		t.Error("34 signatures for 35 tickets")
	}
	for i, file := range files {
		ticket, err := builder.VerifyTicket(file)
		if err != nil {
			t.Fatalf("ticket %d: %v", i, err)
		}
		if _, err := keys.verifier(false).VerifyTicket(file, testAttestSitting); err != nil {
			t.Fatalf("a device's verifier, ticket %d: %v", i, err)
		}
		if !ticket.NotBefore.Equal(batch.Tickets[i].NotBefore) || ticket.Batch.Id != batch.Batch.Id {
			t.Errorf("ticket %d verified as %+v", i, ticket)
		}
	}
	if name := ComputePolicyTicketFileName(batch.Tickets[0].NotBefore); name != "tickets/2026-12-02.bin" {
		t.Errorf("the first ticket's name %s", name)
	}
}

// A revocation's batch starts its first ticket at the sitting, current at once for 72 hours, then one a day as any
// batch; a device takes the first at the sitting's instant.
func TestRevocationBatchStartsAtSignedAt(t *testing.T) {
	_, keys, _ := newTestAttestBuilder(t, false, testAttestSitting)
	batches := NewComputeTicketBatchBuilder(&ComputeTicketBatchBuilderArgs{Clock: newTestAttestClock(testAttestSitting), Random: testAttestRandom("revocation")})
	batch, err := batches.Build(&ComputeTicketBatchArgs{PolicyVersion: 4, Revocation: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Tickets) != 36 || !batch.Revocation {
		t.Fatalf("%d tickets", len(batch.Tickets))
	}
	first, second := batch.Tickets[0], batch.Tickets[1]
	if !first.NotBefore.Equal(testAttestSitting) || !first.NotAfter.Equal(testAttestSitting.Add(72*time.Hour)) ||
		!second.NotBefore.Equal(time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first %s to %s, second from %s", first.NotBefore, first.NotAfter, second.NotBefore)
	}
	files := testAttestSignBatch(t, keys.release, ComputePolicyNamespace, batch)
	ticket, err := keys.verifier(false).VerifyTicket(files[0], testAttestSitting)
	if err != nil || !ticket.Current(testAttestSitting, DefaultAttestSettings()) {
		t.Errorf("the first ticket at the sitting: %v", err)
	}
}

// A batch past §5.4's 35 days, one expiring by its sitting, one holding no ticket and one naming no version are
// refused; an earlier expiry is taken and cuts the windows to it.
func TestTicketBatchBuilderRefusesPastItsBounds(t *testing.T) {
	batches := NewComputeTicketBatchBuilder(&ComputeTicketBatchBuilderArgs{Clock: newTestAttestClock(testAttestSitting), Random: testAttestRandom("bounds")})
	refused := []*ComputeTicketBatchArgs{
		{PolicyVersion: 3, Expires: testAttestSitting.Add(35*24*time.Hour + time.Millisecond)},
		{PolicyVersion: 3, Expires: testAttestSitting.Add(72*time.Hour + time.Millisecond), Nightly: true},
		{PolicyVersion: 3, Expires: testAttestSitting},
		{PolicyVersion: 3, Expires: testAttestSitting.Add(10 * time.Hour)},
		{PolicyVersion: 0},
	}
	for _, args := range refused {
		_, err := batches.Build(args)
		testAttestWantBuildRefused(t, args.Expires.Format(time.RFC3339Nano), err, errComputePolicyBuildBatch)
	}
	short, err := batches.Build(&ComputeTicketBatchArgs{PolicyVersion: 3, Expires: testAttestSitting.Add(2 * 24 * time.Hour)})
	if err != nil || len(short.Tickets) != 2 || !short.Tickets[1].NotAfter.Equal(testAttestSitting.Add(2*24*time.Hour)) {
		t.Fatalf("a two-day batch: %+v, %v", short, err)
	}
}

// The staging policy is signed under ur-compute-policy-staging by the same keys: a staging build's verifier takes it
// and a production build's refuses it, and its release's copy is compute-policy-staging.json.
func TestStagingPolicySignedUnderStagingNamespace(t *testing.T) {
	staging, keys, _ := newTestAttestBuilder(t, true, testAttestNow)
	if staging.Namespace() != ComputePolicyStagingNamespace || !staging.Staging() {
		t.Fatalf("namespace %s", staging.Namespace())
	}
	build, err := staging.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges()})
	if err != nil {
		t.Fatal(err)
	}
	if !build.Policy.NotAfter().Equal(testAttestNow.Add(7 * 24 * time.Hour)) {
		t.Errorf("not_after %s", build.Policy.NotAfter())
	}
	signature := testAttestSign(t, keys.release, ComputePolicyStagingNamespace, build.Document)
	if _, err := staging.Verify(build.Document, signature); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.verifier(true).Verify(build.Document, signature, testAttestNow); err != nil {
		t.Fatalf("a staging build: %v", err)
	}
	if _, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow); !errors.Is(err, errComputePolicyNamespace) {
		t.Errorf("a production build took the staging policy: %v", err)
	}
	production, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	if _, err := production.Verify(build.Document, signature); !errors.Is(err, errComputePolicyNamespace) {
		t.Errorf("the production pipeline took the staging policy: %v", err)
	}
	document, sig := ComputePolicyReleaseCopyNames(true)
	if document != "compute-policy-staging.json" || sig != "compute-policy-staging.json.sig" {
		t.Errorf("the staging copy's names %s, %s", document, sig)
	}
	if document, sig := ComputePolicyReleaseCopyNames(computePolicyStagingBuild); document != computePolicyReleaseDocumentName ||
		sig != computePolicyReleaseSignatureName {
		t.Errorf("this build embeds %s, and its pipeline writes %s", computePolicyReleaseDocumentName, document)
	}
	if document, _ := ComputePolicyReleaseCopyNames(false); document != "compute-policy.json" {
		t.Errorf("the production copy's name %s", document)
	}
}

// The horizon: days to the newest policy's not_after and to the newest batch's expiry, an older batch's later expiry
// never counted, each expiring within 14 and 10 days, past, or with nothing given.
func TestPolicyHorizon(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	build, err := builder.Build(&ComputePolicyBuildArgs{Changes: testAttestFirstChanges(), NotAfter: testAttestNow.Add(20 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	older := ComputePolicyTicketBatch{Id: testAttestBatchId("older"), SignedAt: testAttestNow.Add(-24 * time.Hour), Expires: testAttestNow.Add(16 * 24 * time.Hour)}
	newer := ComputePolicyTicketBatch{Id: testAttestBatchId("newer"), SignedAt: testAttestNow, Expires: testAttestNow.Add(13 * 24 * time.Hour)}
	tickets := []*ComputePolicyTicket{
		{Batch: newer, PolicyVersion: 1, NotBefore: testAttestNow.Add(24 * time.Hour), NotAfter: testAttestNow.Add(96 * time.Hour)},
		{Batch: older, PolicyVersion: 1, NotBefore: testAttestNow, NotAfter: testAttestNow.Add(72 * time.Hour)},
		{Batch: newer, PolicyVersion: 1, NotBefore: testAttestNow.Add(48 * time.Hour), NotAfter: testAttestNow.Add(120 * time.Hour)},
	}
	settings := DefaultComputePolicyBuildSettings()
	horizon := NewComputePolicyHorizon(testAttestNow, build.Policy, tickets)
	if horizon.PolicyLeft() != 20*24*time.Hour || horizon.TicketLeft() != 13*24*time.Hour || !horizon.TicketHorizon().Equal(newer.Expires) {
		t.Errorf("left %s and %s", horizon.PolicyLeft(), horizon.TicketLeft())
	}
	if horizon.PolicyExpiring(settings) || horizon.TicketHorizonNear(settings) || !horizon.Ticket.NotBefore.Equal(tickets[2].NotBefore) {
		t.Error("a horizon 20 and 13 days out pages")
	}
	if at := NewComputePolicyHorizon(testAttestNow.Add(3*24*time.Hour), build.Policy, tickets); at.TicketHorizonNear(settings) {
		t.Error("a ticket horizon exactly 10 days out pages")
	}
	if within := NewComputePolicyHorizon(testAttestNow.Add(3*24*time.Hour+time.Second), build.Policy, tickets); !within.TicketHorizonNear(settings) {
		t.Error("a ticket horizon a second within 10 days does not page")
	}
	later := NewComputePolicyHorizon(testAttestNow.Add(7*24*time.Hour), build.Policy, tickets)
	if !later.PolicyExpiring(settings) || !later.TicketHorizonNear(settings) || later.TicketLeft() != 6*24*time.Hour {
		t.Errorf("13 and 6 days out: %t, %t, %s", later.PolicyExpiring(settings), later.TicketHorizonNear(settings), later.TicketLeft())
	}
	// the build machine signs one ticket a night: near at 36 hours of its 72, not at 10 days
	nightly := ComputePolicyTicketBatch{Id: testAttestBatchId("nightly"), SignedAt: testAttestNow.Add(time.Minute), Expires: testAttestNow.Add(72 * time.Hour)}
	nightlyTickets := append(slices.Clone(tickets), &ComputePolicyTicket{Batch: nightly, PolicyVersion: 1, NotBefore: nightly.SignedAt, NotAfter: nightly.Expires, signer: ComputePolicySigner{Builder: true}})
	for after, near := range map[time.Duration]bool{time.Hour: false, 36 * time.Hour: false, 36*time.Hour + time.Second: true, 73 * time.Hour: true} {
		if got := NewComputePolicyHorizon(testAttestNow.Add(after), build.Policy, nightlyTickets).TicketHorizonNear(settings); got != near {
			t.Errorf("%s after the build machine's ticket: near %t", after, got)
		}
	}
	past := NewComputePolicyHorizon(testAttestNow.Add(30*24*time.Hour), build.Policy, tickets)
	if past.PolicyLeft() != -10*24*time.Hour || !past.PolicyExpiring(settings) || !past.TicketHorizonNear(settings) {
		t.Errorf("past both: %s", past.PolicyLeft())
	}
	none := NewComputePolicyHorizon(testAttestNow, nil, nil)
	if !none.PolicyExpiring(settings) || !none.TicketHorizonNear(settings) || none.PolicyLeft() != 0 || !none.TicketHorizon().IsZero() {
		t.Error("nothing given does not page")
	}
}

// The serving path's names: <version>.json and its .sig, read back to their version, and tickets/<day>.bin.
func TestComputePolicyServingNames(t *testing.T) {
	if ComputePolicyFileName(12) != "12.json" || ComputePolicySignatureFileName(12) != "12.json.sig" {
		t.Error("the policy's names")
	}
	for name, want := range map[string]uint64{"12.json": 12, "1.json": 1} {
		if version, ok := ParseComputePolicyFileName(name); !ok || version != want {
			t.Errorf("%s: %d, %t", name, version, ok)
		}
	}
	for _, name := range []string{"0.json", "012.json", "12.json.sig", "x.json", ".json", "-1.json", "12.JSON", "1e3.json"} {
		if _, ok := ParseComputePolicyFileName(name); ok {
			t.Errorf("%s read as a policy's name", name)
		}
	}
	day := time.Date(2026, time.December, 3, 23, 59, 0, 0, time.FixedZone("test", -5*60*60))
	if name := ComputePolicyTicketFileName(day); name != "tickets/2026-12-04.bin" {
		t.Errorf("the ticket's name %s, its UTC day", name)
	}
}

// The support line is kept as the raw JSON the document holds, byte for byte, as search's and services' are.
func TestComputePolicySupportLineSurvivesVerbatim(t *testing.T) {
	support := `{"host":  "feedback.test.example", "subprocessors": [ {"name": "Test triage", "purpose": "triage", "retention": "30 days", "hosts": ["model.test.example"]} ]}`
	document := testAttestPolicyEdit(t, "  \"custody\": [", "  \"support\": "+support+",\n  \"custody\": [")
	policy, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	if string(policy.Support) != support || !bytes.Contains(policy.Document(), []byte(support)) {
		t.Errorf("support %q", policy.Support)
	}
	line, err := ParseSupportPolicyLine(policy.Support)
	if err != nil || line.Host != "feedback.test.example" {
		t.Errorf("%+v, %v", line, err)
	}
	plain, err := testAttestVerifyDocument(t, testAttestPolicyDocument(t))
	if err != nil || plain.Support != nil {
		t.Errorf("a policy with no support line: %q, %v", plain.Support, err)
	}
	testAttestWantFormatRefusal(t, "a null support line", testAttestPolicyEdit(t, "  \"custody\": [", "  \"support\": null,\n  \"custody\": ["))
}

// The store answers the newest policy's support line, its host for the support client, whatever that policy's
// not_after; with no policy, or one with no line, it names no host.
func TestComputePolicySupportLineFromTheStore(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	if _, err := store.SupportLine(); !errors.Is(err, errComputePolicySupportAbsent) {
		t.Fatalf("no policy: %v", err)
	}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{ReleaseKeys: world.keys.releaseKeys(), Clock: world.clock})
	changes := testAttestFirstChanges()
	changes.Support = nil
	without, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Offer(without.Document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, without.Document)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SupportLine(); !errors.Is(err, errComputePolicySupportAbsent) {
		t.Fatalf("a policy with no line: %v", err)
	}
	// the first company on a line asks people again, even under words that named it before (owner decision 1420)
	added := &ComputePolicyChangeSet{Support: json.RawMessage(testAttestSupportLine)}
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: without.Policy, Changes: added, NotAfter: testAttestNow.Add(24 * time.Hour)})
	testAttestWantBuildRefused(t, "a first company without a new version", err, errComputePolicyBuildDisclosure)
	added.Disclosures = []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact,
		Disclosure: testAttestBuildDisclosure(SupportDisclosureId, 2, 0, 0, "support two, which Test triage keeps 30 days")}}
	with, err := builder.Build(&ComputePolicyBuildArgs{Previous: without.Policy, Changes: added, NotAfter: testAttestNow.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Offer(with.Document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, with.Document)); err != nil {
		t.Fatal(err)
	}
	world.clock.Set(testAttestNow.Add(48 * time.Hour))
	line, err := store.SupportLine()
	if err != nil || line.Host != "feedback.test.example" {
		t.Fatalf("past its not_after: %+v, %v", line, err)
	}
}

// Cache and strength are independent measurements on one provider pin. Replacing the pin
// must drop both, even when only the model's provider id was supplied.
func TestPolicyBuilderStrengthAndCacheFollowTheSignedPin(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	model := changes.Providers[0].Models[0]
	model.HarnessStrength, model.Measured = HarnessStrengthWeak, true
	model.MeasuredOn = "2026-12-14"
	model.Amplifiers = InferAmplifiers{EditFormat: "apply_patch", ParallelAttempts: 2}
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	update := &ComputePolicyModelChange{
		Provider: "teetest", Model: model.Model, ProviderModelId: model.ProviderModelId,
		BenchCache: []InferBenchCache{{TaskType: "code", Strength: "weak", InputTokens: 10, CachedTokens: 8}},
	}
	rebuild := func(previous *ComputePolicyBuild) *ComputePolicyBuild {
		t.Helper()
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous.Policy, Changes: &ComputePolicyChangeSet{
			Models: []*ComputePolicyModelChange{update},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return built
	}
	cached := rebuild(first)
	held := cached.Policy.Provider("teetest").Models[0]
	if held.HarnessStrength != HarnessStrengthWeak || !held.Measured || held.MeasuredOn != model.MeasuredOn || held.Amplifiers != model.Amplifiers || len(held.BenchCache) != 1 {
		t.Fatalf("cache update lost signed settings: %+v", held)
	}
	update.BenchCache = nil
	update.HarnessStrength, update.Measured = HarnessStrengthStrong, true
	next := rebuild(cached)
	held = next.Policy.Provider("teetest").Models[0]
	if held.HarnessStrength != HarnessStrengthStrong || !held.Measured || held.Amplifiers != model.Amplifiers || len(held.BenchCache) != 1 {
		t.Fatalf("strength update lost the signed cache counts: %+v", held)
	}
	update.Amplifiers = &InferAmplifiers{}
	cleared := rebuild(next).Policy.Provider("teetest").Models[0]
	if cleared.Amplifiers != (InferAmplifiers{}) || len(cleared.BenchCache) != 1 || held.Amplifiers != model.Amplifiers {
		t.Fatalf("explicit clear changed unrelated measurements: %+v", cleared)
	}
	update.Amplifiers = nil
	update.ProviderModelId, update.HarnessStrength, update.Measured = "chute-test-0002", "", false
	held = rebuild(next).Policy.Provider("teetest").Models[0]
	if held.HarnessStrength != "" || held.Measured || held.MeasuredOn != "" || held.Amplifiers != (InferAmplifiers{}) || len(held.BenchCache) != 0 {
		t.Fatalf("new provider pin inherited measurements: %+v", held)
	}
}
