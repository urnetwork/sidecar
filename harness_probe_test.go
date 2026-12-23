//go:build !ios_extension && !sidecar_http && !js

// The Harness probe's signed result and what it holds back (DESIGN-COMPUTE §31.4, §6.4): when a sitting may sign one,
// what a failure drops and how it leaves, who still reaches a pair that failed, and what the person is shown.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
)

// A builder whose releases all read the probe, as a sitting turns it on.
func testHarnessProbeBuilder(t *testing.T) (*ComputePolicyBuilder, *ComputePolicyBuilder, *testAttestKeys) {
	t.Helper()
	guarded, keys, clock := newTestAttestBuilder(t, false, testAttestNow)
	settings := DefaultComputePolicyBuildSettings()
	settings.HarnessProbeSignable = true
	return guarded, NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Settings: settings, ReleaseKeys: []ssh.PublicKey{keys.release.PublicKey()}, Clock: clock,
	}), keys
}

// The default builder refuses a probe on a TEE row and on a direct one, at build and at signing, and an opted-in one
// signs what a device's own verifier then reads.
func TestPolicyProbeSignsOnceEveryReleaseReadsIt(t *testing.T) {
	guarded, enabled, keys := testHarnessProbeBuilder(t)
	failed := &HarnessProbe{ProbedOn: "2026-12-20", Quantization: "fp8", Failed: []HarnessProbeCheck{HarnessProbeReasoning, HarnessProbeLongArgument}}
	tee := testAttestFirstChanges()
	tee.Providers[0].Models[0].Probe = &HarnessProbe{ProbedOn: "2026-12-20"}
	direct := testAttestFirstChanges()
	direct.Direct.Providers[0].Models[0].Probe = failed
	for _, changes := range []*ComputePolicyChangeSet{tee, direct} {
		_, err := guarded.Build(&ComputePolicyBuildArgs{Changes: changes})
		testAttestWantBuildRefused(t, "build", err, errComputePolicyBuildProbe)
		build, err := enabled.Build(&ComputePolicyBuildArgs{Changes: changes})
		if err != nil {
			t.Fatal(err)
		}
		_, err = guarded.CheckSignable(build.Document)
		testAttestWantBuildRefused(t, "sign", err, errComputePolicyBuildProbe)
		if _, err := keys.verifier(false).Verify(build.Document, testAttestSign(t, keys.policy, ComputePolicyNamespace, build.Document), testAttestNow); err != nil {
			t.Fatalf("a device's verifier: %v", err)
		}
	}
	build, err := enabled.Build(&ComputePolicyBuildArgs{Changes: direct})
	if err != nil {
		t.Fatal(err)
	}
	if got := build.Policy.HarnessProbe("directtest", "test-model-35b"); !got.same(failed) {
		t.Errorf("the signed probe reads %+v", got)
	}
	if got := build.Policy.HarnessProbe("teetest", "test-model-27b"); got != nil {
		t.Errorf("an unprobed row reads %+v", got)
	}
	for _, probe := range []*HarnessProbe{
		{}, {ProbedOn: "20 December"}, {ProbedOn: "2026-12-20", Failed: []HarnessProbeCheck{"taste"}},
		{ProbedOn: "2026-12-20", Failed: []HarnessProbeCheck{HarnessProbeBatch, HarnessProbeBatch}},
		{ProbedOn: "2026-12-20", Failed: []HarnessProbeCheck{HarnessProbeBatch, HarnessProbeArguments}},
		{ProbedOn: "2026-12-20", Quantization: "two words"},
	} {
		changes := testAttestFirstChanges()
		changes.Direct.Providers[0].Models[0].Probe = probe
		_, err := enabled.Build(&ComputePolicyBuildArgs{Changes: changes})
		testAttestWantBuildRefused(t, "a malformed probe", err, errComputePolicyBuildFormat)
	}
	changes := testAttestFirstChanges()
	model := changes.Direct.Providers[0].Models[0]
	model.Probe, model.Measured, model.HarnessStrength = failed, true, HarnessStrengthWeak
	_, err = enabled.Build(&ComputePolicyBuildArgs{Changes: changes})
	testAttestWantBuildRefused(t, "a measurement of a model that failed", err, errComputePolicyBuildFormat)
}

// A failure drops what the bench measured, stays on any pin, and leaves by a later probe alone, however the row is put.
// A pass stays on its own pin, and one of a model the provider serves another way leaves nothing measured before it.
func TestPolicyProbeFailureLeavesByAPassAlone(t *testing.T) {
	_, builder, _ := testHarnessProbeBuilder(t)
	changes := testAttestFirstChanges()
	row := changes.Providers[0].Models[0]
	row.Measured, row.MeasuredOn, row.HarnessStrength, row.Frontier = true, "2026-12-01", HarnessStrengthWeak, true
	row.HarnessSettings = &HarnessModelSettings{MeasuredOn: "2026-12-01", QuestionCap: 2}
	row.Amplifiers = InferAmplifiers{EditFormat: "edit"}
	row.BenchCache = []InferBenchCache{{TaskType: "code", Strength: "weak", InputTokens: 10, CachedTokens: 8}}
	row.Probe = &HarnessProbe{ProbedOn: "2026-12-01", Quantization: "fp8"}
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	put := func(previous *ComputePolicyBuild, providerModelId string, probe *HarnessProbe) *ComputePolicyBuild {
		t.Helper()
		build, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous.Policy, Changes: &ComputePolicyChangeSet{
			Models: []*ComputePolicyModelChange{{Provider: "teetest", Model: row.Model, ProviderModelId: providerModelId, Probe: probe}}}})
		if err != nil {
			t.Fatal(err)
		}
		return build
	}
	held := func(build *ComputePolicyBuild) *ComputePolicyModel { return build.Policy.Provider("teetest").Models[0] }

	if kept := held(put(first, row.ProviderModelId, nil)); !kept.Probe.same(row.Probe) || !kept.Measured || kept.HarnessSettings == nil || len(kept.BenchCache) != 1 {
		t.Errorf("a change of nothing else kept %+v", kept)
	}
	if moved := held(put(first, "chute-test-0002", nil)); moved.Probe != nil {
		t.Errorf("a pass followed onto another pin: %+v", moved.Probe)
	}
	if again := held(put(first, row.ProviderModelId, &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "fp8"})); !again.Measured {
		t.Error("a second pass of the same serving dropped its measurements")
	}
	if served := held(put(first, row.ProviderModelId, &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "int4"})); served.benchMeasured() || !served.Frontier {
		t.Errorf("a model served another way kept what was measured before: %+v", served)
	}

	failure := &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "fp8", Failed: []HarnessProbeCheck{HarnessProbeReasoning}}
	failed := put(first, row.ProviderModelId, failure)
	if model := held(failed); model.benchMeasured() || !model.Frontier || !model.Probe.same(failure) {
		t.Errorf("a failure left %+v", model)
	}
	if !slices.ContainsFunc(failed.Changes, func(note string) bool { return strings.Contains(note, "reasoning sent back") }) {
		t.Errorf("the sitting is not told of the failure: %q", failed.Changes)
	}
	for _, id := range []string{row.ProviderModelId, "chute-test-0002"} {
		if model := held(put(failed, id, nil)); !model.Probe.same(failure) {
			t.Errorf("the failure left on pin %s without a probe: %+v", id, model.Probe)
		}
	}
	if model := held(put(failed, row.ProviderModelId, &HarnessProbe{ProbedOn: "2026-12-11", Quantization: "fp8"})); model.Probe.Refuses() {
		t.Error("a later pass left the failure")
	}
	whole := testAttestFirstChanges()
	refused := []*ComputePolicyChangeSet{
		{Models: []*ComputePolicyModelChange{{Provider: "teetest", Model: row.Model, ProviderModelId: row.ProviderModelId, Probe: &HarnessProbe{ProbedOn: "2026-12-09"}}}},
		{Providers: whole.Providers},
	}
	for _, change := range refused {
		_, err := builder.Build(&ComputePolicyBuildArgs{Previous: failed.Policy, Changes: change})
		testAttestWantBuildRefused(t, "a failure replaced by no later probe", err, errComputePolicyBuildProbe)
	}
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: failed.Policy, Changes: &ComputePolicyChangeSet{Models: []*ComputePolicyModelChange{{
		Provider: "teetest", Model: row.Model, ProviderModelId: row.ProviderModelId, Probe: failure, Measured: true, HarnessStrength: HarnessStrengthStrong}}}})
	testAttestWantBuildRefused(t, "a measurement put beside a failure", err, errComputePolicyBuildChange)

	direct := testAttestFirstChanges()
	direct.Direct.Providers[0].Models[0].Probe = failure
	before, err := builder.Build(&ComputePolicyBuildArgs{Changes: direct})
	if err != nil {
		t.Fatal(err)
	}
	line := testAttestFirstChanges().Direct
	_, err = builder.Build(&ComputePolicyBuildArgs{Previous: before.Policy, Changes: &ComputePolicyChangeSet{Direct: line}})
	testAttestWantBuildRefused(t, "a direct line put whole without the failure", err, errComputePolicyBuildProbe)
	line.Providers[0].Models[0].Probe = &HarnessProbe{ProbedOn: "2026-12-10"}
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: before.Policy, Changes: &ComputePolicyChangeSet{Direct: line}}); err != nil {
		t.Errorf("a direct line put whole with a pass: %v", err)
	}
}

// A provider or a direct line put whole may not carry what was measured before a probe of another quantization, and may
// carry what was measured since. A model that leaves the policy with a failed probe is named to the sitting, since no row
// is left to hold the failure.
func TestPolicyProbeOfAnotherServingIsMeasuredAgain(t *testing.T) {
	_, builder, _ := testHarnessProbeBuilder(t)
	changes := func(measuredOn string, probe *HarnessProbe) *ComputePolicyChangeSet {
		whole := testAttestFirstChanges()
		tee, direct := whole.Providers[0].Models[0], whole.Direct.Providers[0].Models[0]
		tee.Probe, direct.Probe = probe, probe
		tee.HarnessStrength, tee.Measured, tee.MeasuredOn = HarnessStrengthWeak, true, measuredOn
		tee.BenchCache = []InferBenchCache{{TaskType: "code", Strength: "weak", InputTokens: 10, CachedTokens: 8}}
		direct.HarnessSettings = &HarnessModelSettings{MeasuredOn: measuredOn, QuestionCap: 2}
		return whole
	}
	first, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes("2026-12-01", &HarnessProbe{ProbedOn: "2026-12-01", Quantization: "fp8"})})
	if err != nil {
		t.Fatal(err)
	}
	stale := changes("2026-12-01", &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "int4"})
	again := changes("2026-12-10", &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "int4"})
	same := changes("2026-12-01", &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "fp8"})
	for name, whole := range map[string]*ComputePolicyChangeSet{"a TEE provider": {Providers: stale.Providers}, "a direct line": {Direct: stale.Direct}} {
		_, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: whole})
		testAttestWantBuildRefused(t, name+" put whole with old measurements", err, errComputePolicyBuildProbe)
	}
	for name, whole := range map[string]*ComputePolicyChangeSet{
		"a TEE provider measured again": {Providers: again.Providers}, "a direct line measured again": {Direct: again.Direct},
		"a TEE provider served as before": {Providers: same.Providers}, "a direct line served as before": {Direct: same.Direct},
	} {
		if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: whole}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	row := testAttestFirstChanges().Providers[0].Models[0]
	failed, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Models: []*ComputePolicyModelChange{{
		Provider: "teetest", Model: row.Model, ProviderModelId: row.ProviderModelId,
		Probe: &HarnessProbe{ProbedOn: "2026-12-10", Quantization: "fp8", Failed: []HarnessProbeCheck{HarnessProbeBatch}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	// the direct line names the model that leaves among its limited_use ones
	line := same.Direct
	line.LimitedUse = nil
	for previous, want := range map[*ComputePolicyBuild]bool{first: false, failed: true} {
		dropped, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous.Policy, Changes: &ComputePolicyChangeSet{Direct: line, Remove: &ComputePolicyRemovals{
			Models: []*ComputePolicyModelRef{{Provider: "teetest", Model: row.Model}}}}})
		if err != nil {
			t.Fatal(err)
		}
		if told := slices.ContainsFunc(dropped.Changes, func(note string) bool { return strings.Contains(note, "probe it before it is listed again") }); told != want {
			t.Errorf("a model dropped after a failure %t: the sitting is told %t: %q", want, told, dropped.Changes)
		}
	}
}

// The router sends no Harness run of a model to the provider where it failed its probe, before a budget, a disclosure
// or a path sees the call, and names the day and the check. The same provider's other models run, and so do a
// gateway's call, a person's single call and the bench's own probe.
func TestCheckFailedProbeRefusesHarnessRuns(t *testing.T) {
	const model = "engy-glm-5.2-high"
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy.Direct.Providers[0].Models[0].Probe = &HarnessProbe{ProbedOn: "2026-12-20", Failed: []HarnessProbeCheck{HarnessProbeReasoning}}
		world.policy.policy.Providers[1].Models[0].Probe = &HarnessProbe{ProbedOn: "2026-12-20"}
	})
	refused := testInferCheckRefusedBy(t, world, model, InferRefusedRuleProbe)
	for _, part := range []string{"2026-12-20", "reasoning sent back", "until a probe passes"} {
		if !strings.Contains(refused.Message, part) {
			t.Errorf("the refusal %q leaves out %q", refused.Message, part)
		}
	}
	if asked := world.asker.asked(); len(asked) != 0 {
		t.Errorf("a refused call asked for a disclosure: %+v", asked)
	}
	world.acks.acknowledge("inference:engy", 2)
	testInferCheckRefusedBy(t, world, model, InferRefusedRuleProbe)
	if err := world.infer(t, testInferRequest("tinfoil-gpt-oss-120b-high", "")); err != nil {
		t.Errorf("a model that passed: %v", err)
	}
	if err := world.infer(t, testInferRequest("engy-deepseek-v4.1-flash-off", "")); err != nil {
		t.Errorf("a model nobody probed: %v", err)
	}
	gateway := testInferRequest(model, "")
	gateway.gatewayForm = InferApiChatCompletions
	probe := testInferRequest(model, "")
	probe.SetHarnessProbe(true)
	for name, request := range map[string]*InferRequest{"a gateway's call": gateway, "the probe's own call": probe} {
		if err := world.infer(t, request); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	host := newTestInferDaemonHost(world.router)
	reply, err := daemonInferRun(context.Background(), host.host, &DaemonInferRunParams{Model: model, Prompt: "hello"}, host.notify)
	if err != nil || reply.Error != nil {
		t.Errorf("a person's single call: %+v, %v", reply, err)
	}
	// the model is still one the person's other calls may use
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Resolve(model, ""); err != nil {
		t.Errorf("the catalog withholds the model from every caller: %v", err)
	}
}

// A run that moves to another provider, or starts a second request there, passes over one whose model failed its probe.
func TestAlternateSkipsAFailedProbe(t *testing.T) {
	ctx := t.Context()
	world := newTestAlternateWorld(t)
	world.acks.acknowledge("inference:saygm", 1)
	world.key.read.Key.Alternates = map[string][]string{testAlternatePrimary: {testAlternateOther}}
	primary, err := world.router.brokerCatalog(ctx).Resolve(testAlternatePrimary, "")
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(world.policy.policy.Direct.Providers, func(direct *ComputePolicyDirect) bool { return direct.Slug == "saygm" })
	row := world.policy.policy.Direct.Providers[index].Models[0]
	for name, probe := range map[string]*HarnessProbe{"nobody probed": nil, "that passed": {ProbedOn: "2026-12-20"}} {
		row.Probe = probe
		if next := world.router.nextAlternate(ctx, primary, nil); next == nil || next.Name != testAlternateOther {
			t.Errorf("an alternate %s is passed over: %+v", name, next)
		}
	}
	row.Probe = &HarnessProbe{ProbedOn: "2026-12-20", Failed: []HarnessProbeCheck{HarnessProbeReasoning}}
	if next := world.router.nextAlternate(ctx, primary, nil); next != nil {
		t.Errorf("a run moves to a model that failed its probe: %+v", next)
	}
	if once := world.router.alternateSelection(ctx, primary, &inferAlternate{name: testAlternateOther, once: true}); once != nil {
		t.Errorf("a person's one choice of an alternate runs a model that failed its probe: %+v", once)
	}
}

// A joined entry carries the probe of the verified policy alone, a copy that changes it no longer matches what was
// signed, and the person's list and picker say why the Harness does not run there.
func TestCatalogCarriesTheSignedProbe(t *testing.T) {
	const pin = `"provider_model_id": "test/model-35b"`
	policy, err := testAttestVerifyDocument(t, testAttestPolicyEdit(t, pin, pin+`, "probe": {"probed_on": "2026-12-20", "failed": ["batch"]}`))
	if err != nil {
		t.Fatal(err)
	}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy = policy
		world.acks.acknowledge("inference:directtest", 2)
	})
	remote, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx: t.Context(),
		Fetcher: &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{{Version: 1, Models: []*protocol.InferCatalogModel{
			testInferCatalogAnswerModel("directtest", "test-model-35b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
		}}}},
		Policy: world.policy.PolicyCurrent, Settings: world.settings, Clock: newTestEnvelopeClock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	world.router.remoteCatalog = remote
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	entry := testInferJoinedEntry(catalog.Entries(), "directtest", "test-model-35b")
	if entry == nil || !entry.Probe.Refuses() || !entry.matchesPolicyModel() {
		t.Fatalf("the joined entry %+v", entry)
	}
	edited := entry.clone()
	edited.Probe.Failed = nil
	if edited.matchesPolicyModel() || !entry.matchesPolicyModel() {
		t.Error("a copy that lost its failure passes for the signed one, or changed it")
	}
	edited.clearHarnessStrength()
	if edited.Probe != nil {
		t.Error("an entry without its signed selection keeps a probe")
	}
	listing := InferModelsListingOf(catalog, &InferModelsFilter{Task: string(PickerFiles), All: true}, policy, nil)
	index := slices.IndexFunc(listing.Entries, func(entry *InferModelsEntry) bool { return entry.Provider == "directtest" })
	if index < 0 || !listing.Entries[index].Probe.Refuses() || listing.Entries[index].Unavailable != "" {
		t.Fatalf("the person's list %+v", listing.Entries)
	}
	picker, err := BuildInferPicker(listing, nil, PickerFiles, true, "")
	if err != nil {
		t.Fatal(err)
	}
	row := picker.Entry(listing.Entries[index].Name)
	if row == nil || !strings.Contains(row.Disabled, "2026-12-20") || row.Nameable() {
		t.Errorf("the picker offers the model to the Harness: %+v", row)
	}
}

// An assistant's reasoning goes back to a Chat Completions seller on the probe's calls and on no other.
func TestOpenAiBodySendsReasoningBackForTheProbeAlone(t *testing.T) {
	body := func(probe bool) []byte {
		t.Helper()
		request := testInferRequest("engy-glm-5.2-high", "")
		request.Messages = append(request.Messages, &InferMessage{Role: InferRoleAssistant, Reasoning: "the drawer is number 41",
			Parts: []*InferPart{{Kind: InferPartText, Text: "ready"}}})
		request.SetHarnessProbe(probe)
		built, err := inferOpenAiBodyOf(&InferProviderRequestArgs{
			Call:            &InferCall{Request: request, Entry: testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)},
			ProviderModelId: "glm-5.2", CacheSaltLine: "[ur:" + strings.Repeat("d", 64) + "]",
		})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := built.encode()
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	if !bytes.Contains(body(true), []byte(`"reasoning_content":"the drawer is number 41"`)) {
		t.Errorf("the probe's reasoning did not go back: %s", body(true))
	}
	if bytes.Contains(body(false), []byte("reasoning_content")) || bytes.Contains(body(false), []byte("drawer")) {
		t.Errorf("a run's reasoning went back: %s", body(false))
	}
}
