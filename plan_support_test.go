//go:build !ios_extension && !sidecar_http && !js

// The plans area's support-log codes (plan_support.go; DESIGN-COMPUTE §28.7, QD-1644): each policy version's plans
// line written once, as read with its count or refused with its class; a plan's connection waiting on the person,
// connecting under grace or refused with its class; typed fields alone. And the plans component's canary driver,
// which drives the corpus through every input the plans reader and the plan disclosure check take.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func init() {
	registerSupportLogCanaryDriver("plans", testPlanSupportLogCanary)
}

// The plans component's events in log's bundle, each as its code, severity and fields by name.
func testPlanSupportEvents(t *testing.T, log *SupportLog) []string {
	t.Helper()
	log.flush()
	document := testSupportLogBundle(t, log, nil).Document
	if refused := testSupportLogEvents(document, "support_log.field_refused"); len(refused) != 0 {
		t.Errorf("the plans area passed undeclared fields: %v", refused)
	}
	events := []string{}
	for _, event := range document.Events {
		if event.Component != "plans" {
			continue
		}
		line := event.Code + " " + event.Severity
		for _, name := range slices.Sorted(maps.Keys(event.Fields)) {
			line += fmt.Sprintf(" %s=%v", name, event.Fields[name])
		}
		events = append(events, line)
	}
	return events
}

// Each refusal of the plans line names the class of the step that refused it, and an absent or valid line none.
func TestPlanDefinitionRefusalClasses(t *testing.T) {
	disabledBrowser := strings.Replace(testPlanChatGptDefinition, `"on": true`, `"on": false`, 1)
	for _, c := range []struct {
		name string
		line string
		want SupportLogPlanDefinitionsRefusal
	}{
		{name: "an unknown member", line: strings.Replace(testPlansLine, `"name": "Grok",`, `"name": "Grok", "extra": 0,`, 1), want: SupportLogPlanDefinitionsRefusalNotStrict},
		{name: "a null", line: strings.Replace(testPlansLine, `"referrer": "test-client"`, `"referrer": null`, 1), want: SupportLogPlanDefinitionsRefusalNotStrict},
		{name: "a trailing value", line: testPlansLine + " []", want: SupportLogPlanDefinitionsRefusalNotStrict},
		{name: "a missing on", line: strings.Replace(testPlansLine, `"on": true,`, "", 1), want: SupportLogPlanDefinitionsRefusalDefinition},
		{name: "another disclosure", line: strings.Replace(testPlansLine, "plan:grok", "plan:chatgpt", 1), want: SupportLogPlanDefinitionsRefusalDefinition},
		{name: "http", line: strings.Replace(testPlansLine, "https://issuer.device.example", "http://issuer.device.example", 1), want: SupportLogPlanDefinitionsRefusalHosts},
		{name: "another port", line: strings.Replace(testPlansLine, "https://api.device.example:443", "https://api.device.example:444", 1), want: SupportLogPlanDefinitionsRefusalHosts},
		{name: "storage on", line: strings.Replace(testPlansLine, `"store": false`, `"store": true`, 1), want: SupportLogPlanDefinitionsRefusalApi},
		{name: "a renewal grace", line: strings.Replace(testPlansLine, `"grace_seconds": 0`, `"grace_seconds": 1`, 1), want: SupportLogPlanDefinitionsRefusalRenewal},
		{name: "no browser lifetime", line: strings.Replace(testPlansLine, "3600", "0", 1), want: SupportLogPlanDefinitionsRefusalRenewal},
		{name: "plain PKCE", line: strings.Replace(testPlansLine, `"pkce": "S256"`, `"pkce": "plain"`, 1), want: SupportLogPlanDefinitionsRefusalSignIn},
		{name: "an unknown plan", line: strings.Replace(testPlansLine, `"id": "grok"`, `"id": "other"`, 1), want: SupportLogPlanDefinitionsRefusalDefinition},
		{name: "a repeated scope", line: strings.Replace(testPlansLine, "identity:read", "offline_access", 1), want: SupportLogPlanDefinitionsRefusalScopes},
		{name: "an empty error group", line: strings.Replace(testPlansLine, `["device_test_revoked"]`, `[]`, 1), want: SupportLogPlanDefinitionsRefusalErrorCodes},
		{name: "a plan twice", line: "[" + testPlanChatGptDefinition + "," + disabledBrowser + "]", want: SupportLogPlanDefinitionsRefusalIdRepeated},
	} {
		definitions, refusal, err := parsePlanDefinitions([]byte(c.line), 7, nil)
		if definitions != nil || !errors.Is(err, ErrPlanDefinitionRefused) || refusal != c.want {
			t.Errorf("%s: class %d, want %d: %+v, %v", c.name, refusal, c.want, definitions, err)
		}
	}
	// an unknown id whose disclosure names it reaches the id's own check
	unknown := strings.Replace(strings.Replace(testPlansLine, `"id": "grok"`, `"id": "other"`, 1), "plan:grok", "plan:other", 1)
	if _, refusal, err := parsePlanDefinitions([]byte(unknown), 7, nil); refusal != SupportLogPlanDefinitionsRefusalUnknownPlan || err == nil {
		t.Errorf("an unknown plan: class %d, %v", refusal, err)
	}
	settings := DefaultPlanSettings()
	settings.DefinitionLineMaxByteCount = len(testPlansLine) - 1
	if _, refusal, err := parsePlanDefinitions([]byte(testPlansLine), 7, settings); refusal != SupportLogPlanDefinitionsRefusalTooLong || err == nil {
		t.Errorf("a line past its limit: class %d, %v", refusal, err)
	}
	for _, line := range []string{"", "[]", testPlansLine} {
		if definitions, refusal, err := parsePlanDefinitions([]byte(line), 7, nil); definitions == nil || refusal != 0 || err != nil {
			t.Errorf("%.20q: class %d, %v", line, refusal, err)
		}
	}
}

// Through the device's own store and gate: no policy writes nothing; each new policy version's line writes once, read
// with the count it lists or refused with its class, however often it is read; and a refusal of the gate's, past the
// policy's not_after, is not the plans area's to write.
func TestPlanSupportLogReadsEachPolicyOnce(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
		Store: store, Verifier: world.verifier, Settings: DefaultAttestSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	source := newPlanPolicyDefinitionSource(gate, nil, newPlanDefinitionsReport(log))
	read := func(want int) {
		t.Helper()
		for range 2 {
			definitions, err := source.PlanDefinitions()
			if want < 0 {
				if definitions != nil || err == nil {
					t.Fatalf("a refused line read: %+v, %v", definitions, err)
				}
				continue
			}
			if err != nil || len(definitions.List()) != want {
				t.Fatalf("plans %+v, %v, want %d", definitions, err, want)
			}
		}
	}
	if _, err := source.PlanDefinitions(); !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("without any policy: %v", err)
	}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.clock})
	offer := func(document []byte) {
		t.Helper()
		if _, err := store.Offer(document, testAttestSign(t, world.keys.release, ComputePolicyNamespace, document)); err != nil {
			t.Fatal(err)
		}
	}
	first := testAttestBuildFirst(t, builder)
	offer(first.Document)
	read(0)
	expires := testAttestNow.Add(time.Hour)
	second, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: first.Policy, NotAfter: expires, Changes: &ComputePolicyChangeSet{Plans: json.RawMessage(testPlansLine)},
	})
	if err != nil {
		t.Fatal(err)
	}
	offer(second.Document)
	read(2)
	off, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: second.Policy, NotAfter: expires,
		Changes: &ComputePolicyChangeSet{Plans: json.RawMessage(strings.Replace(testPlansLine, `"on": true`, `"on": false`, 1))},
	})
	if err != nil {
		t.Fatal(err)
	}
	offer(off.Document)
	read(1)
	// a newer signed line this device cannot read (TestPlanDefinitionRefusalKeepsNewerPolicyCurrent)
	fourth, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: off.Policy, NotAfter: expires, Changes: &ComputePolicyChangeSet{Support: json.RawMessage(testAttestSupportLine)},
	})
	if err != nil {
		t.Fatal(err)
	}
	plans := strings.Replace(string(fourth.Policy.Plans), `"referrer":`, `"future_setting": true, "referrer":`, 1)
	document := strings.Replace(string(fourth.Document), string(fourth.Policy.Plans), plans, 1)
	if document == string(fourth.Document) {
		t.Fatal("the newer policy's line is unchanged")
	}
	offer([]byte(document))
	read(-1)
	world.clock.Set(expires)
	if _, err := source.PlanDefinitions(); !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("past the policy's not_after: %v", err)
	}
	want := []string{
		"definitions_read info count=0",
		"definitions_read info count=2-9",
		"definitions_read info count=1",
		"definitions_refused degraded plan_definitions_refusal=not_strict",
	}
	if got := testPlanSupportEvents(t, log); !slices.Equal(got, want) {
		t.Errorf("plans events %q, want %q", got, want)
	}
	// a source that writes no support log, and a nil report, still read
	if _, err := NewPlanPolicyDefinitionSource(gate, nil).PlanDefinitions(); !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("the plain source: %v", err)
	}
	(*planDefinitionsReport)(nil).read(9, nil, SupportLogPlanDefinitionsRefusalTooLong, ErrPlanDefinitionRefused)
}

// Connecting a plan writes why it waits or is refused: before the person acknowledges, disclosure_required naming
// the plan and that no version was acknowledged; nothing once covered; disclosure_in_grace under the previous
// version's grace, and disclosure_required naming the earlier acknowledgment once it ends; and, with no one to ask,
// disclosure_refused with its class: an id outside §30.4's as other, no policy, and a sidecar that reads no person's
// acknowledgments.
func TestPlanSupportLogConnect(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	world := newTestDisclosureAckWorld(t)
	check, err := newPlanDisclosureCheck(world.check, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("unacknowledged: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("plan:grok", 1)); err != nil {
		t.Fatal(err)
	}
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); err != nil {
		t.Fatalf("acknowledged: %v", err)
	}
	since := world.clock.Now().Add(-time.Hour)
	world.source.policy = testDisclosurePolicyCopy(world.source.policy)
	testDisclosureSetVersion(world.source.policy, "plan:grok", 2, since, 14)
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); err != nil {
		t.Fatalf("within the grace: %v", err)
	}
	world.clock.Advance(since.Add(14 * 24 * time.Hour).Sub(world.clock.Now()))
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("past the grace: %v", err)
	}
	if err := check.RequireConnect(t.Context(), "claude", ""); !errors.Is(err, ErrComputeDisclosureIdInvalid) {
		t.Fatalf("an id outside §30.4's: %v", err)
	}
	tagged := world.acksOf(t, world.config.storeOf(t, world.config.tagged))
	disclosureCheck, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
		Registry: world.registry, Acks: tagged, Network: testDisclosureNetworkAcks{"plan:chatgpt": 1}, Now: world.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	taggedCheck, err := newPlanDisclosureCheck(disclosureCheck, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := taggedCheck.RequireConnect(t.Context(), PlanIdChatGpt, ""); !errors.Is(err, ErrPlanDisclosureNotPersonal) {
		t.Fatalf("a tagged sidecar: %v", err)
	}
	world.source.policy = nil
	if err := check.RequireConnect(t.Context(), PlanIdChatGpt, ""); !errors.Is(err, ErrComputeDisclosurePolicyUnavailable) {
		t.Fatalf("with no policy: %v", err)
	}
	want := []string{
		"disclosure_required info plan=grok plan_acknowledged_before=false",
		"disclosure_in_grace info plan=grok",
		"disclosure_required info plan=grok plan_acknowledged_before=true",
		"disclosure_refused degraded plan=other plan_disclosure_refusal=id_invalid",
		"disclosure_refused degraded plan=chatgpt plan_disclosure_refusal=not_personal",
		"disclosure_refused degraded plan=chatgpt plan_disclosure_refusal=policy_unavailable",
	}
	if got := testPlanSupportEvents(t, log); !slices.Equal(got, want) {
		t.Errorf("plans events %q, want %q", got, want)
	}
}

// Each class the disclosure check answers maps to its own value, and anything else to the acknowledgments' read.
func TestPlanDisclosureSupportRefusalClasses(t *testing.T) {
	for err, want := range map[error]SupportLogPlanDisclosureRefusal{
		fmt.Errorf("%w: no colon", ErrComputeDisclosureIdInvalid):                               SupportLogPlanDisclosureRefusalIdInvalid,
		&DisclosureRequiredError{cause: ErrComputeDisclosurePolicyUnavailable}:                  SupportLogPlanDisclosureRefusalPolicyUnavailable,
		&DisclosureRequiredError{cause: ErrComputeDisclosureNotCarried}:                         SupportLogPlanDisclosureRefusalNotCarried,
		&DisclosureRequiredError{cause: fmt.Errorf("%w: a fault", ErrComputeDisclosureRefused)}: SupportLogPlanDisclosureRefusalRefused,
		errors.New("the person's acknowledgments did not read"):                                 SupportLogPlanDisclosureRefusalAcksUnreadable,
	} {
		if got := planDisclosureSupportRefusal(err); got != want {
			t.Errorf("%v: class %d, want %d", err, got, want)
		}
	}
	for planId, want := range map[string]SupportLogPlan{
		PlanIdChatGpt: SupportLogPlanChatgpt, PlanIdGrok: SupportLogPlanGrok, "ChatGPT": SupportLogPlanOther, "": SupportLogPlanOther,
	} {
		if got := planSupportLogPlan(planId); got != want {
			t.Errorf("plan %q: %d, want %d", planId, got, want)
		}
	}
}

// The corpus through every input the plans area takes into log: each canary string as a plan id to connect, on a
// person's sidecar and a tagged one, and inside a plans line in every member a string fills, at each step that may
// refuse it, through a source whose policy version moves with each line so that each read writes.
func testPlanSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	world := newTestDisclosureAckWorld(t)
	check, err := newPlanDisclosureCheck(world.check, log)
	if err != nil {
		t.Fatal(err)
	}
	tagged := world.acksOf(t, world.config.storeOf(t, world.config.tagged))
	disclosureCheck, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
		Registry: world.registry, Acks: tagged, Now: world.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	taggedCheck, err := newPlanDisclosureCheck(disclosureCheck, log)
	if err != nil {
		t.Fatal(err)
	}
	store := &PlanStore{supportLog: log}
	ender := &planEnder{store: store}
	for _, canary := range testSupportLogCanaryStrings {
		core := &planSigninCore{signin: &PlanSignin{store: store}, start: &planSigninStart{definition: &PlanDefinition{Id: canary}}}
		for _, err := range []error{nil, errors.New(canary)} {
			core.report(err)
			ender.report(canary, err)
		}
		for _, check := range []*PlanDisclosureCheck{check, taggedCheck} {
			if err := check.RequireConnect(t.Context(), canary, canary); err == nil {
				t.Fatalf("a canary plan connected")
			}
		}
	}
	for _, planId := range []string{PlanIdChatGpt, PlanIdGrok} {
		for _, check := range []*PlanDisclosureCheck{check, taggedCheck} {
			if err := check.RequireConnect(t.Context(), planId, testSupportLogCanaryStrings[0]); err == nil {
				t.Fatalf("an unacknowledged plan connected")
			}
		}
	}

	report := newPlanDefinitionsReport(log)
	version := uint64(0)
	readLine := func(line string, settings *PlanSettings) {
		t.Helper()
		version += 1
		definitions, refusal, err := parsePlanDefinitions([]byte(line), version, settings)
		report.read(version, definitions, refusal, err)
	}
	for _, canary := range testSupportLogCanaryStrings {
		quoted, err := json.Marshal(canary)
		if err != nil {
			t.Fatal(err)
		}
		for _, old := range []string{
			`"chatgpt"`, `"ChatGPT"`, `"synthetic-browser-registration"`, `"S256"`, `"Test Client"`,
			`"https://issuer.browser.example"`, `"https://api.browser.example"`, `"POST"`, `"/v1/responses"`,
			`"strict"`, `"test_limit"`, `"plan:chatgpt"`, `"identity:read"`, `"test-client"`,
		} {
			readLine(strings.Replace(testPlansLine, old, string(quoted), 1), nil)
		}
		readLine(strings.Replace(testPlansLine, `"name": "Grok",`, `"name": "Grok", `+string(quoted)+`: 0,`, 1), nil)
		readLine(string(quoted), nil)
		readLine(canary, nil)
		settings := DefaultPlanSettings()
		settings.DefinitionLineMaxByteCount = len(canary) - 1
		readLine(canary, settings)
	}
	readLine(testPlansLine, nil)
}
