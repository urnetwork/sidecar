//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A plan's first usable path (PLAN-M12-01, PLAN-M12-02) on a synthetic Sidecar, safety_modes_test.go's world with its
// in-process vault, registered policy store and gate, and test release keys: a signed policy carrying a plans line and
// §30.13's two disclosures, built by the policy builder and offered to the device's own store, read back through the
// Sidecar's plan definitions with no ticket; listed by the daemon's compute.disclosure.list as `ur disclosures` reads
// it; acknowledged by the person through compute.disclosure.ack, only then letting that plan connect; and a signed
// change turning a plan off, a refused signature and expiry, each new policy's plans and each connection's wait
// written to the Sidecar's support log. The policy's hosts are .example ones (QD-1772).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The test policy's plans line and §30.13's two disclosures, version 1 with 14 days' grace, over changes.
func testPlanRegisteredChanges(t *testing.T, changes *ComputePolicyChangeSet) *ComputePolicyChangeSet {
	t.Helper()
	changes.Plans = json.RawMessage(testPlansLine)
	version1 := testDisclosureDesignVersion1(t)
	for _, planId := range []string{PlanIdChatGpt, PlanIdGrok} {
		text := version1[PlanDisclosureId(planId)]
		if text == nil {
			t.Fatalf("§30.13 gives no text of %s", planId)
		}
		changes.Disclosures = append(changes.Disclosures, &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact,
			Disclosure: &ComputePolicyDisclosure{
				Id: PlanDisclosureId(planId), Version: 1, GraceDays: 14,
				Locales: []*ComputePolicyDisclosureText{{
					Locale: computePolicyEnglish, Summary: text.summary, Exposed: text.exposed, Private: text.private,
				}},
			},
		})
	}
	return changes
}

// Builds changes on the store's newest policy, checks it as the pipeline does before signing, signs it with the test
// release key and offers it to the Sidecar's own store, answering the policy the store took.
func testPlanRegisteredOffer(t *testing.T, world *testSafetyApprovalWorld, changes *ComputePolicyChangeSet) *ComputePolicy {
	t.Helper()
	store, err := world.core.ComputePolicyStore()
	if err != nil {
		t.Fatal(err)
	}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.attest.clock})
	built, err := builder.Build(&ComputePolicyBuildArgs{Version: store.HighestSeen() + 1, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.CheckSignable(built.Document); err != nil {
		t.Fatal(err)
	}
	policy, err := store.Offer(built.Document, testAttestSign(t, world.attest.keys.release, ComputePolicyNamespace, built.Document))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(policy.Document(), built.Document) {
		t.Fatal("the store took other bytes than were signed")
	}
	return policy
}

// Adds the plans component to world's Sidecar as its registration does at start (plan_support.go), the Sidecar's support
// log being log, or none for nil.
func testPlanRegisteredAddPlans(t *testing.T, world *testSafetyApprovalWorld, log *SupportLog) {
	t.Helper()
	if log != nil {
		world.core.settings.SupportLog = log
	}
	components, ok := world.core.compute.Load().(*sidecarComputeComponents)
	if !ok {
		t.Fatal("the world's Sidecar has no compute components")
	}
	added := newSidecarComputeComponents(world.core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(planComponentName, newSidecarPlans, nil),
	})
	world.core.compute.Store(&sidecarComputeComponents{entries: append(slices.Clone(components.entries), added.entries...)})
}

// The registered source lists exactly the newly signed plans with no ticket; a changed document under the old signature
// is refused and leaves them; a signed change turning one plan off unlists it alone; and at the policy's not_after every
// plan is withheld.
func TestPlanRegisteredPolicyActivation(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, "{\"version\":1}")
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	testPlanRegisteredAddPlans(t, world, log)
	source, err := world.core.PlanDefinitionSource()
	if err != nil {
		t.Fatal(err)
	}
	gate, err := world.core.ComputePolicyGate()
	if err != nil {
		t.Fatal(err)
	}
	store, err := world.core.ComputePolicyStore()
	if err != nil {
		t.Fatal(err)
	}
	before, err := source.PlanDefinitions()
	if err != nil || before.PolicyVersion != store.HighestSeen() || len(before.List()) != 0 {
		t.Fatalf("a policy with no plans line: %+v, %v", before, err)
	}
	previous := testPlanRegisteredOffer(t, world, testPlanRegisteredChanges(t, testAttestFirstChanges()))
	listed, err := source.PlanDefinitions()
	if err != nil || listed.PolicyVersion != previous.Version || len(listed.List()) != 2 || listed.Get(PlanIdChatGpt) == nil ||
		listed.Get(PlanIdGrok) == nil || gate.Ticket() != nil {
		t.Fatalf("the signed plans, with no ticket: %+v, %v", listed, err)
	}
	if browser := listed.Get(PlanIdChatGpt); !browser.AllowsUrl("https://api.browser.example/v1/responses") ||
		browser.AllowsUrl("https://api.device.example/test/responses") {
		t.Fatal("the signed plan admits another plan's host")
	}

	off := strings.Replace(testPlansLine, `"on": true`, `"on": false`, 1)
	changes, err := ParseComputePolicyChangeSet([]byte(`{"plans":`+off+`}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	expiry := world.attest.clock.Now().Add(previous.NotAfter().Sub(world.attest.clock.Now()) / 2)
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.attest.clock})
	next, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous, Changes: changes, NotAfter: expiry})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Offer(next.Document, previous.Signature()); !errors.Is(err, ErrComputePolicyRefused) {
		t.Fatalf("changed bytes under the old signature: %v", err)
	}
	if held, err := source.PlanDefinitions(); err != nil || held.PolicyVersion != previous.Version || len(held.List()) != 2 {
		t.Fatalf("a refused offer changed the plans: %+v, %v", held, err)
	}
	if _, err := store.Offer(next.Document, testAttestSign(t, world.attest.keys.release, ComputePolicyNamespace, next.Document)); err != nil {
		t.Fatal(err)
	}
	active, err := source.PlanDefinitions()
	if err != nil || active.PolicyVersion != next.Policy.Version || len(active.List()) != 1 || active.Get(PlanIdChatGpt) != nil ||
		active.Get(PlanIdGrok) == nil {
		t.Fatalf("the signed off switch: %+v, %v", active, err)
	}
	world.attest.clock.Set(next.Policy.NotAfter())
	if stale, err := source.PlanDefinitions(); stale != nil || !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("plans past the policy's not_after: %+v, %v", stale, err)
	}
	// each policy version's line once: none, both plans, the off switch's one; the refused offer and expiry nothing
	want := []string{"definitions_read info count=0", "definitions_read info count=2-9", "definitions_read info count=1"}
	if got := testPlanSupportEvents(t, log); !slices.Equal(got, want) {
		t.Errorf("the Sidecar's plans events %q, want %q", got, want)
	}
}

// A Sidecar whose plans component did not register or construct lists no plan and connects none, and says why.
func TestPlanRegisteredWithoutThePlansComponent(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, "{\"version\":1}")
	if source, err := world.core.PlanDefinitionSource(); source != nil || !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("plans without the component: %v, %v", source, err)
	}
	if check, err := world.core.PlanDisclosureCheck(); check != nil || !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("a plan's disclosure check without the component: %v, %v", check, err)
	}
}

// The daemon's list shows each signed plan's whole disclosure, unacknowledged and asking before connecting, beside the
// policy's other disclosures; connecting either plan is refused disclosure_required until the person's confirmed
// acknowledgment through the daemon lands, which lets that plan connect and no other; and a caller the daemon cannot
// name is refused as one under a harness, writing nothing.
func TestPlanRegisteredDisclosureList(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, "{\"version\":1}")
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	testPlanRegisteredAddPlans(t, world, log)
	policy := testPlanRegisteredOffer(t, world, testPlanRegisteredChanges(t, testAttestFirstChanges()))
	version1 := testDisclosureDesignVersion1(t)

	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonComputeDisclosureMethods(&DaemonComputeDisclosureBackends{
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool { return false },
	}) {
		methods[method.Name] = method
	}
	list := func() map[string]*ComputeDisclosureView {
		t.Helper()
		method := methods[DaemonMethodComputeDisclosureList]
		if method == nil || !method.Network || method.Confirm {
			t.Fatal("no read-only disclosure list on the network")
		}
		reply, err := method.Handler(t.Context(), &DaemonCall{Sidecar: world.core, Params: json.RawMessage(`{"locale":"en"}`)})
		listed, ok := reply.(*ComputeDisclosureList)
		if err != nil || !ok || listed.Unavailable != "" || listed.PolicyVersion != policy.Version {
			t.Fatalf("the daemon's list: %+v, %v", reply, err)
		}
		if err := checkDaemonReply(reply); err != nil {
			t.Fatalf("the list fails the secret walk: %v", err)
		}
		views := map[string]*ComputeDisclosureView{}
		for _, view := range listed.Disclosures {
			views[view.Id] = view
		}
		return views
	}
	views := list()
	if views["support:urnetwork"] == nil || views["inference:teetest"] == nil {
		t.Fatal("the plans' disclosures pushed the policy's others out of the list")
	}
	check, err := world.core.PlanDisclosureCheck()
	if err != nil {
		t.Fatal(err)
	}
	source, err := world.core.PlanDefinitionSource()
	if err != nil {
		t.Fatal(err)
	}
	definitions, err := source.PlanDefinitions()
	if err != nil || len(definitions.List()) != 2 {
		t.Fatalf("the signed plans: %+v, %v", definitions, err)
	}
	for _, plan := range definitions.List() {
		id := plan.Disclosure
		view, want := views[id], version1[id]
		if id != PlanDisclosureId(plan.Id) || view == nil || want == nil || policy.Disclosure(id) == nil {
			t.Fatalf("the listed plan %s has no signed disclosure in the daemon's list", plan.Id)
		}
		if view.HeaderLine() != want.header || view.Summary != want.summary || !slices.Equal(view.Exposed, want.exposed) ||
			!slices.Equal(view.Private, want.private) || !view.Asks || view.Label != ComputeLabelNone ||
			view.Scope != ComputeDisclosureScopePerson || view.Acknowledged != 0 || view.Covered || view.Network != nil {
			t.Errorf("the daemon shows %s as\n%s", id, view.TerminalText())
		}
		if err := check.RequireConnect(t.Context(), plan.Id, "en"); !errors.Is(err, ErrDisclosureRequired) {
			t.Fatalf("%s connects unacknowledged: %v", plan.Id, err)
		}
	}

	ack := methods[DaemonMethodComputeDisclosureAck]
	if ack == nil || !ack.Confirm {
		t.Fatal("no confirmed acknowledgment method")
	}
	params := json.RawMessage(`{"id":"plan:chatgpt","version":1}`)
	if _, err := ack.Handler(t.Context(), &DaemonCall{Sidecar: world.core, Params: params}); !errors.Is(err, ErrDisclosureAckRefused) {
		t.Fatalf("an unconfirmed acknowledgment: %v", err)
	}
	for _, method := range DaemonComputeDisclosureMethods(nil) {
		if method.Name != DaemonMethodComputeDisclosureAck {
			continue
		}
		if _, err := method.Handler(t.Context(), &DaemonCall{Sidecar: world.core, Params: params, Confirmed: true}); !errors.Is(err, ErrDisclosureAckRefused) {
			t.Fatalf("a caller the daemon cannot name: %v", err)
		}
	}
	if len(server.postedStatements) != 0 {
		t.Fatalf("a refused acknowledgment wrote %d times", len(server.postedStatements))
	}
	reply, err := ack.Handler(t.Context(), &DaemonCall{Sidecar: world.core, Params: params, Confirmed: true})
	acked, ok := reply.(*DaemonComputeDisclosureActReply)
	if err != nil || !ok || acked.Refusal != "" || acked.Id != "plan:chatgpt" || acked.Version != 1 {
		t.Fatalf("the person's acknowledgment: %+v, %v", reply, err)
	}
	if err := check.RequireConnect(t.Context(), PlanIdChatGpt, "en"); err != nil {
		t.Fatalf("connecting the acknowledged plan: %v", err)
	}
	if err := check.RequireConnect(t.Context(), PlanIdGrok, "en"); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("the other plan connects on its acknowledgment: %v", err)
	}
	views = list()
	if chatgpt, grok := views["plan:chatgpt"], views["plan:grok"]; chatgpt == nil || chatgpt.Acknowledged != 1 || !chatgpt.Covered ||
		grok == nil || grok.Acknowledged != 0 || grok.Covered {
		t.Fatalf("the list after the acknowledgment: %+v, %+v", chatgpt, grok)
	}
	want := []string{
		"definitions_read info count=2-9",
		"disclosure_required info plan=chatgpt plan_acknowledged_before=false",
		"disclosure_required info plan=grok plan_acknowledged_before=false",
		"disclosure_required info plan=grok plan_acknowledged_before=false",
	}
	if got := testPlanSupportEvents(t, log); !slices.Equal(got, want) {
		t.Errorf("the Sidecar's plans events %q, want %q", got, want)
	}
}
