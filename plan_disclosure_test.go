//go:build !ios_extension && !sidecar_http && !js

// A plan's disclosure (PLAN-M12-02, §30.13) on the acknowledgment world (disclosure_ack_test.go), whose fixture policy
// carries §30.13's two texts: it asks before connecting, only the person's own act acknowledges it, a new version asks
// again under §2.8's grace, and no network acknowledgment stands for one.

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A check over world's person's acknowledgments.
func testPlanDisclosureCheck(t *testing.T, world *testDisclosureAckWorld) *PlanDisclosureCheck {
	t.Helper()
	check, err := NewPlanDisclosureCheck(world.check)
	if err != nil {
		t.Fatal(err)
	}
	return check
}

// Before connecting, each plan asks: refused disclosure_required naming its version, summary and fix, askable by the
// person; an act that is not the person's own records nothing; the person's confirmed acknowledgment of the version
// shown lets that plan connect, and only that plan.
func TestPlanDisclosureAsksBeforeConnect(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	check := testPlanDisclosureCheck(t, world)
	for _, planId := range []string{PlanIdChatGpt, PlanIdGrok} {
		verdict, err := check.Check(t.Context(), planId)
		if err != nil || verdict.Id != PlanDisclosureId(planId) || !verdict.Asks || verdict.Covered || !verdict.Askable ||
			verdict.Version != 1 || verdict.Acknowledged != 0 || verdict.Scope != ComputeDisclosureScopePerson {
			t.Fatalf("%s before any acknowledgment: %+v, %v", planId, verdict, err)
		}
		err = check.RequireConnect(t.Context(), planId, "")
		required := &DisclosureRequiredError{}
		if !errors.As(err, &required) || required.Id != PlanDisclosureId(planId) || required.Version != 1 ||
			required.Scope != ComputeDisclosureScopePerson || !strings.HasPrefix(required.Summary, "Uses your own ") ||
			!strings.Contains(err.Error(), "ur disclosures ack "+PlanDisclosureId(planId)) {
			t.Fatalf("%s connects unacknowledged: %v", planId, err)
		}
	}
	for name, args := range map[string]*ComputeDisclosureAckArgs{
		"an MCP origin":       {Id: "plan:chatgpt", Version: 1, Origin: SidecarActMcp},
		"a hook":              {Id: "plan:chatgpt", Version: 1, Origin: SidecarActHook},
		"an unconfirmed call": {Id: "plan:chatgpt", Version: 1, Origin: SidecarActUnconfirmed},
		"a harness ancestor":  {Id: "plan:chatgpt", Version: 1, Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if err := world.acks.Ack(t.Context(), args); !errors.Is(err, ErrDisclosureAckRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if world.config.vault.writeCount != 0 {
		t.Fatalf("a refused act wrote %d times", world.config.vault.writeCount)
	}
	// a version the person was not shown records nothing
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("plan:chatgpt", 2)); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("an acknowledgment of another version: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("plan:chatgpt", 1)); err != nil {
		t.Fatal(err)
	}
	if want := `{"version":1,"compute":{"disclosures":{"plan:chatgpt":1}}}`; world.file() != want {
		t.Fatalf("the file %s, want %s", world.file(), want)
	}
	if err := check.RequireConnect(t.Context(), PlanIdChatGpt, ""); err != nil {
		t.Fatalf("connecting the acknowledged plan: %v", err)
	}
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("the other plan's disclosure stands for it: %v", err)
	}
	// only the two plans §30.4 names have a disclosure id
	for _, planId := range []string{"claude", "ChatGPT", ""} {
		if _, err := check.Check(t.Context(), planId); !errors.Is(err, ErrComputeDisclosureIdInvalid) {
			t.Errorf("plan %q: %v", planId, err)
		}
	}
	// with no verified policy nothing connects, and nothing can be acknowledged
	world.source.policy = nil
	if err := check.RequireConnect(t.Context(), PlanIdChatGpt, ""); !errors.Is(err, ErrDisclosureRequired) ||
		!errors.Is(err, ErrComputeDisclosurePolicyUnavailable) {
		t.Fatalf("with no policy: %v", err)
	}
}

// A new version asks again: the previous version's acknowledgment covers until the instant the new one took effect
// plus its grace days, and then the plan waits for the person again; a grace of 0 asks at once; and the new version's
// own acknowledgment covers.
func TestPlanDisclosureNewVersionAsksAgain(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	check := testPlanDisclosureCheck(t, world)
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("plan:grok", 1)); err != nil {
		t.Fatal(err)
	}
	since := world.clock.Now().Add(-time.Hour)
	graceEnd := since.Add(14 * 24 * time.Hour)
	world.source.policy = testDisclosurePolicyCopy(world.source.policy)
	testDisclosureSetVersion(world.source.policy, "plan:grok", 2, since, 14)

	verdict, err := check.Check(t.Context(), PlanIdGrok)
	if err != nil || !verdict.Covered || !verdict.InGrace || !verdict.GraceEnd.Equal(graceEnd) || verdict.Version != 2 ||
		verdict.Acknowledged != 1 || verdict.Askable {
		t.Fatalf("within the grace: %+v, %v", verdict, err)
	}
	world.clock.Advance(graceEnd.Sub(world.clock.Now()) - time.Millisecond)
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); err != nil {
		t.Fatalf("a moment before the grace's end: %v", err)
	}
	world.clock.Advance(time.Millisecond)
	verdict, err = check.Check(t.Context(), PlanIdGrok)
	if err != nil || verdict.Covered || verdict.InGrace || !verdict.Askable {
		t.Fatalf("at the grace's end: %+v, %v", verdict, err)
	}
	err = check.RequireConnect(t.Context(), PlanIdGrok, "")
	required := &DisclosureRequiredError{}
	if !errors.As(err, &required) || required.Version != 2 {
		t.Fatalf("at the grace's end, the new version asks: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("plan:grok", 2)); err != nil {
		t.Fatal(err)
	}
	if err := check.RequireConnect(t.Context(), PlanIdGrok, ""); err != nil {
		t.Fatalf("the new version acknowledged: %v", err)
	}

	zero := newTestDisclosureAckWorld(t)
	zeroCheck := testPlanDisclosureCheck(t, zero)
	if err := zero.acks.Ack(t.Context(), testDisclosureConfirmed("plan:chatgpt", 1)); err != nil {
		t.Fatal(err)
	}
	zero.source.policy = testDisclosurePolicyCopy(zero.source.policy)
	testDisclosureSetVersion(zero.source.policy, "plan:chatgpt", 2, zero.clock.Now().Add(-time.Hour), 0)
	if err := zeroCheck.RequireConnect(t.Context(), PlanIdChatGpt, ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("a grace of 0: %v", err)
	}
}

// A tagged or cloud sidecar reads no person's acknowledgments, and the network's never stand for a plan: neither the
// network's acknowledgment judge takes the family, nor does the plan check take an injected network state that names
// it. Such a sidecar is refused, unaskable, and the refusal says a plan is its person's own.
func TestPlanDisclosureNoNetworkAck(t *testing.T) {
	settings := DefaultComputeDisclosureSettings()
	for _, planId := range []string{PlanIdChatGpt, PlanIdGrok} {
		id, err := ParseComputeDisclosureId(PlanDisclosureId(planId), settings)
		if err != nil || id.Family != ComputeDisclosureFamilyPlan || computeNetworkDisclosureCovers(id) {
			t.Errorf("the network's acknowledgment covers %s: %v, %v", planId, id, err)
		}
	}

	world := newTestDisclosureAckWorld(t)
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("plan:chatgpt", 1)); err != nil {
		t.Fatal(err)
	}
	tagged := world.acksOf(t, world.config.storeOf(t, world.config.tagged))
	for _, network := range []ComputeNetworkDisclosureAcks{nil, testDisclosureNetworkAcks{"plan:chatgpt": 1, "plan:grok": 1}} {
		disclosureCheck, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
			Registry: world.registry, Acks: tagged, Network: network, Now: world.clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		check, err := NewPlanDisclosureCheck(disclosureCheck)
		if err != nil {
			t.Fatal(err)
		}
		for _, planId := range []string{PlanIdChatGpt, PlanIdGrok} {
			verdict, err := check.Check(t.Context(), planId)
			if err != nil || verdict.Covered || verdict.InGrace || verdict.Askable || verdict.Scope != ComputeDisclosureScopeNetwork {
				t.Errorf("a tagged sidecar's %s: %+v, %v", planId, verdict, err)
			}
			err = check.RequireConnect(t.Context(), planId, "")
			if !errors.Is(err, ErrDisclosureRequired) || !errors.Is(err, ErrPlanDisclosureNotPersonal) ||
				strings.Contains(err.Error(), "--network") {
				t.Errorf("a tagged sidecar connects %s: %v", planId, err)
			}
		}
	}
	// the person's own device still connects the plan its person acknowledged
	if err := testPlanDisclosureCheck(t, world).RequireConnect(t.Context(), PlanIdChatGpt, ""); err != nil {
		t.Fatalf("the person's own device: %v", err)
	}
}
