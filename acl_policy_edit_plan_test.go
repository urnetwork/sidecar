//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A person's edits of the policy, planned and saved on an Owner's device (acl_policy_edit_plan.go): what people gain by
// who they are is shown beside what rules open, an address keeps the member whom the policy in force has for it, and
// only the plan that was shown is saved.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// group:ops owns a tag and approves a request, and no rule lets it reach anything.
const testAclEditPowersPolicy = `{
  "groups": { "group:ops": ["dana@team.example"] },
  "tagOwners": { "tag:db": ["autogroup:admin", "group:ops"] },
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
  "requests": [ { "id": "ask", "src": ["autogroup:member"], "dst": ["tag:db"], "allow": ["dial"], "approver": ["group:ops"] } ],
}`

func TestAclPolicyEditsShowWhatAPersonMayDo(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	world.network.SaveAclPolicy([]byte(testAclEditPowersPolicy), sidecartest.AclSaveMembers{"dana@team.example": world.dana})
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	policy := func() string {
		return string(testCarryBaseHead(t, world.configFollowWorld, world.network, client.State()).File(sidecar.ConfigHeadPolicyPath))
	}
	person := func(act string, member sidecar.Id) *sidecar.AclPolicyEditing {
		return &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: act, Group: "group:ops", Email: "sam@team.example"}},
			Members: map[string]sidecar.Id{"sam@team.example": member}}
	}
	// the tag's own effect and the request's, both sam's alone
	shows := func(plan *sidecar.AclPolicyEditPlan, gains bool) {
		t.Helper()
		kinds := []string{}
		for _, effect := range plan.Effects {
			kinds = append(kinds, effect.Kind)
			if effect.Gains != gains || effect.To != "tag:db" || !slices.Equal(effect.Members, []sidecar.Id{world.sam}) || len(effect.Devices) != 0 {
				t.Errorf("the effect is %+v", effect)
			}
		}
		if !slices.Equal(kinds, []string{sidecar.AclPolicyEffectApprove, sidecar.AclPolicyEffectTag}) || plan.EffectCount != 2 {
			t.Errorf("the effects are %q", kinds)
		}
	}

	add := person(sidecar.AclPolicyEditPersonAdd, world.sam)
	plan, err := world.running.PlanAclPolicyEdits(ctx, add)
	if err != nil || plan.Digest == "" {
		t.Fatalf("the plan is %+v, %v", plan, err)
	}
	shows(plan, true)
	if len(plan.People) != 1 || plan.People[0].MemberId != world.sam {
		t.Errorf("the people named for the first time are %+v", plan.People)
	}
	before := policy()
	for name, digest := range map[string]string{"no plan": "", "another plan": "-" + plan.Digest[1:]} {
		if _, err := world.running.SaveAclPolicyEdits(ctx, add, digest, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
			t.Errorf("%s was saved: %v", name, err)
		}
	}
	if policy() != before {
		t.Fatal("a refused save changed the policy")
	}
	if _, err := world.running.SaveAclPolicyEdits(ctx, add, plan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.standing(world.running, world.network)

	// the address is sam's now: an edit that means ben by it is refused and gives sam nothing
	rule := &sidecar.AclPolicyRuleFields{Src: []string{"user:sam@team.example"}, Dst: []string{"tag:db"}, Allow: []string{"dial"}}
	other := &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRuleAdd, Kind: sidecar.TeamAccessRuleGrant, Rule: rule}},
		Members: map[string]sidecar.Id{"sam@team.example": world.ben}}
	if plan, err = world.running.PlanAclPolicyEdits(ctx, other); err != nil || plan.Digest != "" || len(plan.Refusals) != 1 ||
		plan.Refusals[0].Edit != 0 || plan.Refusals[0].Field != "src" || plan.Refusals[0].Reason != sidecar.AclPolicyRefusedPerson {
		t.Errorf("an address meant for another person: %+v, %v", plan, err)
	}
	// an edit that names nobody leaves the address to sam, whatever the page has for it
	rule.Src = []string{"group:ops"}
	if plan, err = world.running.PlanAclPolicyEdits(ctx, other); err != nil || plan.Digest == "" || len(plan.Refusals) != 0 {
		t.Errorf("a rule for the group: %+v, %v", plan, err)
	}

	if plan, err = world.running.PlanAclPolicyEdits(ctx, person(sidecar.AclPolicyEditPersonRemove, world.sam)); err != nil {
		t.Fatal(err)
	}
	shows(plan, false)
}

// Who asks may approve it too, by autogroup:self and by a rule that names no approver: everybody who asks gains that,
// beside the approvers who lose theirs, and the other way round. An edit always says who approves: one that leaves it out
// is refused, so nobody lets people approve their own requests by leaving a field empty.
func TestAclPolicyEditsShowWhoApprovesTheirOwn(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	saved := ""
	save := func(approver string) string {
		request := `{ "id": "ask", "src": ["group:ops"], "dst": ["tag:db"], "allow": ["dial"]` + approver + ` }`
		if saved == request {
			// the case before left it so: the same document again is no change
			return request
		}
		saved = request
		world.network.SaveAclPolicy([]byte(`{
  "groups": { "group:ops": ["dana@team.example"], "group:leads": ["sam@team.example"] },
  "tagOwners": { "tag:db": ["autogroup:admin"] },
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
  "requests": [ `+request+` ],
}`), sidecartest.AclSaveMembers{"dana@team.example": world.dana, "sam@team.example": world.sam})
		world.standing(world.running, world.network)
		return request
	}
	fields := func(approver ...string) *sidecar.AclPolicyRuleFields {
		return &sidecar.AclPolicyRuleFields{Id: "ask", Src: []string{"group:ops"}, Dst: []string{"tag:db"}, Allow: []string{"dial"}, Approver: approver}
	}
	for name, each := range map[string]struct {
		from string
		to   *sidecar.AclPolicyRuleFields
		// whether those who ask gain it, and the leads theirs
		own bool
		// whether the edit is refused, for naming nobody
		refused bool
	}{
		"to themselves":      {from: `, "approver": ["group:leads"]`, to: fields("autogroup:self"), own: true},
		"to nobody named":    {from: `, "approver": ["group:leads"]`, to: fields(), refused: true},
		"to somebody else's": {from: ``, to: fields("group:leads")},
	} {
		text := save(each.from)
		plan, err := world.running.PlanAclPolicyEdits(ctx, &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{
			Act: sidecar.AclPolicyEditRuleSet, Kind: sidecar.TeamAccessRuleRequest, At: &sidecar.AclPolicyEditAt{Text: text}, Rule: each.to,
		}}})
		if each.refused {
			if err != nil || plan.Digest != "" || len(plan.Refusals) != 1 || plan.Refusals[0].Field != "approver" || plan.Refusals[0].Reason != sidecar.AclPolicyRefusedEmpty {
				t.Errorf("%s: %+v, %v", name, plan, err)
			}
			continue
		}
		if err != nil || plan.Digest == "" || len(plan.Effects) != 2 {
			t.Errorf("%s: %+v, %v", name, plan, err)
			continue
		}
		for _, effect := range plan.Effects {
			who, gains := world.sam, !each.own
			if effect.Kind == sidecar.AclPolicyEffectApproveOwn {
				who, gains = world.dana, each.own
			} else if effect.Kind != sidecar.AclPolicyEffectApprove {
				t.Errorf("%s: %+v", name, effect)
			}
			if effect.Gains != gains || effect.To != "tag:db" || !slices.Equal(effect.Actions, []string{"dial"}) || !slices.Equal(effect.Members, []sidecar.Id{who}) {
				t.Errorf("%s: %+v", name, effect)
			}
		}
	}
}
