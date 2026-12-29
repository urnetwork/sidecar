//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// ur acl push shows what a page's edits show (acl_save_effect.go), and a rule's own text gives its fields back as it
// writes them.

package sidecar_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestAclPushShowsWhomADocumentLetsIn(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	world.network.SaveAclPolicy([]byte(testAclEditPowersPolicy), sidecartest.AclSaveMembers{"dana@team.example": world.dana})
	world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()

	// the file that a person edits is the one in force, byte for byte
	if source, version, err := world.running.AclPolicySource(ctx); err != nil || string(source) != testAclEditPowersPolicy ||
		version != world.running.ConfigFollower().Client().State().Base().GetConfigVersion() {
		t.Fatalf("the document of config version %d is %q, %v", version, source, err)
	}
	edited, err := world.running.PlanAclPolicyEdits(ctx, &sidecar.AclPolicyEditing{
		Edits:   []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditPersonAdd, Group: "group:ops", Email: "sam@team.example"}},
		Members: map[string]sidecar.Id{"sam@team.example": world.sam},
	})
	if err != nil || len(edited.Effects) == 0 {
		t.Fatalf("the edit's plan is %+v, %v", edited, err)
	}
	document := strings.Replace(testAclEditPowersPolicy, `["dana@team.example"]`, `["dana@team.example", "sam@team.example"]`, 1)
	plan, err := world.running.PlanAclPolicyWithSubjects(ctx, []byte(document), &sidecar.AclWriterSubjects{
		Members: map[string]sidecar.Id{"dana@team.example": world.dana, "sam@team.example": world.sam},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := plan.Digest
	if err := world.running.AddAclSaveEffects(plan); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.Effects, edited.Effects) || plan.EffectCount != edited.EffectCount || len(plan.Warnings) != len(edited.Warnings) {
		t.Errorf("the document shows %+v, the edit %+v", plan.Effects, edited.Effects)
	}
	if plan.Digest != digest {
		t.Error("what is shown changed what is saved")
	}
}

func TestARulesTextGivesItsFieldsBack(t *testing.T) {
	rule := &sidecar.TeamAccessRule{Kind: sidecar.TeamAccessRuleGrant, Dst: []string{"ip:10.1.0.0/16"},
		Text: `{ "src": ["group:ops"], "dst": ["ip:office"], "allow": ["dial"], "ip": ["5432"] }`}
	fields, err := rule.TextFields()
	if err != nil || !slices.Equal(fields.Dst, []string{"ip:office"}) || !slices.Equal(fields.Ports, []string{"5432"}) || !slices.Equal(fields.Src, []string{"group:ops"}) {
		t.Errorf("the fields are %+v, %v", fields, err)
	}
	if _, err := (&sidecar.TeamAccessRule{Kind: sidecar.TeamAccessRuleGrant}).TextFields(); !errors.Is(err, sidecar.ErrAclPolicyEditNoDocument) {
		t.Errorf("a rule of a network with no document: %v", err)
	}
}
