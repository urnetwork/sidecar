//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The preview of a policy stands on the records in force, as the save does (config_records_in_force.go), and what the
// save puts in force is what the preview showed, for people who joined a moment ago too (AclSave).

package sidecar_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The preview of a policy reads the settings in force, as the save does: it names the record the save leaves out,
// signs none of it, and the save it confirms lands under the preview's digest.
func TestAPreviewReadsTheSettingsInForce(t *testing.T) {
	world := newTestLeftOutWorld(t)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	source := []byte(testAclSavePolicyA)
	plan, err := world.running.PlanAclPolicy(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if !world.names(plan.LeftOut) {
		t.Errorf("the preview leaves out %+v", plan.LeftOut)
	}
	for name, head := range map[string]*sidecar.ConfigHead{"stands on": plan.BaseHead, "makes": plan.Head} {
		if settings, _, err := head.ServiceSettings(); err != nil || settings.GetSelfAdmit() == protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF {
			t.Errorf("the head the preview %s holds the IT admin's settings: %v, %v", name, settings, err)
		}
	}
	leftOut, err := world.running.ConfigSaveLeftOut(func() error {
		_, err := world.running.SaveAclPolicy(ctx, source, plan.Digest, sidecar.SidecarActConfirmed)
		return err
	})
	if err != nil || !world.names(leftOut) {
		t.Errorf("the save leaves out %+v: %v", leftOut, err)
	}
	if !world.client.State().SelfAdmit() {
		t.Error("the save took the IT admin's self_admit")
	}
	if again, err := world.running.PlanAclPolicy(ctx, source); err != nil || len(again.LeftOut) != 0 {
		t.Errorf("a preview over the network's own records leaves out %+v: %v", again, err)
	}
}

// In ur daemon's shape, where nothing folds the log by itself, a policy whose group names somebody who joined after the
// last fold takes them from its save on. A save with nobody new keeps the fold.
func TestAPolicyTakesWhoeverJoinedSinceTheFold(t *testing.T) {
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	running := world.host(network, nil)
	kim := network.AdmitMember(network.Owner(), "kim", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	client := world.standing(running, network)
	testCarryConfirmedOnly(t, client)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()

	subjects := &sidecar.AclWriterSubjects{Members: map[string]sidecar.Id{"kim@team.example": kim}}
	save := func(allow string) *sidecar.ConfigState {
		t.Helper()
		source := []byte(`{ "groups": { "group:design": ["kim@team.example"] },
  "grants": [ { "src": ["group:design"], "dst": ["autogroup:self"], "allow": [` + allow + `] } ] }`)
		plan, err := running.PlanAclPolicyWithSubjects(ctx, source, subjects)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := running.SaveAclPolicyWithSubjects(ctx, source, plan.Digest, sidecar.SidecarActConfirmed, subjects); err != nil {
			t.Fatal(err)
		}
		state := world.standing(running, network).State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(acl.Rows().GetAtoms(), func(atom *protocol.AclAtom) bool {
			return slices.ContainsFunc(atom.GetMemberIds(), func(memberId []byte) bool { return bytes.Equal(memberId, kim.Bytes()) })
		}) {
			t.Errorf("the policy in force names nobody new: %v", acl.Rows().GetAtoms())
		}
		return state
	}
	folded := client.State().Base().GetFoldedThrough()
	first := save(`"dial"`)
	if through := first.Base().GetFoldedThrough(); through <= folded {
		t.Errorf("the save folds through %d, as the base before it did", through)
	}
	if second := save(`"dial", "route"`); second.Base().GetFoldedThrough() != first.Base().GetFoldedThrough() {
		t.Errorf("a save with nobody new folds through %d, not %d", second.Base().GetFoldedThrough(), first.Base().GetFoldedThrough())
	}
}
