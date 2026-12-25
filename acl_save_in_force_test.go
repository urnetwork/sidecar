//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A save and its preview stand on what is in force: neither takes what a device pushed whose member may not change it
// (config_records_in_force.go). What the save puts in force is what the preview showed, for people who joined a moment
// ago too (AclSave).

package sidecar_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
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

// head with source's policy and all its tables, as its author's device plans it.
func testHeadWithPolicy(t *testing.T, network *sidecartest.AdmissionNet, state *sidecar.ConfigState, head *sidecar.ConfigHead, source string) *sidecar.ConfigHead {
	t.Helper()
	plan, err := sidecar.PlanAclSave(network.Context(), &sidecar.AclSaveInput{Policy: []byte(source), Head: head, State: state, Now: network.Clock().Now()})
	if err != nil {
		t.Fatal(err)
	}
	return plan.Head
}

// An IT admin's device pushes other access rules, settings and an address block that an Owner once signed, and signs no
// base. The Owner then saves something else: the base their device signs holds the rules, the settings and the block as
// they were, beside that change, and the save names what it left out and whose it was. The next save finds nothing.
func TestAnOwnersSavePublishesNothingAnItAdminPushed(t *testing.T) {
	world := newTestItAdminWorld(t)
	network, running, client := world.network, world.running, world.client
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	inForce := func() *sidecar.ConfigHead {
		return testCarryBaseHead(t, world.configFollowWorld, network, client.State())
	}
	settings := func(change *sidecar.ServiceSettingsChange) []*sidecar.ConfigLeftOutRecord {
		t.Helper()
		leftOut, err := running.ConfigSaveLeftOut(func() error {
			_, err := running.SaveServiceSettings(ctx, change, sidecar.SidecarActConfirmed)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return leftOut
	}
	plan, err := running.PlanAclPolicy(ctx, []byte(testAclSavePolicyA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := running.SaveAclPolicy(ctx, []byte(testAclSavePolicyA), plan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	on, off := true, false
	settings(&sidecar.ServiceSettingsChange{MailStrict: &off})
	older := inForce().File(sidecar.ConfigHeadServiceSettingsPath)
	settings(&sidecar.ServiceSettingsChange{MailStrict: &on})
	before, rules := inForce(), client.State()
	rulesBefore, err := rules.Acl()
	if err != nil {
		t.Fatal(err)
	}
	block := network.Sign(network.Owner(), bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{Ipv4Prefix: &bridge.BridgeIpv4Prefix{Address: 100<<24 | 90<<16, Length: 16}})
	world.push(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		head, err := testHeadWithPolicy(t, network, client.State(), head, testAclSavePolicyB).WithFile(sidecar.ConfigHeadServiceSettingsPath, older)
		if err != nil {
			return nil, err
		}
		return head.WithFile(sidecar.ConfigHeadBridgeBlockPath, block)
	})

	leftOut := settings(&sidecar.ServiceSettingsChange{RecordRequired: &on})
	if !world.namesEach(leftOut, sidecar.ConfigHeadPolicyPath, sidecar.ConfigHeadServiceSettingsPath, sidecar.ConfigHeadBridgeBlockPath) {
		t.Errorf("the save leaves out %+v", leftOut)
	}
	world.standing(running, network)
	after := inForce()
	for _, path := range []string{sidecar.ConfigHeadPolicyPath, sidecar.ConfigHeadTagsPath, sidecar.ConfigHeadGroupsPath, sidecar.ConfigHeadRulesPath,
		sidecar.ConfigHeadResolvePath, sidecar.ConfigHeadBridgeBlockPath} {
		if !bytes.Equal(after.File(path), before.File(path)) {
			t.Errorf("the Owner's base changes %s", path)
		}
	}
	if held, _, err := after.ServiceSettings(); err != nil || !held.GetMailStrict() || !held.GetRecordRequired() {
		t.Errorf("the settings after the Owner's save are %v, %v", held, err)
	}
	if rulesAfter, err := client.State().Acl(); err != nil || !proto.Equal(rulesAfter.Rows(), rulesBefore.Rows()) {
		t.Errorf("the rules in force changed: %v", err)
	}
	if fork := client.Fork(); fork != nil {
		t.Errorf("the reader stopped: %v", fork)
	}
	if again := settings(&sidecar.ServiceSettingsChange{RecordRequired: &off}); len(again) != 0 {
		t.Errorf("the next save leaves out %+v", again)
	}
}

// The preview of a change starts from the rules in force. What an Admin pushed since, and no base has published, is in
// it by effect and by name, since the save publishes it too. What an IT admin pushed on top is named as left out, and
// isn't in it.
func TestAPreviewNamesWhatOthersPushed(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	network, running := world.network, world.running
	client := world.standing(running, network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	push := func(device *sidecartest.AdmissionDevice, from string, to string) uint64 {
		t.Helper()
		return testPushHead(t, ctx, network.Heads().For(device.SidecarId, device.Key), func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			source := string(head.File(sidecar.ConfigHeadPolicyPath))
			if !strings.Contains(source, from) {
				t.Fatalf("no %q in the policy", from)
			}
			return testHeadWithPolicy(t, network, client.State(), head, strings.Replace(source, from, to, 1)), nil
		})
	}
	adas := push(world.adaDevice, `"ip": ["tcp:22"]`, `"ip": ["tcp:22", "tcp:443"]`)
	ivys := push(world.ivyDevice, `"grants": [`, `"grants": [
    { "src": ["autogroup:member"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["udp:9999"] },`)

	add := &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRuleAdd, Kind: sidecar.TeamAccessRuleGrant,
		Rule: &sidecar.AclPolicyRuleFields{Src: []string{"group:design"}, Dst: []string{"tag:db"}, Allow: []string{"dial"}, Ports: []string{"tcp:9100"}}}}}
	plan, err := running.PlanAclPolicyEdits(ctx, add)
	if err != nil || plan.Digest == "" {
		t.Fatalf("the plan is %+v, %v", plan, err)
	}
	names := func(records []*sidecar.ConfigLeftOutRecord, version uint64, device *sidecartest.AdmissionDevice) bool {
		return len(records) == 1 && records[0].Record == sidecar.ConfigHeadPolicyPath && records[0].ConfigVersion == version && records[0].SignerId == device.SidecarId &&
			records[0].MemberId != nil && *records[0].MemberId == device.MemberId
	}
	if !names(plan.LeftOut, ivys, world.ivyDevice) || !names(plan.Pending, adas, world.adaDevice) {
		t.Errorf("the plan leaves out %+v and saves with it %+v", plan.LeftOut, plan.Pending)
	}
	gains := func(member sidecar.Id, port string) bool {
		return slices.ContainsFunc(plan.Effects, func(effect *sidecar.AclPolicyEffect) bool {
			return effect.Gains && (len(effect.Members) == 0 || slices.Contains(effect.Members, member)) && slices.Contains(effect.Ports, port)
		})
	}
	if !gains(world.dana, "tcp:443") || !gains(world.dana, "tcp:9100") || !gains(world.sam, "tcp:9100") || gains(world.sam, "tcp:443") {
		t.Errorf("the plan's effects are %+v", plan.Effects)
	}
	for _, member := range []sidecar.Id{world.ada, world.ivy, world.dana, world.sam} {
		if gains(member, "udp:9999") {
			t.Errorf("the plan shows the IT admin's rule: %+v", plan.Effects)
		}
	}

	if _, err := running.SaveAclPolicyEdits(ctx, add, plan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.standing(running, network)
	policy := string(testCarryBaseHead(t, world.configFollowWorld, network, client.State()).File(sidecar.ConfigHeadPolicyPath))
	if !strings.Contains(policy, "tcp:443") || !strings.Contains(policy, "tcp:9100") || strings.Contains(policy, "udp:9999") {
		t.Errorf("the policy in force is %s", policy)
	}
	if plan, err = running.PlanAclPolicyEdits(ctx, add); err != nil || len(plan.LeftOut)+len(plan.Pending) != 0 {
		t.Errorf("the next plan leaves out %+v and saves with it %+v: %v", plan.LeftOut, plan.Pending, err)
	}
}

// What an Admin's device pushed before it was suspended, and no base has published, is named as left out and stays out of the
// next save, though an Admin may change it.
func TestASaveLeavesOutWhatASuspendedDevicePushed(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	network, running := world.network, world.running
	client := world.standing(running, network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	pushed := testPushHead(t, ctx, network.Heads().For(world.adaDevice.SidecarId, world.adaDevice.Key), func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		source := string(head.File(sidecar.ConfigHeadPolicyPath))
		return testHeadWithPolicy(t, network, client.State(), head, strings.Replace(source, `"ip": ["tcp:22"]`, `"ip": ["tcp:22", "tcp:443"]`, 1)), nil
	})
	network.MustLand(network.Sign(world.adaDevice, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: network.Header(),
		Subject: world.adaDevice.SidecarId.Bytes(), SuspendId: network.Id("ada's laptop is gone").Bytes()}))
	client = world.standing(running, network)

	add := &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRuleAdd, Kind: sidecar.TeamAccessRuleGrant,
		Rule: &sidecar.AclPolicyRuleFields{Src: []string{"group:design"}, Dst: []string{"tag:db"}, Allow: []string{"dial"}, Ports: []string{"tcp:9100"}}}}}
	plan, err := running.PlanAclPolicyEdits(ctx, add)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Pending) != 0 || len(plan.LeftOut) != 1 || plan.LeftOut[0].Record != sidecar.ConfigHeadPolicyPath ||
		plan.LeftOut[0].ConfigVersion != pushed || plan.LeftOut[0].SignerId != world.adaDevice.SidecarId {
		t.Errorf("the plan leaves out %+v and saves with it %+v", plan.LeftOut, plan.Pending)
	}
	if _, err := running.SaveAclPolicyEdits(ctx, add, plan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.standing(running, network)
	policy := string(testCarryBaseHead(t, world.configFollowWorld, network, client.State()).File(sidecar.ConfigHeadPolicyPath))
	if strings.Contains(policy, "tcp:443") || !strings.Contains(policy, "tcp:9100") {
		t.Errorf("the policy in force is %s", policy)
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
