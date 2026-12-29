//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an approval activated counts in the comparison as it stands in the rows (acl_policy_effect.go): its rule has the
// grant's id, of 32 bytes. The same document again gives and takes nothing, and one without the requests rule takes the
// access that the approval gave, as the grant ends with that rule (§8.8, FS-14).
func TestAPolicysEffectsCountWhatAnApprovalActivated(t *testing.T) {
	team := newAclTeamWorld(t, aclTestTeamTwoApprovers)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	state := team.world.state(t)
	statement := team.grantActivate(t, team.danaFirst, team.amirDevice, map[Id]protocol.ApprovalChannel{team.amir: device, team.owner: device})
	verdict, err := state.CheckStatement(statement, &aclTestSpendCheck{refused: map[Id]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	granted, _, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatal(err)
	}
	config := &ConfigState{members: map[Id]*bridge.MemberRow{}, sidecars: map[Id]*bridge.SidecarRow{}}
	for _, member := range team.world.members {
		config.members[Id(member.MemberId)] = member
	}
	for _, sidecar := range team.world.sidecars {
		config.sidecars[Id(sidecar.SidecarId)] = sidecar
	}

	numbers := map[string]int{}
	side := func(rows *protocol.AclRows) *aclPolicyEffectSide {
		t.Helper()
		acl, err := NewAclState(rows, team.world.view())
		if err != nil {
			t.Fatal(err)
		}
		local, err := CompileAclLocal(team.world.input())
		if err != nil {
			t.Fatal(err)
		}
		compared, err := newAclPolicyEffectSide(team.world.input(), acl, local, numbers)
		if err != nil {
			t.Fatalf("whom rules with an activated grant let in: %v", err)
		}
		return compared
	}
	// a save compiles its document over the grants that stand in the log
	team.world.statements = proto.Clone(granted).(*protocol.AclRows)
	before, same := side(granted), side(team.world.compile(t))
	if effects, _ := aclPolicyEffects(config, before, same, numbers, team.owner, aclTestNow.UnixMilli()); len(effects) != 0 {
		t.Errorf("the rules in force, saved again, change %+v", *effects[0])
	}

	team.world.setPolicy(t, `{
  "tagOwners": { "tag:sidecar": ["autogroup:member"] },
  "grants": [ { "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self"], "via": ["autogroup:self"],
                "allow": ["dial", "route"] } ],
}`)
	effects, _ := aclPolicyEffects(config, before, side(team.world.compile(t)), numbers, team.owner, aclTestNow.UnixMilli())
	if !slices.ContainsFunc(effects, func(effect *AclPolicyEffect) bool {
		return !effect.Gains && effect.Kind == AclPolicyEffectReach && slices.Equal(effect.Devices, []Id{team.danaFirst}) && slices.Equal(effect.ToMembers, []Id{team.amir})
	}) {
		for _, effect := range effects {
			t.Logf("%+v", *effect)
		}
		t.Error("the rules without the request end the approved access, and nobody is told")
	}
}
