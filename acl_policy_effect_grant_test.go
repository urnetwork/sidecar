//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/hex"
	"errors"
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
	config, numbers := aclEffectTestConfig(team), map[string]int{}
	side := func(rows *protocol.AclRows) *aclPolicyEffectSide {
		t.Helper()
		return aclEffectTestSide(t, team, rows, nil, numbers)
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

// The team's members and devices as the comparison reads them.
func aclEffectTestConfig(team *aclTeamWorld) *ConfigState {
	config := &ConfigState{members: map[Id]*bridge.MemberRow{}, sidecars: map[Id]*bridge.SidecarRow{}}
	for _, member := range team.world.members {
		config.members[Id(member.MemberId)] = member
	}
	for _, sidecar := range team.world.sidecars {
		config.sidecars[Id(sidecar.SidecarId)] = sidecar
	}
	return config
}

// The team's document as it stands now, over rows, as one side of the comparison.
func aclEffectTestSide(t *testing.T, team *aclTeamWorld, rows *protocol.AclRows, details AclGrantDetails, numbers map[string]int) *aclPolicyEffectSide {
	t.Helper()
	acl, err := NewAclState(rows, team.world.view())
	if err != nil {
		t.Fatal(err)
	}
	local, err := CompileAclLocal(team.world.input())
	if err != nil {
		t.Fatal(err)
	}
	compared, err := newAclPolicyEffectSide(team.world.input(), acl, local, details, numbers)
	if err != nil {
		t.Fatalf("whom rules with an activated grant let in: %v", err)
	}
	return compared
}

// A document whose requests rule stands, or is gone, beside grants.
func aclEffectTestDocument(grants string, asks bool) string {
	requests := ""
	if asks {
		requests = `
  "requests": [
    { "src": ["autogroup:member"], "dst": ["autogroup:member"], "allow": ["dial"], "approver": ["autogroup:admin"], "maxExpiry": "30d" },
  ],`
	}
	return `{
  "tagOwners": { "tag:sidecar": ["autogroup:member"] },
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] }` + grants + ` ],` + requests + `
}`
}

// Activates a grant for dana's first device under the document's requests rule: its id.
func aclEffectTestGrant(t *testing.T, team *aclTeamWorld, portsLimited bool, target *protocol.AclTarget, actions ...protocol.AclAction) []byte {
	t.Helper()
	world := team.world
	grantId := world.key("activated grant")
	atom := AclDerivedAtom(AclDerivedAtomSidecar, team.danaFirst.Bytes())
	rule := &protocol.AclRule{
		RuleId: grantId, SrcAtoms: [][]byte{atom.Bytes()}, Targets: []*protocol.AclTarget{target}, PortsLimited: portsLimited,
		Expires: world.headTimeMs + 60*60*1000, SourceRuleId: world.documentRuleId(t, "request", 0).Bytes(),
	}
	for _, action := range actions {
		rule.Actions = append(rule.Actions, uint32(action))
	}
	world.statements.Atoms = append(world.statements.Atoms, &protocol.AclAtom{Atom: atom.Bytes(), SidecarIds: [][]byte{team.danaFirst.Bytes()}})
	world.statements.Rules = append(world.statements.Rules, rule)
	return grantId
}

// An approved access to one port is that port alone, on both sides of a save (§8.8): a rule that opens every port of the
// device gives the asker the rest, one that opens the same port gives nothing, and the end of the request rule takes the
// port. Where the grant's detail doesn't open on the device that saves, a rule beside it is still told, and so is its end.
func TestAPolicysEffectsReadAnApprovedAccesssPorts(t *testing.T) {
	const opened, sealed, both = "opened", "sealed", ""
	for _, each := range []struct {
		name string
		// whether the saving device opens the grant's detail, or either way
		detail string
		// the rule that the save adds, on ports
		adds  bool
		ports string
		asks  bool
		// what dana's first device alone, or dana with both devices, gains or loses
		gains bool
		whole bool
		told  []string
		// or that nobody's first device gains or loses anything
		nothing bool
	}{
		{name: "every port", detail: both, adds: true, asks: true, gains: true, whole: true},
		{name: "the same port", detail: opened, adds: true, ports: `, "ip": ["tcp:22"]`, asks: true, nothing: true},
		{name: "another port", detail: both, adds: true, ports: `, "ip": ["tcp:443"]`, asks: true, gains: true, whole: true, told: []string{"tcp:443"}},
		{name: "no request", detail: opened, told: []string{"tcp:22"}},
		{name: "no request", detail: sealed},
	} {
		for _, detail := range []string{opened, sealed} {
			if each.detail != both && each.detail != detail {
				continue
			}
			t.Run(each.name+", "+detail, func(t *testing.T) {
				team := newAclTeamWorld(t, aclEffectTestDocument("", true))
				grantId := aclEffectTestGrant(t, team, true, &protocol.AclTarget{SidecarId: team.amirDevice.Bytes()}, protocol.AclAction_ACL_ACTION_DIAL)
				details := &testAclGrantDetails{
					details: map[string]*protocol.CanonicalActionDetail{},
					errs:    map[string]error{string(grantId): errors.New("no key here")},
				}
				if detail == opened {
					details.errs = nil
					details.details[string(grantId)] = &protocol.CanonicalActionDetail{TargetPort: 22, GrantDst: []string{aclTestDst(team.amirDevice) + ":tcp:22"}}
				}
				numbers := map[string]int{}
				before := aclEffectTestSide(t, team, team.world.compile(t), details, numbers)
				grants := ""
				if each.adds {
					grants = `, { "src": ["user:dana@team.example"], "dst": ["sidecar:` + team.amirDevice.String() + `"], "allow": ["dial"]` + each.ports + ` }`
				}
				team.world.setPolicy(t, aclEffectTestDocument(grants, each.asks))
				after := aclEffectTestSide(t, team, team.world.compile(t), details, numbers)
				effects, _ := aclPolicyEffects(aclEffectTestConfig(team), before, after, numbers, team.owner, aclTestNow.UnixMilli())
				told := false
				for _, effect := range effects {
					if effect.Kind != AclPolicyEffectReach || !slices.Contains(effect.Devices, team.danaFirst) && !slices.Contains(effect.Members, team.dana) {
						continue
					}
					told = effect.Gains == each.gains && slices.Equal(effect.Ports, each.told) && slices.Contains(effect.Members, team.dana) == each.whole
					if each.nothing || !told {
						t.Errorf("dana's first device is told %+v", *effect)
					}
				}
				if !told && !each.nothing {
					for _, effect := range effects {
						t.Logf("%+v", *effect)
					}
					t.Error("dana's first device is told nothing")
				}
			})
		}
	}
}

// What an approval gave beside a device to reach ends with its request rule too, and the person who saves is told what:
// a published name, a public socket and a repo by what a document calls them, an application's socket by its token path.
func TestAPolicysEffectsNameWhatAnApprovalGaveBesideDevices(t *testing.T) {
	team := newAclTeamWorld(t, aclEffectTestDocument("", true))
	notes := team.world.repo("notes", protocol.RepoKind_REPO_KIND_GENERAL, Id{})
	for name, each := range map[string]struct {
		target  *protocol.AclTarget
		actions []protocol.AclAction
		to      string
		does    []string
	}{
		"a published name": {target: &protocol.AclTarget{PublicName: "blog.eng"}, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH}, to: "dns:blog.eng", does: []string{"publish"}},
		"a public socket":  {target: &protocol.AclTarget{PublicName: "smtp/25/mx.eng"}, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN}, to: "sock:smtp/25/mx.eng", does: []string{"listen"}},
		"a repo": {target: &protocol.AclTarget{RepoId: notes.Bytes()}, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_READ, protocol.AclAction_ACL_ACTION_WRITE},
			to: "evs:notes", does: []string{"read", "write"}},
		"an application's socket": {target: &protocol.AclTarget{SocketTokens: [][]byte{team.world.tokenPath(t, "db")}}, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN},
			to: "sock:" + hex.EncodeToString(team.world.tokenPath(t, "db")), does: []string{"listen"}},
	} {
		team.world.setPolicy(t, aclEffectTestDocument("", true))
		stood := proto.Clone(team.world.statements).(*protocol.AclRows)
		aclEffectTestGrant(t, team, false, each.target, each.actions...)
		numbers := map[string]int{}
		before := aclEffectTestSide(t, team, team.world.compile(t), nil, numbers)
		if effects, _ := aclPolicyEffects(aclEffectTestConfig(team), before, aclEffectTestSide(t, team, team.world.compile(t), nil, numbers), numbers, team.owner, aclTestNow.UnixMilli()); len(effects) != 0 {
			t.Errorf("%s: the same document again changes %+v", name, *effects[0])
		}
		team.world.setPolicy(t, aclEffectTestDocument("", false))
		effects, _ := aclPolicyEffects(aclEffectTestConfig(team), before, aclEffectTestSide(t, team, team.world.compile(t), nil, numbers), numbers, team.owner, aclTestNow.UnixMilli())
		if !slices.ContainsFunc(effects, func(effect *AclPolicyEffect) bool {
			return !effect.Gains && effect.Kind == AclPolicyEffectResource && effect.To == each.to && slices.Equal(effect.Actions, each.does) && slices.Equal(effect.Devices, []Id{team.danaFirst})
		}) {
			t.Errorf("%s: nobody is told that %v on %s ends with the request rule", name, each.does, each.to)
		}
		team.world.statements = stood
	}
}

// An approval that names one agent and what it may spend gives a part of ssh alone: the rule that gives a person ssh to
// the device whole is told beside it.
func TestAPolicysEffectsTellTheWholeBesideAnApprovedPart(t *testing.T) {
	whole := aclPolicyEffectKeys([]AclResource{{Kind: AclResourceSubject, Subject: AclSelector{Kind: AclSelectorSidecar, Id: Id{1}}}}, []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH}, nil, false)
	if len(whole) != 1 {
		t.Fatalf("%d keys of a rule's ssh to one device", len(whole))
	}
	grant := &aclRule{row: &protocol.AclRule{RuleId: make([]byte, 32), Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)}, AgentLevel: 1}, sidecarTargets: []Id{{1}}}
	part := (&aclPolicyEffectGrant{allPorts: true}).keys(grant, nil, nil)
	if len(part) != 1 || part[0].text != whole[0].text || part[0].covers(whole[0]) || !whole[0].covers(part[0]) || part[0] == whole[0] {
		t.Errorf("%+v beside %+v", part, whole)
	}
}
