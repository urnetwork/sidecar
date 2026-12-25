//go:build !ios_extension && !sidecar_http

// When a Team's addresses start to move with its roles (TeamAddressMoves; §7.9's Authorization features, §17.4's Role
// ranges): with a change of a role on an Owner's or Admin's device, once api lists no device of the team that could not
// read a move, in the same head and shown before it is signed. Synthetic values only.

package sidecar

import (
	"encoding/json"
	"slices"
	"testing"
)

// The team waits for each device that lacks moves, for the services and for an answer that lists them, and only an
// Owner's or Admin's device turns moves on.
func TestAddressMovesWaitForEveryDeviceOfTheTeam(t *testing.T) {
	team := newTestTeamRoleNet(t)
	member := team.person("cleo")
	state, owner := team.net.log.State(), team.net.owner.sidecarId
	every := AuthFeaturesImplemented()
	older, other := testConfigId("an older device"), testConfigId("another older device")
	core := func(services AuthFeature, more bool, sidecars ...SidecarStatedAuthFeatures) *SidecarSyncCore {
		return &SidecarSyncCore{AuthFeatures: services, AuthFeaturesLacking: &SidecarSyncCoreLacking{Sidecars: sidecars, More: more}}
	}
	for _, test := range []struct {
		name        string
		core        *SidecarSyncCore
		sidecarId   Id
		implemented AuthFeature
		ready       bool
		lacking     []Id
		more        bool
	}{
		{name: "every device can", core: core(every, false), sidecarId: owner, implemented: every, ready: true},
		{name: "a device lacks another feature alone", core: core(every, false, SidecarStatedAuthFeatures{SidecarId: older, AuthFeatures: AuthFeatureAddressMoves}), sidecarId: owner, implemented: every, ready: true},
		{name: "two devices cannot", core: core(every, false, SidecarStatedAuthFeatures{SidecarId: older, AuthFeatures: every &^ AuthFeatureAddressMoves}, SidecarStatedAuthFeatures{SidecarId: other}), sidecarId: owner, implemented: every, lacking: []Id{older, other}},
		{name: "more than are listed", core: core(every, true), sidecarId: owner, implemented: every, more: true},
		{name: "the services cannot", core: core(every&^AuthFeatureAddressMoves, false), sidecarId: owner, implemented: every},
		{name: "this release cannot", core: core(every, false), sidecarId: owner, implemented: every &^ AuthFeatureAddressMoves},
		{name: "no answer is current", sidecarId: owner, implemented: every},
		{name: "an answer that lists no devices", core: &SidecarSyncCore{AuthFeatures: every}, sidecarId: owner, implemented: every},
		{name: "a member's device", core: core(every, false), sidecarId: member.sidecarId, implemented: every},
	} {
		moves := teamAddressMovesAt(state, test.core, test.sidecarId, test.implemented)
		if moves.On || moves.Ready != test.ready || !slices.Equal(moves.LackingSidecarIds, test.lacking) || moves.LackingMore != test.more {
			t.Errorf("%s: %+v", test.name, moves)
		}
		answer := moves.Answer()
		if want := map[bool]string{true: TeamAddressMovesReady, false: TeamAddressMovesWaiting}[test.ready]; answer.State != want || !slices.Equal(answer.Devices, test.lacking) || answer.DevicesMore != test.more {
			t.Errorf("%s: answered %+v", test.name, answer)
		}
	}
	if (*TeamAddressMoves)(nil).Answer() != nil {
		t.Error("no answer reads as one")
	}
}

// A change of a role turns moves on in the head it lands the role in, once they are ready, beside whatever the network
// turned on before, and the digest a person confirms says so; a change while they are not, and one that takes the last
// role away, turns nothing on, and the plan of the last names no moves it would turn on.
func TestARoleChangeTurnsAddressMovesOn(t *testing.T) {
	team := newTestTeamRoleNet(t)
	team.person("cleo")
	plan := func(moves *TeamAddressMoves, change *TeamRoleChange) *TeamRolePlan {
		planned, err := planTeamRole(change, team.net.log.State(), team.tip(), team.view(), moves, team.planSave(team.head))
		if err != nil {
			t.Fatal(err)
		}
		return planned
	}
	add := func() *TeamRoleChange {
		return &TeamRoleChange{Name: "contractors", New: true, Range: "100.80.32.0/24", AddPeople: []string{"cleo@acme.example"}}
	}
	waiting, ready := plan(&TeamAddressMoves{}, add()), plan(&TeamAddressMoves{Ready: true}, add())
	if on := AuthFeature(waiting.Save.settings.GetAuthFeatures()); on&AuthFeatureAddressMoves != 0 {
		t.Errorf("a change while a device cannot turns on %s", on)
	}
	before := AuthFeature(waiting.Save.settings.GetAuthFeatures())
	if on := AuthFeature(ready.Save.settings.GetAuthFeatures()); on != before|AuthFeatureAddressMoves || ready.Digest == waiting.Digest {
		t.Errorf("a change once every device can turns on %s over %s, its digest the other's: %t", on, before, ready.Digest == waiting.Digest)
	}
	answer, err := TeamRolePlanAnswerOf(ready, nil)
	if err != nil {
		t.Fatal(err)
	}
	if encoded, _ := json.Marshal(answer.AddressMoves); string(encoded) != `{"state":"ready"}` {
		t.Errorf("the plan answers %s", encoded)
	}
	team.land(ready.Save.BaseHead, ready.Save)
	gone := plan(&TeamAddressMoves{Ready: true}, &TeamRoleChange{Name: "contractors", Remove: true})
	if on := AuthFeature(gone.Save.settings.GetAuthFeatures()); on != before|AuthFeatureAddressMoves {
		t.Errorf("after the last role %s are on", on)
	}

	team = newTestTeamRoleNet(t)
	team.person("cleo")
	team.land(team.head, plan(&TeamAddressMoves{}, add()).Save)
	gone = plan(&TeamAddressMoves{Ready: true}, &TeamRoleChange{Name: "contractors", Remove: true})
	if on := AuthFeature(gone.Save.settings.GetAuthFeatures()); on&AuthFeatureAddressMoves != 0 {
		t.Errorf("taking the last role away turns on %s", on)
	}
	if answer, err = TeamRolePlanAnswerOf(gone, nil); err != nil || answer.Previous == nil || answer.AddressMoves != nil {
		t.Errorf("taking the last role away says of moves %+v, %v", answer, err)
	}
	gone = plan(&TeamAddressMoves{}, &TeamRoleChange{Name: "contractors", Remove: true})
	if answer, err = TeamRolePlanAnswerOf(gone, nil); err != nil || answer.Previous == nil || answer.AddressMoves != nil {
		t.Errorf("taking the last role away while a device cannot move says %+v, %v", answer, err)
	}
}

// What a plan says of moves is what its save does: a role taken away turns them on while another is left to move to, and
// is planned as such, so the person confirms it with the role's end. The last role's end turns nothing on and says
// nothing of them, until they are on.
func TestARolesEndSaysWhetherItTurnsAddressMovesOn(t *testing.T) {
	for _, test := range []struct {
		name string
		// the team has a second role, which stays
		another bool
		moves   *TeamAddressMoves
		state   string
		on      bool
	}{
		{name: "one of two while a device cannot move", another: true, moves: &TeamAddressMoves{}, state: TeamAddressMovesWaiting},
		{name: "one of two once every device can", another: true, moves: &TeamAddressMoves{Ready: true}, state: TeamAddressMovesReady, on: true},
		{name: "one of two once addresses move", another: true, moves: &TeamAddressMoves{On: true}, state: TeamAddressMovesOn},
		{name: "the last while a device cannot move", moves: &TeamAddressMoves{}},
		{name: "the last once every device can", moves: &TeamAddressMoves{Ready: true}},
		{name: "the last once addresses move", moves: &TeamAddressMoves{On: true}, state: TeamAddressMovesOn},
	} {
		team := newTestTeamRoleNet(t)
		team.change(&TeamRoleChange{Name: "contractors", New: true, Range: "100.80.32.0/24"})
		if test.another {
			team.change(&TeamRoleChange{Name: "operators", New: true, Range: "100.80.33.0/24"})
		}
		plan, err := planTeamRole(&TeamRoleChange{Name: "contractors", Remove: true}, team.net.log.State(), team.tip(), team.view(), test.moves, team.planSave(team.head))
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		answer, err := TeamRolePlanAnswerOf(plan, nil)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		state := ""
		if answer.AddressMoves != nil {
			state = answer.AddressMoves.State
		}
		// a save turns on what the head it stands on did not hold
		if on := AuthFeature(plan.Save.settings.GetAuthFeatures())&AuthFeatureAddressMoves != 0; state != test.state || on != test.on {
			t.Errorf("%s goes: planned as %q, want %q, and turns moves on: %t, want %t", test.name, state, test.state, on, test.on)
		}
	}
}
