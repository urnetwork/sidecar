//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Turning a Team's own roles on (team_roles_on.go): the plan names the devices that pause, nobody plans or turns it on who
// may not turn a feature on or can't be told which devices pause, and in a browser the person's key confirms that plan.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The core answer of services that implement own roles, which lists the lacking sidecars of ids.
func testTeamRolesCore(ids ...Id) *SidecarSyncCore {
	lacking := &SidecarSyncCoreLacking{}
	for _, id := range ids {
		lacking.Sidecars = append(lacking.Sidecars, SidecarStatedAuthFeatures{SidecarId: id})
	}
	return &SidecarSyncCore{AuthFeatures: AuthFeatureTeamRoles, AuthFeaturesLacking: lacking}
}

// The plan lists the pausing devices in one order and files nothing. Other devices, or more than api lists, are another
// plan, and the same ones in another order are the same.
func TestTeamRolesOnPlanNamesThePausingDevices(t *testing.T) {
	team := newTestConfigTeam(t)
	one, two := testConfigId("tablet"), testConfigId("server")
	plan := func(core *SidecarSyncCore) *SidecarRolesOnPlan {
		t.Helper()
		turnOn, filed := testAuthFeatureTurnOn(team.log.State(), core, team.adminB.sidecarId, AuthFeatureTeamRoles)
		plan, err := teamRolesOnPlan(t.Context(), turnOn)
		if err != nil || len(*filed) != 0 || plan.On || plan.Digest == "" {
			t.Fatalf("the plan is %+v, %v, and filed %+v", plan, err, *filed)
		}
		return plan
	}
	both := plan(testTeamRolesCore(one, two))
	want := []Id{one, two}
	slices.SortFunc(want, Id.Cmp)
	if !slices.Equal(both.DeviceIds, want) {
		t.Errorf("the pausing devices are %v, want %v", both.DeviceIds, want)
	}
	if again := plan(testTeamRolesCore(two, one)); again.Digest != both.Digest {
		t.Error("another order of the same devices is another plan")
	}
	more := testTeamRolesCore(one, two)
	more.AuthFeaturesLacking.More = true
	for name, other := range map[string]*SidecarRolesOnPlan{"one device": plan(testTeamRolesCore(one)), "none": plan(testTeamRolesCore()), "more": plan(more)} {
		if other.Digest == both.Digest {
			t.Errorf("%s is the same plan as two", name)
		}
	}
}

// Nobody plans it who may not turn a feature on, before a verified state, on services that lack it, or while it isn't
// known which devices pause.
func TestTeamRolesOnPlanRefuses(t *testing.T) {
	team := newTestConfigTeam(t)
	state := team.log.State()
	unlisted := testTeamRolesCore()
	unlisted.AuthFeaturesLacking = nil
	for name, refused := range map[string]struct {
		state       *ConfigState
		core        *SidecarSyncCore
		sidecarId   Id
		implemented AuthFeature
		want        error
	}{
		"no state":         {core: testTeamRolesCore(), sidecarId: team.owner.sidecarId, implemented: AuthFeatureTeamRoles, want: ErrSidecarActNoAuthority},
		"no admin":         {state: state, core: testTeamRolesCore(), sidecarId: testConfigId("a stranger"), implemented: AuthFeatureTeamRoles},
		"an older release": {state: state, core: testTeamRolesCore(), sidecarId: team.owner.sidecarId, want: ErrAuthFeatureUnsupported},
		"older services":   {state: state, core: &SidecarSyncCore{}, sidecarId: team.owner.sidecarId, implemented: AuthFeatureTeamRoles, want: ErrAuthFeatureServicesLack},
		"offline":          {state: state, sidecarId: team.owner.sidecarId, implemented: AuthFeatureTeamRoles, want: ErrAuthFeatureServicesLack},
		"no list":          {state: state, core: unlisted, sidecarId: team.owner.sidecarId, implemented: AuthFeatureTeamRoles, want: ErrTeamRolesOnUnknown},
	} {
		turnOn, filed := testAuthFeatureTurnOn(refused.state, refused.core, refused.sidecarId, refused.implemented)
		plan, err := teamRolesOnPlan(t.Context(), turnOn)
		if err == nil || refused.want != nil && !errors.Is(err, refused.want) || plan != nil || len(*filed) != 0 {
			t.Errorf("%s: planned %+v, %v, want %v", name, plan, err, refused.want)
		}
	}
}

// A turning-on that no person confirmed signs nothing, whatever it names.
func TestTeamRolesOnNeedsThePerson(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed} {
		if err := world.core.TurnTeamRolesOn(t.Context(), "", origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("an act of origin %v: %v", origin, err)
		}
	}
	if err := world.core.TurnTeamRolesOn(context.Background(), "another plan", SidecarActConfirmed); err == nil {
		t.Error("a digest that names no plan turned it on")
	}
	if len(saver.asked) != 0 {
		t.Errorf("the person was asked for %v", saver.asked)
	}
}

// Where a browser's key confirms a save, the general way to turn a feature on refuses this one, which would file it
// without asking.
func TestTeamRolesOnHasNoWayAroundTheKey(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	args := &AuthFeatureTurnOnArgs{Feature: AuthFeatureTeamRoles, Confirmed: true}
	if _, err := world.core.TurnOnAuthFeature(t.Context(), args); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("in a browser: %v", err)
	}
	world.core.SetHarnessSavePresence(nil)
	if _, err := world.core.TurnOnAuthFeature(t.Context(), args); err == nil || errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("in an app: %v", err)
	}
	if len(saver.asked) != 0 {
		t.Errorf("the person was asked for %v", saver.asked)
	}
}
