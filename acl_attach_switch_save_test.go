//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The switch for people's own Bot sessions as a save (acl_attach_switch.go; owner decision 1144), on a hosted Owner's
// device, and over ur daemon's methods (daemon_team_access.go).

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func testOwnSessions(t *testing.T, running *sidecar.Sidecar) string {
	t.Helper()
	access, err := running.TeamAccess()
	if err != nil {
		t.Fatal(err)
	}
	return access.OwnSessions
}

// The Owner turns it on and off, each by the digest of the plan they saw, and every reader takes the head. A digest of
// another plan, or of one that another save has passed, saves nothing, and neither does a call nobody confirmed.
func TestAclAttachSwitchSavesThePlanShown(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	if state := testOwnSessions(t, world.running); state != sidecar.AclAttachOff {
		t.Fatalf("a policy without the rule stands at %s", state)
	}
	for _, on := range []bool{true, false} {
		want := map[bool]string{true: sidecar.AclAttachOn, false: sidecar.AclAttachOff}[on]
		plan, err := world.running.PlanAclAttach(ctx, on)
		if err != nil {
			t.Fatal(err)
		}
		if plan.To != want || plan.Save == nil || len(plan.Added)+len(plan.Removed) != 1 {
			t.Fatalf("the plan: %+v", plan)
		}
		if _, err := world.running.SaveAclAttach(ctx, on, plan.Save.Digest, sidecar.SidecarActUnconfirmed); !errors.Is(err, sidecar.ErrSidecarActMode) {
			t.Errorf("unconfirmed: %v", err)
		}
		if _, err := world.running.SaveAclAttach(ctx, on, [32]byte{1}, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
			t.Errorf("another digest: %v", err)
		}
		if _, err := world.running.SaveAclAttach(ctx, !on, plan.Save.Digest, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
			t.Errorf("the other way by this digest: %v", err)
		}
		if _, err := world.running.SaveAclAttach(ctx, on, plan.Save.Digest, sidecar.SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.standing(world.running, world.network)
		if state := testOwnSessions(t, world.running); state != want {
			t.Errorf("after the save it stands at %s, not %s", state, want)
		}
		if again, err := world.running.PlanAclAttach(ctx, on); err != nil || again.Save != nil || again.From != again.To {
			t.Errorf("a switch that stands so already: %+v, %v", again, err)
		}
	}

	stale, err := world.running.PlanAclAttach(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	world.network.SaveAclPolicy([]byte(`{ "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ] }`),
		sidecartest.AclSaveMembers{})
	world.standing(world.running, world.network)
	if _, err := world.running.SaveAclAttach(ctx, true, stale.Save.Digest, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
		t.Errorf("over somebody else's save: %v", err)
	}
	if state := testOwnSessions(t, world.running); state != sidecar.AclAttachOff {
		t.Errorf("after the refusals it stands at %s", state)
	}
}

// The switch changes its one rule and nobody's name: whom the policy in force names stay whom it names, with no look at
// the member directory, somebody who has left among them, whose name the policy keeps until somebody edits it.
func TestAclAttachSwitchKeepsWhomThePolicyNames(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.network.MustLand(world.network.Sign(world.network.Owner(), bridge.SignedType_SIGNED_MEMBER_REVOKE, world.network.MemberRevoke(world.sam)))
	client := world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	before := testCarryBaseHead(t, world.configFollowWorld, world.network, client.State()).File(sidecar.ConfigHeadResolvePath)
	plan, err := world.running.PlanAclAttach(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Save == nil || len(plan.Save.Preview.Resolutions) != 0 {
		t.Fatalf("the plan: %+v", plan)
	}
	if _, err := world.running.SaveAclAttach(ctx, true, plan.Save.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	client = world.standing(world.running, world.network)
	after := testCarryBaseHead(t, world.configFollowWorld, world.network, client.State()).File(sidecar.ConfigHeadResolvePath)
	if len(before) == 0 || !bytes.Equal(before, after) {
		t.Error("the save changed whom the policy names")
	}
	if state := testOwnSessions(t, world.running); state != sidecar.AclAttachOn {
		t.Errorf("after the save it stands at %s", state)
	}
}

// A member whose role edits no policy sees where the switch stands and can't plan a change.
func TestAclAttachSwitchIsTheAdmins(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	member := world.network.AdmitMember(world.network.Owner(), "kim", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	// a computer of the member's own: the Owner's hosts the network already
	instance, err := world.net.StartInstance("kim's daemon", &sidecartest.TestInstanceArgs{Start: world.follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(world.network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	world.network.AdmitSidecar(world.network.Owner(), running.Identity(), member, 0)
	world.standing(running, world.network)
	if state := testOwnSessions(t, running); state != sidecar.AclAttachOff {
		t.Errorf("a member reads %s", state)
	}
	if plan, err := running.PlanAclAttach(t.Context(), true); !errors.Is(err, sidecar.ErrConfigWriterNotWriter) {
		t.Errorf("a member plans it: %+v, %v", plan, err)
	}
	if _, err := running.SaveAclAttach(t.Context(), true, [32]byte{}, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrConfigWriterNotWriter) {
		t.Errorf("a member saves it: %v", err)
	}
}

// The app of a remote daemon plans and saves it by the plan's digest. An agent, and what descends from a run, saves
// nothing.
func TestDaemonTurnsOwnSessionsForThePersonAlone(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	networkId := world.network.NetworkId()
	hosted := func() []sidecar.DaemonNetwork {
		return []sidecar.DaemonNetwork{{NetworkId: networkId, Sidecar: world.running}}
	}
	call := func(mode string, name string, params any, reply any) error {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range sidecar.DaemonTeamAccessMethods(hosted) {
			if method.Name != name {
				continue
			}
			answer, err := method.Handler(ctx, &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: mode, PeerPid: int64(os.Getpid())},
				NetworkId: networkId, Sidecar: world.running, Confirmed: method.Confirm && mode == sidecar.DaemonModeControl, Params: encoded})
			if err != nil {
				return err
			}
			if encoded, err = json.Marshal(answer); err != nil {
				t.Fatal(err)
			}
			return json.Unmarshal(encoded, reply)
		}
		t.Fatalf("no method %s", name)
		return nil
	}
	plan := &sidecar.DaemonTeamSessionsPlanReply{}
	if err := call(sidecar.DaemonModeControl, sidecar.DaemonMethodTeamSessionsPlan, &sidecar.DaemonTeamSessionsPlanParams{On: true}, plan); err != nil {
		t.Fatal(err)
	}
	if digest, err := hex.DecodeString(plan.Digest); err != nil || len(digest) != 32 || plan.From != sidecar.AclAttachOff || plan.To != sidecar.AclAttachOn ||
		len(plan.Added) != 1 || !strings.Contains(plan.Added[0], `"attach"`) || plan.PreviewOnly {
		t.Fatalf("the plan: %+v, %v", plan, err)
	}
	save := &sidecar.DaemonTeamSessionsSaveParams{On: true, Digest: plan.Digest}
	saved := &sidecar.DaemonTeamSessionsSaveReply{}
	for name, params := range map[string]any{sidecar.DaemonMethodTeamSessionsPlan: &sidecar.DaemonTeamSessionsPlanParams{On: true}, sidecar.DaemonMethodTeamSessionsSave: save} {
		if err := call(sidecar.DaemonModeMcp, name, params, saved); !errors.Is(err, sidecar.ErrSidecarActMode) {
			t.Errorf("an agent calls %s: %v", name, err)
		}
	}
	if err := call(sidecar.DaemonModeControl, sidecar.DaemonMethodTeamSessionsSave, &sidecar.DaemonTeamSessionsSaveParams{On: true}, saved); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
		t.Errorf("a save with no plan: %v", err)
	}
	if err := call(sidecar.DaemonModeControl, sidecar.DaemonMethodTeamSessionsSave, save, saved); err != nil || saved.N == 0 {
		t.Fatalf("the save: %+v, %v", saved, err)
	}
	world.standing(world.running, world.network)
	if state := testOwnSessions(t, world.running); state != sidecar.AclAttachOn {
		t.Errorf("after the save it stands at %s", state)
	}

	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := world.running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(ctx, &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "claude", ProcessId: process.Identity.Pid,
		ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	if err := call(sidecar.DaemonModeControl, sidecar.DaemonMethodTeamSessionsSave, save, saved); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Errorf("an agent's shell saves it: %v", err)
	}
}
