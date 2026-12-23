//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Which callers may take the member scope over ur daemon's own follower: its team.read.* and member.review.* methods, by
// name, and no other. Everything else an app calls keeps the refusal it has where no member replica is registered.

package sidecar

import (
	"context"
	"errors"
	"go/ast"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The enrollment as a daemon holds it, once the daemon's own form gives its scope there: a caller refused on core is
// refused for the missing replica, not for the fixture.
func requireTestDaemonMemberScope(t *testing.T, core *Sidecar, memberId Id) {
	t.Helper()
	testHostAsDaemon(t, core)
	if scope, err := core.captureDaemonMemberTeamScope(t.Context(), memberId); err != nil || !scope.Current() {
		t.Fatalf("the daemon's own form gave no scope: %v", err)
	}
	if scope, err := core.CaptureMemberTeamScope(t.Context(), memberId); scope != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a scope with no member replica: %v", err)
	}
}

// Another device's agents are neither listed, managed nor opened without a member replica, over the daemon's own
// methods too.
func TestMemberTeamScopeRefusesOtherDevicesWithoutAReplica(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	member, device := core.MemberReplica().follower.VerifiedState().SidecarRow(devices.local.device), strings.TrimPrefix(name, "device:")
	memberId, ok := configRowMember(member)
	if !ok {
		t.Fatal("the fixture has no member")
	}
	target, err := core.harnessDeviceTarget(t.Context(), core.CaptureMemberTeamScope, device)
	if err != nil || !core.deviceManagementAllowed(t.Context(), target) {
		t.Fatalf("the device with a member replica: %v", err)
	}
	if list, err := core.RemoteHarnessListForMember(t.Context(), memberId); err != nil || len(list.Harnesses) != 1 {
		t.Fatalf("the list with a member replica: %v", err)
	}
	requireTestDaemonMemberScope(t, core, memberId)

	if views, err := core.RemoteHarnessesForMember(t.Context(), memberId); views != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("the member's other devices: %v", err)
	}
	if list, err := core.RemoteHarnessListForMember(t.Context(), memberId); list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("the devices' agents: %v", err)
	}
	if _, err := core.harnessDeviceTarget(t.Context(), core.CaptureMemberTeamScope, device); !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("a device chosen to manage: %v", err)
	}
	if core.deviceManagementAllowed(t.Context(), target) {
		t.Error("a device's management is allowed")
	}
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	if view, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name}); view != nil || err == nil {
		t.Errorf("an agent opened on another device: %v", err)
	}
	remote := newHarnessDaemonRemote(func(context.Context, *DaemonCall) bool { return true }, nil, nil)
	call := &DaemonCall{Sidecar: core, Network: "example", NetworkId: *core.NetworkId(), SessionDone: make(chan struct{}),
		Hello: &DaemonHello{PeerPid: 12, Mode: DaemonModeControl}}
	if remote.rememberDevice(t.Context(), call, &HarnessRemoteParams{Operation: HarnessDeviceSelect, Body: []byte(`{"selector":"` + device + `"}`)}, &target) {
		t.Error("the daemon held a decision about another device")
	}
	if count.Load() != 0 {
		t.Errorf("%d dials", count.Load())
	}
}

// An enclave's tools stop at the scope without a member replica: what follows it asks whether the run is live again.
func TestMemberTeamScopeRefusesEnclaveToolsWithoutAReplica(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	testConsentRowsRepo(net, net.owner, "enclave tools vault", protocol.RepoKind_REPO_KIND_VAULT)
	core.settings = DefaultSidecarSettings()
	core.settings.Harness = DefaultHarnessSettings()
	store, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
		Self:      func() (Id, error) { return net.owner.sidecarId, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return NewMemberHarnessConfigAuthority(net.log.State()) },
		Vault:     func(Id) MemberHarnessConfigVault { return (&EvsClient{}).Repo(NewId()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, func(*Sidecar) (*sidecarModels, error) {
			return &sidecarModels{sidecar: core, enclaves: store}, nil
		}, nil),
	}))
	asked := func() int {
		count := 0
		tools, err := core.EnclaveTools(t.Context(), NewId(), NewId(), func(context.Context) bool {
			count += 1
			return true
		}, func(context.Context, RunTaintReason) error { return nil })
		if tools != nil || !errors.Is(err, ErrSidecarGateDenied) {
			t.Fatalf("the tools of an unknown run: %v", err)
		}
		return count
	}
	if count := asked(); count < 2 {
		t.Fatalf("with a member replica the run was asked %d times", count)
	}
	requireTestDaemonMemberScope(t, core, net.ownerMemberId)
	if count := asked(); count != 1 {
		t.Fatalf("without one the run was asked %d times", count)
	}
}

// A program's export stops at the scope without a member replica: what follows it reads the vault's rights again.
func TestMemberTeamScopeRefusesProgramExportWithoutAReplica(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	core, state := fixture.host, fixture.scope.state
	record, err := core.Record()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	record.Bind(nil, func() RecordAuthView {
		count += 1
		return NewRecordAuthView(state)
	})
	read := func() int {
		count = 0
		if source, err := core.programExportRead(t.Context(), NewId()); source != nil || err == nil {
			t.Fatal("a program nobody wrote was read")
		}
		return count
	}
	if count := read(); count < 2 {
		t.Fatalf("with a member replica the vault's rights were read %d times", count)
	}
	memberId, _ := configRowMember(state.SidecarRow(fixture.scope.owner.identity.SidecarId))
	requireTestDaemonMemberScope(t, core, memberId)
	if count := read(); count != 1 {
		t.Fatalf("without one the vault's rights were read %d times", count)
	}
	if _, err := core.programExportRead(t.Context(), NewId()); !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("an export without a member replica: %v", err)
	}
}

// The reviews an app opens in process are refused without a member replica, though the daemon's member.review.* methods
// open the same ones there.
func TestMemberTeamScopeRefusesInProcessReviewsWithoutAReplica(t *testing.T) {
	registerTestConfigAclCompiler(t)
	personal := newTestPersonalDisclosureWorld(t)
	requireTestDaemonMemberScope(t, personal.core, personal.memberId)
	if review, list, err := personal.core.OpenPersonalComputeDisclosureReview(t.Context(), personal.args("en")); review != nil || list != nil ||
		!errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("the person's disclosures: %v", err)
	}

	network := newTestNetworkDisclosureReview(t, false)
	requireTestDaemonMemberScope(t, network.core, network.net.ownerMemberId)
	identity := network.core.Identity()
	if review, list, err := network.core.CaptureNetworkDisclosureReview(t.Context(), identity.NetworkId, network.net.ownerMemberId,
		identity.Generation, "en"); review != nil || list != nil || !errors.Is(err, ErrNetworkDisclosureRefused) || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("the network's disclosures: %v", err)
	}

	core, _, net, scope := testMemberDeviceScope(t)
	requireTestDaemonMemberScope(t, core, net.ownerMemberId)
	if devices, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, net.ownerMemberId, net.owner.sidecarId); devices != nil ||
		!errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Errorf("the member's devices: %v", err)
	}
	if offers, err := scope.Devices(t.Context()); offers != nil || !errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Errorf("a review opened over the replica, read without it: %v", err)
	}

	approvals, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	if review, err := approvals.core.ReviewSafetyApprovalSettings(t.Context(), approvals.config.networkId, approvals.config.ownerMemberId,
		safetyApprovalModeAsk, "en"); review != nil || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Errorf("the automatic approvals: %v", err)
	}
}

// Only the daemon's own reads name the forms that work without a member replica.
func TestDaemonMemberScopeIsNamedByTheDaemonAlone(t *testing.T) {
	want := map[string][]string{
		"captureDaemonMemberTeamScope": {"daemon_team_read.go", "harness_remote_daemon.go", "member_review_daemon.go", "member_team_scope.go"},
		"memberTeamFollower":           {"member_team_scope.go"},
		"safetyApprovalSourceHere":     {"member_review_daemon.go", "safety_modes.go", "safety_modes_review.go"},
	}
	found := map[string]map[string]bool{}
	for goFile, file := range parseRootFiles(t) {
		if strings.HasSuffix(goFile, "_test.go") {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if name, ok := node.(*ast.Ident); ok && want[name.Name] != nil {
				if found[name.Name] == nil {
					found[name.Name] = map[string]bool{}
				}
				found[name.Name][goFile] = true
			}
			return true
		})
	}
	for name, files := range want {
		if named := slices.Sorted(maps.Keys(found[name])); !slices.Equal(named, files) {
			t.Errorf("%s is named in %v, want %v", name, named, files)
		}
	}
}
