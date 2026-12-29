//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Which callers may take the member scope over ur daemon's own follower, by name, and no other: its team.read.* and
// member.review.* methods, its listing of the member's other devices, its search of the member's sessions, and its
// program.export and program.share methods, each once it checked the person's control session, an agent's start on another
// device, which the person approves, commands in the member's own enclaves (ssh_root_login_test.go), a person's links to
// their sessions there (harness_enclave_link_test.go), and a run that goes on there
// (harness_remote_continue_daemon_test.go). Everything else an app calls keeps the refusal it has where no member
// replica is registered.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// Another device's agents are neither listed, managed nor opened without a member replica. The daemon's own methods do
// so for the person alone, who unlocks the computer for a link (harness_device_link_daemon_test.go).
func TestMemberTeamScopeRefusesOtherDevicesWithoutAReplica(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	member, device := core.MemberReplica().follower.VerifiedState().SidecarRow(devices.local.device), strings.TrimPrefix(name, "device:")
	memberId, ok := configRowMember(member)
	if !ok {
		t.Fatal("the fixture has no member")
	}
	target, err := core.harnessDeviceTarget(t.Context(), core.CaptureMemberTeamScope, device)
	if err != nil || !core.deviceManagementAllowed(t.Context(), core.CaptureMemberTeamScope, target) {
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
	if core.deviceManagementAllowed(t.Context(), core.CaptureMemberTeamScope, target) {
		t.Error("a device's management is allowed")
	}
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	if view, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name}); view != nil || err == nil {
		t.Errorf("an agent opened on another device: %v", err)
	}
	if list, err := core.RemoteHarnessSnapshot(t.Context(), "", true); list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("the devices' agents, live: %v", err)
	}
	if count.Load() != 0 {
		t.Errorf("%d dials", count.Load())
	}
}

// An enclave's tools go past the scope on a computer that runs ur as they do in an app (owner decision 1664): what follows
// it asks whether the run is live again. They stop there for a device that was removed.
func TestMemberTeamScopeOfEnclaveToolsWithoutAReplica(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	testConsentRowsRepo(net, net.owner, "enclave tools vault", protocol.RepoKind_REPO_KIND_VAULT)
	core.settings = testDefaultSettings()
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
	if count := asked(); count < 2 {
		t.Fatalf("without one the run was asked %d times", count)
	}
	tablet := net.device("owner's tablet", net.ownerMemberId)
	net.admitDevice(net.owner, tablet, 0)
	net.mustPost(tablet, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if count := asked(); count != 1 {
		t.Fatalf("on a removed device the run was asked %d times", count)
	}
}

// The scope of a command in an enclave is the member's own, on a consented device that carries no tag: another member, a
// device that nobody took as theirs, an enclave's own sidecar, a removed device and one that was never enrolled have none.
func TestEnclaveCommandScopeIsTheMembersOwn(t *testing.T) {
	refused := func(what string, core *Sidecar, memberId Id) {
		t.Helper()
		if scope, err := core.captureEnclaveCommandScope(t.Context(), memberId); scope != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("%s has the scope of a command: %v", what, err)
		}
	}
	hosted := func(net *testEnclaveNet, device testConfigDevice) *Sidecar {
		t.Helper()
		core := newTestRemoteHarnessCore(t, net, device)
		testHostAsDaemon(t, core)
		return core
	}
	net := newTestEnclaveNet(t)
	own, minted, enclave := hosted(net, net.sponsorDevice), net.admitUnconsented("minted"), net.incarnation("agents")
	if scope, err := own.captureEnclaveCommandScope(t.Context(), net.member); err != nil || !scope.Current() {
		t.Fatalf("the member's own computer: %v", err)
	}
	refused("another member", own, net.ownerMemberId)
	refused("an enclave's own sidecar", hosted(net, enclave), net.member)
	refused("a device that was never enrolled", newTestSidecar(t), net.member)
	unconsented := hosted(net, minted)
	refused("a device that its member did not consent to", unconsented, net.member)
	net.consent(minted)
	if scope, err := unconsented.captureEnclaveCommandScope(t.Context(), net.member); err != nil || !scope.Current() {
		t.Fatalf("CONTROL FAILED: the device once its member consented: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	refused("a removed device", own, net.member)
}

// A program's export stops at the scope without a member replica: what follows it reads the vault's rights again. The
// daemon's own methods, which checked the person's control session, go past it there.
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
	readUnder := func(ctx context.Context) int {
		count = 0
		if source, err := core.programExportRead(ctx, NewId()); source != nil || err == nil {
			t.Fatal("a program nobody wrote was read")
		}
		return count
	}
	read := func() int { return readUnder(t.Context()) }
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
	if count := readUnder(withDaemonMemberTeamScope(t.Context())); count < 2 {
		t.Fatalf("for the daemon's own export the vault's rights were read %d times", count)
	}
}

// A share of a program with its history reads that history again as the approved share is written, so program.share has
// the scope that program.share.review had: without it the share a person approved is refused on a computer that runs ur.
// Taking a share back and narrowing one read no history and have none.
func TestProgramShareIsWrittenUnderItsReviewsScope(t *testing.T) {
	stop, called := errors.New("the scope is known"), ""
	scoped := map[string]bool{}
	for _, method := range programShareDaemonMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramShares, error) {
		scoped[called], _ = ctx.Value(daemonMemberTeamScopeKey{}).(bool)
		return nil, stop
	}, func(context.Context, *DaemonCall) bool { return false }) {
		called = method.Name
		for _, params := range []string{`{"program":"` + NewId().String() + `"}`, `{"review":"held"}`, `{"share":"made"}`} {
			call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: json.RawMessage(params), Confirmed: true}
			if _, err := method.Handler(t.Context(), call); errors.Is(err, stop) {
				break
			}
		}
	}
	if want := map[string]bool{DaemonMethodProgramShareReview: true, DaemonMethodProgramShare: true, DaemonMethodProgramUnshare: false,
		DaemonMethodProgramShareNarrow: false}; !maps.Equal(scoped, want) {
		t.Errorf("the scope of each method: %v, want %v", scoped, want)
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
		"captureDaemonMemberTeamScope": {"daemon_team_read.go", "harness_device_continue.go", "harness_remote_daemon.go", "harness_subagent_remote.go", "member_review_daemon.go", "member_team_scope.go", "session_search_member_daemon.go"},
		"captureEnclaveCommandScope":   {"enclave_tools.go", "harness_enclave_link.go", "harness_remote_continue.go", "harness_remote_control.go", "harness_remote_roster.go", "member_team_scope.go", "ssh_command_route.go"},
		"withDaemonMemberTeamScope":    {"member_team_scope.go", "program_export_daemon.go", "program_share_daemon.go"},
		"withMemberTeamScopeOf":        {"member_team_scope.go", "program_editor_review.go"},
		"memberTeamScopeCaptureOf":     {"member_team_scope.go", "program_export_sheet.go"},
		"memberTeamFollower":           {"member_team_scope.go"},
		"safetyApprovalSourceHere":     {"member_review_daemon.go", "safety_modes_native.go"},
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
