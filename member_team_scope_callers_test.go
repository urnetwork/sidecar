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
	// a person's own ur harness ls lists the device, and opens no link to it however live it reads
	for _, live := range []bool{false, true} {
		if list, err := core.DaemonHarnessSnapshot(t.Context(), "", live); err != nil || len(list.Harnesses) != 1 || list.Harnesses[0].Id != name || list.Harnesses[0].Live {
			t.Errorf("the person's own list, live %t: %v, %v", live, list, err)
		}
	}
	if count.Load() != 0 {
		t.Errorf("%d dials", count.Load())
	}
}

// THR-1, THR-16. A thread of the member's own enclave says which one, and the person's choice on it goes there, with no
// member replica as with one: ur threads and the desktop's app read them over ur daemon. Another device of the member's
// and another member's enclave have no such name.
func TestMemberTeamScopeNamesAThreadsEnclaveWithoutAReplica(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	enclave, incarnation := NewEnclaveId(), net.incarnation("studio incarnation 3")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclave))
	other, otherDevice := net.consentedMember("another sponsor")
	foreign := net.incarnation("another member's incarnation")
	net.mustPost(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(foreign, other, NewEnclaveId()))
	desktop := net.admitRemoteHarnessDevice("desktop")
	errDialed := errors.New("the fixture was dialed")
	dialed, unread := []string{}, false
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			if unread {
				return nil, errRemoteHarnessUnread
			}
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclave, SidecarId: incarnation.sidecarId, Incarnation: 3, State: "running"}}, nil
		},
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) { return nil, nil },
		Manage: func(_ context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			dialed = append(dialed, target.Name)
			return nil, errDialed
		},
		launch: func(context.Context, *harnessAgent, RemoteHarnessTarget) (*HarnessRemoteSession, error) {
			return nil, errDialed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	threads := &harnessSidecarThreads{sidecar: core}
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: core}}
	// harness_run with on, from a session under ur mcp (DESIGN-MCP §51.11): what it names, or why there is none
	helper := func(on string) string {
		target, _, err := harness.remoteSubagentTarget(t.Context(), on)
		var refused *HarnessRemoteSubagentError
		if errors.As(err, &refused) {
			return refused.Code
		}
		if err != nil {
			t.Fatalf("a helper on %s: %v", on, err)
		}
		return target.Name
	}
	appHelpers := map[string]string{"desktop": "", "device:" + desktop.sidecarId.String(): ""}
	for _, replica := range []bool{true, false} {
		if !replica {
			requireTestDaemonMemberScope(t, core, net.member)
		}
		for on, want := range map[string]string{"enclave:studio": "enclave:studio", "enclave:sudio": HarnessRemoteSubagentUnknown,
			net.sponsorDevice.sidecarId.String(): HarnessRemoteSubagentHere} {
			if got := helper(on); got != want {
				t.Errorf("with a member replica %t, a helper on %s: %s, want %s", replica, on, got, want)
			}
		}
		// the person approves the start itself, so a computer that runs ur names another device as an app does
		for on, want := range appHelpers {
			if got := helper(on); replica {
				appHelpers[on] = got
			} else if got != want {
				t.Errorf("with no member replica, a helper on %s: %s, want %s as in an app", on, got, want)
			}
		}
		// an enclave that can't be looked up now is not one that the person doesn't have
		unread = true
		if got := helper("enclave:studio"); got != HarnessRemoteSubagentUnavailable {
			t.Errorf("with a member replica %t, a helper in the enclave while the enclaves can't be read: %s, want %s", replica, got, HarnessRemoteSubagentUnavailable)
		}
		unread = false
		for device, want := range map[Id]string{incarnation.sidecarId: "studio", foreign.sidecarId: "", desktop.sidecarId: ""} {
			if name := threads.threadEnclaveName(t.Context(), device); name != want {
				t.Errorf("with a member replica %t, a thread's enclave is named %q, want %q", replica, name, want)
			}
		}
		dialed = nil
		if _, err := threads.threadAct(t.Context(), incarnation.sidecarId, NewId(), &HarnessRemoteThread{Run: NewId(), Choice: &ThreadChoice{}}); !errors.Is(err, errDialed) ||
			!slices.Equal(dialed, []string{"enclave:studio"}) {
			t.Errorf("with a member replica %t, a choice on the enclave's thread dialed %q: %v", replica, dialed, err)
		}
	}
	dialed = nil
	if _, err := threads.threadAct(t.Context(), desktop.sidecarId, NewId(), &HarnessRemoteThread{Run: NewId(), Choice: &ThreadChoice{}}); err == nil || len(dialed) != 0 {
		t.Errorf("with no member replica, a choice on another device's thread dialed %q: %v", dialed, err)
	}
}

// An enclave's tools go past the scope on a computer that runs ur as they do in an app (owner decision 1664): what follows
// it asks whether the run is live again. They stop there for a device that was removed, and once the daemon's generation has
// ended.
func TestMemberTeamScopeOfEnclaveToolsWithoutAReplica(t *testing.T) {
	for end, over := range map[string]func(core *Sidecar, net *testConfigNet){
		"a removed device": func(_ *Sidecar, net *testConfigNet) {
			tablet := net.device("owner's tablet", net.ownerMemberId)
			net.admitDevice(net.owner, tablet, 0)
			net.mustPost(tablet, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		},
		"an ended generation": func(core *Sidecar, _ *testConfigNet) { core.generationRefused(core.Identity().Generation) },
	} {
		t.Log(end)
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
		if scope, err := core.captureEnclaveCommandScope(t.Context(), net.ownerMemberId); err != nil || !scope.Current() {
			t.Fatalf("the scope behind a command or a continued run in an enclave: %v", err)
		}
		over(core, net)
		if count := asked(); count != 1 {
			t.Fatalf("with %s the run was asked %d times", end, count)
		}
		if scope, err := core.captureEnclaveCommandScope(t.Context(), net.ownerMemberId); scope != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Fatalf("the scope with %s: %v", end, err)
		}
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

// The names behind which the daemon's form stands, and an agent's own list there: another device is left out of it.
func TestRemoteHarnessScopeWithoutAReplica(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	memberId, ok := configRowMember(core.MemberReplica().follower.VerifiedState().SidecarRow(devices.local.device))
	if !ok {
		t.Fatal("the fixture has no member")
	}
	if list, _, _, err := core.remoteHarnessTargets(t.Context(), ""); err != nil || len(list.Harnesses) != 1 || list.Harnesses[0].Id != name {
		t.Fatalf("an agent's list with a member replica: %v", err)
	}
	dials := count.Load()
	requireTestDaemonMemberScope(t, core, memberId)
	for selected, want := range map[string]string{"enclave:studio": "enclave:studio", "": remoteHarnessEnclavesAlone} {
		capture, reads := core.internalHarnessScope(selected)
		if scope, err := capture(t.Context(), memberId); err != nil || !scope.Current() || reads != want {
			t.Errorf("the scope behind %q, which selects %q: %v", selected, reads, err)
		}
	}
	capture, _ := core.internalHarnessScope(name)
	if scope, err := capture(t.Context(), memberId); scope != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("the scope behind another device: %v", err)
	}
	if list, _, _, err := core.remoteHarnessTargets(t.Context(), name); list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("another device named by an agent: %v", err)
	}
	list, targets, _, err := core.remoteHarnessTargets(t.Context(), "")
	if err != nil || len(list.Harnesses) != 0 || len(targets) != 0 || !slices.Contains(list.NotBuilt, "devices") {
		t.Errorf("an agent's list without one: %v, %v", list, err)
	}
	if session, err := core.openRemoteHarness(t.Context(), name, Id{}); session != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Errorf("another device opened: %v", err)
	}
	if count.Load() != dials {
		t.Errorf("%d dials", count.Load()-dials)
	}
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
		"captureDaemonMemberTeamScope": {"daemon_team_agents.go", "daemon_team_read.go", "harness_device_continue.go", "harness_remote_daemon.go", "harness_subagent_remote.go", "member_review_daemon.go", "member_team_scope.go", "session_search_member_daemon.go"},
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
