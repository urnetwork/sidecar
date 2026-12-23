//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// The enclave tests use synthetic admissions and a container double.
// No provider, network or real process is needed.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The host and the restored verifier agree about the precise sponsor,
// island signer and expiry. Only the sponsor's share store is visible.
func TestEnclaveServesSponsorsShares(t *testing.T) {
	net := newTestEnclaveNet(t)
	vault, enclave := NewId(), NewId()
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	runner := net.incarnation("share runner")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(runner, net.member, enclave))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		at := time.UnixMilli(phase.state.TimeMs())
		ref := StorageStoreRef{Mode: StorageModeIsland, HolderId: &net.sponsorDevice.sidecarId}
		scope, err := programEnclaveScope(phase.state, at, enclave, runner.sidecarId, ref)
		if err != nil || scope.memberId != net.member || scope.vaultId != vault {
			t.Fatalf("%s: scope %v, %v", phase.name, scope, err)
		}
		auth := newConfigRecordAuth(phase.state, at)
		if !scope.permitsEntry(auth, net.sponsorDevice.sidecarId) || scope.permitsEntry(auth, runner.sidecarId) ||
			scope.permitsEntry(auth, NewId()) {
			t.Fatal("the untagged sponsor alone may launch an attended entry")
		}
		bad := func(at time.Time, name, device Id, store StorageStoreRef) {
			t.Helper()
			if _, err := programEnclaveScope(phase.state, at, name, device, store); err == nil {
				t.Fatal("retained a withdrawn sponsor or changed runner")
			}
		}
		bad(at, NewId(), runner.sidecarId, ref)
		bad(at, enclave, net.sponsorDevice.sidecarId, ref)
		bad(time.UnixMilli(phase.state.SidecarRow(runner.sidecarId).GetNotAfter()), enclave, runner.sidecarId, ref)
		other := NewId()
		ref.HolderId = &other
		bad(at, enclave, runner.sidecarId, ref)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source := &programShareSidecarSource{incarnation: &programEnclaveBinding{ctx: ctx}}
	if _, err := source.Shares(t.Context()); !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("after departure: %v", err)
	}
	if _, err := source.Frozen(t.Context(), nil); !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("frozen bytes after departure: %v", err)
	}
}

// Run a claimed occurrence through the enclave-profile Harness. No
// local-profile entry or child may execute in the daemon's namespaces.
func TestEnclaveRunsItsSchedules(t *testing.T) {
	program := testRunProgram(true)
	program.Inputs = nil
	for i := range program.Agents {
		program.Agents[i].Spec.Profile = HarnessProfileEnclave
	}
	world := newTestProgramRunWorld(t, program, nil)
	world.harness.container = newTestHarnessBashContainer()
	local := program.Agents[0].Spec
	local.Profile = HarnessProfileLocal
	var refusal *ProgramRunRefusedError
	if err := world.harness.programAgentCheck(t.Context(), &local); !errors.As(err, &refusal) || refusal.Code != ProgramRunRefusedProfile {
		t.Fatal("local agent on enclave", err)
	}
	start, _, _ := testScheduledExecution(t)
	digest, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	start.Version.Program = program
	start.Approval.Schedule.ProgramId = program.Id
	start.Approval.Schedule.ManifestSha256 = ProgramSha256(digest)
	start.Approval.Tools = nil
	start.Approval.RunBudget.Amount = 2 * harnessRunBudgetTestWorstCase
	start.Approval.MonthBudget.Amount = start.Approval.RunBudget.Amount
	for i, agent := range program.Agents {
		start.Approval.Agents[i] = &ProgramStandingAgent{Name: agent.Spec.Name, Model: agent.Spec.Model, Label: "local"}
	}
	origin := testScheduledSingleWorker(start)
	origin.clock = world.clock
	world.run.sources.Program = func(ctx context.Context, id Id) (*ProgramVersion, error) {
		if id != program.Id {
			return nil, ErrProgramNotFound
		}
		return start.Version, nil
	}
	world.router.script(harnessTextCall("Drafted."))
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := world.run.StartScheduled(origin.bind(ctx), start); err != nil {
		t.Fatal(err)
	}
	if len(world.router.made()) != 1 || len(testProgramRunNodes(world.harnessTestWorld, start.RunId)) == 0 {
		t.Fatal("no work in the claimed run")
	}
	if err := world.run.StartScheduled(origin.bind(ctx), start); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("accepted the same claim twice", err)
	}
}

// Check the registry as well as dispatch so a new product method cannot
// accidentally open another route for the agents' container.
func TestContainerSocketHasNoProgramMethod(t *testing.T) {
	enclaveContainerSocketMethods.stateLock.Lock()
	defer enclaveContainerSocketMethods.stateLock.Unlock()
	for mode, methods := range enclaveContainerSocketMethods.modeNames {
		for _, method := range methods {
			if strings.HasPrefix(method, "program.") {
				t.Fatalf("registered %s on %s", method, mode)
			}
		}
	}
}

// Even a confirmed-looking CLI request never reaches a handler.
func TestUrProgramRefusedInsideContainer(t *testing.T) {
	test := newEnclaveSocketTest(t, nil, nil)
	session, refusal := test.open(enclaveSocketTestPeer(enclaveSocketTestRelay), map[string]any{"mode": DaemonModeControl})
	if refusal != "" {
		t.Fatal(refusal)
	}
	for i, method := range []string{DaemonMethodProgramRun, DaemonMethodProgramShow, "program.share", "program.schedule", "program.trust"} {
		session.send(i+1, method, map[string]any{"confirmed": true})
		if _, code := session.answer(); code != daemonRpcMethodNotFound {
			t.Fatalf("%s answered %d", method, code)
		}
	}
	if len(test.host.dispatched) != 0 {
		t.Fatal("container reached daemon control")
	}
}

// A spent launch key stays spent after a crash or a second management link.
func TestProgramEnclaveEntryClaim(t *testing.T) {
	store := testWorkPlanReminderRegistryStore(t)
	key := ProgramSha256{4}
	binding := &programEnclaveBinding{}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- binding.claimEntry(store, key) }()
	}
	a, b := <-results, <-results
	if (a == nil) == (b == nil) {
		t.Fatal("one key must admit exactly one concurrent entry")
	}
	reopened := &programEnclaveBinding{}
	if reopened.claimEntry(store, key) == nil || reopened.claimEntry(store, ProgramSha256{}) == nil {
		t.Fatal("accepted a reused or empty launch key")
	}
	reopened.ending.Store(true)
	if reopened.claimEntry(store, ProgramSha256{3}) == nil {
		t.Fatal("departed incarnation accepted a fresh key")
	}
}

// A parentless request carries only checked inputs and exact identities.
// A changed version with the same contents is still a different entry.
func TestProgramEnclaveEntryRefusals(t *testing.T) {
	program := testRunProgram(true)
	program.Inputs = nil
	digest, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	request := &programEnclaveEntry{
		program: program.Id, version: NewId(), manifest: ProgramSha256(digest), effect: ProgramSha256{2},
	}
	makeCommand := func() *HarnessRpcCommand {
		t.Helper()
		cmd, err := request.command("entry")
		if err != nil {
			t.Fatal(err)
		}
		cmd.Origin = HarnessPersonOrigin()
		return cmd
	}
	parsed, err := parseProgramEnclaveEntry(makeCommand())
	version := &ProgramVersion{Program: program, EntryId: request.version}
	if err != nil || !parsed.matches(version) {
		t.Fatal("refused a checked definition")
	}
	version.EntryId = NewId()
	if parsed.matches(version) {
		t.Fatal("accepted a new version")
	}
	version.EntryId = request.version
	program.Agents[0].Spec.Instructions = "Changed."
	if parsed.matches(version) {
		t.Fatal("accepted a new manifest")
	}
	for _, field := range []string{"parent", "agent", "spec", "schedule", "program", "version", "inputs", "manifest_sha256", "effect_key"} {
		cmd := makeCommand()
		if err := cmd.SetField(field, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := parseProgramEnclaveEntry(cmd); err == nil {
			t.Errorf("accepted invalid field %s", field)
		}
	}
	for _, origin := range []*HarnessOrigin{nil, HarnessRunOrigin(NewId(), NewId(), false)} {
		cmd := makeCommand()
		cmd.Origin = origin
		if _, err := parseProgramEnclaveEntry(cmd); err == nil {
			t.Fatal("accepted a non-person origin")
		}
	}
	line := []byte(`{"id":"entry","type":"ur_launch_agent","program":"1023456789abcdef0123456789abcdef","inputs":{"a":"one","a":"two"}}`)
	if _, _, err := ParseHarnessRpcCommand(line); !errors.Is(err, ErrHarnessRpcMalformed) {
		t.Fatal("accepted ambiguous input")
	}
}

// The enclave claims a template's run on its own scheduler and answers with that claim. An input, an untrusted copy, an
// ordinary program or a binding with no scheduler claims nothing.
func TestProgramEnclaveTemplateEntry(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	entry := &programEnclaveEntry{program: version.Program.Id, version: version.EntryId, inputs: map[string]string{}}
	claim := &programPersonalStart{schedule: version.Program.Template.Selection.ScheduleId, run: NewId()}
	asked, proved := 0, 0
	binding := &programEnclaveBinding{personal: func(ctx context.Context, program Id, control func(context.Context) error) (*programPersonalStart, error) {
		asked++
		if program != version.Program.Id {
			return nil, ErrProgramScheduleRefused
		}
		return claim, control(ctx)
	}}
	control := func(context.Context) error {
		proved++
		return nil
	}
	result, err := binding.startTemplate(t.Context(), entry, version, control)
	if err != nil || result.Run != claim.run || !result.startedOf(version.Program) || asked != 1 || proved != 1 {
		t.Fatalf("the claim answered %+v %v after %d proofs", result, err, proved)
	}
	untrusted := *version.Program
	untrusted.Trusted = false
	withInput := *entry
	withInput.inputs = map[string]string{"goal": "all"}
	for name, start := range map[string]func() error{
		"input": func() error {
			_, err := binding.startTemplate(t.Context(), &withInput, version, control)
			return err
		},
		"untrusted": func() error {
			_, err := binding.startTemplate(t.Context(), entry, &ProgramVersion{Program: &untrusted, EntryId: version.EntryId}, control)
			return err
		},
		"ordinary program": func() error {
			_, err := binding.startTemplate(t.Context(), entry, &ProgramVersion{Program: testRunProgram(true), EntryId: version.EntryId}, control)
			return err
		},
		"no scheduler": func() error {
			_, err := (&programEnclaveBinding{}).startTemplate(t.Context(), entry, version, control)
			return err
		},
	} {
		if err := start(); !errors.Is(err, ErrProgramScheduleRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if asked != 1 {
		t.Fatalf("a refusal asked for %d claims", asked-1)
	}
}

// A verified link with list access alone cannot exercise the operation,
// and a generic caller never sends a launch, even on the right link.
func TestProgramEnclaveManagementEntry(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		program := testRunProgram(false)
		for index := range program.Agents {
			program.Agents[index].Spec.Profile = HarnessProfileEnclave
		}
		world := newTestProgramRunWorld(t, program, nil)
		world.harness.container = newTestHarnessBashContainer()
		world.router.script(harnessTextCall("Received."))
		header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
		caller, receiver := NewHarnessAttachPipe(header, nil)
		check := func(ctx context.Context, link HarnessAttachLink, peer Id) error {
			if peer != header.SidecarId || (link != caller && link != receiver) {
				return ErrHarnessRpcRefused
			}
			return ctx.Err()
		}
		request := &programEnclaveEntry{program: program.Id, version: NewId(), effect: ProgramSha256{1}, inputs: testRunInputs()}
		digest, err := ProgramManifestSha256(program)
		if err != nil {
			t.Fatal(err)
		}
		request.manifest = ProgramSha256(digest)
		version := &ProgramVersion{Program: program, EntryId: request.version}
		store := testWorkPlanReminderRegistryStore(t)
		binding := &programEnclaveBinding{}
		started := make(chan Id, 1)
		world.harness.programEntry = func(ctx context.Context, peer Id, cmd *HarnessRpcCommand, authorized func(context.Context) error) (*HarnessRpcResponse, error) {
			entry, err := parseProgramEnclaveEntry(cmd)
			if err != nil || peer != header.SidecarId || !entry.matches(version) || authorized(ctx) != nil || binding.claimEntry(store, entry.effect) != nil {
				return nil, ErrHarnessRpcRefused
			}
			result, err := world.run.Start(ctx, &ProgramRunArgs{Program: entry.program, Inputs: entry.inputs, Confirmed: true, recheck: authorized})
			if err != nil {
				return nil, err
			}
			started <- result.Agent
			return NewHarnessRpcSuccess(cmd.Id, cmd.Type, result)
		}
		done := make(chan error, 1)
		go func() {
			done <- world.harness.serveRemoteAttach(t.Context(), &HarnessRemoteSessionArgs{
				Link: receiver, Authorize: check, enclaveEntry: allowed,
			}, Id{}, nil)
		}()
		session, err := newHarnessRemoteEndpoint(t.Context(), &HarnessRemoteSessionArgs{Link: caller, Authorize: check, enclaveEntry: allowed}, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close(); <-done })
		cmd, err := request.command("first")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.Call(t.Context(), cmd); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatal("public Call sent a launch")
		}
		reply, err := session.call(t.Context(), cmd, HarnessRpcLaunchAgent)
		if err != nil || reply.Success != allowed {
			t.Fatalf("allow %t: %v, %v", allowed, reply, err)
		}
		if !allowed {
			world.nothingStarted(t, "a list-only grant")
			continue
		}
		agent := world.idle(t, <-started)
		if !agent.Run().Tainted() || len(world.router.made()) != 1 {
			t.Fatal("entry did not run exactly once under original trust")
		}
		retry, err := request.command("second")
		if err != nil {
			t.Fatal(err)
		}
		if reply, err := session.call(t.Context(), retry, HarnessRpcLaunchAgent); err != nil || reply.Success {
			t.Fatal("replayed the same effect under a new call id")
		}
	}
}
