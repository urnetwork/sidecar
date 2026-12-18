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
	origin := start.origin()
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
