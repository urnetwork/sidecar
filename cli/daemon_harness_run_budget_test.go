//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// harness-run-budget-accounting through ur harness (DESIGN-COMPUTE §7.4's turn cap, Q-HARN-32; the root's
// harness_run_budget.go): the person opens weak agents with ur harness --run-budget on the daemon's own Harness, whose
// hosted writer holds each priced call against the run's budget in its real budget ledger, and computetest's scripted
// model answers as the measured weak direct model behind INFER's own router, on daemon_harness_test.go's world.
// A budgeted weak run goes past strong's per-prompt cap to the weak backstop; one with no budget keeps strong's cap; a
// run whose next call would pass its budget's room is refused at admission, before the provider; and after the writer
// restarts, the reopened run resumes with the room it had left, which takes one more call and refuses the next.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

const (
	// strong's per-prompt cap on the writer, below the weak backstop
	testHarnessRunBudgetStrongCap = 2
	// the weak backstop on the writer
	testHarnessRunBudgetBackstop = 6
	// what each scripted call charges, in nano-USD
	testHarnessRunBudgetCharge = uint64(600_000_000)
	// room for three calls and a fourth's worst case, not a fifth's (testHarnessRunBudgetWorstCase)
	testHarnessRunBudgetTightUsd      = "3.40"
	testHarnessRunBudgetTightNanoUsd  = uint64(3_400_000_000)
	testHarnessRunBudgetAmpleUsd      = "100.00"
	testHarnessRunBudgetAmpleNanoUsd  = uint64(100_000_000_000)
	testHarnessRunBudgetCancelledNote = "an empty line to cancel"
)

// The worst case of a call on testHarnessStrengthCatalog's models (§9.7): the whole window at the input price and the
// most output at the output price, in nano-USD, 1,277,952,000.
func testHarnessRunBudgetWorstCase() uint64 {
	model := testHarnessStrengthCatalog().Models[0]
	sum := uint64(model.ContextWindow)*uint64(model.InputNanoUsdPerMillion) + uint64(model.MaxOutput)*uint64(model.OutputNanoUsdPerMillion)
	return (sum + 999_999) / 1_000_000
}

func TestDaemonHarnessWeakRunBudgetThroughUrHarness(t *testing.T) {
	worstCase := testHarnessRunBudgetWorstCase()
	// the tight budget admits a fourth call and refuses a fifth; a fresh budget would admit four calls
	if tight := testHarnessRunBudgetTightNanoUsd; tight-3*testHarnessRunBudgetCharge < worstCase ||
		worstCase <= tight-4*testHarnessRunBudgetCharge {
		t.Fatalf("the tight budget %d does not stop at the fifth call of worst case %d", tight, worstCase)
	}
	fake, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "harness-run-budget"})
	if err != nil {
		t.Fatal(err)
	}
	measured := testHarnessStrengthSignedPolicy(t, fake, 1, testHarnessStrengthWeakPin, true)
	policy := &testHarnessStrengthPolicy{clock: fake.Clock(), policy: measured}
	model, err := computetest.NewScriptedModel(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := &testHarnessStrengthPath{model: model}
	sources := testHarnessStrengthSources{}
	answer := testHarnessStrengthCatalog()
	restoreRouter, err := sidecar.SetHarnessVaultTestRouter(func() (sidecar.InferRouter, error) {
		return sidecar.NewInferRemoteRouterForTest(&sidecar.InferRemoteRouterForTestArgs{
			Router: &sidecar.InferRouterForTestArgs{
				Manifest: model.Manifest(),
				Sources: &sidecar.InferCheckSources{Policy: policy, ModelsKey: sources, ComputeBlock: sources, Budgets: sources,
					Acknowledgments: sources, Marks: sources},
			},
			Catalog: func(ctx context.Context) (*protocol.InferCatalogAnswer, error) {
				return proto.CloneOf(answer), nil
			},
			Policy: policy.PolicyCurrent,
			Paths:  map[sidecar.InferCatalogKind]sidecar.InferRemotePath{sidecar.InferCatalogKindDirect: path},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreRouter)
	restorePosters := []func(){}
	t.Cleanup(func() {
		for _, restore := range restorePosters {
			restore()
		}
	})

	world, engines, writer := newDaemonHarnessStrengthWorldWith(t, func(harness *sidecar.HarnessSettings) {
		harness.MaxTurnCount = testHarnessRunBudgetStrongCap
		harness.WeakMaxTurnCount = testHarnessRunBudgetBackstop
	})
	networkId := world.networks[0].NetworkId()
	var harness *sidecar.Harness
	// Settle the agents and close the current writer before testing cancels the world and the engine services
	// unregister.
	settle := func(harness *sidecar.Harness) {
		ctx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
		defer cancel()
		for _, agent := range harness.Agents() {
			agent.Abort()
			if err := agent.WaitForIdle(ctx); err != nil {
				t.Errorf("agent %s did not settle before the writer closed: %v", agent.Name(), err)
			}
		}
		// the recorder observes work updates: the last one publishes on the fixture clock before Harness.Close joins
		// its delivery
		world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval)
	}
	defer func() {
		if harness != nil {
			settle(harness)
		}
		ctx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
		defer cancel()
		if err := writer.CloseAndWait(ctx); err != nil {
			t.Errorf("the writer did not close: %v", err)
		}
	}()
	memberId := world.networks[0].Owner().MemberId
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &memberId,
	}); err != nil {
		t.Fatal(err)
	}
	// the fixture's sequencer takes the device's signed agent repository declarations, and its record writes directly
	prepare := func(device *sidecar.Sidecar) {
		t.Helper()
		restore, err := sidecar.SetHarnessVaultTestStatementPoster(device, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
			create, ok := body.(*protocol.RepoCreate)
			if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok ||
				(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
				return errors.New("the fixture only files its member's agent repository creation statements")
			}
			create = proto.CloneOf(create)
			_, err := engines.PostStatement(ctx, device, kind, func(header *bridge.StatementHeader) proto.Message {
				create.Header = header
				return create
			})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		restorePosters = append(restorePosters, restore)
		record, err := device.Record()
		if err != nil {
			t.Fatal(err)
		}
		if err := record.PrepareDirectWrites(world.ctx); err != nil {
			t.Fatal(err)
		}
	}
	prepare(writer)
	// the reserved config repository holds the native agents' label key
	configId, err := sidecar.IdFromBytes(writer.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.EvsClient().CreateRepo(world.ctx, &sidecar.EvsCreateRepoArgs{
		Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &configId,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.EvsClient().AgentRepoLabelKey(world.ctx); err != nil {
		t.Fatal(err)
	}
	harness, err = writer.Harness()
	if err != nil {
		t.Fatal(err)
	}
	startDaemon := func(device *sidecar.Sidecar) *testUrDaemon {
		t.Helper()
		return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := daemon.AddSidecar(networkId, device); err != nil {
				t.Fatal(err)
			}
			// as ur daemon registers them (cmd_harness.go's urHarnessMethods): over its hosted networks, so a view at
			// the person's terminal is the person's, which the failure choice asks (HarnessUiBroker.Attached); with no
			// hosted networks every caller reads as under a harness and no choice is asked
			for _, method := range sidecar.HarnessDaemonMethods(daemon.Sidecars) {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	daemon := startDaemon(writer)

	// One ur harness view at the person's terminal on daemon, args after ur harness: the person types prompt, and where
	// the run then asks its failure choice, answers the choice with an empty line, cancelling it, once the view shows
	// it. The end of input leaves the view once the prompt settles. Answers what the view printed.
	view := func(daemon *testUrDaemon, args []string, prompt string, cancelChoice bool) string {
		t.Helper()
		cli, _, _ := newTestUrCli(daemon.socketPath)
		stdout, stderr := newSyncBuffer(), newSyncBuffer()
		cli.stdout, cli.stderr = stdout, stderr
		tty := &testUrHarnessTty{lines: make(chan string, 2)}
		tty.lines <- prompt
		if !cancelChoice {
			close(tty.lines)
		}
		cli.openTty = func() (urTty, error) { return tty, nil }
		ctx, cancel := context.WithTimeout(world.ctx, 2*urTestTimeout)
		defer cancel()
		args = append([]string{"ur", "harness"}, args...)
		exited := make(chan int, 1)
		go func() {
			exited <- cli.main(ctx, args)
		}()
		if cancelChoice {
			stdout.awaitContains(t, testHarnessRunBudgetCancelledNote)
			tty.lines <- ""
			close(tty.lines)
		}
		if code := <-exited; code != urExitOk {
			t.Fatalf("%s exited %d: %s", strings.Join(args, " "), code, stderr.String())
		}
		return stdout.String()
	}
	// scripts count working turns on the weak model, the first matching prompt, each a ur ls call charging
	// testHarnessRunBudgetCharge, then a text answer where finish; answers the index of the next call
	script := func(prompt string, count int, finish bool) int {
		t.Helper()
		usage := func() *sidecar.InferUsage {
			return &sidecar.InferUsage{InputTokens: 3, OutputTokens: 1, ChargeNanoUsd: testHarnessRunBudgetCharge}
		}
		turns := []*computetest.ScriptedTurn{}
		for i := range count {
			match := &computetest.ScriptedMatch{Model: testHarnessStrengthWeakName}
			if i == 0 {
				match.UserText = prompt
			}
			turns = append(turns, &computetest.ScriptedTurn{Match: match,
				ToolCalls: []*computetest.ScriptedToolCall{{Name: "ur", Arguments: fmt.Sprintf(`{"command":"ls --limit=%d"}`, i+1)}}, Usage: usage()})
		}
		if finish {
			turns = append(turns, &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessStrengthWeakName},
				Text: []string{"Listed."}, Usage: usage()})
		}
		from := len(model.Calls())
		if err := model.Script(turns...); err != nil {
			t.Fatal(err)
		}
		return from
	}
	// the calls since from, each of which played its turn whole, with no turn left over
	played := func(from int, count int) {
		t.Helper()
		calls := model.Calls()
		if len(calls) != from+count || model.Remaining() != 0 {
			t.Fatalf("%d calls, %d turns left; want %d calls", len(calls)-from, model.Remaining(), count)
		}
		for _, call := range calls[from:] {
			if call.Turn < 0 || call.Err != nil {
				t.Fatalf("a call played turn %d: %v", call.Turn, call.Err)
			}
		}
	}
	// what device's ledger has left of run's budget at capNanoUsd
	room := func(device *sidecar.Sidecar, run string, capNanoUsd uint64) uint64 {
		t.Helper()
		runId, err := sidecar.ParseId(run)
		if err != nil {
			t.Fatal(err)
		}
		ledger, err := device.BudgetLedger()
		if err != nil {
			t.Fatal(err)
		}
		return ledger.Room(&sidecar.ComputeBudget{Name: sidecar.ComputeBudgetNameRun, SubjectId: runId,
			Period: sidecar.ComputeBudgetPeriodRun, CapNanoUsd: capNanoUsd, DeviceCounts: true})
	}
	// the open agent named name on harness, with its run's id
	named := func(harness *sidecar.Harness, name string) (sidecar.HarnessAgent, string) {
		t.Helper()
		for _, agent := range harness.Agents() {
			if agent.Name() == name {
				return agent, agent.Run().Id().String()
			}
		}
		t.Fatalf("no open agent named %s", name)
		return nil, ""
	}
	const prompt = "Look around the workspace."

	// with ample room the budget is the weak run's limit: it goes past strong's cap and stops at the backstop
	from := script(prompt, testHarnessRunBudgetBackstop, false)
	printed := view(daemon, []string{"--agent=roomy", "--model=" + testHarnessStrengthWeakName, "--run-budget=" + testHarnessRunBudgetAmpleUsd,
		"--json"}, prompt, false)
	if !strings.Contains(printed, `"stopReason":"max_turns"`) {
		t.Fatalf("the budgeted weak run did not stop at the backstop:\n%s", printed)
	}
	played(from, testHarnessRunBudgetBackstop)
	_, roomyRun := named(harness, "roomy")
	if left := room(writer, roomyRun, testHarnessRunBudgetAmpleNanoUsd); left != testHarnessRunBudgetAmpleNanoUsd-testHarnessRunBudgetBackstop*testHarnessRunBudgetCharge {
		t.Fatalf("the budgeted weak run has %d left", left)
	}

	// with no run budget a weak run keeps strong's cap
	from = script(prompt, testHarnessRunBudgetStrongCap, false)
	printed = view(daemon, []string{"--agent=unbudgeted", "--model=" + testHarnessStrengthWeakName, "--json"}, prompt, false)
	if !strings.Contains(printed, `"stopReason":"max_turns"`) {
		t.Fatalf("the weak run with no run budget did not stop at strong's cap:\n%s", printed)
	}
	played(from, testHarnessRunBudgetStrongCap)

	// the tight budget's run works three turns past strong's cap and answers
	from = script(prompt, 2, true)
	printed = view(daemon, []string{"--agent=tight", "--model=" + testHarnessStrengthWeakName, "--run-budget=" + testHarnessRunBudgetTightUsd,
		"--plain"}, prompt, false)
	if !strings.Contains(printed, "Listed.") || strings.Contains(printed, "the run stopped") {
		t.Fatalf("the tight run did not answer:\n%s", printed)
	}
	played(from, 3)
	tight, tightRun := named(harness, "tight")
	tightId := tight.Id()
	left := testHarnessRunBudgetTightNanoUsd - 3*testHarnessRunBudgetCharge
	if got := room(writer, tightRun, testHarnessRunBudgetTightNanoUsd); got != left {
		t.Fatalf("the tight run has %d left, want %d", got, left)
	}

	// the writer restarts as after a crash, the tight run's open-run marker kept, and its Harness reopens the run
	store, markerName, err := sidecar.HarnessVaultTestOpenRunFile(writer, tight.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	marker, err := store.Open(markerName)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := io.ReadAll(marker)
	if err := errors.Join(err, marker.Close()); err != nil {
		t.Fatal(err)
	}
	settle(harness)
	harness = nil
	writerId := writer.Identity().SidecarId
	if err := world.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	restarted := world.instance.Sidecar(networkId)
	if restarted == nil || restarted == writer || restarted.Identity().SidecarId != writerId {
		t.Fatal("the restarted writer did not restore the original device identity")
	}
	writer = restarted
	world.standing(writer, world.networks[0])
	prepare(writer)
	store, markerName, err = sidecar.HarnessVaultTestOpenRunFile(writer, tight.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	if current, err := store.Open(markerName); err == nil {
		current.Close()
	} else if errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
		output, err := store.Create(markerName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := output.Write(saved); err != nil {
			output.Close()
			t.Fatal(err)
		}
		if err := errors.Join(output.Commit(), output.Close()); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatal(err)
	}
	harness, err = writer.Harness()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Reopen(world.ctx); err != nil {
		t.Fatal(err)
	}
	if again, ok := harness.Agent(tightId); !ok || again.Run().Id().String() != tightRun {
		t.Fatal("the restarted Harness did not reopen the tight agent's run")
	}
	if got := room(writer, tightRun, testHarnessRunBudgetTightNanoUsd); got != left {
		t.Fatalf("after the restart the tight run has %d left, want %d", got, left)
	}
	daemon = startDaemon(writer)

	// the reopened run takes up its room left: one more call fits, and the next, past the room, is refused at
	// admission, its failure choice cancelled at the terminal, before the provider sees it
	const carryOn = "Carry on."
	from = script(carryOn, 1, false)
	dispatched := len(path.dispatched())
	printed = view(daemon, []string{"--agent=tight", "--run-budget=" + testHarnessRunBudgetTightUsd, "--plain"}, carryOn, true)
	if !strings.Contains(printed, "the run stopped: error") || !strings.Contains(printed, string(sidecar.InferErrorInsufficientQuota)) ||
		!strings.Contains(printed, fmt.Sprintf("%s failed: %s", testHarnessStrengthWeakName, sidecar.InferErrorInsufficientQuota)) {
		t.Fatalf("the reopened run did not stop at its budget's admission:\n%s", printed)
	}
	played(from, 1)
	if got := len(path.dispatched()) - dispatched; got != 1 {
		t.Fatalf("the reopened run reached the provider %d times", got)
	}
	if got := room(writer, tightRun, testHarnessRunBudgetTightNanoUsd); got != left-testHarnessRunBudgetCharge {
		t.Fatalf("the reopened run has %d left, want %d", got, left-testHarnessRunBudgetCharge)
	}
}
