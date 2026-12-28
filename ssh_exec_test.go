//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sender derives the one genuine measured destination. The fake
// guest does no work other than count attempted commands.
func testSshExecRequest(t *testing.T) (*testSshCommand, *sshCommandClient, *SshExecTool) {
	t.Helper()
	test := newTestSshCommand(t)
	client := test.client("exec")
	view := test.reach(t, client)
	view.mode, client.op.egress = EnclaveEgressAuto, EnclaveEgressAuto
	file := &RunFile{RunId: *client.origin.RunId, Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}
	cmd := &SshExecTool{tool: "ssh_exec", run: file, reach: view, op: client.op}
	var err error
	cmd.request, err = cmd.action()
	if err != nil {
		t.Fatal(err)
	}
	return test, client, cmd
}

// A command that brought no result back names its enclave to the agent, beside the refusal as it was (PAR-15).
func TestSshExecFailureNamesItsEnclave(t *testing.T) {
	_, _, cmd := testSshExecRequest(t)
	run := &HarnessRun{runId: NewId(), agentId: NewId()}
	cmd.host, cmd.tools = "build1", &EnclaveTools{run: run.runId, agent: run.agentId}
	ctx := harnessCallContext(t.Context(), NewHarnessCall(&HarnessCallArgs{Run: run, ToolCallId: "call-1", ToolName: "ssh_exec"}))
	result, err := cmd.harnessResult(ctx, &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: ErrSshCommandRefused})
	if result != nil || !errors.Is(err, ErrSshCommandRefused) || !strings.HasPrefix(err.Error(), `enclave "build1": `) {
		t.Fatalf("a command whose session was lost ended with %+v, %v", result, err)
	}
}

// A tainted command goes outward even with Internet egress off when
// the target can still dial services. The review covers all fields.
func TestSshExecTaintedAutoEnclaveIsKind24(t *testing.T) {
	test, client, cmd := testSshExecRequest(t)
	r := cmd.Approval()
	if r == nil || r.Uses != 1 || r.Kind != SidecarActionTaintedSend || !approvalIsCommand(r.Action) {
		t.Fatal("missing kind 24")
	}
	body := r.Action.Action.GetSend()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	sum := sha256.Sum256(raw)
	if err != nil || body.GetText() != `{"command":"synthetic command","timeout":120}` || body.GetCwd() != "/fixture" || body.GetStdin() != "input" ||
		!bytes.Equal(r.Action.Action.GetBodySha256(), sum[:]) || !bytes.Equal(r.Action.Action.GetSubject(), test.host.device.Bytes()) {
		t.Fatal("incomplete review", err)
	}
	if _, err := cmd.Run(t.Context(), client.op.key); err == nil {
		t.Fatal("dispatch without spend")
	}
	if !sshExecOutward(cmd.run, cmd.reach) {
		t.Fatal("routed write")
	}
	cmd.reach.mode = EnclaveEgressNone
	if sshExecOutward(cmd.run, cmd.reach) {
		t.Fatal("same sponsor and isolated")
	}
	cmd.reach.dials = true
	if !sshExecOutward(cmd.run, cmd.reach) {
		t.Fatal("a dial is reach")
	}
	cmd.reach.mode, cmd.reach.dials = EnclaveEgressAuto, false
	if err := test.invoke(t, client, nil); err != nil {
		t.Fatal(err)
	}
	lookup := test.client("lookup")
	lookup.origin = client.origin
	if err := test.invoke(t, lookup, nil); err != nil || !lookup.claimed || test.backend.calls != 1 {
		t.Fatal("claim only", err)
	}
}

// PAR-15. A configuration that cannot be compared ends an approval still being asked, as any other change of what it
// rests on does. It ends no command that started, and none that asks nothing, which are held to their reach alone.
func TestSshExecRightsHoldAnApproval(t *testing.T) {
	_, _, cmd := testSshExecRequest(t)
	later := *cmd.reach
	later.pin = &bridge.AuthPin{Version: 8, Chain: bytes.Repeat([]byte{8}, sha256.Size)}
	if len(cmd.yesChanged(cmd.reach)) != 0 || !slices.Equal(cmd.yesChanged(&later), []string{harnessYesConfig}) {
		t.Fatal("an approval outlived the configuration it was asked for")
	}
	cmd.started.Store(true)
	if len(cmd.yesChanged(&later)) != 0 {
		t.Fatal("a later configuration ended an approved command that started")
	}
	cmd.started.Store(false)
	cmd.request = nil
	if len(cmd.yesChanged(&later)) != 0 {
		t.Fatal("a later configuration ended a command that needs no approval")
	}
}

// A yes to a command may be spent by a later call of the same command, which read a later configuration. It is held to
// what its own card rested on, and one whose card kept nothing holds for no command. A command whose yes no longer held
// says so, and what changed.
func TestSshExecIsHeldToItsOwnCard(t *testing.T) {
	_, _, card := testSshExecRequest(t)
	_, _, cmd := testSshExecRequest(t)
	*cmd.reach = *card.reach
	cmd.HeldTo(card.RestsOn())
	if changed := cmd.yesChanged(cmd.reach); len(changed) != 0 {
		t.Fatalf("nothing changed since the card, and it ended the yes: %q", changed)
	}
	cmd.reach.pin = &bridge.AuthPin{Version: 8, Chain: bytes.Repeat([]byte{8}, sha256.Size)}
	if changed := cmd.yesChanged(cmd.reach); !slices.Equal(changed, []string{harnessYesConfig}) {
		t.Fatalf("the later call's own configuration hid the change since its card: %q", changed)
	}
	if held := harnessYesRestsOf(cmd.RestsOn()); !slices.Equal(held, cmd.reach.facts()) {
		t.Fatal("a new card would rest on the old one's facts")
	}
	for _, kept := range [][]byte{nil, []byte("null"), []byte("not a row")} {
		cmd.HeldTo(kept)
		if changed := cmd.yesChanged(cmd.reach); !slices.Contains(changed, harnessYesEnclave) || !slices.Contains(changed, harnessYesConfig) {
			t.Errorf("a card that kept %q held for %q", kept, changed)
		}
	}
	cmd.tools = &EnclaveTools{}
	_, err := cmd.Finish(t.Context(), &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: &harnessYesChangedError{what: []string{harnessYesRules}}})
	if !errors.Is(err, ErrSshCommandRefused) || !strings.Contains(err.Error(), harnessYesRules) {
		t.Errorf("a command whose yes no longer held ended with %v", err)
	}
}

// No repeat of a reserved command within the ordinary retry window.
// Only the matching immutable request can identify a claim.
func TestSshExecReservedLookupOnly(t *testing.T) {
	_, _, cmd := testSshExecRequest(t)
	world := newTestApprovalWorld(t)
	if err := world.runs.Taint(t.Context(), world.runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	calls := 0
	world.lookups[SidecarActionTaintedSend] = func(ctx context.Context, canonical, key []byte) (*SidecarOutcome, error) {
		who, ok := sshCommandSpend(ctx, cmd.request, key)
		if !ok || who.run != world.runId || who.agent != world.agentId || who.device != world.spend.laptop || !bytes.Equal(canonical, cmd.request.Bytes) {
			t.Fatal("lost sender")
		}
		calls++
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	request := world.approved(cmd.request)
	world.reserveDirect(request, cmd.request)
	action := world.action(cmd.request)
	err := world.gate.Authorize(t.Context(), action, nil)
	if count, ran := world.effect.counts(); count != 0 || ran != 0 || calls != 1 || err != nil && action.Outcome == nil {
		t.Fatal("reservation repeated or omitted lookup", count, ran, calls, err)
	}
	if action.Outcome != nil && action.Outcome.State != ApprovalOutcomeUncertain {
		t.Fatal("incomplete proof")
	}
}

// A progress update is an activity notice without command or output.
func TestSshExecProgressEvents(t *testing.T) {
	test, client, _ := testSshExecRequest(t)
	calls := 0
	progress := sshExecProgress(func(update *HarnessToolUpdate) {
		if update == nil || update.Text == "" || bytes.Contains([]byte(update.Text), []byte("input")) || len(update.Details) != 0 {
			t.Error("unexpected progress")
		}
		calls++
	})
	out := &sshExecOutput{limit: 4, progress: progress}
	client.onStart = progress
	client.onOutput = out.append
	test.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
		_, err := streams.output.Write([]byte("input"))
		return err
	}
	if err := test.invoke(t, client, nil); err != nil || calls < 2 || !out.truncated {
		t.Fatal("progress", err, calls)
	}
}

// A rejected or ambiguous input never enters a terminal or a shell.
func TestSshExecInputBounds(t *testing.T) {
	for _, raw := range []string{`{"host":"a","command":"x","user":"root"}`, `{"host":"a","command":"x","timeout":0}`,
		`{"host":"a","command":"x","timeout":86401}`, `{"host":"a","command":"x","timeout":null}`,
		`{"host":"a","command":"x","command":"y"}`, `{"host":"a","command":"x","stdin":"⟦secret:key⟧"}`} {
		var in SshExecInput
		if sshControlFields([]byte(raw), &in, "host", "command", "cwd", "stdin", "timeout") {
			if _, err := in.operation(DefaultHarnessSettings()); err == nil {
				t.Fatal("accepted", raw)
			}
		}
	}
	in := SshExecInput{Host: "a", Command: "x"}
	if op, err := in.operation(DefaultHarnessSettings()); err != nil || op.timeout != 120 || op.user != "agent" || !json.Valid(new(harnessSshExec).Schema()) {
		t.Fatal("default", err)
	}
}

// The command's two streams, even a nonzero exit, are untrusted
// inputs. A fresh daemon must see the taint before either is released.
func TestSshExecTaintsRun(t *testing.T) {
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	id := createTestRun(t, runs)
	out := &SshExecResult{Stdout: "test data", Stderr: "diagnostic", ExitCode: 1}
	read := func(ctx context.Context) *RunFile {
		file, err := reopenTestRunStore(t, instance, clock).Get(id)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	live := func(ctx context.Context) bool { return true }
	write := func(ctx context.Context, reason RunTaintReason) error { return runs.Taint(ctx, id, reason) }
	for _, e := range []error{nil, context.Canceled} {
		drop := func(context.Context, RunTaintReason) error { return e }
		if got, err := sshExecRelease(t.Context(), out, drop, read, live); got != nil || err == nil {
			t.Fatal("output before persistence")
		}
	}
	if got, err := sshExecRelease(t.Context(), out, write, read, live); err != nil || got != out {
		t.Fatal("persisted taint", err)
	}
	if got, err := sshExecRelease(t.Context(), out, write, read, func(context.Context) bool { return false }); got != nil || err == nil {
		t.Fatal("lost authority")
	}
}

// A long command runs beside its run's other calls. What those read after the
// guest confirmed its start costs it nothing. Before that it stops it.
func TestSshExecGoesOnPastALaterTaint(t *testing.T) {
	prepared := &RunFile{Harness: HarnessRunHarnessName, NativeHarness: true}
	tainted := &RunFile{Harness: HarnessRunHarnessName, NativeHarness: true, Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}
	if !sshExecSameRun(prepared, prepared, false) || sshExecSameRun(prepared, tainted, false) || sshExecSameRun(prepared, nil, true) {
		t.Fatal("a command that has not begun ran past a change of its run")
	}
	if !sshExecSameRun(prepared, tainted, true) {
		t.Fatal("a running command was lost to what its run read meanwhile")
	}
	if sshExecSameRun(tainted, prepared, true) {
		t.Fatal("a run lost its taint")
	}
	other := *tainted
	other.Scheduled = true
	if sshExecSameRun(prepared, &other, true) {
		t.Fatal("another kind of run took the reply")
	}
}

// What the run reads beside a command that started doesn't end it, with a kind 24 as its one exception: a command whose
// private input its person submitted goes on, since to stop it would leave what the value began half done. Before the
// guest confirmed the start, anything read ends each of them.
func TestSshExecRunMoves(t *testing.T) {
	prepared := &RunFile{Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData}}
	later := &RunFile{Tainted: true, TaintReasons: []RunTaintReason{RunTaintUntrustedData, RunTaintWebTool}, Marks: []string{"synthetic"}}
	for _, test := range []struct {
		name string
		cmd  *SshExecTool
		runs bool
	}{
		{name: "asks nothing", cmd: &SshExecTool{}, runs: true},
		{name: "submitted", cmd: &SshExecTool{submitted: true}, runs: true},
		{name: "kind 24", cmd: &SshExecTool{request: &StoredCanonicalAction{}}},
	} {
		test.cmd.run = prepared
		if !test.cmd.sameRun(prepared) || test.cmd.sameRun(later) {
			t.Errorf("%s: before its start", test.name)
		}
		test.cmd.begun.Store(true)
		if !test.cmd.sameRun(prepared) || test.cmd.sameRun(later) != test.runs || test.cmd.sameRun(nil) || test.cmd.sameRun(&RunFile{Scheduled: true, Tainted: true}) {
			t.Errorf("%s: after its start", test.name)
		}
	}
}

// The same over the whole check a command that runs is held to: its person's submitted value is half used by then, so what
// the run reads beside it doesn't end it.
func TestSshExecSubmittedCommandOutlivesWhatItsRunReads(t *testing.T) {
	core, _, host := newTestSshCommandCore(t)

	// the person acknowledged what the enclave's provider is told
	provider := host.result.GetProvider()
	disclosures, id := newTestDisclosureAckWorld(t), "enclave:"+provider
	policy := disclosures.source.policy
	told := *policy.Disclosure("enclave:hippius")
	told.Id = id
	policy.Providers = append(policy.Providers, &ComputePolicyProvider{Id: provider, Label: ComputeLabelAp})
	policy.Disclosures = append(policy.Disclosures, &told)
	disclosure, err := disclosures.registry.Disclosure(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := disclosures.acks.Ack(t.Context(), testDisclosureConfirmed(id, disclosure.Version())); err != nil {
		t.Fatal(err)
	}
	components := core.compute.Load().(*sidecarComputeComponents)
	components.entries = append(components.entries, testAreasEntry(computeDisclosureComponentName, &computeDisclosureComponent{
		registry: disclosures.registry, acks: disclosures.acks, check: disclosures.check,
	}))

	// an enclave is reached while its privacy tier is on, as the person's settings and the network's policy say: here both
	// have every tier on
	models, err := core.models()
	if err != nil {
		t.Fatal(err)
	}
	models.sidecar, models.settings, models.infer, models.store = core, DefaultModelsKeySettings(), DefaultInferSettings(), disclosures.config.store
	engine := NewAclEngine(core.Identity().SidecarId, nil, nil, nil)
	if err := engine.Install(testConsentReplayAcl(t, core.ConfigFollower().Client().State()), &AclLocalPolicy{Compute: &AclComputeBlock{}}); err != nil {
		t.Fatal(err)
	}
	core.ConfigFollower().aclEngine = engine

	route, err := core.sshCommandRouteNow(t.Context(), "studio", "agent")
	if err != nil {
		t.Fatal(err)
	}
	view, err := route.reach(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if view.enclave.Provider != provider {
		t.Fatalf("reached an enclave of %q, not %q", view.enclave.Provider, provider)
	}

	runs, err := core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId}); err != nil {
		t.Fatal(err)
	}
	tools, err := core.EnclaveTools(t.Context(), runId, NewId(), func(context.Context) bool { return true },
		func(context.Context, RunTaintReason) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	cmd := &SshExecTool{
		tools: tools, route: route, reach: view, run: tools.current(t.Context()), disclosure: disclosure.Version(), submitted: true,
		op: sshOperation{operation: "exec", user: "agent", exec: sshExecFields{Command: "synthetic command"}, egress: view.mode, dials: view.dials},
	}
	cmd.begun.Store(true)
	if !cmd.current(t.Context()) {
		t.Fatal("CONTROL FAILED: a command whose run read nothing doesn't stand")
	}
	if err := runs.Taint(t.Context(), runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if !cmd.current(t.Context()) {
		t.Fatal("a submitted command that started ended for what its run read since")
	}
}
