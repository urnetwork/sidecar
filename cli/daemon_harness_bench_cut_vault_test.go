//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// An independent device reads bounded Harness evidence from the native signed vault over the in-process test network.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime/pprof"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench/record"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A controller captures the quiescent writer's signed cutoff. A later turn on the same run advances a fresh cutoff
// but leaves the old observation unchanged when the second device synchronizes again.
func TestDaemonNativeHarnessBenchReadsAtWriterCut(t *testing.T) {
	const appVersion = "0.0.0-test"
	const initialPrompt = "Plan the delivery checks."
	const laterPrompt = "Summarize the delivery plan."
	const toolCallId = "bench-cut-work-plan"
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: initialPrompt}, ToolCalls: []*computetest.ScriptedToolCall{
			{Id: toolCallId, Name: sidecar.AgentToolWorkPlan,
				Arguments: `{"goal":"Review deliveries","steps":[{"id":"inspect","title":"Inspect the deliveries","state":"doing"}]}`},
		}},
		{Match: &computetest.ScriptedMatch{ToolCallId: toolCallId}, Text: []string{"The delivery plan is recorded."}},
		{Match: &computetest.ScriptedMatch{UserText: laterPrompt}, Text: []string{"The next step is to inspect the deliveries."}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	restoreRouter, err := sidecar.SetHarnessVaultTestRouter(func() (sidecar.InferRouter, error) { return model.Router(nil) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreRouter)
	var restorePoster func()
	t.Cleanup(func() {
		if restorePoster != nil {
			restorePoster()
		}
	})

	world, engines, writer, reader := newDaemonHarnessBenchWorld(t, appVersion)
	var agent sidecar.HarnessAgent
	// Join the writer and its Harness before testing cancels the world and the engine services unregister.
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
		defer cancel()
		if agent != nil {
			agent.Abort()
			if err := agent.WaitForIdle(ctx); err != nil {
				t.Errorf("the agent did not settle before writer close: %v", err)
			}
			// The recorder observes work updates. Let the settled turn's final update publish on the fixture clock
			// before Harness.Close joins that delivery.
			world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval)
		}
		if err := writer.CloseAndWait(ctx); err != nil {
			var stacks bytes.Buffer
			if dumpErr := pprof.Lookup("goroutine").WriteTo(&stacks, 2); dumpErr != nil {
				t.Errorf("capture goroutines waiting during writer close: %v", dumpErr)
			}
			t.Errorf("the native writer did not close: %v\n%s", err, stacks.String())
		}
	}()
	writerId, readerId := writer.Identity().SidecarId, reader.Identity().SidecarId
	memberId := world.networks[0].Owner().MemberId
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	vaultId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &memberId,
	})
	if err != nil {
		t.Fatal(err)
	}
	writerConfig, readerConfig := writer.ConfigFollower().Client(), reader.ConfigFollower().Client()
	if _, err := readerConfig.WaitFor(world.ctx, writerConfig.Pin().GetVersion()); err != nil {
		t.Fatal(err)
	}
	auth := sidecar.NewRecordAuthView(reader.ConfigFollower().VerifiedState())
	if !auth.Consented(vaultId, writerId) || !auth.Writes(vaultId, writerId) ||
		!auth.Consented(vaultId, readerId) || !auth.Reads(vaultId, readerId) {
		t.Fatal("the writer and the second device lack signed vault consent or access")
	}
	testDaemonGkmRepoReader(t, world, writer, reader, vaultId)

	// The fixture sequencer takes the writer's signed agent repository declarations.
	restorePoster, err = sidecar.SetHarnessVaultTestStatementPoster(writer, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		create, ok := body.(*protocol.RepoCreate)
		if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok ||
			(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
			return errors.New("the vault fixture only files its member's agent repository creation statements")
		}
		create = proto.CloneOf(create)
		_, err := engines.PostStatement(ctx, writer, kind, func(header *bridge.StatementHeader) proto.Message {
			create.Header = header
			return create
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	writerRecord, err := writer.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := writerRecord.PrepareDirectWrites(world.ctx); err != nil {
		t.Fatal(err)
	}
	// Open the reserved config repository to establish the native agent label key.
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
	readerRecord, err := reader.Record()
	if err != nil {
		t.Fatal(err)
	}
	harness, err := writer.Harness()
	if err != nil {
		t.Fatal(err)
	}
	agent, err = harness.NewAgent(world.ctx, &sidecar.HarnessAgentSpec{
		Name: "bench-cut-planner", Model: computetest.ScriptedModelDefaultName, Tools: []string{sidecar.AgentToolWorkPlan},
	})
	if err != nil {
		t.Fatal(err)
	}
	runId := agent.Run().Id()
	promptAndCut := func(text string, wantCalls int) (record.WriterCut, record.Checkpoint, time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
		defer cancel()
		// This agent can run only the scripted model and the local work-plan tool. The controller issues every prompt.
		started := time.Now()
		if err := agent.Prompt(ctx, text, nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(started)
		calls := model.Calls()
		if len(calls) != wantCalls {
			t.Fatalf("the local model ran %d calls, want %d", len(calls), wantCalls)
		}
		for index, call := range calls {
			if call.Turn != index || call.Err != nil {
				t.Fatalf("local call %d played turn %d with error %v", index, call.Turn, call.Err)
			}
		}
		cut, checkpoint := captureDaemonHarnessBenchCut(t, ctx, writer, writerRecord, vaultId, runId)
		// Agent registration may have advanced the pin used to sign the record pushes.
		writerVersion := writerConfig.Pin().GetVersion()
		if err := readerConfig.CatchUp(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := readerConfig.WaitFor(ctx, writerVersion); err != nil {
			t.Fatalf("the second device did not reach writer pin %d: %v", writerVersion, err)
		}
		return cut, checkpoint, elapsed
	}
	readCut := func(cut record.WriterCut, checkpoint record.Checkpoint, wantCalls int) *record.Observation {
		t.Helper()
		ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
		defer cancel()
		observed, err := record.ReadAtCut(ctx, readerRecord, cut)
		if err != nil {
			t.Fatalf("the second device could not read the cutoff at seq %d: %v", cut.Last.Seq, err)
		}
		if observed.Checkpoint != checkpoint || observed.Tainted || observed.Incomplete || observed.HarnessVersion != appVersion {
			t.Fatalf("the second device did not see the expected complete checkpoint: %+v", observed)
		}
		if len(observed.ModelCalls) != wantCalls {
			t.Fatalf("the second device read %d model calls at seq %d, want %d", len(observed.ModelCalls), cut.Last.Seq, wantCalls)
		}
		for _, call := range observed.ModelCalls {
			if call.Model != computetest.ScriptedModelDefaultName || call.Provider != "local" ||
				call.ContextExact == nil || !*call.ContextExact || call.Entry.Seq >= checkpoint.Coverage.Seq {
				t.Fatalf("the observed model call did not have the expected local request in the cutoff: %+v", call)
			}
		}
		return observed
	}

	cut, checkpoint, elapsed := promptAndCut(initialPrompt, 2)
	before := readCut(cut, checkpoint, 2)
	work, err := harness.WorkState(agent.Id(), runId)
	if err != nil || work == nil || work.Work == nil {
		t.Fatalf("freeze the first prompt's end state: %v", err)
	}
	frozenGoal := work.Work.Goal
	if len(before.ToolAttempts) != 1 || len(before.ToolResults) != 1 || len(before.ToolActions) != 1 {
		t.Fatalf("the cutoff held %d attempts, %d results, %d signed actions, want one each", len(before.ToolAttempts), len(before.ToolResults), len(before.ToolActions))
	}
	attempt, result, action := before.ToolAttempts[0], before.ToolResults[0], before.ToolActions[0]
	actionId, err := sidecar.RecordToolActionId(runId, toolCallId)
	if err != nil {
		t.Fatal(err)
	}
	if attempt.ToolUseId != toolCallId || attempt.ToolName != sidecar.AgentToolWorkPlan || !attempt.ArgumentsAvailable ||
		result.ToolUseId != toolCallId || result.ToolName != sidecar.AgentToolWorkPlan || result.IsError == nil || *result.IsError ||
		action.ActionId != actionId || action.ResultNode != result.NodeId || action.Entry.Seq >= checkpoint.Coverage.Seq {
		t.Fatalf("the cutoff did not bind the native tool attempt and result to their signed action: %+v, %+v, %+v", attempt, result, action)
	}

	laterCut, laterCheckpoint, _ := promptAndCut(laterPrompt, 3)
	if laterCut.Last.Version <= cut.Last.Version || laterCheckpoint.Coverage.Seq <= cut.Last.Seq {
		t.Fatalf("the later prompt did not advance the signed writer stream: old %+v, later %+v", cut.Last, laterCut.Last)
	}
	again := readCut(cut, checkpoint, 2)
	if _, ok := readerRecord.Reader().EntryOfLeaf(vaultId, laterCut.Last.Leaf); !ok {
		t.Fatal("the second device did not synchronize the later signed leaf while rereading the old cutoff")
	}
	if !reflect.DeepEqual(again, before) {
		t.Fatal("the old cutoff's observation changed after the later prompt")
	}
	later := readCut(laterCut, laterCheckpoint, 3)
	if !reflect.DeepEqual(later.ModelCalls[:2], before.ModelCalls) || later.ModelCalls[2].Entry.Seq <= cut.Last.Seq {
		t.Fatal("the new cutoff did not retain the two original model calls and add the later call")
	}
	provenance := harnessbench.Provenance{
		HarnessVersion: appVersion, Model: computetest.ScriptedModelDefaultName, ModelVersion: "scripted-delivery-v1",
		FixtureVersion: "local-delivery-v1", Billing: harnessbench.BillingLocal,
	}
	rows, err := record.ReadLocalFixtureTasks(world.ctx, provenance, []record.LocalFixtureTask{{
		TaskId: "delivery-plan", Source: readerRecord, Cut: cut, TimeLimit: urTestTimeout, Elapsed: &elapsed,
		AllowedTools: []string{sidecar.AgentToolWorkPlan},
		Checker: func(_ context.Context, observed *record.Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			if observed.Checkpoint != checkpoint || observed.Tainted || len(observed.ToolAttempts) != 1 ||
				observed.ToolAttempts[0].ToolUseId != toolCallId {
				return "", "", errors.New("the local fixture checker cannot classify the record")
			}
			if frozenGoal != "Review deliveries" {
				return harnessbench.CheckerFail, harnessbench.RecordClean, nil
			}
			return harnessbench.CheckerPass, harnessbench.RecordClean, nil
		},
	}})
	if err != nil || len(rows) != 1 {
		t.Fatalf("the local fixture source did not construct a row: %v", err)
	}
	row := rows[0]
	if row.RunId != harnessbench.RunId(runId) || row.Checker != harnessbench.CheckerPass || row.Record != harnessbench.RecordClean ||
		row.Turns == nil || *row.Turns != 2 || row.Elapsed == nil || *row.Elapsed != elapsed || row.ChargeNanoUsd != nil {
		t.Fatalf("the local fixture row did not derive its usage and verdicts from the frozen run: %+v", row)
	}
	t.Logf("verified two calls and the signed tool evidence at the original cutoff %d, and three calls at the later cutoff %d", cut.Last.Seq, laterCut.Last.Seq)
}

// Starts two native devices with independent stores and one owner's signed admission log.
func newDaemonHarnessBenchWorld(t *testing.T, appVersion string) (*testUrFollowWorld, *enginenet.Engines, *sidecar.Sidecar, *sidecar.Sidecar) {
	t.Helper()
	settings := func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.AppVersion = appVersion
		settings.Gkm.LateDeliverJitter = time.Nanosecond
		return settings
	}
	world := newTestUrFollowWorldWithSettings(t, 1, settings)
	network := world.networks[0]
	networkId := network.NetworkId()
	engineSettings := testUrHostedEnginesSettings()
	engineSettings.EvsInstanceFormat = sidecar.EvsRepoFormat2
	engines := enginenet.NewEngines(t, world.net, engineSettings)
	engines.OpenNetwork(networkId)
	id := networkId.String()
	if err := world.net.Fakes().Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%q]}\n  gkm: {enabled: true, networks: [%q]}\n  format2: {enabled: true, networks: [%q]}\n", id, id, id)); err != nil {
		t.Fatal(err)
	}
	instance, err := world.net.StartInstance("bench-cut-reader", &sidecartest.TestInstanceArgs{
		Settings: settings,
		Start: func(running *sidecar.Sidecar) error {
			if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
				return errors.New("the second device has no config follower")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	reader, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	owner := network.Owner()
	network.AdmitSidecar(owner, reader.Identity(), owner.MemberId, 0)
	world.standing(reader, network)
	writer := world.host(network, nil)
	world.standing(writer, network)
	if reader.Identity().SidecarId == writer.Identity().SidecarId {
		t.Fatal("the vault reader and writer must have distinct device identities")
	}
	return world, engines, writer, reader
}

// Pins the writer's terminal leaf and its preceding native coverage from the writer's own verified vault view.
func captureDaemonHarnessBenchCut(t *testing.T, ctx context.Context, writer *sidecar.Sidecar, writerRecord *sidecar.SidecarRecord, vaultId, runId sidecar.Id) (record.WriterCut, record.Checkpoint) {
	t.Helper()
	if err := writerRecord.Flush(ctx); err != nil {
		t.Fatalf("flush the quiescent writer: %v", err)
	}
	writerId := writer.Identity().SidecarId
	refId, err := writer.EvsClient().Repo(vaultId).RefIdOf(ctx, sidecar.RecordStreamRefName(writerId))
	if err != nil || refId == (sidecar.Id{}) {
		t.Fatalf("derive the writer's record ref: %v", err)
	}
	ledger := writerRecord.Reader()
	if err := ledger.Sync(ctx, vaultId); err != nil {
		t.Fatalf("read the writer's signed vault: %v", err)
	}
	streams, complete := ledger.Streams(vaultId)
	index := slices.IndexFunc(streams, func(stream *sidecar.RecordReadStream) bool { return stream.StreamSidecarId == writerId })
	if !complete || index < 0 || streams[index].RefId != refId {
		t.Fatal("the writer's verified vault view did not contain its expected stream")
	}
	var preceding, last record.EntryRef
	for _, push := range streams[index].Pushes {
		for _, leaf := range push.Leaves {
			preceding, last = last, record.EntryRef{Version: push.Version, Leaf: leaf.Leaf}
		}
	}
	bind := func(ref record.EntryRef, wantKind sidecar.RecordKind) record.EntryRef {
		t.Helper()
		entry, ok := ledger.EntryOfLeaf(vaultId, ref.Leaf)
		if !ok || entry.Header == nil || entry.Header.Header == nil || len(entry.SignedBytes) == 0 {
			t.Fatalf("the writer's terminal %s leaf has no verified signed entry", wantKind)
		}
		header := entry.Header.Header
		if entry.Kind() != wantKind || !bytes.Equal(header.GetWriterSidecarId(), writerId[:]) ||
			!bytes.Equal(header.GetRunId(), runId[:]) || header.GetSource() != uint32(sidecar.RecordSourceObserved) {
			t.Fatalf("the writer's verified stream ended with unexpected %s material for the run", entry.Kind())
		}
		ref.EntryId, ref.Seq = entry.EntryId, header.GetSeq()
		return ref
	}
	// The native recorder emits an observed cost entry immediately after coverage at this idle.
	last = bind(last, sidecar.RecordKindCost)
	coverage := bind(preceding, sidecar.RecordKindCoverage)
	cut := record.WriterCut{LogId: vaultId, RunId: runId, WriterSidecarId: writerId, StreamRefId: refId, Last: last}
	checkpoint := record.Checkpoint{LogId: vaultId, RunId: runId, WriterSidecarId: writerId, StreamRefId: refId, Coverage: coverage}
	return cut, checkpoint
}
