//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A restarted native Harness reads the checked session parts from its vault.
// Another consented device can rebuild the next model call from the same archive.
func TestDaemonNativeWorkReopensVaultAndRebuildsNextCall(t *testing.T) {
	const initialPrompt = "Plan the delivery checks."
	const followUp = "Continue the delivery checks."
	const followUpAnswer = "The existing plan is ready to continue."
	const toolCallId = "work-plan-first"
	longText := strings.Repeat("The delivery notes are available to the reviewer.\n", 400)
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: initialPrompt}, Text: []string{longText}, ToolCalls: []*computetest.ScriptedToolCall{
			{Id: toolCallId, Name: sidecar.AgentToolWorkPlan,
				Arguments: `{"goal":"Review deliveries","steps":[{"id":"inspect","title":"Inspect the deliveries","state":"doing"}]}`},
		}},
		{Match: &computetest.ScriptedMatch{ToolCallId: toolCallId}, Text: []string{"The delivery plan is recorded."}},
		{Match: &computetest.ScriptedMatch{UserText: followUp}, Text: []string{followUpAnswer}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	restoreRouter, err := sidecar.SetHarnessVaultTestRouter(func() (sidecar.InferRouter, error) { return model.Router(nil) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreRouter)
	var restorePosters []func()
	t.Cleanup(func() {
		for _, restore := range restorePosters {
			restore()
		}
	})

	world, engines, pairs := newDaemonHostedReaderWorld(t, 1, false)
	// The recorder observes work updates. Let the settled turn's final update publish on the fixture clock before
	// Harness.Close joins that delivery: at the restart below, and here, before the world's own close (registered
	// earlier, so it runs after this).
	settleWorkUpdates := func() {
		world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval)
	}
	t.Cleanup(settleWorkUpdates)
	pair := pairs[0]
	writer, reader := pair.writer, pair.reader
	writerId := writer.Identity().SidecarId
	vaultId := world.awaitVault(engines, writer, reader)
	if _, err := reader.ConfigFollower().Client().WaitFor(world.ctx, writer.ConfigFollower().Client().Pin().GetVersion()); err != nil {
		t.Fatal(err)
	}
	auth := sidecar.NewRecordAuthView(reader.ConfigFollower().VerifiedState())
	if !auth.Consented(vaultId, writerId) || !auth.Writes(vaultId, writerId) || !auth.Reads(vaultId, reader.Identity().SidecarId) {
		t.Fatal("the vault did not admit its writer and its independent reader")
	}
	testDaemonGkmRepoReader(t, world, writer, reader, vaultId)

	prepareWriter := func(device *sidecar.Sidecar) *sidecar.SidecarRecord {
		t.Helper()
		poster := func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
			create, ok := body.(*protocol.RepoCreate)
			if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok || device.Identity().SidecarId != writerId ||
				(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
				return errors.New("the vault fixture only files its member's agent repository creation statements")
			}
			create = proto.CloneOf(create)
			_, err := engines.PostStatement(ctx, device, kind, func(header *bridge.StatementHeader) proto.Message {
				create.Header = header
				return create
			})
			return err
		}
		restore, err := sidecar.SetHarnessVaultTestStatementPoster(device, poster)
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
		return record
	}
	writerRecord := prepareWriter(writer)
	// The search fixture already has a signed Genesis. Create its reserved
	// config repo and first GKM generation for the native agent's label key.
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
	agent, err := harness.NewAgent(world.ctx, &sidecar.HarnessAgentSpec{
		Name: "vault-planner", Model: computetest.ScriptedModelDefaultName, Tools: []string{sidecar.AgentToolWorkPlan},
	})
	if err != nil {
		t.Fatal(err)
	}
	agentId, runId := agent.Id(), agent.Run().Id()
	prompt := func(agent sidecar.HarnessAgent, text string) {
		t.Helper()
		if err := agent.Prompt(world.ctx, text, nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(world.ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertWork := func(harness *sidecar.Harness) {
		t.Helper()
		state, err := harness.WorkState(agentId, runId)
		if err != nil || state == nil || state.Work == nil || state.Revision != 1 || state.Work.Goal != "Review deliveries" {
			t.Fatalf("the native agent's archived work did not restore: %+v, %v", state, err)
		}
	}
	flushAndRead := func(device *sidecar.Sidecar, record *sidecar.SidecarRecord) *sidecar.SessionRunView {
		t.Helper()
		ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
		defer cancel()
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		// Native agent registration may have advanced the writer's pin past the
		// vault's initial admission. Open the ledger only after the reader has
		// applied those signed statements as well.
		readerConfig := reader.ConfigFollower().Client()
		writerVersion := device.ConfigFollower().Client().Pin().GetVersion()
		oldVersion := readerConfig.Pin().GetVersion()
		if err := readerConfig.CatchUp(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := readerConfig.WaitFor(ctx, writerVersion); err != nil {
			t.Fatalf("the independent reader did not catch up to writer pin %d: %v", writerVersion, err)
		}
		t.Logf("independent config pin %d to %d, writer %d", oldVersion, readerConfig.Pin().GetVersion(), writerVersion)
		ledger := readerRecord.Reader()
		if err := ledger.Sync(ctx, vaultId); err != nil {
			t.Fatal(err)
		}
		if streams, complete := ledger.Streams(vaultId); !complete || len(streams) == 0 {
			t.Fatalf("the independent reader did not see a complete vault, streams %d, complete %t", len(streams), complete)
		}
		if _, err := ledger.FetchBodies(ctx, vaultId, func(entry *sidecar.RecordReadEntry) bool {
			return entry.Kind() == sidecar.RecordKindModelCall && bytes.Equal(entry.Header.Header.GetRunId(), runId.Bytes())
		}); err != nil {
			t.Fatal(err)
		}
		view, err := readerRecord.SessionReader().Open(ctx, vaultId, runId)
		if err != nil {
			_, ownErr := record.SessionReader().Headers(ctx, vaultId, runId)
			t.Fatalf("the independent reader did not open the run: %v, writer header check: %v", err, ownErr)
		}
		return view
	}
	prompt(agent, initialPrompt)
	assertWork(harness)
	before := flushAndRead(writer, writerRecord)
	if len(before.Calls) != 2 {
		t.Fatalf("the independent reader saw %d pre-restart model calls, want 2", len(before.Calls))
	}

	store, name, err := sidecar.HarnessVaultTestOpenRunFile(writer, runId)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := store.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := io.ReadAll(marker)
	if err := errors.Join(err, marker.Close()); err != nil {
		t.Fatal(err)
	}
	settleWorkUpdates()
	if err := world.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	restarted := world.instance.Sidecar(pair.networkId)
	if restarted == nil || restarted == writer || restarted.Identity().SidecarId != writerId {
		t.Fatal("the restarted writer did not restore the original device identity")
	}
	world.standing(restarted, world.networks[0])
	writerRecord = prepareWriter(restarted)
	store, name, err = sidecar.HarnessVaultTestOpenRunFile(restarted, runId)
	if err != nil {
		t.Fatal(err)
	}
	// an ordinary stop closes no run: the registry names it still, and nothing here puts it back (DESIGN-COMPUTE 20.7).
	// All of it is as it was but for the working folder: nothing was in it, so it went with the stop, and the entry says
	// that in the place of its name, by which the agent hears of no lost files (harness_workspace_reopen.go)
	marker, err = store.Open(name)
	if err != nil {
		t.Fatalf("the restarted writer no longer holds its open run: %v", err)
	}
	kept, err := io.ReadAll(marker)
	if err := errors.Join(err, marker.Close()); err != nil {
		t.Fatal(err)
	}
	savedFields, keptFields := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	if err := errors.Join(json.Unmarshal(saved, &savedFields), json.Unmarshal(kept, &keptFields)); err != nil {
		t.Fatal(err)
	}
	if folder, left := string(savedFields["workspace"]), string(keptFields["workspace"]); !strings.HasPrefix(folder, `"ur-harness-`) || left != `"empty"` {
		t.Fatalf("the run's working folder was %s, and after the restart its entry says %s", folder, left)
	}
	delete(savedFields, "workspace")
	delete(keptFields, "workspace")
	if !maps.EqualFunc(keptFields, savedFields, func(a json.RawMessage, b json.RawMessage) bool { return bytes.Equal(a, b) }) {
		t.Fatalf("the restart changed the open run's entry: %s, and before %s", kept, saved)
	}
	harness, err = restarted.Harness()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Reopen(world.ctx); err != nil {
		t.Fatal(err)
	}
	again, ok := harness.Agent(agentId)
	if !ok || again.Run().Id() != runId {
		t.Fatal("the native reader did not reopen the original agent and run")
	}
	assertWork(harness)
	prompt(again, followUp)
	view := flushAndRead(restarted, writerRecord)
	if len(view.Calls) != len(before.Calls)+1 {
		t.Fatalf("the independent reader saw %d model calls after restart, want %d", len(view.Calls), len(before.Calls)+1)
	}
	last := view.Calls[len(view.Calls)-1]
	call := last.Body.GetContext()
	if last.WriterSidecarId != writerId || last.Seq <= before.Calls[len(before.Calls)-1].Seq || len(call.GetRequestSha256()) != sha256.Size {
		t.Fatal("the newly read model call did not hold the restarted writer's request hash")
	}
	outputs := call.GetOutputNodeIds()
	if len(outputs) != 1 {
		t.Fatalf("the follow-up model call recorded %d outputs", len(outputs))
	}
	outputId, err := sidecar.IdFromBytes(outputs[0])
	if err != nil {
		t.Fatal(err)
	}
	archivedOutput, ok := view.Node(outputId)
	if !ok || archivedOutput.Invalid != nil || archivedOutput.WriterSidecarId != writerId {
		t.Fatal("the model call's output is missing or did not verify for the restarted writer")
	}
	if nodeId, held := archivedOutput.NodeId(); !held || nodeId != outputId ||
		sidecar.SessionNodeType(archivedOutput.Body.GetType()) != sidecar.SessionNodeMessage ||
		!bytes.Equal(archivedOutput.Body.GetParentNodeId(), call.GetInputNodeId()) {
		t.Fatal("the model call did not name its archived assistant message node")
	}
	item, err := sidecar.SessionItemRestore(archivedOutput.Body.GetItem(), archivedOutput.Body.GetParts(), archivedOutput.PartBytes)
	if err != nil {
		t.Fatal(err)
	}
	var entry sidecar.HarnessPiEntry
	if err := json.Unmarshal(item, &entry); err != nil {
		t.Fatal(err)
	}
	message := entry.Message()
	if message == nil || message.Role() != sidecar.HarnessPiRoleAssistant {
		t.Fatal("the archived output was not an assistant message")
	}
	var blocks []*sidecar.HarnessPiBlock
	if err := json.Unmarshal(message.Field("content"), &blocks); err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0] == nil || blocks[0].Type() != sidecar.HarnessPiBlockText || blocks[0].Text() != followUpAnswer {
		t.Fatal("the archived output did not contain exactly the expected assistant text block")
	}

	got, err := sidecar.SessionRebuild(world.ctx, &sidecar.SessionRebuildArgs{Run: view, Call: last})
	if err != nil || got.Check != sidecar.SessionCheckVerified || !bytes.Equal(got.RequestSha256[:], call.GetRequestSha256()) {
		t.Fatalf("the independently rebuilt request did not match the recorded request hash: %+v, %v", got, err)
	}
	for _, step := range got.Path {
		if node, ok := view.Node(step.NodeId); ok && bytes.Equal(node.PartBytes["/message/content/0/text"], []byte(longText)) {
			return
		}
	}
	t.Fatal("the verified request did not traverse the original assistant text part")
}
