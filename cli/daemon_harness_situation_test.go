//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// ur harness and the situation note (DESIGN-COMPUTE §33.8): the person prompts agents with ur harness at a terminal,
// the daemon's own Harness runs them on a hosted writer, and computetest's scripted model answers as a remote direct
// model behind INFER's own router, with the policy and catalog of the strength test (daemon_harness_test.go) and a
// third model whose answer takes nearly all of its window.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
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
	// unmeasured, so strong, with an answer that leaves the prompt testHarnessSituationTightRoom tokens of its window
	testHarnessSituationTightPart = "tighttest"
	testHarnessSituationTightName = "engy-tighttest-off"
	testHarnessSituationTightPin  = "computetest/tighttest"
	testHarnessSituationWindow    = 1024 * 1024
	testHarnessSituationTightRoom = 1024
)

// The strength test's signed policy with the tight model listed beside its two.
func testHarnessSituationSignedPolicy(t *testing.T, fake *computetest.FakeComputePolicy) *sidecar.ComputePolicy {
	t.Helper()
	policy := fake.NewPolicy(1)
	index := slices.IndexFunc(policy.Direct.Providers, func(provider *sidecar.ComputePolicyDirect) bool {
		return provider.Slug == testHarnessStrengthProvider
	})
	if index < 0 {
		t.Fatalf("the fake policy lists no direct provider %s", testHarnessStrengthProvider)
	}
	model := func(part string, pin string, strength sidecar.HarnessStrength) *sidecar.ComputePolicyDirectModel {
		return &sidecar.ComputePolicyDirectModel{Model: part, ProviderModelId: pin, Aliases: []string{}, ZeroRetention: true,
			Upstreams: []string{}, HarnessStrength: strength, Measured: strength != ""}
	}
	policy.Direct.Providers[index].Models = []*sidecar.ComputePolicyDirectModel{
		model(testHarnessStrengthWeakPart, testHarnessStrengthWeakPin, sidecar.HarnessStrengthWeak),
		model(testHarnessStrengthStrongPart, testHarnessStrengthStrongPin, ""),
		model(testHarnessSituationTightPart, testHarnessSituationTightPin, ""),
	}
	signed, err := fake.Sign(policy, computetest.FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fake.Verifier(false)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(signed.Document, signed.Signature, fake.Clock().Now())
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

// The broker's catalog of the three models, each with a mebi-token window; the tight one's answer takes all of it but
// testHarnessSituationTightRoom tokens.
func testHarnessSituationCatalog() *protocol.InferCatalogAnswer {
	model := func(part string, maxOutput int64) *protocol.InferCatalogModel {
		return &protocol.InferCatalogModel{
			Provider:                testHarnessStrengthProvider,
			Model:                   part,
			Kind:                    protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT,
			Label:                   "none",
			Efforts:                 []string{"off"},
			DefaultEffort:           "off",
			ContextWindow:           testHarnessSituationWindow,
			MaxOutput:               maxOutput,
			Tools:                   true,
			Modalities:              []string{"text"},
			ProviderModelId:         "broker-says-" + part,
			InputNanoUsdPerMillion:  1_200_000_000,
			OutputNanoUsdPerMillion: 2_400_000_000,
		}
	}
	return &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		model(testHarnessStrengthWeakPart, 8*1024), model(testHarnessStrengthStrongPart, 8*1024),
		model(testHarnessSituationTightPart, testHarnessSituationWindow-testHarnessSituationTightRoom),
	}}
}

// The person prompts a weak agent, a strong one, and a strong one on the tight model with ur harness. The weak and
// strong agents' calls carry the situation note just before the person's words, unfenced, the Harness's own: its
// time and profile, and its custom message in the view's events. Each follow-up prompt carries a new note, the earlier
// one kept in its history. On the tight model the request with the note would pass what its answer leaves of the
// window, so the note is withheld whole and the person's words go alone.
func TestDaemonHarnessSituationThroughUrHarness(t *testing.T) {
	fake, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "harness-situation"})
	if err != nil {
		t.Fatal(err)
	}
	policy := &testHarnessStrengthPolicy{clock: fake.Clock(), policy: testHarnessSituationSignedPolicy(t, fake)}
	model, err := computetest.NewScriptedModel(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := &testHarnessStrengthPath{model: model}
	sources := testHarnessStrengthSources{}
	answer := testHarnessSituationCatalog()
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
	var restorePoster func()
	t.Cleanup(func() {
		if restorePoster != nil {
			restorePoster()
		}
	})

	world, engines, writer := newDaemonHarnessStrengthWorld(t, testHarnessStrengthMaxTurns)
	var harness *sidecar.Harness
	// Settle the agents and close the writer before testing cancels the world and the engine services unregister.
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
		defer cancel()
		if harness != nil {
			for _, agent := range harness.Agents() {
				agent.Abort()
				if err := agent.WaitForIdle(ctx); err != nil {
					t.Errorf("agent %s did not settle before the writer closed: %v", agent.Name(), err)
				}
			}
			world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval)
		}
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
	restorePoster, err = sidecar.SetHarnessVaultTestStatementPoster(writer, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		create, ok := body.(*protocol.RepoCreate)
		if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok ||
			(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
			return errors.New("the fixture only files its member's agent repository creation statements")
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
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(world.networks[0].NetworkId(), writer); err != nil {
			t.Fatal(err)
		}
		for _, method := range sidecar.HarnessDaemonMethods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})

	// One ur harness view at the person's terminal: it opens the agent registered as agent, else a new one on the
	// model, which an open agent's view leaves empty, the person types line, and the end of input leaves the view once
	// that prompt settles. Answers what the view printed.
	view := func(agent string, modelName string, line string) string {
		t.Helper()
		cli, _, _ := newTestUrCli(daemon.socketPath)
		stdout, stderr := newSyncBuffer(), newSyncBuffer()
		cli.stdout, cli.stderr = stdout, stderr
		tty := &testUrHarnessTty{lines: make(chan string, 1)}
		tty.lines <- line
		close(tty.lines)
		cli.openTty = func() (urTty, error) { return tty, nil }
		ctx, cancel := context.WithTimeout(world.ctx, 2*urTestTimeout)
		defer cancel()
		args := []string{"ur", "harness", "--agent=" + agent, "--json"}
		if modelName != "" {
			args = append(args, "--model="+modelName)
		}
		if code := cli.main(ctx, args); code != urExitOk {
			t.Fatalf("%s exited %d: %s", strings.Join(args, " "), code, stderr.String())
		}
		for _, running := range harness.Agents() {
			if running.Name() == agent {
				if err := running.WaitForIdle(ctx); err != nil {
					t.Fatal(err)
				}
				return stdout.String()
			}
		}
		t.Fatalf("ur harness opened no agent named %s", agent)
		return ""
	}
	usage := &sidecar.InferUsage{InputTokens: 3, OutputTokens: 1}
	// scripts one answer per prompt, answering the index of the next call
	script := func(modelName string, prompts ...string) int {
		t.Helper()
		turns := []*computetest.ScriptedTurn{}
		for _, prompt := range prompts {
			turns = append(turns, &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: modelName, UserText: prompt},
				Text: []string{"Noted: " + prompt}, Usage: usage})
		}
		if err := model.Script(turns...); err != nil {
			t.Fatal(err)
		}
		return len(model.Calls())
	}
	// the calls since from, each of which played its turn whole, with no turn left over
	played := func(from int, count int) []*computetest.ScriptedCall {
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
		return calls[from:]
	}
	isNote := func(message *sidecar.InferMessage) bool {
		return message.Role == sidecar.InferRoleUser && strings.HasPrefix(message.Text(), "Situation\nLocal time ")
	}
	notes := func(call *computetest.ScriptedCall) []string {
		found := []string{}
		for _, message := range call.Request.Messages {
			if isNote(message) {
				found = append(found, message.Text())
			}
		}
		return found
	}

	// both strengths: each prompt opens with its own note, just before the person's words, the earlier kept
	for _, strength := range []struct {
		agent string
		model string
	}{
		{agent: "weak-situation", model: testHarnessStrengthWeakName},
		{agent: "strong-situation", model: testHarnessStrengthStrongName},
	} {
		prompts := []string{"Where am I?", "And now?"}
		from := script(strength.model, prompts...)
		printed := view(strength.agent, strength.model, prompts[0])
		printed += view(strength.agent, "", prompts[1])
		calls := played(from, len(prompts))
		for i, call := range calls {
			messages := call.Request.Messages
			// under a harness process the daemon takes the terminal's words as an unknown run's and fences them
			// (§7.10's origin); the note stays the Harness's own either way
			if len(messages) < 2 || !strings.Contains(messages[len(messages)-1].Text(), prompts[i]) {
				t.Fatalf("%s call %d does not end with the person's words %q", strength.agent, i+1, prompts[i])
			}
			if i == 0 {
				t.Logf("%s: the person's words fenced %v", strength.agent,
					strings.HasPrefix(messages[len(messages)-1].Text(), sidecar.HarnessUntrustedBegin))
			}
			note := messages[len(messages)-2]
			if !isNote(note) {
				t.Fatalf("%s call %d: no note before the person's words: %q", strength.agent, i+1, note.Text())
			}
			if !strings.Contains(note.Text(), "\nProfile local") || strings.Contains(note.Text(), sidecar.HarnessUntrustedBegin) {
				t.Fatalf("%s call %d's note: %q", strength.agent, i+1, note.Text())
			}
			if len(note.Text()) > sidecar.DefaultHarnessSituationSettings().ByteCount {
				t.Fatalf("%s call %d's note is %d bytes", strength.agent, i+1, len(note.Text()))
			}
			if got := len(notes(call)); got != i+1 {
				t.Fatalf("%s call %d carries %d notes, want %d", strength.agent, i+1, got, i+1)
			}
		}
		t.Logf("%s's note:\n%s", strength.agent, calls[0].Request.Messages[len(calls[0].Request.Messages)-2].Text())
		if count := strings.Count(printed, `"customType":"ur-harness-situation"`); count < len(prompts) {
			t.Fatalf("the %s view's events carry %d situation notes, want at least %d:\n%s", strength.agent, count, len(prompts), printed)
		}
	}

	// the tight model leaves the prompt too little of its window for the note: it is withheld, the prompt goes on
	from := script(testHarnessSituationTightName, "Squeeze in.")
	printed := view("tight-situation", testHarnessSituationTightName, "Squeeze in.")
	call := played(from, 1)[0]
	messages := call.Request.Messages
	if len(messages) < 2 || !strings.Contains(messages[len(messages)-1].Text(), "Squeeze in.") {
		t.Fatal("the tight call does not end with the person's words")
	}
	if found := notes(call); len(found) != 0 {
		t.Fatalf("the tight call carries a note past its window: %q", found)
	}
	if !strings.Contains(printed, "Noted: Squeeze in.") || strings.Contains(printed, `"customType":"ur-harness-situation"`) {
		t.Fatalf("the tight view:\n%s", printed)
	}
	// the Harness's estimate, its JSON's bytes over TokenEstimateByteCount, already passes what the window leaves
	encoded, err := json.Marshal(call.Request)
	if err != nil {
		t.Fatal(err)
	}
	estimate := len(encoded) / sidecar.DefaultHarnessSettings().TokenEstimateByteCount
	if estimate <= testHarnessSituationTightRoom {
		t.Fatalf("the tight call's request is %d tokens, within the %d its window leaves, so the bound was not reached",
			estimate, testHarnessSituationTightRoom)
	}
	t.Logf("the tight call's request: about %d estimated tokens against %d left", estimate, testHarnessSituationTightRoom)
}
