//go:build ur_app_world && sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// The filled world's two running agents: one whose answer streams for as long as the world runs, one that waits for the
// person's answer. The Harness, its tools and its broker are ur's own; only the model is scripted.

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// How long between two pieces of the streaming answer, and how many pieces it has before it ends.
const (
	testAppWorldStreamInterval = 300 * time.Millisecond
	testAppWorldStreamCount    = 20_000
)

const (
	testAppWorldStreamPrompt   = "Write down what changed in each file, one by one."
	testAppWorldQuestionPrompt = "Prepare the release notes."
	testAppWorldQuestion       = `{"questions":[{"question":"Which changes should the notes name?","header":"Notes","options":[` +
		`{"label":"Only what people see","description":"Leaves out the work inside."},` +
		`{"label":"Everything","description":"One line for each change."}],"recommended":0}]}`
)

// A scripted model that waits between two pieces of text, as a model does.
type testAppWorldEngine struct {
	*computetest.ScriptedModel
}

func (self *testAppWorldEngine) Generate(ctx context.Context, call *sidecar.InferCall, emit sidecar.InferEmit) error {
	return self.ScriptedModel.Generate(ctx, call, func(event *sidecar.InferEvent) {
		if event.Kind == sidecar.InferEventText {
			select {
			case <-ctx.Done():
			case <-time.After(testAppWorldStreamInterval):
			}
		}
		emit(event)
	})
}

// Puts the scripted model behind every Harness of this process. Call it before the first Sidecar starts.
func useTestAppWorldModel(t *testing.T) {
	t.Helper()
	pieces := []string{}
	for i := range testAppWorldStreamCount {
		pieces = append(pieces, testAppWorldSentence(i)+"\n")
	}
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: testAppWorldStreamPrompt}, Text: pieces},
		{Match: &computetest.ScriptedMatch{UserText: testAppWorldQuestionPrompt}, Text: []string{"One thing is yours to choose."},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "notes-question", Name: sidecar.HarnessToolAskPerson, Arguments: testAppWorldQuestion}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "notes-question"}, Text: []string{"Thank you. The notes are ready."}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	restore, err := sidecar.SetHarnessVaultTestRouter(func() (sidecar.InferRouter, error) {
		return sidecar.NewInferRouterForTest(&sidecar.InferRouterForTestArgs{
			Settings: sidecar.DefaultInferSettings(), Manifest: model.Manifest(), Engine: &testAppWorldEngine{ScriptedModel: model},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
}

// Lets this device file the statements that create its agents' repositories, which evs's fake files for it.
func (self *testAppWorld) prepareAgents() {
	self.t.Helper()
	restore, err := sidecar.SetHarnessVaultTestStatementPoster(self.running, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		create, ok := body.(*protocol.RepoCreate)
		if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok ||
			(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
			return errors.New("this world files only the statements that create an agent's repositories")
		}
		create = proto.CloneOf(create)
		_, err := self.engines.PostStatement(ctx, self.running, kind, func(header *bridge.StatementHeader) proto.Message {
			create.Header = header
			return create
		})
		return err
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(restore)
	configId, err := sidecar.IdFromBytes(self.running.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.running.EvsClient().CreateRepo(self.ctx, &sidecar.EvsCreateRepoArgs{
		Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &configId,
	}); err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.running.EvsClient().AgentRepoLabelKey(self.ctx); err != nil {
		self.t.Fatal(err)
	}
}

// Starts the two agents. Neither prompt ends by itself while the world runs.
func (self *testAppWorld) fillAgents() {
	self.t.Helper()
	self.prepareAgents()
	harness, err := self.running.Harness()
	if err != nil {
		self.t.Fatal(err)
	}
	for _, agent := range []struct {
		name   string
		prompt string
		tools  []string
	}{{"file-notes", testAppWorldStreamPrompt, nil}, {"release-notes", testAppWorldQuestionPrompt, []string{sidecar.HarnessToolAskPerson}}} {
		started, err := harness.NewAgent(self.ctx, &sidecar.HarnessAgentSpec{Name: agent.name, Model: computetest.ScriptedModelDefaultName, Tools: agent.tools})
		if err != nil {
			self.t.Fatal(err)
		}
		// a question is asked only of a run a person watches; an app's view of it counts beside this one
		self.t.Cleanup(harness.UiBroker().AttachPerson(started.Run().Id()))
		if err := started.Prompt(self.ctx, agent.prompt, nil); err != nil {
			self.t.Fatal(err)
		}
	}
}
