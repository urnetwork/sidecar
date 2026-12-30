//go:build !js && !ios && !android && !sdk_mobile_bind

// What an attached session's capture notes on the person's list of where a value had gone already (DESIGN-COMPUTE §37.10,
// §37.13): the harness's own model, and a push of a commit that holds it. A real git worktree, and no network.
package mcp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The one entry of the env's list.
func ingestSentEntry(t *testing.T, list *sidecar.RedactionList) *sidecar.RedactionEntry {
	t.Helper()
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 {
		t.Fatalf("the person's list: %+v, %v", view, err)
	}
	return view.Entries[0]
}

// A token a session read was read by its harness's own model, and one it committed went where git says a push moved a
// ref: not where a push was refused, nor to a folder, nor before the commit that holds it.
func TestScrubAttachedSessionNamesWhereItWent(t *testing.T) {
	restoreEnv := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restoreEnv.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	list, err := sidecar.NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	env.redactor.SetList(list, func() bool { return true })
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	shell := func(command, printed string) {
		t.Helper()
		if err := harness.Hook(harness.Payload("s1", "PostToolUse", map[string]any{
			"tool_name": "Bash", "tool_use_id": "toolu_" + sidecar.NewId().String(), "tool_input": map[string]any{"command": command},
			"tool_response": map[string]any{"stdout": "", "stderr": printed, "interrupted": false},
		})); err != nil {
			t.Fatal(err)
		}
	}
	pushed := func() []string {
		remotes := []string{}
		for _, sent := range ingestSentEntry(t, list).SentTo {
			if sent.Kind == sidecar.RedactionSentToPush {
				if sent.RunId == nil || *sent.RunId != runId || sent.AtMs == 0 {
					t.Errorf("a push of no run: %+v", sent)
				}
				remotes = append(remotes, sent.Provider)
			}
		}
		return remotes
	}
	const moved = "To https://git.example/acme/app.git\n   3f4e5a6..8a2b9c0  main -> main\n"

	path := filepath.Join(env.cwd, "committed.txt")
	input := map[string]any{"file_path": path, "content": "token: " + ingestTestSecret + "\n"}
	harness.ToolCall("s1", true, "Write", input)
	restoreEnv.write("committed.txt", "token: "+ingestTestSecret+"\n")
	harness.ToolCall("s1", false, "Write", input)
	entry := ingestSentEntry(t, list)
	if len(entry.SentTo) != 1 || entry.SentTo[0].Kind != sidecar.RedactionSentToHarness || entry.SentTo[0].Provider != "Anthropic" || entry.SentTo[0].Model != "Claude Code" {
		t.Fatalf("the session's token went to %+v", entry.SentTo)
	}
	shell("git push origin main", moved)
	if remotes := pushed(); len(remotes) != 0 {
		t.Errorf("a push before the token's commit named %q", remotes)
	}
	restoreEnv.git("commit", "-q", "-a", "-m", "second")
	shell("git commit -a -m second", "")
	shell("git push origin main", "To https://git.example/acme/app.git\n ! [rejected]        main -> main (fetch first)\n")
	shell("git push ../backup main", "To ../backup\n * [new branch]      main -> main\n")
	shell("cat push.log", moved)
	if remotes := pushed(); len(remotes) != 0 {
		t.Errorf("pushes that moved nothing outside this computer named %q", remotes)
	}
	shell("cd . && git push origin main", moved)
	shell("git -c push.default=current push", "To git@git.example:acme/fork.git\n * [new branch]      main -> main\n")
	shell("git push origin main", moved)
	if remotes := pushed(); !slices.Equal(remotes, []string{"git.example/acme/app", "git.example/acme/fork"}) {
		t.Errorf("the pushes named %q", remotes)
	}
	if held, err := os.ReadFile(path); err != nil || string(held) != "token: "+ingestTestSecret+"\n" {
		t.Errorf("the capture changed the run's file: %v", err)
	}
}

// A value the person kept stays as written in what a later session's capture seals, and that session's own model has read
// it all the same: redacted afterward, its caveats name both sessions.
func TestScrubAttachedSessionNamesAKeptValuesReader(t *testing.T) {
	env := newIngestTestEnv(t)
	env.install()
	list, err := sidecar.NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	env.redactor.SetList(list, func() bool { return true })
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	// a format the person is asked about, where ur's own, as ingestTestSecret has, is redacted with no question
	input := map[string]any{"command": "cat deploy.env", "description": "token: ghp_" + strings.Repeat("a1B2c3D4e", 4)}
	runIds := []sidecar.Id{}
	for _, session := range []string{"s1", "s2"} {
		harness.SessionStart(session, "startup")
		harness.ToolCall(session, true, "Bash", input)
		runIds = append(runIds, env.runOf("claude", session))
		if session == "s1" {
			if _, err := list.Decide([]*sidecar.RedactionDecision{{EntryId: ingestSentEntry(t, list).Id, Answer: sidecar.RedactionAnswerKeep}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	entry := ingestSentEntry(t, list)
	if entry.State != sidecar.RedactionStateKept || len(entry.SentTo) != len(runIds) {
		t.Fatalf("the kept token, %s, went to %+v, not to both sessions' model", entry.State, entry.SentTo)
	}
	for index, sent := range entry.SentTo {
		if sent.Kind != sidecar.RedactionSentToHarness || sent.Model != "Claude Code" || sent.RunId == nil || *sent.RunId != runIds[index] {
			t.Errorf("session %d's read is noted as %+v", index+1, sent)
		}
	}
}

// A token the person has not answered for, or has kept, is sealed as written in all the session's capture writes, and each
// place it went to is named on it all the same: the harness's own model, the push of its commit, what the vendor syncs and
// their feedback.
func TestScrubAttachedSessionNamesWhereAValueSealedAsWrittenWent(t *testing.T) {
	// a format the person is asked about, where ur's own, as ingestTestSecret has, is redacted with no question
	token := "ghp_" + strings.Repeat("a1B2c3D4e", 4)
	for _, state := range []sidecar.RedactionState{sidecar.RedactionStateAsked, sidecar.RedactionStateKept} {
		restoreEnv := newRestoreTestEnv(t)
		env := newIngestTestEnv(t)
		env.cwd = restoreEnv.dir
		env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
		env.install()
		list, err := sidecar.NewRedactionList(nil)
		if err != nil {
			t.Fatal(err)
		}
		env.redactor.SetList(list, func() bool { return true })
		harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
		harness.SessionStart("s1", "startup")
		runId := env.runOf("claude", "s1")
		hook := func(event string, fields map[string]any) {
			t.Helper()
			if err := harness.Hook(harness.Payload("s1", event, fields)); err != nil {
				t.Fatal(err)
			}
		}
		shell := func(command, printed string) {
			t.Helper()
			hook("PostToolUse", map[string]any{"tool_name": "Bash", "tool_use_id": "toolu_" + sidecar.NewId().String(), "tool_input": map[string]any{"command": command},
				"tool_response": map[string]any{"stdout": "", "stderr": printed, "interrupted": false}})
		}
		hook("UserPromptSubmit", map[string]any{"prompt": "deploy with " + token})
		if state == sidecar.RedactionStateKept {
			if _, err := list.Decide([]*sidecar.RedactionDecision{{EntryId: ingestSentEntry(t, list).Id, Answer: sidecar.RedactionAnswerKeep}}); err != nil {
				t.Fatal(err)
			}
		}

		text := "deploy_with: " + token + "\n"
		input := map[string]any{"file_path": filepath.Join(env.cwd, "committed.txt"), "content": text}
		harness.ToolCall("s1", true, "Write", input)
		restoreEnv.write("committed.txt", text)
		harness.ToolCall("s1", false, "Write", input)
		if !slices.ContainsFunc(env.writer.of(sidecar.RecordKindBlob), func(draft *sidecar.RecordDraft) bool {
			body, ok := draft.Body.(*protocol.BlobBody)
			return ok && string(body.Content) == text && !body.Redacted
		}) {
			t.Fatalf("%s: the file is not sealed as written", state)
		}
		restoreEnv.git("commit", "-q", "-a", "-m", "second")
		shell("git commit -a -m second", "")
		shell("git push origin main", "To https://git.example/acme/app.git\n   3f4e5a6..8a2b9c0  main -> main\n")
		env.writeTranscript("s1", "{\"type\":\"system\",\"subtype\":\"bridge_status\",\"content\":\"on\"}\n"+
			"{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"<command-name>/feedback</command-name>\"}}\n")
		hook("Stop", nil)

		entry := ingestSentEntry(t, list)
		went := []string{}
		for _, sent := range entry.SentTo {
			if sent.RunId == nil || *sent.RunId != runId || sent.AtMs == 0 {
				t.Errorf("%s: sent by no run: %+v", state, sent)
			}
			went = append(went, sent.Kind+" "+sent.Provider)
		}
		slices.Sort(went)
		if want := []string{"feedback Anthropic", "harness Anthropic", "push git.example/acme/app", "synced Anthropic"}; entry.State != state || !slices.Equal(went, want) {
			t.Errorf("the token, %s where it should be %s, went to %q, not to %q", entry.State, state, went, want)
		}
	}
}

// A harness is answered before its call is captured (hook_follow.go): until that is done the token's push is not named,
// and from then on it is, with the session's end already answered.
func TestScrubAttachedSessionNamesAPushOnceItsHookIsCaptured(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2c3D4e", 4)
	restoreEnv := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restoreEnv.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.server.settings.Ingest.HookAnswersFirst = true
	// held, a capture waits for the list it writes to
	var held atomic.Pointer[chan struct{}]
	NewIngest(&IngestArgs{
		Server: env.server, Restore: env.restore, Record: sidecar.DefaultSidecarSettings().Record,
		Writers: func(network McpNetwork) (sidecar.RecordWriter, error) { return env.writer, nil },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) {
			if release := held.Load(); release != nil {
				<-*release
			}
			return env.redactor, nil
		},
	})
	list, err := sidecar.NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	env.redactor.SetList(list, func() bool { return true })
	network := &teamMcpNetwork{fakeMcpNetwork: env.network, settings: &sidecar.ConfigTeamSettings{Known: true}}
	harness := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		return env.server.HandleHook(t.Context(), hello, env.networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
	})
	shell := func(command, printed string) {
		t.Helper()
		if err := harness.Hook(harness.Payload("s1", "PostToolUse", map[string]any{
			"tool_name": "Bash", "tool_use_id": "toolu_" + sidecar.NewId().String(), "tool_input": map[string]any{"command": command},
			"tool_response": map[string]any{"stdout": "", "stderr": printed, "interrupted": false},
		})); err != nil {
			t.Fatal(err)
		}
	}
	captured := func() {
		t.Helper()
		if err := env.server.hooks.followers.waitAll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	went := func() []string {
		kinds := []string{}
		for _, sent := range ingestSentEntry(t, list).SentTo {
			kinds = append(kinds, sent.Kind+" "+sent.Provider)
		}
		return kinds
	}

	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	text := "deploy_with: " + token + "\n"
	input := map[string]any{"file_path": filepath.Join(env.cwd, "committed.txt"), "content": text}
	if err := harness.ToolCall("s1", true, "Write", input); err != nil {
		t.Fatal(err)
	}
	restoreEnv.write("committed.txt", text)
	if err := harness.ToolCall("s1", false, "Write", input); err != nil {
		t.Fatal(err)
	}
	captured()
	restoreEnv.git("commit", "-q", "-a", "-m", "second")
	shell("git commit -a -m second", "")
	captured()

	release := make(chan struct{})
	held.Store(&release)
	shell("git push origin main", "To https://git.example/acme/app.git\n   3f4e5a6..8a2b9c0  main -> main\n")
	if err := harness.SessionEnd("s1", "prompt_input_exit"); err != nil {
		t.Fatal(err)
	}
	if sent, want := went(), []string{"harness Anthropic"}; !slices.Equal(sent, want) {
		t.Errorf("before the push is captured the token went to %q, not to %q", sent, want)
	}
	held.Store(nil)
	close(release)
	captured()
	if sent, want := went(), []string{"harness Anthropic", "push git.example/acme/app"}; !slices.Equal(sent, want) {
		t.Errorf("once the push is captured the token went to %q, not to %q", sent, want)
	}
}

// The words a caveat names a harness and its company by are its install's.
func TestScrubHarnessNamesAreTheInstalls(t *testing.T) {
	for harness, adapter := range harnessInstallAdapters {
		words := adapter.words()
		if sent := sidecar.RedactionSentToOwnModel(harness, sidecar.NewId(), 7); sent.Provider != words.vendor || sent.Model != words.harness || sent.Label != "none" {
			t.Errorf("%s: a caveat names %+v, its install %+v", harness, sent, words)
		}
	}
}

// git's lines in a payload's fields, an argument list and plain text, by the names a person knows the remotes by.
func TestIngestPushedRemotes(t *testing.T) {
	for _, test := range []struct {
		input, output string
		want          []string
	}{
		{input: `{"command":["git","push"]}`, output: "To ssh://git@git.example:2222/acme/app.git\n + a1...b2 main -> main (forced update)\n", want: []string{"git.example/acme/app"}},
		{input: `{"command":"git push"}`, output: `{"stderr":"To https://dana@git.example/acme/app\r\n * [new tag]  v1 -> v1\r\n"}`, want: []string{"git.example/acme/app"}},
		{input: `{"command":"git push"}`, output: `"To https://git.example/acme/app.git\n - [deleted]  old\n = [up to date]  main -> main\nEverything up-to-date"`},
		{input: `{"command":"git push"}`, output: `"To ur://acme/ops\n * [new branch]  main -> main\n"`},
		{input: `{"command":"git stash; push"}`, output: `"To https://git.example/acme/app.git\n * [new branch]  main -> main\n"`},
	} {
		if remotes := ingestPushedRemotes([]byte(test.input), []byte(test.output)); !slices.Equal(remotes, test.want) {
			t.Errorf("%s with %q pushed to %q", test.input, test.output, remotes)
		}
	}
}
