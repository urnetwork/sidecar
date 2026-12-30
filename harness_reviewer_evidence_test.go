//go:build !ios_extension && !sidecar_http && !js && !windows

// What a delivery's reviewer reads of the changes: the diff, each changed
// file whole, and the test the Harness ran, from the files themselves.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A repository on disk for the enclave profile. Its commands run in the
// test's own folder with bash, as the enclave runs them in its container.
type testHarnessReviewContainer struct {
	dir string
}

// Marks this container as a repository's (harness_environment.go).
func (self *testHarnessReviewContainer) Plan() *EnclaveContainerPlan { return nil }

// Runs one command to its end.
func (self *testHarnessReviewContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	command := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	command.Dir = self.dir
	command.Env = append(slices.Clone(spec.Env), "PATH="+os.Getenv("PATH"), "TMPDIR="+os.TempDir())
	command.Stdin, command.Stdout, command.Stderr = spec.Stdin, spec.Stdout, spec.Stderr
	process := &testHarnessBashProcess{exited: make(chan struct{})}
	err := command.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return nil, err
	}
	process.exit(command.ProcessState.ExitCode())
	return process, nil
}

// A repository with one commit, and an uncommitted change that was there
// before the run.
func newTestHarnessReviewRepository(t *testing.T) (string, func(command string)) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git here")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run := func(command string) {
		t.Helper()
		shell := exec.Command("/bin/bash", "-ec", command)
		shell.Dir = dir
		shell.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@test.example",
			"GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@test.example")
		if out, err := shell.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", command, err, out)
		}
	}
	run(`git init -q .
printf 'one\ntwo\nthree\n' > total.txt
printf 'obsolete\n' > "old name.txt"
printf 'mine\n' > person.txt
git add . && git commit -qm 'Start'
printf 'mine, edited before the run\n' > person.txt`)
	return dir, run
}

// An enclave agent over dir with a reviewer that has judged nothing yet.
func newTestHarnessReviewAgent(t *testing.T, dir string) (*harnessAgent, *harnessDeliveryReviewer) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]},
		&HarnessArgs{Container: &testHarnessReviewContainer{dir: dir}})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startAmplifier()
	reviewer := &harnessDeliveryReviewer{agent: agent}
	agent.reviewer = reviewer
	agent.pinReviewCheckout(t.Context())
	if reviewer.checkout == nil {
		t.Fatal("the checkout was not pinned")
	}
	return agent, reviewer
}

// A command names no file it writes, so the changes come from the checkout:
// committed or not, new files too, without what the person had changed
// before the run. A later change needs its own check.
func TestHarnessReviewEvidenceCheckout(t *testing.T) {
	dir, run := newTestHarnessReviewRepository(t)
	agent, reviewer := newTestHarnessReviewAgent(t, dir)
	run(`printf 'one\n2\nthree\n' > total.txt
git commit -qam 'Number the second line'
rm "old name.txt"
printf 'new\n' > "added file.txt"
printf 'a\0b' > picture.bin
head -c 300000 /dev/zero | tr '\0' x > long.txt`)
	agent.amplifier.checks = harnessOutcome{status: "passed", detail: "tests pass", test: harnessReviewEvidence{Command: "make test", Output: "ok 3 lines\nexit code 0"}}
	input, err := reviewer.input(t.Context(), "Done.", nil)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, file := range input.Result.Files {
		files[file.Name] = file.Content
	}
	if len(files) != 3 || files["total.txt"] != "one\n2\nthree\n" || files["added file.txt"] != "new\n" || files["long.txt"] != strings.Repeat("x", 300_000) {
		names := []string{}
		for name, content := range files {
			names = append(names, name+" "+content[:min(len(content), 40)])
		}
		t.Fatalf("files %q", names)
	}
	for _, part := range []string{"-two\n+2\n", "+++ b/added file.txt", "--- a/old name.txt", "-obsolete\n"} {
		if !strings.Contains(input.Evidence.Diff, part) {
			t.Errorf("diff without %q", part)
		}
	}
	if strings.Contains(input.Evidence.Diff, "person.txt") {
		t.Error("the person's own earlier change is in the diff")
	}
	if !strings.Contains(input.Evidence.Cut, "picture.bin, a binary file of 3 bytes") {
		t.Errorf("cut %q", input.Evidence.Cut)
	}
	if checks := input.Evidence.Checks; len(checks) != 1 || checks[0].Command != "make test" || checks[0].Output != "ok 3 lines\nexit code 0" {
		t.Errorf("checks %+v", checks)
	}

	reviewer.files, reviewer.tree = input.reviewedFiles(), input.tree
	if !reviewer.sameFiles(t.Context()) {
		t.Fatal("unchanged delivery")
	}
	run(`printf 'again\n' >> "added file.txt"`)
	if reviewer.sameFiles(t.Context()) || agent.holdsReviewTree(t.Context(), input.tree) {
		t.Fatal("a later change borrowed the earlier check")
	}
}

// IREV-4. Send anyway sends what the preview showed, whatever else the run did
// to its checkout while the action waited. A passed verdict covers only the
// files it judged, and an edited action needs a new answer either way.
func TestHarnessReviewSendAnywayAfterOtherWork(t *testing.T) {
	dir, command := newTestHarnessReviewRepository(t)
	agent, reviewer := newTestHarnessReviewAgent(t, dir)
	judged, err := reviewer.input(t.Context(), "Done.", nil)
	if err != nil || judged.tree == "" {
		t.Fatalf("judged %q, %v", judged.tree, err)
	}
	person := newTestApprovalWorld(t)
	person.lookups[SidecarActionDeliveryReview] = harnessReviewLookup
	agent.harness.clock = person.clock
	gate := &harnessReviewMailGate{mail: newMailConfigTestGate(), person: person}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate, RunId: person.runId, AgentId: person.agentId})
	draft := &MailSendArgs{From: "dana@sidecar.example", To: []string{"kim@outside.example"}, Subject: "Totals", Text: "Synthetic totals"}
	action, err := mailSendAction(draft, &mailSendPlan{fromAddress: draft.From, recipients: draft.To}, DefaultMailSendSettings())
	if err != nil {
		t.Fatal(err)
	}
	request := &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: action,
		Effect: &mailSendEffect{content: &mailSendContent{draft: draft}, approved: action.Action}}
	preview, err := agent.reviewPreview(request)
	if err != nil {
		t.Fatal(err)
	}
	failed := &HarnessReview{Model: "sample-model-high", Verdict: HarnessReviewVerdict{Severity: "major", Criteria: []string{"Right totals?"},
		Reasons: []HarnessReviewReason{{Criterion: "Right totals?", Finding: "It adds up to 9.", Evidence: "total.txt"}}}}
	waiting := func(held bool) *HarnessCall {
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileEnclave, ToolCallId: "send", ToolName: "send"})
		call.agent, call.reviewRequired = agent, true
		call.review = &harnessReviewBinding{digest: action.PayloadSha256(), preview: preview, files: judged.reviewedFiles(), tree: judged.tree}
		if held {
			var err error
			if call.review.review, err = newHarnessReviewAction(run.Id(), request, "Done.", preview, failed, person.clock.Now(), time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		return call
	}
	passed, held := waiting(false), waiting(true)
	if err := passed.releaseDelivery(t.Context(), request); err != nil {
		t.Fatalf("an unchanged checkout refused a passed verdict: %v", err)
	}
	command(`printf 'built\n' > "other work.txt"`)
	if err := passed.releaseDelivery(t.Context(), request); !errors.Is(err, ErrHarnessReviewBlocked) {
		t.Fatalf("a passed verdict covered a later change: %v", err)
	}
	draft.Text += " edited"
	if err := held.releaseDelivery(t.Context(), request); !errors.Is(err, ErrHarnessReviewBlocked) || gate.approvals != 0 {
		t.Fatalf("an edited message was put to the person as the one they saw: %v", err)
	}
	draft.Text = "Synthetic totals"
	if err := held.releaseDelivery(t.Context(), request); err != nil || !held.review.released || gate.approvals != 1 {
		t.Fatalf("Send anyway was refused after the run's other work: %v, %d approvals", err, gate.approvals)
	}
	// the mail sender plans the message once more as it goes out, and holds it to the same, though a file that the
	// reviewer read is another by now
	held.review.files = harnessReviewedFiles{"total.txt": sha256.Sum256([]byte("as the reviewer read it"))}
	replan := func(call *HarnessCall) error {
		mail := harnessMailDraftRequest(call, draft, harnessMailOrigin{}, action, func(context.Context, *HarnessCall, *MailSendArgs) (harnessMailOrigin, *mailSendPlan, *StoredCanonicalAction, error) {
			return harnessMailOrigin{}, &mailSendPlan{fromAddress: draft.From, recipients: draft.To}, action, nil
		})
		_, err := mail.Effect.(*mailSendEffect).replan(t.Context())
		return err
	}
	if err := replan(held); err != nil {
		t.Fatalf("a message sent anyway was refused as it went out: %v", err)
	}
	if err := replan(passed); !errors.Is(err, errHarnessMailSend) {
		t.Fatalf("a passed verdict let a message out after a later change: %v", err)
	}
}

// A run that changed nothing shows no diff, and one that may run no more
// commands says its changes are not shown.
func TestHarnessReviewEvidenceCheckoutUnread(t *testing.T) {
	dir, run := newTestHarnessReviewRepository(t)
	agent, reviewer := newTestHarnessReviewAgent(t, dir)
	input, err := reviewer.input(t.Context(), "Nothing to change.", nil)
	if err != nil || input.Evidence.Diff != "" || len(input.Result.Files) != 0 || input.Evidence.Cut != "" {
		t.Fatalf("unchanged checkout %+v %v", input.Evidence, err)
	}
	run(`printf 'changed\n' > total.txt`)
	agent.amplifier.commands[[32]byte{1}] = true
	if err := agent.run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	input, err = reviewer.input(t.Context(), "Done.", nil)
	if err != nil || input.Evidence.Diff != "" || !strings.HasPrefix(input.Evidence.Cut, "Not shown: what the run's commands changed") {
		t.Fatalf("private run %+v %v", input.Evidence, err)
	}
}

// §49.6. In an enclave with no repository no tree tells what a command changed, so once both checks are used an answer after
// any command since is nobody's to pass. One that ran before the delivery too, as a build does, was taken for no change.
func TestHarnessReviewCountsACommandRunAgain(t *testing.T) {
	dir, _ := newTestHarnessReviewRepository(t)
	agent, reviewer := newTestHarnessReviewAgent(t, dir)
	reviewer.checkout = nil
	selection, err := agent.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	asked, messages := 0, []*HarnessPiMessage{}
	reviewer.model, reviewer.budget = selection, &harnessReviewBudget{checks: 1}
	reviewer.dispatch = func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
		asked++
		receive(&InferEvent{Kind: InferEventText, Text: `{"pass":true,"severity":"none","criteria":["Built?"],"reasons":[]}`})
		receive(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{}})
		receive(&InferEvent{Kind: InferEventEnd})
		return nil
	}
	reviewer.task.Task.Request = "Build the report"
	for _, each := range []struct {
		answer, command, end string
	}{
		{answer: "The report is built.", command: "make report"},
		{answer: "I leave the push to you."},
		{answer: "I built it once more.", command: "make report", end: errHarnessReviewSpent.Error()},
	} {
		agent.startAmplifier()
		if each.command != "" {
			arguments, err := json.Marshal(map[string]string{"command": each.command})
			if err != nil {
				t.Fatal(err)
			}
			agent.recordOutcome(&harnessCallResult{executed: &HarnessPiToolCall{Id: "c", Name: harnessToolBash, Arguments: arguments}})
		}
		retry, end := reviewer.delivery(t.Context(), each.answer, nil, &messages)
		if retry || (end != nil) != (each.end != "") || end != nil && end.errorMessage != each.end || asked != 1 {
			t.Fatalf("%q came to %t, %+v after %d checks", each.answer, retry, end, asked)
		}
	}
}

// §49.6. A command that a stop or the run's end cut short may have changed files before it, though its call failed and names
// no command that ran. With no tree to tell, the verdict before it passes no answer after it. A call that failed before its
// command started changed nothing.
func TestHarnessReviewCountsACommandThatWasStopped(t *testing.T) {
	container := newTestHarnessBashContainer()
	container.began = make(chan *testHarnessBashProcess, 1)
	refusal := errors.New("the container is gone")
	container.onExec = func(spec *EnclaveContainerExec) error {
		if strings.Contains(strings.Join(spec.Argv, " "), "never") {
			return refusal
		}
		return nil
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}, &HarnessArgs{Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startAmplifier()
	reviewer := &harnessDeliveryReviewer{agent: agent, last: &HarnessReview{Verdict: HarnessReviewVerdict{Pass: true}}}
	if !reviewer.stands(t.Context()) {
		t.Fatal("a delivery with nothing after its verdict does not stand")
	}
	bash := func(ctx context.Context, command string) *harnessCallResult {
		arguments, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		call := &HarnessPiToolCall{Id: "c", Name: harnessToolBash, Arguments: arguments}
		return agent.invokeCall(ctx, agent.run, call, arguments, nil)
	}
	refused := bash(t.Context(), "never")
	agent.recordOutcome(refused)
	if !refused.isError || !reviewer.stands(t.Context()) {
		t.Fatalf("a command that never started counts as work: %q", refused.text)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ended := make(chan *harnessCallResult, 1)
	go func() { ended <- bash(ctx, "make report") }()
	<-container.began
	stop()
	stopped := <-ended
	agent.recordOutcome(stopped)
	if !stopped.isError || stopped.executed != nil || reviewer.stands(t.Context()) {
		t.Fatalf("the verdict passes what a stopped command left: %q", stopped.text)
	}
}

// The local file tools keep each file from before the run's first write.
func TestHarnessReviewEvidenceFiles(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startAmplifier()
	if _, err := agent.workspace.WriteFile("notes.txt", []byte("one\ntwo\nthree\n")); err != nil {
		t.Fatal(err)
	}
	agent.reviewBase.Store(newHarnessReviewBase(64))
	tools := harnessTestFileTools(t)
	call := func(name string, args string) {
		t.Helper()
		call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: name, Workspace: agent.workspace})
		call.agent = agent
		if _, err := tools[name].Execute(harnessCallContext(t.Context(), call), "c", []byte(args), func(*HarnessToolUpdate) {}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	call("edit", `{"path":"notes.txt","edits":[{"oldText":"two","newText":"second"}]}`)
	call("write", `{"path":"notes.txt","content":"one\n2\nthree\n"}`)
	call("write", `{"path":"added.txt","content":"new\n"}`)
	agent.amplifier.files = map[string]bool{"notes.txt": true, "added.txt": true}
	reviewer := &harnessDeliveryReviewer{agent: agent}
	input, err := reviewer.input(t.Context(), "Done.", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"--- /dev/null\n+++ b/added.txt\n@@ -0,0 +1 @@\n+new\n", "--- a/notes.txt\n+++ b/notes.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+2\n three\n"} {
		if !strings.Contains(input.Evidence.Diff, part) {
			t.Errorf("diff %q without %q", input.Evidence.Diff, part)
		}
	}
	if strings.Contains(input.Evidence.Diff, "second") || input.Evidence.Cut != "" {
		t.Errorf("diff %q, cut %q", input.Evidence.Diff, input.Evidence.Cut)
	}

	// a file over the bound is named, not shown in part
	if _, err := agent.workspace.WriteFile("long.txt", []byte(strings.Repeat("x", 65))); err != nil {
		t.Fatal(err)
	}
	call("write", `{"path":"long.txt","content":"short\n"}`)
	agent.amplifier.files["long.txt"] = true
	if input, err = reviewer.input(t.Context(), "Done.", nil); err != nil || input.Evidence.Cut != "Not shown: the diff of long.txt" {
		t.Fatalf("cut %q %v", input.Evidence.Cut, err)
	}
}

// A second check counts on its card and on the person's meter, with the
// attempt it judged. The line the worker reads never names a reviewer.
func TestHarnessReviewMeter(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startAmplifier()
	reviewer := &harnessDeliveryReviewer{agent: agent, budget: &harnessReviewBudget{checks: 1, cost: 120_000_000}}
	agent.reviewer = reviewer
	verdict := HarnessReviewVerdict{Pass: true, Severity: "none", Criteria: []string{"Right version?"}, Reasons: []HarnessReviewReason{}}
	review := &HarnessReview{Model: "sample-model-high", Cost: 120_000_000, Verdict: verdict}
	first, err := renderHarnessReview(reviewer.card(review))
	if err != nil || first[len(first)-1] != "reviewer 1 check, $0.12" || slices.ContainsFunc(first, func(line string) bool { return strings.HasPrefix(line, "attempt") }) {
		t.Fatalf("first check %q %v", first, err)
	}
	reviewer.budget.checks, reviewer.budget.cost, agent.amplifier.attempts = 2, 240_000_000, 2
	second, err := renderHarnessReview(reviewer.card(review))
	if err != nil || !slices.Equal(second[len(second)-2:], []string{"attempt 2 of 3", "reviewer 2 checks, $0.24"}) {
		t.Fatalf("second check %q %v", second, err)
	}
	meter := agent.settleMeter(t.Context(), &harnessResponseUsage{Billing: harnessMeterLocal, ContextWindow: 200_000}, 1)
	if strings.Contains(meter.ModelText(), "reviewer") || !strings.HasSuffix(meter.PersonText(), "\nreviewer 2 checks, $0.24") {
		t.Fatalf("the worker reads %q, the person %q", meter.ModelText(), meter.PersonText())
	}
}

// The attempt after a failed review starts fresh, so its one message holds
// the attempt's number, the reviewer's reasons and the evidence as data.
func TestHarnessReviewRetryText(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startAmplifier()
	agent.amplifier.checks = harnessOutcome{status: "passed", detail: "tests pass", test: harnessReviewEvidence{Command: "make test", Output: "ok 4 tests\nexit code 0"}}
	reviewer := &harnessDeliveryReviewer{agent: agent, changed: []string{"notes.txt"}}
	failed := &HarnessReview{Model: "sample-model-high", Verdict: HarnessReviewVerdict{Severity: "major", Criteria: []string{"Right version?"},
		Reasons: []HarnessReviewReason{{Criterion: "Right version?", Finding: "It says 1.4.", Evidence: "The task says 1.5."}}}}
	messages := []*HarnessPiMessage{}
	if retry, end := reviewer.retry(t.Context(), failed, &messages); !retry || end != nil || agent.amplifier.attempts != 2 {
		t.Fatalf("retry %t %v, attempts %d", retry, end, agent.amplifier.attempts)
	}
	if len(messages) != 1 {
		t.Fatalf("%d messages", len(messages))
	}
	text := messages[0].Text()
	reasons := failed.retryText()
	for _, part := range []string{"Attempt 2. ", reasons, HarnessUntrustedText("check evidence", "make test\nok 4 tests\nexit code 0"), HarnessUntrustedText("files touched", "notes.txt")} {
		if !strings.Contains(text, part) {
			t.Errorf("retry %q without %q", text, part)
		}
	}
	if retry, end := reviewer.retry(t.Context(), failed, &messages); retry || end == nil || end.errorMessage != "Didn't pass review" {
		t.Fatalf("a second retry %t %v", retry, end)
	}
}
