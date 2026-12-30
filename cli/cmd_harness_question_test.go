package cli

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type testUrHarnessQuestionTty struct {
	*testUrHarnessTty
	started chan struct{}
}

func (self *testUrHarnessQuestionTty) readLine() (string, error) {
	self.started <- struct{}{}
	return self.testUrHarnessTty.readLine()
}

func TestUrHarnessQuestionUsesTtyAndDedicatedResponse(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	ack := make(chan struct{})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name:    sidecar.HarnessDaemonMethodRespondQuestion,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(sidecar.HarnessDaemonMethodRespondQuestion, call)
				select {
				case <-ack:
					return nil, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			},
		}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	tty := &testUrHarnessQuestionTty{testUrHarnessTty: &testUrHarnessTty{lines: make(chan string, 3)}, started: make(chan struct{}, 12)}
	defer close(tty.lines)
	cli.openTty = func() (urTty, error) { return tty, nil }
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	finished := make(chan int, 1)
	go func() { finished <- cli.main(ctx, []string{"ur", "harness", "--plain"}) }()
	watch := fake.await(t, sidecar.HarnessDaemonMethodAgent)
	if !watch.confirmed || !strings.Contains(string(watch.params), `"watch":true`) {
		t.Fatalf("initial tty watch: %+v", watch)
	}
	agentId, _ := sidecar.ParseId(fake.agent.Agent)
	runId, _ := sidecar.ParseId(fake.agent.Run)
	options := []sidecar.HarnessQuestionOption{{Label: "Text", Description: "A message"}, {Label: "File", Description: "A file"}}
	request := &sidecar.HarnessQuestionRequest{Id: sidecar.NewId(), AgentId: agentId, RunId: runId, Attended: true, Tainted: true,
		AskedAt: time.Now().UTC(), Questions: []sidecar.HarnessQuestion{
			{Question: "Which formats?", Header: "Formats", Options: options, MultiSelect: true},
			{Question: "How to name it?", Header: "Name", Options: options},
		}}
	fake.replies <- &sidecar.HarnessEventsReply{Next: 5, Gap: true, Questions: []*sidecar.HarnessQuestionRequest{request}}
	stdout.awaitContains(t, "Waiting · Needs you")
	stdout.awaitContains(t, "from a tainted run")
	stdout.awaitContains(t, "Enter option numbers separated by commas")
	tty.lines <- "2,1"
	stdout.awaitContains(t, "Name. Enter an option number")
	const words = "   An exact name. "
	tty.lines <- "Other:" + words
	call := fake.await(t, sidecar.HarnessDaemonMethodRespondQuestion)
	var params sidecar.HarnessRespondQuestionParams
	if err := json.Unmarshal(call.params, &params); err != nil || !call.confirmed || params.Agent != agentId.String() || params.Run != runId ||
		params.Response == nil || params.Response.Id != request.Id || len(params.Response.Answers) != 2 ||
		!reflect.DeepEqual(params.Response.Answers[0].Choices, []int{1, 0}) ||
		params.Response.Answers[1].Other == nil || *params.Response.Answers[1].Other != words {
		t.Fatalf("tty response: %s, decoded %+v, %v", call.params, params, err)
	}
	for range 3 {
		select {
		case <-tty.started:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	// The following read started under the displayed question while the local
	// acknowledgment was blocked. It stays bound even if its line arrives later.
	close(ack)
	tty.lines <- "1"
	stdout.awaitContains(t, "That question already ended.")
	if len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 {
		t.Fatal("a locally resolved question's extra line became a prompt")
	}
	ended := sidecar.NewHarnessAgentEndEvent(nil, false)
	if err := ended.SetField("unanswered", []sidecar.HarnessQuestionDecision{{Question: "Which style?", Source: sidecar.HarnessQuestionUnattended}}); err != nil {
		t.Fatal(err)
	}
	if err := ended.SetField("changed", &sidecar.HarnessChangedFiles{Names: []string{"/evs/boat/oars.md"}, More: 2}); err != nil {
		t.Fatal(err)
	}
	raw, err := ended.Json()
	if err != nil {
		t.Fatal(err)
	}
	fake.queue(6, false, string(raw))
	stdout.awaitContains(t, "Nobody answered, so nothing was decided: Which style?")
	stdout.awaitContains(t, "Changed in this run: /evs/boat/oars.md, 2 more.")
	if len(fake.callsOf(sidecar.HarnessDaemonMethodRespondUi)) != 0 {
		t.Fatal("a question traveled through the UI response method")
	}
	tty.lines <- "/quit"
	select {
	case result := <-finished:
		if result != urExitOk {
			t.Fatalf("exit %d: %s", result, stderr.String())
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// Opens a terminal whose next line is read under a question that has since
// timed out, with another dialog now on show.
func testUrHarnessEndedQuestion(t *testing.T) (*testUrHarnessDaemon, *syncBuffer, *testUrHarnessTty, func()) {
	t.Helper()
	fake := newTestUrHarnessDaemon()
	stdout, tty, wait := testUrHarnessWorkCommand(t, fake, "--plain")
	agentId, _ := sidecar.ParseId(fake.agent.Agent)
	runId, _ := sidecar.ParseId(fake.agent.Run)
	request := &sidecar.HarnessQuestionRequest{Id: sidecar.NewId(), AgentId: agentId, RunId: runId, Attended: true,
		AskedAt: time.Now().UTC(), Questions: []sidecar.HarnessQuestion{{
			Question: "Which format?", Header: "Format",
			Options: []sidecar.HarnessQuestionOption{{Label: "Text", Description: "A message"}, {Label: "File", Description: "A file"}},
		}}}
	encode := func(event *sidecar.HarnessEvent) string {
		raw, err := event.Json()
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	fake.queue(1, false, encode(sidecar.NewHarnessQuestionEvent(request)))
	stdout.awaitContains(t, "Format. Enter an option number")
	fake.queue(3, false, encode(sidecar.NewHarnessQuestionAnsweredEvent(&sidecar.HarnessQuestionResolution{
		Id: request.Id, AgentId: agentId, RunId: runId, Source: sidecar.HarnessQuestionTimeout,
	})), encode(sidecar.NewHarnessUiRequestEvent(&sidecar.HarnessUiRequest{
		Id: "separate-dialog", Method: sidecar.HarnessUiSelect, Title: "Model recovery", Options: []string{"retry", "local"},
	})))
	stdout.awaitContains(t, "2. local")
	return fake, stdout, tty, wait
}

// A command answers nothing, so the question it was typed under having ended
// is no reason to drop it (DUE-26).
func TestUrHarnessQuestionEndedLeavesCommands(t *testing.T) {
	_, stdout, tty, wait := testUrHarnessEndedQuestion(t)
	tty.lines <- "/quit"
	wait()
	if strings.Contains(stdout.String(), "That question already ended.") {
		t.Fatal("a command was taken for an answer")
	}
}

func TestUrHarnessQuestionLateTtyLineCannotAnswerAnotherDialog(t *testing.T) {
	fake, stdout, tty, wait := testUrHarnessEndedQuestion(t)
	tty.lines <- "1"
	stdout.awaitContains(t, "That question already ended.")
	if len(fake.callsOf(sidecar.HarnessDaemonMethodRespondUi)) != 0 || len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 {
		t.Fatal("the late question answer reached another operation")
	}
	tty.lines <- "2"
	answer := fake.await(t, sidecar.HarnessDaemonMethodRespondUi)
	var params sidecar.HarnessRespondUiParams
	if err := json.Unmarshal(answer.params, &params); err != nil || params.Response == nil || params.Response.Id != "separate-dialog" ||
		params.Response.Value == nil || *params.Response.Value != "local" {
		t.Fatalf("the next line did not reach the displayed dialog: %s, %v", answer.params, err)
	}
	tty.lines <- "/quit"
	wait()
}
