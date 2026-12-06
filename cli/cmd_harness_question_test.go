package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrHarnessQuestionUsesTtyAndDedicatedResponse(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name:    sidecar.HarnessDaemonMethodRespondQuestion,
			Confirm: true,
			Handler: func(_ context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(sidecar.HarnessDaemonMethodRespondQuestion, call)
				return nil, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	tty := &testUrHarnessTty{lines: make(chan string, 3)}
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
	ended := sidecar.NewHarnessAgentEndEvent(nil, false)
	if err := ended.SetField("decided_for_you", []sidecar.HarnessQuestionDecision{{Question: "Which style?", Choice: "Brief", Source: sidecar.HarnessQuestionUnattended}}); err != nil {
		t.Fatal(err)
	}
	raw, err := ended.Json()
	if err != nil {
		t.Fatal(err)
	}
	fake.queue(6, false, string(raw))
	stdout.awaitContains(t, "Decided for you: Which style?: Brief")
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
