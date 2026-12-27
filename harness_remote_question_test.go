//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A run's question answered from another of its person's devices (harness_remote_question.go).

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// A second device of the person's that watches a run answers its question once, over the encrypted link, for that
// agent, run and question alone.
func TestHarnessRemoteQuestionAnswer(t *testing.T) {
	host := newHarnessTestWorld(t, nil, testHarnessAskTools(), nil)
	agent := host.agent(t, nil)
	runId := agent.Run().Id()
	devices := newTestSshDevices(t)
	devices.server.target = host.harness
	name := "device:" + devices.desktop.sidecarId.String()
	ctx, conn, done := devices.connect(t)
	management := &harnessManagementHost{name: name, core: &Sidecar{settings: &SidecarSettings{Ssh: devices.local.settings}}, owners: map[*HarnessManagement]bool{}}
	management.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		args, err := devices.local.openSession(ctx, conn, devices.desktop.sidecarId, Id{}, devices.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	link, err := management.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	shown := make(chan *HarnessEvent, 64)
	view := &harnessRemoteControlView{control: &HarnessRemoteControl{settings: host.harness.settings}, id: NewId(), name: name, link: link,
		stop: func() {}, dialogs: map[string]*harnessRemoteDialog{}, questions: map[Id]*HarnessQuestionRequest{}}
	await := func(eventType HarnessEventType) *HarnessEvent {
		t.Helper()
		for {
			select {
			case event := <-shown:
				if event.Type == eventType {
					return event
				}
			case <-time.After(60 * time.Second):
				t.Fatalf("the second device never saw %s", eventType)
			}
		}
	}

	host.router.script(harnessToolsCall([3]string{"asked", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Going on."), harnessTextCall("Done."))
	answer := func(request *HarnessQuestionRequest) *HarnessRemoteQuestion {
		return &HarnessRemoteQuestion{Agent: request.AgentId, Run: request.RunId,
			Response: &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}}
	}
	if _, err := link.watchLink(ctx, &HarnessWatchOptions{Level: "all"}, func(channel *HarnessRemoteSession, event *HarnessEvent) {
		view.deliver(channel, event)
		shown <- event
	}); err != nil {
		t.Fatal(err)
	}
	harnessPromptIdle(t, agent, "Prepare the report.")
	request := await(HarnessEventQuestion).Question()
	if request == nil || !request.Attended || len(view.pendingQuestions(agent.Id(), runId)) != 1 || len(view.pendingQuestions(agent.Id(), NewId())) != 0 {
		t.Fatalf("the second device shows the question as %+v", request)
	}
	for _, change := range []func(*HarnessRemoteQuestion){
		func(args *HarnessRemoteQuestion) { args.Agent = NewId() },
		func(args *HarnessRemoteQuestion) { args.Run = NewId() },
		func(args *HarnessRemoteQuestion) { args.Response.Id = NewId() },
		func(args *HarnessRemoteQuestion) { args.Response.Answers[0].Choices = []int{9} },
		func(args *HarnessRemoteQuestion) { args.Response = nil },
	} {
		wrong := answer(request)
		change(wrong)
		if view.answerQuestion(ctx, wrong) == nil {
			t.Fatalf("the view sent %+v", wrong)
		}
		// the host checks for itself what a changed view sends
		if wrong.Response != nil && !errors.Is(link.answerQuestion(ctx, wrong), ErrHarnessQuestionNotPending) {
			t.Fatalf("the host took %+v", wrong)
		}
	}
	if len(host.harness.PendingQuestions(agent.Id(), runId)) != 1 {
		t.Fatal("a refused answer ended the question")
	}
	if err := view.answerQuestion(ctx, answer(request)); err != nil {
		t.Fatal(err)
	}
	if answered := await(HarnessEventQuestionAnswered).QuestionAnswered(); answered == nil || answered.Id != request.Id || answered.Source != HarnessQuestionPerson {
		t.Fatalf("the question ended as %+v", answered)
	}
	if err := view.answerQuestion(ctx, answer(request)); !errors.Is(err, ErrHarnessQuestionNotPending) || len(view.pendingQuestions(agent.Id(), runId)) != 0 {
		t.Fatalf("the answered question took a second answer: %v", err)
	}
	if err := link.answerQuestion(ctx, answer(request)); !errors.Is(err, ErrHarnessQuestionNotPending) {
		t.Fatalf("the host took a second answer: %v", err)
	}

	// a view that shows only states has shown no question to answer
	link.host.lock.Lock()
	link.watch.Level = "status"
	link.host.lock.Unlock()
	if err := link.answerQuestion(ctx, answer(request)); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a status view answered: %v", err)
	}
	link.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A host's event about another agent's question is not shown, and a question no one attends has no answer to give.
func TestHarnessRemoteQuestionFollowsItsAgent(t *testing.T) {
	agentId := NewId()
	view := &harnessRemoteControlView{questions: map[Id]*HarnessQuestionRequest{}}
	question := func(agentId Id, attended bool) *HarnessQuestionRequest {
		var asked struct {
			Questions []HarnessQuestion `json:"questions"`
		}
		if err := json.Unmarshal([]byte(testHarnessAskArguments), &asked); err != nil {
			t.Fatal(err)
		}
		return &HarnessQuestionRequest{Id: NewId(), AgentId: agentId, RunId: NewId(), Questions: asked.Questions, Attended: attended}
	}
	if view.followQuestion(agentId, NewHarnessQuestionEvent(question(NewId(), true))) || len(view.questions) != 0 {
		t.Fatal("showed another agent's question")
	}
	if !view.followQuestion(agentId, NewHarnessQuestionEvent(question(agentId, false))) || len(view.questions) != 0 {
		t.Fatal("offered an unattended question for an answer")
	}
	asked := question(agentId, true)
	other := &HarnessQuestionResolution{Id: asked.Id, AgentId: NewId(), RunId: asked.RunId, Source: HarnessQuestionPerson}
	if !view.followQuestion(agentId, NewHarnessQuestionEvent(asked)) || view.followQuestion(agentId, NewHarnessQuestionAnsweredEvent(other)) ||
		len(view.pendingQuestions(agentId, asked.RunId)) != 1 {
		t.Fatal("another agent's answer ended the question")
	}
}
