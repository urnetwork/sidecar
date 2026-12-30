//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A deterministic stand-in for the selected model's tokenizer in projection tests.
func harnessSituationTestTokens(note string) (int64, error) {
	return int64(len(note)), nil
}

// The note opens with the Harness's own time, and says that nobody is there to answer only while it is so.
func TestHarnessSituationNoteSaysTheTimeAndWhetherAnybodyIsThere(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	world.clock.stateLock.Lock()
	world.clock.now = time.Date(2026, time.January, 2, 1, 2, 3, 0, time.FixedZone("fixture", 5*60*60+45*60))
	world.clock.stateLock.Unlock()

	snapshot := world.harness.situationSnapshot(t.Context(), agent.Id(), agent.Run().Id())
	note := snapshot.render(agent.Id(), agent.Run().Id(), nil, harnessSituationTestTokens)
	want := "Situation\nLocal time 2026-01-02T01:02:03+05:45"
	if alone := want + "\nNobody is there to answer now. First do all they asked that needs no answer from them: your last message ends the run."; note != alone {
		t.Fatalf("situation note %q, want %q", note, alone)
	}
	detach := world.harness.UiBroker().AttachPerson(agent.Run().Id())
	defer detach()
	snapshot = world.harness.situationSnapshot(t.Context(), agent.Id(), agent.Run().Id())
	if note := snapshot.render(agent.Id(), agent.Run().Id(), nil, harnessSituationTestTokens); note != want {
		t.Fatalf("with a person there, the note is %q, want %q", note, want)
	}
}

// Uses the current identity's name from the verified config cache and withholds a stale head.
func TestHarnessSituationNoteUsesOnlyCurrentDeviceLabel(t *testing.T) {
	networkId, memberId := NewId(), NewId()
	ownId, otherId := NewId(), NewId()
	digest := [32]byte{1}
	names, err := proto.Marshal(&protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: ownId.Bytes(), Name: "fixture-device"},
		{SidecarId: otherId.Bytes(), Name: "fixture-peer"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	head := &ConfigHead{files: map[string]*configHeadFile{ConfigHeadNamesPath: newConfigHeadFile(names)}}
	base := &configBase{header: &bridge.ProjectionHeader{ConfigVersion: 1, ConfigHeadSha256: digest[:]}}
	log := &ConfigLog{}
	log.state.Store(&ConfigState{
		networkId: networkId,
		base:      base,
		members:   map[Id]*bridge.MemberRow{memberId: {MemberId: memberId.Bytes()}},
		sidecars: map[Id]*bridge.SidecarRow{
			ownId:   {SidecarId: ownId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 2},
			otherId: {SidecarId: otherId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 1},
		},
	})
	client := &ConfigClient{}
	client.configLog.Store(log)
	client.localHead.Store(&configClientLocalHead{version: 1, chain: digest, head: head})
	host := &Sidecar{identity: &SidecarIdentity{NetworkId: networkId, SidecarId: ownId, ClientId: NewId(), Generation: 1}}
	host.authorities.authority = &ConfigAuthority{client: client}
	// the agent starts on a Harness with no member network, since this bare host reads no standing instructions
	// (harness_instructions.go); the note then reads the host's verified config
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	agentId, runId := agent.Id(), agent.Run().Id()
	world.harness.network = &harnessSidecarNetwork{sidecar: host}

	snapshot := world.harness.situationSnapshot(t.Context(), agentId, runId)
	note := snapshot.render(agentId, runId, nil, harnessSituationTestTokens)
	if !strings.Contains(note, "\nDevice fixture-device\n") || strings.Contains(note, "fixture-peer") ||
		strings.Contains(note, ownId.String()) || strings.Contains(note, networkId.String()) {
		t.Fatalf("unexpected device projection %q", note)
	}
	client.localHead.Store(&configClientLocalHead{version: 2, chain: digest, head: head})
	stale := world.harness.situationSnapshot(t.Context(), agentId, runId)
	if note := stale.render(agentId, runId, nil, harnessSituationTestTokens); note == "" || strings.Contains(note, "Device ") {
		t.Fatalf("a stale cached head produced %q", note)
	}
}

// Capture requires a live agent and run. The copy renders only for that pair.
func TestHarnessSituationNoteRefusesWrongOrClosedRun(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	first := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	second := world.agent(t, &HarnessAgentSpec{Name: "verifier"})
	snapshot := world.harness.situationSnapshot(t.Context(), first.Id(), first.Run().Id())
	if snapshot == nil {
		t.Fatal("missing snapshot of the active run")
	}
	for _, pair := range [][2]Id{
		{first.Id(), second.Run().Id()},
		{second.Id(), first.Run().Id()},
		{{}, first.Run().Id()},
		{first.Id(), {}},
	} {
		if world.harness.situationSnapshot(t.Context(), pair[0], pair[1]) != nil {
			t.Fatal("unrelated pair selected a run")
		}
		if note := snapshot.render(pair[0], pair[1], nil, harnessSituationTestTokens); note != "" {
			t.Fatalf("unrelated pair rendered %q", note)
		}
	}
	if note := snapshot.render(second.Id(), second.Run().Id(), nil, harnessSituationTestTokens); note != "" {
		t.Fatalf("other run rendered %q", note)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if world.harness.situationSnapshot(ctx, first.Id(), first.Run().Id()) != nil {
		t.Fatal("a canceled capture returned a snapshot")
	}
	first.Close()
	if world.harness.situationSnapshot(t.Context(), first.Id(), first.Run().Id()) != nil {
		t.Fatal("a closed run returned a snapshot")
	}
}

// Normal Harness tool dispatch commits the eligible counts. Each run retains only its own current Work.
func TestHarnessSituationNoteProjectsOnlyCurrentCommittedWork(t *testing.T) {
	const blockedNote = "fixture-only blocker detail"
	world, first := newHarnessWorkEventWorld(t, nil)
	second := world.agent(t, &HarnessAgentSpec{Name: "verifier"})
	harnessWorkPrompt(t, world, first,
		[3]string{"prior", AgentToolWorkPlan, `{"goal":"Prior goal","steps":[{"id":"prior-step","title":"Prior step","state":"todo"}]}`},
		[3]string{"current", AgentToolWorkPlan, `{
			"goal":"Current goal","done":"Check every entry","first_pass":["open-list"],"deadline":"in an hour",
			"steps":[
				{"id":"open-list","title":"List label","state":"blocked","note":"` + blockedNote + `"},
				{"id":"open-batch","title":"Batch label","state":"doing","count":{"done":2,"total":5}},
				{"id":"byte-batch","title":"Byte batch","state":"doing","count":{"done":2,"total":20,"unit":"fixture-bytes"}},
				{"id":"time-batch","title":"Timed batch","state":"todo","count":{"done":3,"total":50,"unit":"fixture-seconds"}},
				{"id":"closed","title":"Closed label","state":"done"}
			]
		}`},
		[3]string{"items", AgentToolWorkItems, `{"step":"open-list","total":5,"items":[{"id":"fixture-a","name":"Label A","state":"todo"},{"id":"fixture-b","name":"Label B","state":"done"},{"id":"fixture-c","name":"Label C","state":"failed"}]}`})
	harnessWorkPrompt(t, world, second,
		[3]string{"unrelated", AgentToolWorkPlan, `{"goal":"Unrelated run","steps":[{"id":"unrelated-step","title":"Unrelated step","state":"todo","count":{"done":0,"total":12}}]}`})

	work, err := world.harness.WorkState(first.Id(), first.Run().Id())
	if err != nil || work == nil || work.Work == nil ||
		!slices.ContainsFunc(work.Work.Steps, func(step agentWorkStepView) bool {
			return step.Id == "open-list" && step.State == AgentWorkBlocked && step.Note == blockedNote &&
				step.Items != nil && step.Items.Total == 5 && step.Items.Known == 3 &&
				step.Items.Counts.Todo == 1 && step.Items.Counts.Done == 1 && step.Items.Counts.Failed == 1
		}) {
		t.Fatalf("missing blocked step or item counts in committed Work: %v", err)
	}
	firstSnapshot := world.harness.situationSnapshot(t.Context(), first.Id(), first.Run().Id())
	firstNote := firstSnapshot.render(first.Id(), first.Run().Id(), nil, harnessSituationTestTokens)
	if !strings.HasSuffix(firstNote, "\nOpen steps 4\nOpen reported items 6\n"+harnessSituationNobody) {
		t.Errorf("first run note %q", firstNote)
	}
	secondSnapshot := world.harness.situationSnapshot(t.Context(), second.Id(), second.Run().Id())
	secondNote := secondSnapshot.render(second.Id(), second.Run().Id(), nil, harnessSituationTestTokens)
	if !strings.HasSuffix(secondNote, "\nOpen steps 1\nOpen reported items 12\n"+harnessSituationNobody) {
		t.Errorf("second run note %q", secondNote)
	}
	for _, text := range []string{
		"Prior", "Current goal", "Check every entry", "List label", "fixture-a", "Label A", "Unrelated", "unrelated-step",
		"Byte batch", "Timed batch", "fixture-bytes", "fixture-seconds", blockedNote,
	} {
		if strings.Contains(firstNote, text) || strings.Contains(secondNote, text) {
			t.Errorf("the notes carried Work text %q", text)
		}
	}

	harnessWorkPrompt(t, world, first, [3]string{"clear", AgentToolWorkPlan, `{"goal":null}`})
	cleared := world.harness.situationSnapshot(t.Context(), first.Id(), first.Run().Id())
	if note := cleared.render(first.Id(), first.Run().Id(), nil, harnessSituationTestTokens); note == "" ||
		strings.Contains(note, "Open steps") {
		t.Errorf("cleared run note %q", note)
	}
	if note := firstSnapshot.render(first.Id(), first.Run().Id(), nil, harnessSituationTestTokens); note != firstNote {
		t.Errorf("previous copy changed to %q", note)
	}
}

// The signed native Ask path counts each question until resolution and keeps disclosure waits separate.
func TestHarnessSituationNoteCountsOnlyLiveNativeQuestions(t *testing.T) {
	world := newTestHarnessToolCeilingWorld(t, testHarnessAskTools(), nil)
	// This case checks the model policy that holds its current prompt.
	world.harness.settings.AskAndContinue = false
	acks := newHarnessTestAcks()
	broker := world.harness.UiBroker()
	broker.acks = acks
	openAgent := func(name string) HarnessAgent {
		t.Helper()
		agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: name, Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		return agent
	}
	agent := openAgent("planner")
	otherAgent := openAgent("verifier")
	agentId, runId := agent.Id(), agent.Run().Id()
	t.Cleanup(broker.AttachPerson(runId))
	events := harnessCollect(t, agent)

	const (
		disclosureId  = "fixture:disclosure-canary"
		questionText  = "Fixture question privacy canary"
		questionTitle = "Ask fixture"
		optionLabel   = "Fixture option canary"
		description   = "Fixture description canary"
		preview       = "Fixture preview canary"
		otherAnswer   = "Fixture answer canary"
	)
	disclosureCtx, cancelDisclosure := context.WithCancel(t.Context())
	disclosureAnswers := make(chan *harnessUiAnswer, 1)
	disclosureDone := make(chan struct{})
	t.Cleanup(func() {
		cancelDisclosure()
		<-disclosureDone
	})
	go func() {
		defer close(disclosureDone)
		response, err := broker.Ask(disclosureCtx, runId, agentId, &HarnessUiRequest{
			Method: HarnessUiDisclosure, DisclosureId: disclosureId, DisclosureVersion: 1,
		})
		disclosureAnswers <- &harnessUiAnswer{response: response, err: err}
	}()
	uiEvents := events.until(t, HarnessEventUiRequest)
	disclosure := uiEvents[len(uiEvents)-1].UiRequest()
	if disclosure == nil || disclosure.Method != HarnessUiDisclosure || disclosure.DisclosureId != disclosureId {
		t.Fatal("missing pending disclosure")
	}
	render := func(target HarnessAgent) string {
		id, run := target.Id(), target.Run().Id()
		snapshot := world.harness.situationSnapshot(t.Context(), id, run)
		note := snapshot.render(id, run, nil, harnessSituationTestTokens)
		if note == "" {
			t.Fatal("missing situation note")
		}
		return note
	}
	if note := render(agent); strings.Contains(note, "Waiting questions") {
		t.Fatalf("disclosure alone contributed a question: %q", note)
	}

	questions := []HarnessQuestion{
		{
			Question: questionText,
			Header:   questionTitle,
			Options: []HarnessQuestionOption{
				{Label: optionLabel, Description: description, Preview: preview},
				{Label: "Second choice", Description: "Fixture second description"},
			},
		},
		{
			Question: "Fixture second question",
			Header:   "Second",
			Options: []HarnessQuestionOption{
				{Label: "Local draft", Description: "Fixture draft description"},
				{Label: "Printed draft", Description: "Fixture print description"},
			},
		},
	}
	args, err := json.Marshal(struct {
		Questions []HarnessQuestion `json:"questions"`
	}{Questions: questions})
	if err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, string(args)}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Prepare the fixture report.")
	askEvents := events.until(t, HarnessEventQuestion)
	request := askEvents[len(askEvents)-1].Question()
	if request == nil || !request.Attended || request.RunId != runId || request.AgentId != agentId || len(request.Questions) != 2 {
		t.Fatal("the native tool did not raise the two-question card")
	}
	if note := render(otherAgent); strings.Contains(note, "Waiting questions") {
		t.Fatalf("another run received the waiting count: %q", note)
	}
	if world.harness.situationSnapshot(t.Context(), otherAgent.Id(), runId) != nil {
		t.Fatal("mismatched run and agent selected a snapshot")
	}
	waiting := render(agent)
	if !strings.HasSuffix(waiting, "\nWaiting questions 2") {
		t.Errorf("two individual questions rendered %q", waiting)
	}
	if err := agent.Prompt(t.Context(), "A different fixture prompt.", nil); !errors.Is(err, ErrHarnessAgentRunning) {
		t.Fatalf("fresh prompt while Ask was live: %v", err)
	}

	answerText := otherAnswer
	if err := world.harness.AnswerQuestion(agentId, runId, &HarnessQuestionResponse{
		Id: request.Id,
		Answers: []HarnessQuestionAnswer{
			{Question: 0, Choices: []int{0}},
			{Question: 1, Other: &answerText},
		},
	}); err != nil {
		t.Fatal(err)
	}
	events.until(t, HarnessEventQuestionAnswered)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pending := broker.Pending(runId); len(pending) != 1 || pending[0].Id != disclosure.Id {
		t.Fatal("the native answer changed the disclosure wait")
	}
	settled := render(agent)
	if strings.Contains(settled, "Waiting questions") {
		t.Errorf("fresh capture carried a resolved question: %q", settled)
	}
	for _, canary := range []string{questionText, questionTitle, optionLabel, description, preview, otherAnswer, disclosureId} {
		if strings.Contains(waiting, canary) || strings.Contains(settled, canary) {
			t.Errorf("the situation note carried %q", canary)
		}
	}
	cancelDisclosure()
	if answer := harnessAwaitAnswer(t, disclosureAnswers); !errors.Is(answer.err, context.Canceled) {
		t.Fatalf("disclosure cleanup: %v", answer.err)
	}
}

// The renderer offers text only after the counter accepts the exact characters carrying the situation.
func TestHarnessSituationNoteRequiresExactTokenBound(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	agentId, runId := agent.Id(), agent.Run().Id()
	snapshot := world.harness.situationSnapshot(t.Context(), agentId, runId)
	if snapshot == nil {
		t.Fatal("missing situation snapshot")
	}
	snapshot.deviceLabel, snapshot.attended = "fixture-device-2", true
	if note := snapshot.render(agentId, runId, nil, nil); note != "" {
		t.Fatalf("rendered without the selected model's counter: %q", note)
	}
	for _, count := range []int64{-1, 0, 400, 401} {
		var counted string
		note := snapshot.render(agentId, runId, nil, func(text string) (int64, error) {
			counted = text
			return count, nil
		})
		if counted == "" || DefaultHarnessSituationSettings().ByteCount < len(counted) || !strings.HasSuffix(counted, "\nDevice fixture-device-2") {
			t.Fatalf("counter saw unexpected text %q", counted)
		}
		if count == 400 {
			if note != counted {
				t.Fatalf("400 tokens rendered %q, counted %q", note, counted)
			}
		} else if note != "" {
			t.Errorf("%d tokens rendered %q", count, note)
		}
	}
	if note := snapshot.render(agentId, runId, nil, func(string) (int64, error) {
		return 1, errors.New("fixture tokenizer unavailable")
	}); note != "" {
		t.Fatalf("a counter error rendered %q", note)
	}
}

// Unknown or malformed optional values never enter the note's fixed-label text.
func TestHarnessSituationNoteOmitsMalformedOptionalValues(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	agentId, runId := agent.Id(), agent.Run().Id()
	snapshot := world.harness.situationSnapshot(t.Context(), agentId, runId)
	if snapshot == nil {
		t.Fatal("missing situation snapshot")
	}
	want := snapshot.render(agentId, runId, nil, harnessSituationTestTokens)
	snapshot.work = &harnessSituationWork{openStepCount: -1, openItemCount: 1}
	for _, label := range []string{"fixture\nspoofed", "fixture.example", strings.Repeat("a", 64), "-fixture"} {
		snapshot.deviceLabel = label
		if note := snapshot.render(agentId, runId, nil, harnessSituationTestTokens); note == "" || note != want {
			t.Errorf("malformed optional data rendered %q, want %q", note, want)
		}
	}
}
