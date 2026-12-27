//go:build !ios_extension && !sidecar_http && !js

// ur.io's runs continued across the person's devices (CTXH-M13-02; DESIGN-COMPUTE §7.7, §24.7): the page Worker, a full
// member device, runs its Harness over its own record and session journal as an app does, so a desktop continues a run
// the page made from the vault alone, and the page continues a desktop's through its page host's harness_continue.
// External, on session_continue_test.go's hosts: sidecartest imports the root.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The frame's port as these tests hold it: nothing is read from it.
type testSessionPagePort struct{}

func (testSessionPagePort) Post(message []byte) {}

// A page host over host's Harness, continuing runs through host's continuer.
func newTestSessionPageHost(t *testing.T, host *testSessionHarnessHost) *sidecar.HarnessPageHost {
	t.Helper()
	page, err := sidecar.NewHarnessPageHost(&sidecar.HarnessPageHostArgs{Harness: host.harness, Port: testSessionPagePort{},
		Continue: func() (*sidecar.SessionContinue, error) { return host.continues, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(page.Close)
	return page
}

// The page's request through its host: whether it took, its code and its view.
func testSessionPageCall(t *testing.T, page *sidecar.HarnessPageHost, request string, view any) (bool, string) {
	t.Helper()
	reply := &struct {
		Ok      bool            `json:"ok"`
		Code    string          `json:"code"`
		Harness json.RawMessage `json:"harness"`
	}{}
	if err := json.Unmarshal(page.HandleJson(t.Context(), []byte(request)), reply); err != nil {
		t.Fatal(err)
	}
	if view != nil && reply.Harness != nil {
		if err := json.Unmarshal(reply.Harness, view); err != nil {
			t.Fatal(err)
		}
	}
	return reply.Ok, reply.Code
}

// Prompts the page's agent through its host and waits for the run to settle.
func testSessionPagePrompt(t *testing.T, host *testSessionHarnessHost, page *sidecar.HarnessPageHost, agentText string, text string) {
	t.Helper()
	if ok, code := testSessionPageCall(t, page, `{"id":"p","op":"harness_prompt","agent":"`+agentText+`","text":"`+text+`"}`, nil); !ok {
		t.Fatalf("harness_prompt: %s", code)
	}
	agentId, err := sidecar.ParseId(agentText)
	if err != nil {
		t.Fatal(err)
	}
	agent, ok := host.harness.Agent(agentId)
	if !ok {
		t.Fatal("the page's agent is not open")
	}
	ctx, cancel := context.WithTimeout(t.Context(), sidecar.ScaledForTest(60*time.Second))
	defer cancel()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

// Scripts router's next answers.
func testSessionPageAnswers(router *testSessionRouter, answers ...string) {
	router.stateLock.Lock()
	defer router.stateLock.Unlock()
	router.answers = append(router.answers, answers...)
}

// Whether texts hold each of want, in order, ending with the last.
func testSessionPageTextsHold(texts []string, want ...string) bool {
	at := 0
	for _, text := range texts {
		if at < len(want) && strings.Contains(text, want[at]) {
			at += 1
		}
	}
	return at == len(want) && len(texts) != 0 && strings.Contains(texts[len(texts)-1], want[len(want)-1])
}

// A run the page made continues on a desktop from the vault alone, its context the page's prompt and answer; and a
// desktop's run continues on the page through harness_continue, as a new agent's run the page holds as its own, whose
// next call carries the desktop's conversation. A continue of a run live elsewhere is refused unavailable, starting
// nothing, and a fork of it is not.
func TestPageRunContinuesOnDesktop(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	pageHost := newTestSessionHarnessHost(t, world.world, false)
	page := newTestSessionPageHost(t, pageHost)
	pageAgent := &sidecar.HarnessPageAgentView{}
	if ok, code := testSessionPageCall(t, page, `{"id":"a1","op":"harness_agent","name":"web","model":"`+testSessionContinueModel+`"}`, pageAgent); !ok {
		t.Fatalf("harness_agent: %s", code)
	}
	testSessionPageAnswers(pageHost.router, "The loft on Fifth Street.")
	testSessionPagePrompt(t, pageHost, page, pageAgent.Agent, "Which venue fits forty people?")
	if err := pageHost.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pageRunId, err := sidecar.ParseId(pageAgent.Run)
	if err != nil {
		t.Fatal(err)
	}

	// the desktop continues the page's run
	desktop := newTestSessionHarnessHost(t, world.world, false)
	continued, err := desktop.continues.Continue(t.Context(), &sidecar.SessionContinueSpec{RunId: pageRunId})
	if err != nil {
		t.Fatal(err)
	}
	if continued.NewRunId == pageRunId {
		t.Fatal("the desktop's continuation kept the page's run id")
	}
	desktopAgent, ok := desktop.harness.Agent(continued.AgentId)
	if !ok {
		t.Fatal("the desktop's continued agent is not open")
	}
	desktop.prompt(desktopAgent, "Book it for Friday.")
	made := desktop.router.made()
	if len(made) != 1 || !testSessionPageTextsHold(testSessionContinueTexts(made[0]), "Which venue fits forty people?", "The loft on Fifth Street.", "Book it for Friday.") {
		t.Fatalf("the desktop's continued call: %q", testSessionContinueTexts(made[len(made)-1]))
	}

	// a desktop's own run, continued on the page
	own, err := desktop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Name: "desk", Model: testSessionContinueModel})
	if err != nil {
		t.Fatal(err)
	}
	testSessionPageAnswers(desktop.router, "Welcome, talks, then lunch.")
	desktop.prompt(own, "Draft the agenda.")
	if err := desktop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	ownRun := own.Run().Id().String()
	pageHost.live.set(sidecar.AgentStateWorking, nil)
	before := len(pageHost.harness.Agents())
	if ok, code := testSessionPageCall(t, page, `{"id":"k1","op":"harness_continue","run":"`+ownRun+`"}`, nil); ok || code != "unavailable" {
		t.Fatalf("a live run's continue on the page: %v %s", ok, code)
	}
	if len(pageHost.harness.Agents()) != before {
		t.Fatal("a refused continue started an agent on the page")
	}
	// a fork names its node, and a clone forks at the tip, live or not
	if ok, code := testSessionPageCall(t, page, `{"id":"k2","op":"harness_continue","run":"`+ownRun+`","act":"fork"}`, nil); ok || code != "invalid" {
		t.Fatalf("a fork naming no node: %v %s", ok, code)
	}
	cloned := &sidecar.HarnessPageAgentView{}
	if ok, code := testSessionPageCall(t, page, `{"id":"k3","op":"harness_continue","run":"`+ownRun+`","act":"clone"}`, cloned); !ok || !cloned.Created || cloned.Run == ownRun {
		t.Fatalf("a live run's clone on the page: %v %s %+v", ok, code, cloned)
	}
	pageHost.live.set(sidecar.AgentStateIdle, nil)
	taken := &sidecar.HarnessPageAgentView{}
	if ok, code := testSessionPageCall(t, page, `{"id":"k4","op":"harness_continue","run":"`+ownRun+`","name":"agenda"}`, taken); !ok {
		t.Fatalf("harness_continue: %s", code)
	}
	if !taken.Created || taken.Run == ownRun || taken.Name != "agenda" || taken.StopReason != "" || taken.Model != testSessionContinueModel {
		t.Fatalf("the page's continued agent: %+v", taken)
	}
	testSessionPageAnswers(pageHost.router, "A break after the talks.")
	testSessionPagePrompt(t, pageHost, page, taken.Agent, "Add a break.")
	pageMade := pageHost.router.made()
	if !testSessionPageTextsHold(testSessionContinueTexts(pageMade[len(pageMade)-1]), "Draft the agenda.", "Welcome, talks, then lunch.", "Add a break.") {
		t.Fatalf("the page's continued call: %q", testSessionContinueTexts(pageMade[len(pageMade)-1]))
	}
	listed := []*sidecar.HarnessPageAgentView{}
	if ok, _ := testSessionPageCall(t, page, `{"id":"l1","op":"harness_agents"}`, &listed); !ok ||
		!slices.ContainsFunc(listed, func(view *sidecar.HarnessPageAgentView) bool {
			return view.Agent == taken.Agent && view.StopReason == ""
		}) {
		t.Fatalf("the page lists %+v", listed)
	}

	// a continuation names a run, and an unknown one is not found; an enclave is not a field the page sends
	for request, want := range map[string]string{
		`{"id":"k4","op":"harness_continue"}`:                                                               "invalid",
		`{"id":"k5","op":"harness_continue","run":"x"}`:                                                     "invalid",
		`{"id":"k6","op":"harness_continue","run":"` + sidecar.NewId().String() + `"}`:                      "not_found",
		`{"id":"k7","op":"harness_continue","run":"` + ownRun + `","enclave":"agents"}`:                     "invalid",
		`{"id":"k8","op":"harness_continue","run":"` + ownRun + `","agent":"` + taken.Agent + `"}`:          "invalid",
		`{"id":"k9","op":"harness_prompt","agent":"` + taken.Agent + `","text":"x","run":"` + ownRun + `"}`: "invalid",
	} {
		if ok, code := testSessionPageCall(t, page, request, nil); ok || code != want {
			t.Errorf("%s: %v %s, want %s", request, ok, code, want)
		}
	}
}

// A chat whose tab was lost at its end is taken up whole: its last words were still in the browser's record, unsent, and
// harness_continue files them before it reads the run. A record that can't be filed stops no continue.
func TestPageContinueFilesALostTabsLastWords(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	host := newTestSessionHarnessHost(t, world.world, false)
	filings, refused := 0, errors.New("the store is away")
	var fileErr error
	page, err := sidecar.NewHarnessPageHost(&sidecar.HarnessPageHostArgs{Harness: host.harness, Port: testSessionPagePort{},
		Continue: func() (*sidecar.SessionContinue, error) { return host.continues, nil },
		File: func(ctx context.Context) error {
			filings += 1
			if fileErr != nil {
				return fileErr
			}
			return host.record.Flush(ctx)
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(page.Close)
	chat := &sidecar.HarnessPageAgentView{}
	if ok, code := testSessionPageCall(t, page, `{"id":"a1","op":"harness_agent","name":"web","model":"`+testSessionContinueModel+`"}`, chat); !ok {
		t.Fatalf("harness_agent: %s", code)
	}
	testSessionPageAnswers(host.router, "The loft on Fifth Street.", "It seats sixty.")
	testSessionPagePrompt(t, host, page, chat.Agent, "Which venue fits forty people?")
	if err := host.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	testSessionPagePrompt(t, host, page, chat.Agent, "How many does it seat?")
	if ok, code := testSessionPageCall(t, page, `{"id":"c1","op":"harness_close","agent":"`+chat.Agent+`"}`, nil); !ok {
		t.Fatalf("harness_close: %s", code)
	}

	// what the store holds of the chat ends before its last answer
	runId, err := sidecar.ParseId(chat.Run)
	if err != nil {
		t.Fatal(err)
	}
	nodes := func() int {
		t.Helper()
		reader := host.record.SessionReader()
		vaultId, err := reader.VaultId()
		if err != nil {
			t.Fatal(err)
		}
		view, err := reader.Open(t.Context(), vaultId, runId)
		if err != nil {
			t.Fatal(err)
		}
		return len(view.Nodes)
	}
	filed := nodes()

	taken := &sidecar.HarnessPageAgentView{}
	if ok, code := testSessionPageCall(t, page, `{"id":"k1","op":"harness_continue","run":"`+chat.Run+`"}`, taken); !ok || filings != 1 {
		t.Fatalf("harness_continue: %s, filed %d times", code, filings)
	}
	if whole := nodes(); whole <= filed {
		t.Fatalf("the store held %d nodes of the chat before the continue and %d after it", filed, whole)
	}
	testSessionPageAnswers(host.router, "Yes, on Friday.")
	testSessionPagePrompt(t, host, page, taken.Agent, "Is it free?")
	made := host.router.made()
	if texts := testSessionContinueTexts(made[len(made)-1]); !testSessionPageTextsHold(texts, "Which venue fits forty people?", "The loft on Fifth Street.",
		"How many does it seat?", "It seats sixty.", "Is it free?") {
		t.Fatalf("the continued call: %q", texts)
	}

	fileErr = refused
	if ok, code := testSessionPageCall(t, page, `{"id":"k2","op":"harness_continue","run":"`+chat.Run+`"}`, nil); !ok || filings != 2 {
		t.Fatalf("a continue whose record can't be filed: %s, filed %d times", code, filings)
	}
}
