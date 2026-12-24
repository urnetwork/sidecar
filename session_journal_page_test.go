//go:build !ios_extension && !sidecar_http && !js

// ur.io's runs in EVS (CTXH-M13-02; DESIGN-COMPUTE §7.7, §24.5, §24.7, §6.5's tabs in the background): the page
// Worker's Harness journals through CTXH's session journal as an app's does, so the journal-first rule holds on the
// page as it does there, and a run its page left reopens after a reload, stopped where it was with stop reason
// page_closed, and goes on at the person's word with nothing done twice. Natively the page Worker's sealed store is the
// memory backend's, whose IndexedDB twin's strict transactions sdk's store_indexeddb_js_test.go holds; the page host is
// the page Worker's (harness_page_host.go).

package sidecar

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A router whose every send first runs before: the hook the page's fetch of a model call would follow.
type sessionPageTestRouter struct {
	InferRouter
	before func(request *InferRequest)
}

func (self *sessionPageTestRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	self.before(request)
	return self.InferRouter.Infer(ctx, request)
}

// What the hook found durable at one send: the run's session entries the record took and the node files of its
// journal's sealed state.
type sessionPageTestSend struct {
	promptEntries int
	nodeFiles     int
}

// At the send of a page run's first call the person's prompt is already a session entry in the record's writer and a
// node of the journal's sealed state: nothing reaches the model that the page Worker has not made durable first.
func TestPageJournalDurableBeforeCall(t *testing.T) {
	const prompt = "Summarize the page's synthetic notes."
	scripted := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	scripted.script(harnessTextCall("The synthetic notes say two things."))
	router := &sessionPageTestRouter{InferRouter: scripted}
	world := newHarnessRecordTestWorld(t, router, nil)
	host, port := newHarnessTestPageHost(t, world.harnessTestWorld)
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","model":"`+harnessTestModel+`"}`, agent); !reply.Ok {
		t.Fatalf("harness_agent: %+v", reply)
	}
	runId := mustParseId(t, agent.Run)

	sendsLock := sync.Mutex{}
	sends := []*sessionPageTestSend{}
	router.before = func(request *InferRequest) {
		send := &sessionPageTestSend{}
		drafts, _ := world.record.ofKind(RecordKindSessionEntry)
		for _, draft := range drafts {
			entry := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
			if draft.RunId != nil && *draft.RunId == runId && strings.Contains(string(entry.GetItem()), prompt) {
				send.promptEntries += 1
			}
		}
		listed, err := world.sessions.store.List(sessionJournalRunDirectory(runId))
		if err != nil {
			t.Errorf("the journal's state: %v", err)
		}
		for _, entry := range listed {
			if strings.Contains(entry.Name, sessionJournalNodePrefix) {
				send.nodeFiles += 1
			}
		}
		sendsLock.Lock()
		defer sendsLock.Unlock()
		sends = append(sends, send)
	}
	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_prompt","agent":"`+agent.Agent+`","text":"`+prompt+`"}`, nil); !reply.Ok {
		t.Fatalf("harness_prompt: %+v", reply)
	}
	port.until(t, agent.Agent, HarnessEventAgentSettled)
	sendsLock.Lock()
	defer sendsLock.Unlock()
	if len(sends) != 1 {
		t.Fatalf("%d sends", len(sends))
	}
	// the system message and the prompt, each a node, before the call that carries them
	if sends[0].promptEntries != 1 || sends[0].nodeFiles < 2 {
		t.Fatalf("at the send the prompt was durable as %d entries, the journal's state %d nodes", sends[0].promptEntries, sends[0].nodeFiles)
	}
}

// A reload takes a run up where its page left it: the discarded tab's Worker ended with no close, so the open-run
// registry and the record keep the run; the next page's Harness reopens it, under the same agent and run, which the
// page lists stopped with page_closed, not running, until the person's next word, whose call carries everything
// before the reload. The tool the run called before it is not called again.
func TestPageRunResumesAfterReload(t *testing.T) {
	notes := atomic.Int32{}
	note := harnessTestSpec(&harnessTestTool{
		name:   "note",
		tier:   HarnessToolTierWrite,
		schema: []byte(`{"type":"object"}`),
		execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			notes.Add(1)
			return &HarnessToolResult{Text: "noted once", Trust: HarnessToolTrusted}, nil
		},
	}, false, HarnessProfileLocal)
	tools := map[string]*HarnessToolSpec{note.Name: note}
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	router.script(harnessToolsCall([3]string{"note-1", note.Name, "{}"}), harnessTextCall("Noted before the reload."))
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{OpenRuns: openRuns})
	world.harness.runReader = &harnessTestRunReader{journal: world.journal}
	host, port := newHarnessTestPageHost(t, world)
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","model":"`+harnessTestModel+`"}`, agent); !reply.Ok {
		t.Fatalf("harness_agent: %+v", reply)
	}
	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_prompt","agent":"`+agent.Agent+`","text":"Note the synthetic plan."}`, nil); !reply.Ok {
		t.Fatalf("harness_prompt: %+v", reply)
	}
	port.until(t, agent.Agent, HarnessEventAgentSettled)
	if notes.Load() != 1 {
		t.Fatalf("the tool ran %d times before the reload", notes.Load())
	}

	// the reload: a new Worker's Harness on the same run files, registry and record
	reloaded, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reloaded.Close)
	if reopened, err := reloaded.Reopen(context.Background()); err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	nextPort := newHarnessTestPagePort()
	next, err := NewHarnessPageHost(&HarnessPageHostArgs{Harness: reloaded, Port: nextPort})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	listed := []*HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, next, `{"id":"l1","op":"harness_agents"}`, &listed); !reply.Ok || len(listed) != 1 {
		t.Fatalf("the reloaded page lists %+v %+v", reply, listed)
	}
	if view := listed[0]; view.Agent != agent.Agent || view.Run != agent.Run || view.StopReason != HarnessStopPageClosed || view.Running {
		t.Fatalf("the reloaded page lists %+v, was %+v", view, agent)
	}

	router.script(harnessTextCall("Taken up after the reload."))
	if reply := harnessTestPageCall(t, next, `{"id":"p2","op":"harness_prompt","agent":"`+agent.Agent+`","text":"Go on from the plan."}`, nil); !reply.Ok {
		t.Fatalf("the person's word: %+v", reply)
	}
	nextPort.until(t, agent.Agent, HarnessEventAgentSettled)
	made := router.made()
	if len(made) != 3 {
		t.Fatalf("%d calls", len(made))
	}
	texts := []string{}
	for _, message := range made[2].Messages {
		texts = append(texts, message.Text())
	}
	joined := strings.Join(texts, "\n")
	if !strings.Contains(joined, "Note the synthetic plan.") || !strings.Contains(joined, "noted once") ||
		!strings.Contains(joined, "Noted before the reload.") || !strings.HasSuffix(joined, "Go on from the plan.\n"+harnessWorkspaceGoneNote) {
		t.Fatalf("the call after the reload: %q", joined)
	}
	if notes.Load() != 1 {
		t.Fatalf("the tool ran %d times: the reload did it again", notes.Load())
	}
	taken := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, next, `{"id":"a2","op":"harness_agent","agent":"`+agent.Agent+`"}`, taken); !reply.Ok || taken.StopReason != "" {
		t.Fatalf("a run taken up again lists %+v %+v", reply, taken)
	}
}
