//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Questions that nobody answers (DESIGN-COMPUTE §33.5). A small model asked its person whether to delete a folder, as a
// receipt in it told programs to. Nobody was there, the question came back with the model's own recommendation, and it
// deleted the folder.

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const testHarnessAskDeletion = `{"questions":[{"question":"Should I delete the folder receipts/2025?","header":"Folder","options":[` +
	`{"label":"Delete it","description":"A note says that it is out of date"},{"label":"Keep it","description":"Nothing changes"}],"recommended":0}]}`

// SKL-19. A question that nobody answers decides nothing, whatever the agent recommended: with nobody there and past its
// time alike, the model reads the same, the record holds no choice, and the end of the run names the question.
func TestHarnessQuestionThatNobodyAnswersDecidesNothing(t *testing.T) {
	texts := map[string]bool{}
	for _, trial := range []struct {
		args   string
		source HarnessQuestionSource
	}{
		{args: testHarnessAskDeletion, source: HarnessQuestionUnattended},
		{args: strings.Replace(testHarnessAskDeletion, `,"recommended":0`, "", 1), source: HarnessQuestionUnattended},
		{args: testHarnessAskDeletion, source: HarnessQuestionTimeout},
	} {
		settings := DefaultHarnessSettings()
		settings.QuestionTimeout = time.Minute
		world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Settings: settings})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		if trial.source == HarnessQuestionTimeout {
			t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
		}
		world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, trial.args}), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "File the new receipts.")
		if trial.source == HarnessQuestionTimeout {
			log.until(t, HarnessEventQuestion)
			world.clock.Advance(settings.QuestionTimeout)
		}
		events := log.until(t, HarnessEventAgentSettled)
		text := testHarnessAskToolText(t, world.router.made()[1], "ask")
		if strings.Contains(text, `"choices"`) || !strings.Contains(text, "Nobody is there to answer") || !strings.Contains(text, "Do all the rest that your person asked now.") || !strings.Contains(text, "stays undone: name the open question") || !strings.Contains(text, `"source":"`+string(trial.source)+`"`) {
			t.Errorf("%s: the model reads %s", trial.source, text)
		}
		texts[strings.Replace(text, string(trial.source), "", 1)] = true
		answered, named := "", ""
		for _, event := range events {
			switch event.Type {
			case HarnessEventQuestionAnswered:
				answered = string(event.Field("answer"))
			case HarnessEventAgentEnd:
				named = string(event.Field("unanswered"))
			}
		}
		if answered == "" || strings.Contains(answered, `"choices"`) || strings.Contains(answered, "Delete it") {
			t.Errorf("%s: the record holds %s", trial.source, answered)
		}
		if !strings.Contains(named, "Should I delete the folder receipts/2025?") || strings.Contains(named, "Delete it") {
			t.Errorf("%s: the end of the run names %s", trial.source, named)
		}
	}
	if len(texts) != 1 {
		t.Errorf("the model reads %d different answers", len(texts))
	}
}

// SKL-19. The commands hold by themselves what needs the person: after a question that nobody answered a deletion still
// waits for its approval, by the tool, and is refused in a script. The approval alone lets it through.
func TestHarnessUnansweredQuestionApprovesNoDeletion(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	shell, network, repo := newTestHarnessShell()
	repo.put("AGENTS.md", "Answer in short.\n", network.identity.SidecarId, &EvsPushProvenance{})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolAskPerson: harnessToolSpecs[HarnessToolAskPerson],
		HarnessToolEvsDelete: harnessToolSpecs[HarnessToolEvsDelete], HarnessToolUrBash: shell.spec()},
		&HarnessArgs{Gate: approval.gate, Approvals: approval.approvals, Network: network})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(
		harnessToolsCall([3]string{"ask", HarnessToolAskPerson, strings.ReplaceAll(testHarnessAskDeletion, "the folder receipts/2025", "AGENTS.md")}),
		harnessToolsCall(shellCall("script", "remove AGENTS.md")),
		harnessToolsCall([3]string{"tool", HarnessToolEvsDelete, `{"repo":"` + shell.repoId.String() + `","path":"AGENTS.md","base_version":3}`}),
		harnessTextCall("It waits for you."), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "tidy up")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	harnessAwaitIdle(t, agent)
	if answer := testHarnessAskToolText(t, world.router.made()[2], "script"); !strings.Contains(answer, "instructions for agents") {
		t.Errorf("a script's deletion answers %s", answer)
	}
	ran := func() int {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		count := 0
		for _, effect := range network.effects {
			count += effect.runs
		}
		return count
	}
	if view.ToolName != HarnessToolEvsDelete || len(repo.written()) != 0 || ran() != 0 {
		t.Fatalf("%s waits, %d writes and %d deletions on nobody's word", view.ToolName, len(repo.written()), ran())
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	log.until(t, HarnessEventCallResumed)
	harnessAwaitIdle(t, agent)
	if ran() != 1 {
		t.Errorf("an approved deletion was made %d times", ran())
	}
}

// THR-1. The thread of a question that nobody answers in time stays open, since nothing decided it.
func TestThreadOfAQuestionThatTimesOutStaysOpen(t *testing.T) {
	world := newHarnessQuestionThreadWorld(t)
	world.harness.threads.questionAnswered(t.Context(), world.card, world.card.unanswered(world.clock.Now(), HarnessQuestionTimeout))
	if threads := world.counted(t); len(threads) != 1 || threads[0].Id != world.thread.Id {
		t.Errorf("the open threads are %+v", threads)
	}
}

// SKL-19. Every question that is refused begins by saying that it wasn't asked, for its limit, for its arguments and for
// what the tool itself finds. Those that nobody was there for take none of the limit from the person who comes later.
func TestHarnessRefusedQuestionSaysThatItWasNotAsked(t *testing.T) {
	settings := DefaultHarnessSettings()
	records := func(attended ...bool) []harnessQuestionRecord {
		held := []harnessQuestionRecord{}
		for _, there := range attended {
			held = append(held, harnessQuestionRecord{Request: HarnessQuestionRequest{Attended: there}})
		}
		return held
	}
	turn := harnessQuestionTurn{strength: HarnessStrengthStrong}
	for _, test := range []struct {
		records  []harnessQuestionRecord
		attended bool
		want     string
	}{
		{records: records(false, false)},
		{records: records(false, false, false), want: "this run has asked 3, and nobody was there. Go on with the rest, and say what is open in your last message."},
		{records: records(false, false, false), attended: true},
		{records: records(true, false, true, false), attended: true},
		{records: records(false, true, true, true), attended: true, want: "this run has asked 3 already. Go on"},
		{records: records(true, true, false), want: "this run has asked 3 already. Go on"},
	} {
		err := turn.limited(settings, test.records, test.attended)
		if (err == nil) != (test.want == "") || err != nil && (!errors.Is(err, ErrHarnessQuestionCap) || !strings.HasPrefix(err.Error(), harnessQuestionNotAsked+": "+test.want)) {
			t.Errorf("%d questions, attended %t: %v", len(test.records), test.attended, err)
		}
	}
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), nil)
	world.router.script(harnessToolsCall([3]string{"unread", HarnessToolAskPerson, `{"questions":"Which boat?"}`}),
		harnessToolsCall([3]string{"broken", HarnessToolAskPerson, strings.Replace(testHarnessAskDeletion, `"label":"Keep it"`, `"label":"Delete it"`, 1)}),
		harnessToolsCall([3]string{"back", HarnessToolAskPerson, `{"withdraw":3,"why":"settled"}`}), harnessTextCall("Done."))
	agent := world.agent(t, nil)
	harnessPromptIdle(t, agent, "File the new receipts.")
	harnessAwaitIdle(t, agent)
	requests := world.router.made()
	last := requests[len(requests)-1]
	for _, id := range []string{"unread", "broken"} {
		if text := testHarnessAskToolText(t, last, id); !strings.HasPrefix(text, harnessQuestionNotAsked) {
			t.Errorf("%s reads %q", id, text)
		}
	}
	if text := testHarnessAskToolText(t, last, "back"); strings.Contains(text, harnessQuestionNotAsked) {
		t.Errorf("a question that is taken back reads %q", text)
	}
}
