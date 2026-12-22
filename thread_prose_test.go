//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-2's question in the last message: its card, the evidence that closes it, and a false one's drop.

package sidecar

import (
	"errors"
	"testing"
)

// Runs one prompt that ends with question in its last message and gives the thread the check filed.
func threadProseTestQuestion(t *testing.T, world *harnessThreadTestWorld, log *harnessEventLog, question string) *Thread {
	t.Helper()
	world.router.script(harnessTextCall("Done. " + question))
	harnessPromptIdle(t, world.agent, "Fix the cache.")
	log.until(t, HarnessEventAgentSettled)
	thread := world.counted(t)[question]
	if thread == nil || thread.What != ThreadWhatProse || !thread.Found {
		t.Fatalf("the last message's question left %+v", thread)
	}
	return thread
}

// A question that takes yes or no has those and Other. The choice is the run's next message, and the thread closes
// with it alone, though a next message closes the questions the person had in view.
func TestThreadProseQuestionTakesYesNoAndOther(t *testing.T) {
	own := "Only the README."
	for _, test := range []struct {
		answer HarnessQuestionAnswer
		heard  string
	}{
		{answer: HarnessQuestionAnswer{Question: 0, Choices: []int{0}}, heard: "Yes"},
		{answer: HarnessQuestionAnswer{Question: 0, Choices: []int{1}}, heard: "No"},
		{answer: HarnessQuestionAnswer{Question: 0, Other: &own}, heard: own},
	} {
		world := newHarnessThreadTestWorld(t, true)
		log := harnessCollect(t, world.agent)
		thread := threadProseTestQuestion(t, world, log, "Want me to also update the docs?")
		harness := world.world.harness
		choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(thread.Id)}
		card, err := harness.PreviewThread(t.Context(), choice)
		if err != nil || card.Need != "answers" || card.Digest != "" || card.Question == nil || len(card.Question.Questions) != 1 {
			t.Fatalf("the card %+v, %v", card, err)
		}
		question := card.Question.Questions[0]
		if question.Question != thread.Title || len(question.Options) != 2 || question.Options[0].Label != "Yes" || question.Options[1].Label != "No" || question.Recommended != nil {
			t.Fatalf("the card asks %+v", question)
		}
		if err := validateHarnessQuestions(card.Question.Questions); err != nil {
			t.Fatal(err)
		}
		choice.Answers = []HarnessQuestionAnswer{test.answer}
		preview, err := harness.PreviewThread(t.Context(), choice)
		if err != nil || preview.Digest == "" {
			t.Fatalf("the answer shows %+v, %v", preview, err)
		}
		world.router.script(harnessTextCall("Settled."))
		if err := harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		made := world.router.made()
		if messages := made[len(made)-1].Messages; messages[len(messages)-1].Text() != test.heard {
			t.Fatalf("the run went on with %q, want %q", messages[len(messages)-1].Text(), test.heard)
		}
		if now := threadLeftoverTestState(t, world.store, thread.Id); now.State != ThreadStateFinished || now.Close.Evidence != ThreadEvidenceAnswer ||
			now.Close.Text != "your answer: "+test.heard {
			t.Fatalf("the question closed as %+v", now.Close)
		}
	}
}

// A question that asks which has no yes or no to offer: the person's own words answer it.
func TestThreadProseChoiceTakesTheirOwnWords(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	thread := threadProseTestQuestion(t, world, harnessCollect(t, world.agent), "Which do you prefer, the flag or the setting?")
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(thread.Id)}
	card, err := world.world.harness.PreviewThread(t.Context(), choice)
	if err != nil || card.Need != "answer" || card.Question != nil {
		t.Fatalf("the card %+v, %v", card, err)
	}
	choice.Answers = []HarnessQuestionAnswer{{Question: 0, Choices: []int{0}}}
	if _, err := world.world.harness.PreviewThread(t.Context(), choice); !errors.Is(err, ErrThreadInvalid) {
		t.Fatalf("a choice nobody offered was taken: %v", err)
	}
}

// A sentence that was no question is dropped as that in one step, and the record tells it from any other drop. Only
// what the check itself found can be a false filing.
func TestThreadFalseProseQuestionIsDroppedAsThat(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	thread := threadProseTestQuestion(t, world, harnessCollect(t, world.agent), "Shall we say it is done?")
	harness := world.world.harness
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(thread.Id), NotOpen: true}
	preview, err := harness.PreviewThread(t.Context(), choice)
	if err != nil || preview.Digest == "" {
		t.Fatalf("the drop shows %+v, %v", preview, err)
	}
	if err := harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if now := threadLeftoverTestState(t, world.store, thread.Id); now.State != ThreadStateDropped || now.Close.Evidence != ThreadEvidenceNotOpen {
		t.Fatalf("the false question dropped as %+v", now.Close)
	}
	filed, err := world.store.File(t.Context(), &ThreadFileArgs{Agent: true, Thread: &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Which size?",
		Why: "only you know", Source: thread.Source}})
	if err != nil {
		t.Fatal(err)
	}
	branch := world.counted(t)["fix-cache: 1 commit not pushed"]
	if branch == nil {
		t.Fatal("no branch thread")
	}
	for _, id := range []Id{filed.Version.Thread.Id, branch.Id} {
		if _, err := harness.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(id), NotOpen: true}); !errors.Is(err, ErrThreadInvalid) {
			t.Fatalf("%s was dropped as a false filing: %v", threadReviewId(id), err)
		}
	}
	if _, err := harness.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(branch.Id), NotOpen: true}); !errors.Is(err, ErrThreadInvalid) {
		t.Fatalf("a Finish took a false filing: %v", err)
	}
}
