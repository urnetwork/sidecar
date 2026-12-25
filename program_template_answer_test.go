//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The person's answer to a finding a template's run left: yes or no on its card, and no run goes on with it.
package sidecar

import (
	"errors"
	"testing"
)

// A finding that waits for its person takes a yes or a no from them alone, and its card shows what either does.
func TestTemplateFindingTakesYesOrNo(t *testing.T) {
	for _, answer := range []string{templateAnswerYes, templateAnswerNo} {
		world := newHarnessThreadTestWorld(t, true)
		harness := world.world.harness
		history := newTemplateTestHistory()
		history.run(t, &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Words: "w", Left: 1, Notes: []ProgramTemplateRunNote{templateTestQuestion("value := parse()")}})
		store, err := harness.threadDecisionStore()
		if err != nil {
			t.Fatal(err)
		}
		asked := history.threads(t, store)["Suppress SA4006 at api/user.go:42?"]
		choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(asked.Thread.Id)}
		card, err := harness.PreviewThread(t.Context(), choice)
		if err != nil || card.Need != "answers" || card.Digest != "" || card.Question == nil || len(card.Question.Questions[0].Options) != 2 {
			t.Fatalf("the card is %+v, %v", card, err)
		}
		if err := validateHarnessQuestions(card.Question.Questions); err != nil {
			t.Fatal(err)
		}
		other := "only sometimes"
		for _, refused := range []*ThreadChoice{{Answer: other}, {Recommended: true}, {Answers: []HarnessQuestionAnswer{{Other: &other}}}, {Answer: answer, Always: true}} {
			refused.Verb, refused.Id = choice.Verb, choice.Id
			if preview, err := harness.PreviewThread(t.Context(), refused); err == nil {
				t.Fatalf("%+v shows %+v", refused, preview)
			}
		}
		choice.Answer = answer
		preview, err := harness.PreviewThread(t.Context(), choice)
		if err != nil || preview.Digest == "" {
			t.Fatalf("%s shows %+v, %v", answer, preview, err)
		}
		if err := harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActMcp); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("an agent answered it: %v", err)
		}
		if err := harness.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if closed := history.threads(t, store)[asked.Thread.Title]; closed.Thread.State != ThreadStateFinished || closed.Thread.Close.Text != answer || closed.Thread.Close.By != ThreadCloserPerson || closed.Thread.Close.Evidence != ThreadEvidenceAnswer {
			t.Fatalf("answered %s it is %+v", answer, closed.Thread)
		}
	}
}
