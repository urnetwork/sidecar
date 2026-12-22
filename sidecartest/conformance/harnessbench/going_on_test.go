package harnessbench

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The guardrail and the bench agree on every wording: what the bench lists as
// going on is answered for the person, and nothing beside it is.
func TestGoingOnQuestionsMatchTheGuardrail(t *testing.T) {
	answered := 0
	for _, row := range GoingOnQuestions() {
		question := sidecar.HarnessQuestion{Question: row.Question}
		for _, choice := range row.Choices {
			question.Options = append(question.Options, sidecar.HarnessQuestionOption{Label: choice})
		}
		if sidecar.HarnessGoingOnQuestion(question) != row.GoingOn {
			t.Errorf("%q with %q: the guardrail disagrees with the bench's %t", row.Question, row.Choices, row.GoingOn)
		}
		if row.GoingOn {
			answered++
		}
	}
	if answered < 6 || answered == len(GoingOnQuestions()) {
		t.Fatalf("%d of %d questions are about going on", answered, len(GoingOnQuestions()))
	}
}
