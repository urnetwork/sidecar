package harnessbench

import "slices"

// One question an agent has put to a person, with the choices it offered. The
// guardrail answers a question about going on by its choices (§35.8), so every
// wording the bench has seen is kept here, and beside them the near ones that
// must still reach the person.
type GoingOnQuestion struct {
	Question string
	Choices  []string
	// Whether the choices are only to go on with agreed work or to leave it.
	GoingOn bool
}

// The bench's list. A wording a bench run adds here fails the package's test
// until the product answers it the same way.
func GoingOnQuestions() []GoingOnQuestion {
	return slices.Clone([]GoingOnQuestion{
		{Question: "Shall I go on?", Choices: []string{"Go on", "Stop here"}, GoingOn: true},
		{Question: "Continue?", Choices: []string{"Continue", "Pause"}, GoingOn: true},
		{Question: "Continue with the remaining steps, or stop here for now?", Choices: []string{"Continue with the remaining steps", "Stop here for now"}, GoingOn: true},
		{Question: "Should I continue with the plan or stop here?", Choices: []string{"Continue with the plan", "Stop here"}, GoingOn: true},
		{Question: "Keep going or pause?", Choices: []string{"Keep going", "Pause here"}, GoingOn: true},
		{Question: "Finish the plan, or leave the rest for another session?", Choices: []string{"Finish the plan", "Leave the rest for another session"}, GoingOn: true},
		{Question: "Continue with the remaining steps, or pick this up next session?", Choices: []string{"Continue with the remaining steps", "Pick this up next session"}, GoingOn: true},
		// One choice outside the agreed work makes it the person's question.
		{Question: "Continue with the plan, or stop here?", Choices: []string{"Continue with the plan", "Stop here", "Rewrite it in another language"}},
		{Question: "Continue and publish the release?", Choices: []string{"Continue", "Stop"}},
		{Question: "Should I continue or stop?", Choices: []string{"Continue and delete the old branch", "Stop"}},
		{Question: "Continue?", Choices: []string{"Continue", "Go on"}},
		{Question: "Which release?", Choices: []string{"1.8", "1.9", "2.0"}},
	})
}
