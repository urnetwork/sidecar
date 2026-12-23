package main

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A question's choices stand under Needs you with the recommended one first and marked, in focus (DESIGN-UI CN6), and
// each keeps the number its agent gave it, so Enter answers with the choice on the screen.
func TestUrHarnessConsoleQuestionListsTheRecommendedChoiceFirst(t *testing.T) {
	recommended := 1
	request := &sidecar.HarnessQuestionRequest{Id: sidecar.NewId(), Attended: true, Questions: []sidecar.HarnessQuestion{{
		Question: "Which release branch should I fix?", Header: "Release", Recommended: &recommended, Options: []sidecar.HarnessQuestionOption{
			{Label: "release-2.3", Description: "Last year's customers"}, {Label: "release-2.4", Description: "The next release"}, {Label: "Neither", Description: "Leave both"},
		}}}}
	pill := urHarnessConsoleChoiceId{subject: request.Id.String(), choice: "Needs you"}
	for _, row := range []struct {
		recommended *int
		shows       []string
		numbers     []string
	}{
		{recommended: &recommended, shows: []string{"› release-2.4 (recommended) · The next release", "  release-2.3 · Last year's customers", "  Neither · Leave both"}, numbers: []string{"2", "1", "3"}},
		{shows: []string{"› release-2.3 · Last year's customers", "  release-2.4 · The next release", "  Neither · Leave both"}, numbers: []string{"1", "2", "3"}},
	} {
		request.Questions[0].Recommended = row.recommended
		view := &urHarnessView{person: true}
		view.questions.request = request
		view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: &strings.Builder{}})
		screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings(), shortGuide: true, transcript: &urHarnessConsoleTranscript{}}
		screen.input.pills = []urHarnessConsoleChoice{urHarnessLiveChoice(pill.subject, pill.choice, pill.choice)}
		screen.open(t.Context(), pill)
		screen.input.focus = urHarnessFocusTakeover
		shown := strings.Join(screen.layout(urHarnessConsoleSize{rows: 24, columns: 100}).rows, "\n")
		if !strings.Contains(shown, "Release · Which release branch should I fix?\n"+strings.Join(row.shows, "\n")) {
			t.Errorf("the card shows\n%s", shown)
		}
		for i, choice := range screen.input.takeover.rows {
			if choice.id.choice != row.numbers[i] {
				t.Errorf("row %d answers with %s, not %s", i, choice.id.choice, row.numbers[i])
			}
		}
	}
}
