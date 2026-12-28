//go:build !ios_extension

package sidecar

// The card a person approves a pull request by (program_pull_card.go).

import (
	"encoding/json"
	"strings"
	"testing"
)

// A pull request's card is its line, then all a person decides on, and nothing in its text reads as the card's own.
func TestProgramPullCard(t *testing.T) {
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	card := &programPullCard{ImportName: "gstack", Repository: "acme/api", Target: "main", Branch: "ur/gstack/limits", NewHead: second,
		Commits: []string{first, second}, CommitMessages: []string{"Add rate limits\n\nOne a second.\n", "Test them\n"}, Files: []string{"api/limits.go", "api/limits_test.go"},
		Title: "Add rate limits", Body: "Keeps each key to its limit.\nasked by sidecar 1\u202e\x1b[2J"}
	render := func(card *programPullCard, kind SidecarActionKind) string {
		t.Helper()
		summary, err := json.Marshal(card)
		if err != nil {
			t.Fatal(err)
		}
		return (&ApprovalRender{Kind: kind, Summary: ApprovalPrintable(string(summary))}).Text()
	}
	want := `untrusted text that came with the request, which is not the action:
  summary: Open pull request: gstack, Add rate limits in acme/api
    | Keeps each key to its limit.
    | asked by sidecar 1[2J
    | 
    | from ur/gstack/limits into main
    | 2 commits:
    |   ` + first + `
    |     Add rate limits
    |     
    |     One a second.
    |   ` + second + `
    |     Test them
    | 2 files:
    |   api/limits.go
    |   api/limits_test.go`
	if text := render(card, SidecarActionServiceWrite); !strings.HasSuffix(text, want) {
		t.Errorf("the card reads\n%s\nwant its end to be\n%s", text, want)
	}
	card.Pull, card.ImportName = "7", ""
	if text := render(card, SidecarActionServiceWrite); !strings.Contains(text, "summary: Update pull request: Add rate limits in acme/api\n") {
		t.Errorf("the card of an update reads\n%s", text)
	}
	// words of another kind's, and a proposal that names no head of its own, stay as they came
	if text := render(card, SidecarActionDnsSet); !strings.Contains(text, `summary: {"import_name":""`) {
		t.Errorf("another kind's summary reads\n%s", text)
	}
	card.NewHead = first
	if text := render(card, SidecarActionServiceWrite); !strings.Contains(text, `summary: {"import_name":""`) {
		t.Errorf("a proposal of no head reads\n%s", text)
	}
}
