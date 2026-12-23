//go:build !ios_extension

package sidecar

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
	want := `untrusted text the agent wrote, which is not the action:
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
	// a template's request says its own line first, and what a parked install's preview didn't list last
	const line = "Open pull request: Install Guardrails 1.0 in acme/api. It also changes gen.go, which the preview didn't list"
	proposal := programPullProposal{Repository: "acme/api", Target: "main", Base: first, Branch: "ur/guardrails/install", NewHead: second, Commits: []string{second},
		Files: []string{"gen.go"}, Title: "Install Guardrails 1.0", Body: "Keep every change formatted."}
	summary, err := templatePullSummary(line, "gen.go, new\n  +1 package {\"action\":\"x\"}", proposal)
	if err != nil {
		t.Fatal(err)
	}
	want = "  summary: " + line + `
    | Keep every change formatted.
    | 
    | from ur/guardrails/install into main
    | 1 commit:
    |   ` + second + `
    | 1 file:
    |   gen.go
    | what the preview didn't list:
    |   gen.go, new
    |     +1 package {"action":"x"}`
	if text := (&ApprovalRender{Kind: SidecarActionServiceWrite, Summary: ApprovalPrintable(summary)}).Text(); !strings.HasSuffix(text, want) {
		t.Errorf("a template's card reads\n%s\nwant its end to be\n%s", text, want)
	}
	if read, err := templatePullOfSummary(summary); err != nil || read.NewHead != second || read.Title != proposal.Title {
		t.Errorf("the request's proposal reads back as %+v: %v", read, err)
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
