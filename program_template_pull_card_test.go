//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The card of a template's pull request.

import (
	"strings"
	"testing"
)

// A template's pull request reads as an import's does, its own line first (TestProgramPullCard).
func TestProgramTemplatePullCard(t *testing.T) {
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	// what a parked install's preview didn't list last
	const line = "Open pull request: Install Guardrails 1.0 in acme/api. It also changes gen.go, which the preview didn't list"
	proposal := programPullProposal{Repository: "acme/api", Target: "main", Base: first, Branch: "ur/guardrails/install", NewHead: second, Commits: []string{second},
		Files: []string{"gen.go"}, Title: "Install Guardrails 1.0", Body: "Keep every change formatted."}
	summary, err := templatePullSummary(line, "gen.go, new\n  +1 package {\"action\":\"x\"}", proposal)
	if err != nil {
		t.Fatal(err)
	}
	want := "  summary: " + line + `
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
}
