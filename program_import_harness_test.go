//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The harnesses an import may run in (program_import_harness.go).

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// IMP-6: Claude Code on another company's model is labeled on the review, a harness that joins later is refused by
// name with its alternate, and a name nobody knows is not repeated.
func TestProgramImportHarnesses(t *testing.T) {
	host := testImportFixture(t)
	settings := DefaultProgramSettings()
	const label = "Claude Code on fixture-model: not supported by Anthropic; sidecar tests it each release."
	for _, harness := range []string{"claude", "codex"} {
		review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Harness: harness})
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(review.Notices, label) != (harness == "claude") {
			t.Fatalf("the review on %s says %q", harness, review.Notices)
		}
	}
	for harness, says := range map[string]string{
		"grok":    "Not yet: Grok Build runs imports from the first release after its conformance run passes. Codex runs this one",
		"copilot": "Not yet: GitHub Copilot CLI runs imports from the first release after its conformance run passes. Codex runs this one",
		"gemini":  "Not yet: waits for the gateway to serve Gemini CLI. Codex runs this one",
		"agy":     "Not yet: waits for the gateway to serve Antigravity. Codex runs this one",
	} {
		review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Harness: harness})
		if review != nil || !errors.Is(err, ErrProgramImportHarness) || err.Error() != says {
			t.Fatalf("%s: %v, %v", harness, review, err)
		}
	}
	if _, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Harness: "nobody"}); !errors.Is(err, ErrProgramImportTree) ||
		strings.Contains(err.Error(), "nobody") {
		t.Fatal(err)
	}
}
