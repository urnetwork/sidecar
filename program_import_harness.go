//go:build !ios_extension && !sidecar_http

// Which harness can run an import (DESIGN-COMPUTE §43.10, D-IMP-7): the ones the gateway serves in this release. Any
// other known harness is refused by name, with what it waits for and the alternate, before anything is made.

package sidecar

import (
	"errors"
	"fmt"
)

// A known harness that runs no import in this release.
var ErrProgramImportHarness = errors.New("Not yet")

// The harness an import runs on where the person's pick can't run it.
const programImportHarnessAlternate = "codex"

// Nil where harness runs imports. The refusal names only a harness this release knows, never the caller's text.
func importHarnessCheck(harness string) error {
	name := programImportHarnessNames[harness]
	switch harness {
	case "claude", "codex":
		return nil
	case "grok", "copilot":
		return fmt.Errorf("%w: %s runs imports from the first release after its conformance run passes. %s runs this one", ErrProgramImportHarness,
			name, programImportHarnessNames[programImportHarnessAlternate])
	case "gemini", "agy":
		return fmt.Errorf("%w: waits for the gateway to serve %s. %s runs this one", ErrProgramImportHarness,
			name, programImportHarnessNames[programImportHarnessAlternate])
	}
	return ErrProgramImportTree
}

// The harnesses of §43.10's table as the apps name them.
var programImportHarnessNames = map[string]string{
	"claude": "Claude Code", "codex": "Codex", "grok": "Grok Build", "copilot": "GitHub Copilot CLI", "gemini": "Gemini CLI", "agy": "Antigravity",
}

// What the review and Get say of the harness on its model, or nothing. The catalog has no Claude models (Q-PROV-5), so
// Claude Code always runs on another company's.
func importHarnessNotice(harness, model string) []string {
	if harness != "claude" {
		return nil
	}
	return []string{programImportHarnessNames[harness] + " on " + model + ": not supported by Anthropic; sidecar tests it each release."}
}
