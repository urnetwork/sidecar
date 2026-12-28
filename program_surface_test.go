//go:build !ios_extension && !sidecar_http

// D-PROG-2 and Q-PROG-8 held on the Harness (DESIGN-COMPUTE §29.6, §29.15; PROG-M13-06): no Harness tool lists, shows,
// runs, stops, stars, exports, imports, trusts, shares or schedules a program, since those are the person's acts on
// their own devices, never an agent's. Every tool any area registers is read from the registration seam, whatever its
// feature switch, and a planted tool of each such kind is found. The program editor's own reads and its proposal
// (PROG-M13-09's program_manifest, program_history and program_propose, its agent's alone) act on no program and pass.
// MCP's side is TestComputeMcpDesignHasNoProgramTool (mcp/catalog_compute_test.go), which allows no program tool at all.

package sidecar

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The words that name a program in a tool's name.
var testProgramToolNouns = []string{"program", "programs", "agentx"}

// The acts no Harness tool takes on a program.
var testProgramToolActs = []string{
	"list", "ls", "show", "run", "start", "stop", "abort", "favorite", "star", "export", "import", "trust", "share",
	"unshare", "schedule", "unschedule", "delete", "rm", "remove", "keep",
}

// The names among names that act on a program: a program word with an act's, or a program word alone, which reads as
// a list.
func testProgramToolFindings(names []string) []string {
	findings := []string{}
	for _, name := range names {
		words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '_' || r == '-' || r == '.' })
		if !slices.ContainsFunc(words, func(word string) bool { return slices.Contains(testProgramToolNouns, word) }) {
			continue
		}
		if len(words) == 1 || slices.ContainsFunc(words, func(word string) bool { return slices.Contains(testProgramToolActs, word) }) {
			findings = append(findings, name)
		}
	}
	return findings
}

// No registered Harness tool acts on a program; a planted one of each kind is found, and the editor's own pass.
func TestHarnessRegistersNoProgramTool(t *testing.T) {
	names := slices.Sorted(maps.Keys(harnessToolSpecs))
	if len(names) == 0 {
		t.Fatal("no Harness tool is registered, so the check reads nothing")
	}
	if findings := testProgramToolFindings(names); len(findings) != 0 {
		t.Errorf("Harness tools act on a program: %v", findings)
	}
	planted := []string{
		"programs", "program_list", "program_show", "program_run", "run_program", "program_stop", "program_keep", "program_favorite",
		"program_export", "agentx_import", "program_trust", "program_share", "program_unshare", "program_schedule",
		"program-unschedule",
	}
	if findings := testProgramToolFindings(planted); !slices.Equal(findings, planted) {
		t.Errorf("planted %v, found %v", planted, findings)
	}
	if findings := testProgramToolFindings([]string{"program_manifest", "program_history", "program_propose", "evs_list"}); len(findings) != 0 {
		t.Errorf("the editor's own tools are found: %v", findings)
	}
}
