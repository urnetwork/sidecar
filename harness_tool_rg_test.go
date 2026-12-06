//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type harnessRgTestRouter struct{ InferRouter }

func harnessRgTestAgent(t *testing.T, workspace *harnessWorkspace, settings *HarnessSettings) *harnessAgent {
	t.Helper()
	harness, err := NewHarness(&HarnessArgs{
		Router:   &harnessRgTestRouter{},
		Settings: settings,
		Tools:    map[string]*HarnessToolSpec{HarnessToolRg: HarnessRgToolSpec()},
	})
	if err != nil {
		t.Fatal(err)
	}
	set, err := newHarnessToolSet(harness.settings, harness.Tools(), HarnessProfileLocal, []string{HarnessToolRg}, "", 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &harnessAgent{
		harness: harness, profile: HarnessProfileLocal, workspace: workspace, toolSet: set,
	}
}

func harnessRgTestCall(t *testing.T, agent *harnessAgent, argv ...string) *harnessCallResult {
	t.Helper()
	input, err := json.Marshal(map[string][]string{"args": argv})
	if err != nil {
		t.Fatal(err)
	}
	call := &HarnessPiToolCall{Id: "rg-test", Name: HarnessToolRg, Arguments: input}
	result := agent.runCall(context.Background(), nil, call)
	if result.isError || result.untrusted || !result.builtIn {
		t.Fatalf("rg call did not return a trusted built-in result: %+v", result)
	}
	return result
}

func harnessRgTestStatus(t *testing.T, result *harnessCallResult, wantExit int, wantStop string) {
	t.Helper()
	var status struct {
		ExitCode *int   `json:"exit_code"`
		Stop     string `json:"stop"`
	}
	if err := json.Unmarshal(result.details, &status); err != nil || status.ExitCode == nil ||
		*status.ExitCode != wantExit || status.Stop != wantStop {
		t.Fatalf("rg details = %s, want exit %d and stop %q", result.details, wantExit, wantStop)
	}
}

func TestHarnessRgOptInRegistry(t *testing.T) {
	if _, present := harnessToolSpecs[HarnessToolRg]; present {
		t.Fatal("workspace rg is in the default Harness registry")
	}
	agent := harnessRgTestAgent(t, nil, nil)
	tool, spec, ok := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
	if !ok || !spec.BuiltIn || tool.Name() != HarnessToolRg || tool.Tier() != HarnessToolTierRead ||
		tool.Mode() != HarnessToolParallel || !json.Valid(tool.Schema()) {
		t.Fatalf("rg registration is not a local R/parallel tool: %v %v", tool, spec)
	}
	call := &HarnessPiToolCall{Name: HarnessToolRg}
	if agent.callWrites(call) || agent.batchSequential([]*HarnessPiToolCall{call}) {
		t.Fatal("the normal call scheduler classifies rg as a writer or sequential")
	}
	if _, err := newHarnessToolSet(agent.harness.settings, agent.harness.Tools(), HarnessProfileEnclave,
		[]string{HarnessToolRg}, "", 2048); !errors.Is(err, ErrHarnessToolOutsideProfile) {
		t.Fatalf("enclave admission returned %v", err)
	}
}

// The shared line renderer matches the pinned -C1 two-file probe with UTF-8 BOM.
// Receipt 668eadbbf5ab2dc00b978247805339b3335a6a0a30b9db0f477a4b7bae2d2dd8.
func TestHarnessRgWorkspaceInvocation(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".hidden":     "needle\n",
		".rgignore":   "excluded\n",
		"a.txt":       "one\nneedle\nthree\n",
		"excluded":    "needle\n",
		"flags.txt":   "-c\n",
		"sub/b.txt":   "\xef\xbb\xbfneedle\nlast\n",
		"sub/binary":  "needle\x00hidden\n",
		"sub/encoded": "\xff\xfea\x00",
		"-":           "needle workspace\n",
		"-c":          "literal path\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const missing = "rg: missing.txt: IO error for operation on missing.txt: No such file or directory (os error 2)\nexit 2\n"
	for _, fixture := range []struct {
		name string
		argv []string
		text string
		exit int
	}{
		{"direct file", []string{"-nF", "needle", "a.txt"}, "2:needle\n", 0},
		{"multiline pattern", []string{"-Ue", "one\nneedle", "a.txt"}, "one\nneedle\n", 0},
		{"list with missing path", []string{"--files", "a.txt", "missing.txt"}, "a.txt\n" + missing, 2},
		{"multiple files", []string{"-nF", "needle", "a.txt", "./sub/b.txt"}, "a.txt:2:needle\n./sub/b.txt:1:needle\n", 0},
		{"context", []string{"-nC1", "needle", "a.txt", "sub/b.txt"}, "a.txt-1-one\na.txt:2:needle\na.txt-3-three\n--\nsub/b.txt:1:needle\nsub/b.txt-2-last\n", 0},
		{"list without body reads", []string{"--files"}, "-\n-c\na.txt\nflags.txt\nsub/b.txt\nsub/binary\nsub/encoded\n", 0},
		{"explicit ignored file", []string{"--files", "excluded"}, "excluded\n", 0},
		{"visible ignored and hidden", []string{"--files", "--hidden", "--no-ignore"}, "-\n-c\n.hidden\n.rgignore\na.txt\nexcluded\nflags.txt\nsub/b.txt\nsub/binary\nsub/encoded\n", 0},
		{"literal flag argument", []string{"-nFe", "-c", "flags.txt"}, "1:-c\n", 0},
		{"literal flag path", []string{"--files", "--", "-c"}, "-c\n", 0},
		{"literal dash path", []string{"needle", "./-"}, "needle workspace\n", 0},
		{"list literal dash path", []string{"--files", "./-"}, "./-\n", 0},
		{"dash pattern", []string{"-", "flags.txt"}, "-c\n", 0},
		{"no match", []string{"absent", "a.txt"}, "exit 1 (no match)\n", 1},
		{"max count zero", []string{"-m0", "needle", "missing.txt"}, "exit 1 (no match)\n", 1},
		{"binary refusal", []string{"needle", "sub/binary"}, "rg: sub/binary: binary search is unavailable in workspace rg\nexit 2\n", 2},
		{"encoding refusal", []string{"needle", "sub/encoded"}, "rg: sub/encoded: UTF-16 search is unavailable in workspace rg\nexit 2\n", 2},
	} {
		result := harnessRgTestCall(t, agent, fixture.argv...)
		if result.text != fixture.text {
			t.Errorf("%s: rg %q = %q, want %q", fixture.name, fixture.argv, result.text, fixture.text)
		}
		harnessRgTestStatus(t, result, fixture.exit, "")
	}

	partial := harnessRgTestCall(t, agent, "needle", "missing.txt", "a.txt")
	if partial.text != "a.txt:needle\n"+missing {
		t.Fatalf("rg did not retain stdout ahead of the path error: %q", partial.text)
	}
	harnessRgTestStatus(t, partial, 2, "")
}

func TestHarnessRgWholeCallPreflight(t *testing.T) {
	// A call with no workspace would fail if a refusal attempted to resolve its authority.
	// The stdin sentinel and literal dash path were checked against ripgrep 15.2.0.
	// Receipt ba4ffaece74f582cbc3fb8cdad872eb2db55dfb192e3fbd6cebad40324443232.
	agent := harnessRgTestAgent(t, nil, nil)
	for _, fixture := range []struct {
		argv []string
		text string
	}{
		{[]string{"--files", "ur://net/repo"}, "EVS paths require EVS search"},
		{[]string{"needle", "a.txt", "ur://net/repo"}, "EVS paths require EVS search"},
		{[]string{"--files", "ur://net/repo", "a.txt"}, "EVS paths require EVS search"},
		{[]string{"needle", "a.txt", "-"}, "standard input is unavailable"},
		{[]string{"--files", "-", "a.txt"}, "standard input is unavailable"},
		{[]string{"needle", "--", "-"}, "standard input is unavailable"},
		{[]string{"--files", "a.txt", "../escape"}, "a .. component"},
		{[]string{"--files", "a.txt", ""}, "an empty path"},
		{[]string{"-nc", "--files", "a.txt"}, `not supported by ur rg workspace: "-c"`},
		{[]string{"--files", "-g*.go", "a.txt"}, `not supported by ur rg workspace: "-g"`},
		{[]string{"--files", "--ur-untrusted=include", "a.txt"}, `not supported by ur rg workspace: "--ur-untrusted"`},
		{[]string{"--files", "-L", "a.txt"}, `not supported by ur rg workspace: "-L"`},
		{[]string{"["}, "regex parse error"},
	} {
		result := harnessRgTestCall(t, agent, fixture.argv...)
		if !strings.Contains(result.text, fixture.text) {
			t.Errorf("rg %q = %q, want %q", fixture.argv, result.text, fixture.text)
		}
		harnessRgTestStatus(t, result, 2, "")
	}

	// The matching -U invocation is covered above. Receipt 71e7e3126e57852334f1f049160ff542bce480462e53e67cf01af2c6af07c354.
	const multilineAdvice = "rg: the literal \"\\n\" is not allowed in a regex\n\n" +
		"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
		"When multiline mode is enabled, new line characters can be matched.\n"
	failure := harnessRgTestCall(t, agent, "-e", "one\nneedle", "a.txt")
	if failure.text != multilineAdvice+"exit 2\n" {
		t.Fatalf("rg newline diagnostic = %q", failure.text)
	}
	harnessRgTestStatus(t, failure, 2, "")

	settings := DefaultHarnessSettings()
	settings.OutputByteCount = harnessRgResultFooterBytes + len(multilineAdvice) - 1
	capped := harnessRgTestCall(t, harnessRgTestAgent(t, nil, settings), "-e", "one\nneedle", "a.txt")
	if capped.text != harnessRgStopPrefix+harnessRgOutputLimit+harnessRgStopSuffix+"exit 2\n" {
		t.Fatalf("rg emitted a partial or oversized newline diagnostic: %q", capped.text)
	}
	harnessRgTestStatus(t, capped, 2, harnessRgOutputLimit)

	help := harnessRgTestCall(t, agent, "--help")
	if !strings.Contains(help.text, "--fixed-strings") || !strings.Contains(help.text, "--files") ||
		!strings.Contains(help.text, "Use ./-") ||
		strings.Contains(help.text, "--count") || strings.Contains(help.text, "--ur-untrusted") || strings.Contains(help.text, "ur://") {
		t.Fatalf("rg help advertises options outside the workspace preview: %q", help.text)
	}
	harnessRgTestStatus(t, help, 0, "")
	const versionText = "ur rg workspace (ripgrep 15.2.0 reference)\n"
	settings.OutputByteCount = len(versionText)
	version := harnessRgTestCall(t, harnessRgTestAgent(t, nil, settings), "-V")
	if version.text != versionText {
		t.Fatalf("rg version at its exact output limit = %q", version.text)
	}
	harnessRgTestStatus(t, version, 0, "")

	settings.OutputByteCount--
	versionCall := &HarnessPiToolCall{Name: HarnessToolRg, Arguments: []byte(`{"args":["-V"]}`)}
	oversized := harnessRgTestAgent(t, nil, settings).runCall(context.Background(), nil, versionCall)
	if !oversized.isError || oversized.text != errHarnessDesignTooLarge.Error() {
		t.Fatalf("rg oversized version output was not refused: %+v", oversized)
	}

	for _, input := range []string{`{}`, `{"args":null}`, `{"args":[null]}`, `{"args":[1]}`, `{"args":[],"other":true}`, `{"args":[],"args":[]}`, `{"args":[]} {}`} {
		result := agent.runCall(context.Background(), nil, &HarnessPiToolCall{Name: HarnessToolRg, Arguments: []byte(input)})
		if !result.isError || !strings.Contains(result.text, "args") {
			t.Errorf("rg accepted malformed tool arguments %q: %+v", input, result)
		}
	}
	result := agent.runCall(context.Background(), nil, &HarnessPiToolCall{Name: HarnessToolRg, Arguments: []byte(`{"args":["--files"]}`)})
	if !result.isError || !strings.Contains(result.text, "no workspace") {
		t.Fatalf("rg accepted a search without workspace authority: %+v", result)
	}
}

func TestHarnessRgOutputLimitStopsBeforeNextOperand(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": "needle\n"})
	for _, fixture := range []struct {
		argv       []string
		usable     int
		firstBytes string
	}{
		{[]string{"needle", "a", "missing"}, len("a:needle\n"), "a:needle\n"},
		{[]string{"needle", "a", "missing"}, len("a:needle\n") - 1, ""},
		{[]string{"--files", "a", "missing"}, len("a\n"), "a\n"},
		{[]string{"--files", "a", "missing"}, len("a\n") - 1, ""},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + fixture.usable
		result := harnessRgTestCall(t, harnessRgTestAgent(t, workspace, settings), fixture.argv...)
		want := fixture.firstBytes + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
		if result.text != want || len(result.text) > settings.OutputByteCount {
			t.Errorf("rg %q at %d bytes = %q, want %q", fixture.argv, settings.OutputByteCount, result.text, want)
		}
		harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)
	}
}

func TestHarnessRgReadLimitStopsBeforeNextOperand(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"plain": "needle\n", "binary": "needle\x00"})
	for _, fixture := range []struct {
		file   string
		limit  int64
		prefix string
		exit   int
	}{
		{"plain", 7, "plain:needle\n", 0},
		{"plain", 6, "", 1},
		{"binary", 7, "rg: binary: binary search is unavailable in workspace rg\n", 2},
	} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = fixture.limit
		result := harnessRgTestCall(t, agent, "needle", fixture.file, "missing")
		if !strings.HasPrefix(result.text, fixture.prefix+harnessRgStopPrefix+harnessRgReadLimit+harnessRgStopSuffix) ||
			strings.Contains(result.text, "missing") {
			t.Errorf("rg read stop at %d bytes for %s = %q", fixture.limit, fixture.file, result.text)
		}
		harnessRgTestStatus(t, result, fixture.exit, harnessRgReadLimit)
	}
}
