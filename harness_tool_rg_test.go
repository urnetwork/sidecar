//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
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
	// Job admission observes the agent lifetime and registers each wait
	// under its run, even if this search finishes in the foreground.
	id := NewId()
	agent := &harnessAgent{
		harness: harness, profile: HarnessProfileLocal, workspace: workspace, toolSet: set,
		id: id, lifeCtx: t.Context(), run: &HarnessRun{agentId: id, runId: NewId()},
	}
	t.Cleanup(agent.jobs.workers.Wait)
	return agent
}

// The scan budgets count calls to the injected context's Err method.
// Keep these probes in the foreground so the tool sees that exact context.
// The ordinary workspace and privacy tests use normal job admission.
func harnessRgTestScanAgent(t *testing.T, workspace *harnessWorkspace, settings *HarnessSettings) *harnessAgent {
	t.Helper()
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	settings.JobForegroundLimit = 0
	return harnessRgTestAgent(t, workspace, settings)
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
	// what is near follows the status, and has its own tests (harness_rg_near_test.go)
	if found, _, isNear := strings.Cut(result.text, harnessRgNoMatch+harnessOwnLinePrefix+" Nothing holds "); isNear {
		result.text = found + harnessRgNoMatch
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
	call := &HarnessPiToolCall{Name: HarnessToolRg, Arguments: json.RawMessage(`{"pattern":"needle"}`)}
	keys := agent.batchKeys(t.Context(), []*HarnessPiToolCall{call}, make([]*harnessCallResult, 1))
	if agent.batchTurnWide([]*HarnessPiToolCall{call}, make([]*harnessCallResult, 1)) || len(keys[0]) != 1 ||
		keys[0][0].Writes || keys[0][0].Kind != "workspace" {
		t.Fatalf("the call scheduler classifies rg as a writer or turn-wide: %v", keys[0])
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
		{name: "direct file", argv: []string{"-nF", "needle", "a.txt"}, text: "2:needle\n", exit: 0},
		{name: "multiline pattern", argv: []string{"-Ue", "one\nneedle", "a.txt"}, text: "one\nneedle\n", exit: 0},
		{name: "list with missing path", argv: []string{"--files", "a.txt", "missing.txt"}, text: "a.txt\n" + missing, exit: 2},
		{name: "multiple files", argv: []string{"-nF", "needle", "a.txt", "./sub/b.txt"}, text: "a.txt:2:needle\n./sub/b.txt:1:needle\n", exit: 0},
		{name: "context", argv: []string{"-nC1", "needle", "a.txt", "sub/b.txt"}, text: "a.txt-1-one\na.txt:2:needle\na.txt-3-three\n--\nsub/b.txt:1:needle\nsub/b.txt-2-last\n", exit: 0},
		{name: "list without body reads", argv: []string{"--files"}, text: "-\n-c\na.txt\nflags.txt\nsub/b.txt\nsub/binary\nsub/encoded\n", exit: 0},
		{name: "explicit ignored file", argv: []string{"--files", "excluded"}, text: "excluded\n", exit: 0},
		{name: "visible ignored and hidden", argv: []string{"--files", "--hidden", "--no-ignore"}, text: "-\n-c\n.hidden\n.rgignore\na.txt\nexcluded\nflags.txt\nsub/b.txt\nsub/binary\nsub/encoded\n", exit: 0},
		{name: "literal flag argument", argv: []string{"-nFe", "-c", "flags.txt"}, text: "1:-c\n", exit: 0},
		{name: "literal flag path", argv: []string{"--files", "--", "-c"}, text: "-c\n", exit: 0},
		{name: "literal dash path", argv: []string{"needle", "./-"}, text: "needle workspace\n", exit: 0},
		{name: "list literal dash path", argv: []string{"--files", "./-"}, text: "./-\n", exit: 0},
		{name: "dash pattern", argv: []string{"-", "flags.txt"}, text: "-c\n", exit: 0},
		{name: "no match", argv: []string{"absent", "a.txt"}, text: "exit 1 (no match)\n", exit: 1},
		{name: "max count zero", argv: []string{"-m0", "needle", "missing.txt"}, text: "exit 1 (no match)\n", exit: 1},
		{name: "explicit binary", argv: []string{"needle", "sub/binary"}, text: "binary file matches (found \"\\0\" byte around offset 6)\n", exit: 0},
		{name: "encoded input", argv: []string{"a", "sub/encoded"}, text: "a\n", exit: 0},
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

// Compares completed implicit searches with zero eligible files to ripgrep 15.2.0.
// Receipt SHA-256 aa784f153287af3a10e6ed1e9e94dfdb4433ca33e49cf9987c0dab37f65f8462.
func TestHarnessRgWorkspaceNoFilesDiagnostic(t *testing.T) {
	workspaces := map[string]*harnessWorkspace{
		"empty":      rgWalkWorkspaceFixture(t, nil),
		"empty_dir":  rgWalkWorkspaceFixture(t, nil),
		"hidden":     rgWalkWorkspaceFixture(t, map[string]string{".secret.txt": "needle hidden\n"}),
		"ignored":    rgWalkWorkspaceFixture(t, map[string]string{".rgignore": "*.txt\n", "data.txt": "needle\n", "sub/data.txt": "needle inside\n"}),
		"malformed":  rgWalkWorkspaceFixture(t, map[string]string{".rgignore": "{bad\n*.txt\n", "data.txt": "needle\n"}),
		"regular":    rgWalkWorkspaceFixture(t, map[string]string{"data.txt": "different\n"}),
		"empty_file": rgWalkWorkspaceFixture(t, map[string]string{"data.txt": ""}),
		"binary":     rgWalkWorkspaceFixture(t, map[string]string{"data.bin": "\x00needle\n"}),
		"types":      rgWalkWorkspaceFixture(t, map[string]string{"data.txt": "needle\n"}),
	}
	if err := workspaces["empty_dir"].root.Mkdir("dir", 0o700); err != nil {
		t.Fatal(err)
	}
	agents := map[string]*harnessAgent{}
	for name, workspace := range workspaces {
		agents[name] = harnessRgTestAgent(t, workspace, nil)
	}
	const noFiles = "rg: No files were searched, which means ripgrep probably applied a filter you didn't expect.\n" +
		"Running with --debug will show why files are being skipped.\n"
	// the workspace is what is wrong here, and no filter (SKL-19)
	const emptied = noFiles + "[sidecar] Looked only in the workspace, which is empty.\n"
	const badIgnore = "rg: ./.rgignore: line 1: error parsing glob '{bad': unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	for _, cell := range []struct {
		fixture string
		argv    []string
		stdout  string
		stderr  string
		exit    int
	}{
		{fixture: "empty", argv: []string{"needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"-n", "needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"-o", "needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"-v", "needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"-U", "one\nneedle"}, stderr: emptied, exit: 2},
		{fixture: "empty_dir", argv: []string{"needle"}, stderr: noFiles, exit: 2},
		{fixture: "empty", argv: []string{"needle", "."}, exit: 1},
		{fixture: "empty_dir", argv: []string{"needle", "dir"}, exit: 1},
		{fixture: "empty", argv: []string{"--files"}, exit: 1},
		{fixture: "empty", argv: []string{"--files", "."}, exit: 1},
		{fixture: "empty", argv: []string{"-l", "needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"--files-without-match", "needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"-c", "needle"}, stderr: emptied, exit: 2},
		{fixture: "empty", argv: []string{"-m0", "needle", "."}, exit: 1},
		{fixture: "empty", argv: []string{"-m0", "needle"}, exit: 1},
		{fixture: "hidden", argv: []string{"needle"}, stderr: noFiles, exit: 2},
		{fixture: "hidden", argv: []string{"--hidden", "-n", "needle"}, stdout: ".secret.txt:1:needle hidden\n"},
		{fixture: "ignored", argv: []string{"needle"}, stderr: noFiles, exit: 2},
		{fixture: "ignored", argv: []string{"needle", "sub"}, exit: 1},
		{fixture: "ignored", argv: []string{"--no-ignore", "-n", "needle"}, stdout: "data.txt:1:needle\nsub/data.txt:1:needle inside\n"},
		{fixture: "malformed", argv: []string{"needle"}, stderr: badIgnore + noFiles, exit: 2},
		{fixture: "regular", argv: []string{"-g", "*.go", "needle"}, stderr: noFiles, exit: 2},
		{fixture: "types", argv: []string{"-tgo", "needle"}, stderr: noFiles, exit: 2},
		{fixture: "regular", argv: []string{"needle"}, exit: 1},
		{fixture: "empty_file", argv: []string{"needle"}, exit: 1},
		{fixture: "binary", argv: []string{"needle"}, exit: 1},
	} {
		result := harnessRgTestCall(t, agents[cell.fixture], cell.argv...)
		if want := cell.stdout + cell.stderr + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q in %s returned %q, want %q", cell.argv, cell.fixture, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Charges a whole no-files diagnostic and skips it when a walk stops before completing discovery.
func TestHarnessRgWorkspaceNoFilesDiagnosticLimits(t *testing.T) {
	empty := rgWalkWorkspaceFixture(t, nil)
	const diagnostic = "rg: No files were searched, which means ripgrep probably applied a filter you didn't expect.\n" +
		"Running with --debug will show why files are being skipped.\n"
	for _, cell := range []struct {
		usable int
		stderr string
	}{
		{usable: len(diagnostic), stderr: diagnostic},
		{usable: len(diagnostic) - 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.usable
		result := harnessRgTestCall(t, harnessRgTestAgent(t, empty, settings), "needle")
		want := cell.stderr + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix + "exit 2\n"
		if result.text != want {
			t.Errorf("rg no-files diagnostic with %d bytes returned %q, want %q", cell.usable, result.text, want)
		}
		harnessRgTestStatus(t, result, 2, harnessRgOutputLimit)
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{".rgignore": "*.txt\n", "data.txt": "needle\n"})
	for _, stop := range []string{harnessRgDirEntryLimit, harnessRgIgnoreLimit} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		limits := &tool.(*harnessRgTool).search.walk
		if stop == harnessRgDirEntryLimit {
			limits.MaxDirectoryEntryCount = 1
		} else {
			limits.MaxIgnoreFileByteCount = 1
		}
		result := harnessRgTestCall(t, agent, "needle")
		want := harnessRgStopPrefix + stop + harnessRgStopSuffix + harnessRgNoMatch
		if result.text != want {
			t.Errorf("rg stopped at %q with %q, want %q", stop, result.text, want)
		}
		harnessRgTestStatus(t, result, 1, stop)
	}
}

// Searches through the normal opt-in registry and prints only admitted file names.
func TestHarnessRgWorkspaceNameSummaries(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".hidden": "needle\n", "dir/a": "needle\n", "dir/b": "else\n", "dir/z": "needle again\n",
		"empty.txt": "", "hit.txt": "needle\nneedle again\n", "miss.txt": "else\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const absent = "rg: absent: No such file or directory (os error 2)\n"
	for _, cell := range []struct {
		argv   []string
		stdout string
		stderr string
		exit   int
	}{
		{argv: []string{"-l", "needle", "./hit.txt"}, stdout: "./hit.txt\n", exit: 0},
		{argv: []string{"--files-with-matches", "needle", "miss.txt", "./dir", "hit.txt"}, stdout: "./dir/a\n./dir/z\nhit.txt\n", exit: 0},
		{argv: []string{"-lnoC", "0", "needle", "dir"}, stdout: "dir/a\ndir/z\n", exit: 0},
		{argv: []string{"-Ul", "needle", "hit.txt"}, stdout: "hit.txt\n", exit: 0},
		{argv: []string{"-l", "needle", "empty.txt", "miss.txt"}, exit: 1},
		{argv: []string{"-lv", "needle", "dir"}, stdout: "dir/b\n", exit: 0},
		{argv: []string{"--files-without-match", "needle", "hit.txt", "miss.txt", "empty.txt"}, stdout: "miss.txt\nempty.txt\n", exit: 0},
		{argv: []string{"--files-without-match", "needle", "dir"}, stdout: "dir/b\n", exit: 0},
		{argv: []string{"--files-without-match", "needle", "hit.txt"}, exit: 1},
		{argv: []string{"-l", "--files-without-match", "needle", "dir"}, stdout: "dir/b\n", exit: 0},
		{argv: []string{"--files-without-match", "-l", "needle", "dir"}, stdout: "dir/a\ndir/z\n", exit: 0},
		{argv: []string{"-l", "--hidden", "needle"}, stdout: ".hidden\ndir/a\ndir/z\nhit.txt\n", exit: 0},
		{argv: []string{"-l", "needle", "absent", "hit.txt"}, stdout: "hit.txt\n", stderr: absent, exit: 2},
		{argv: []string{"--files-without-match", "needle", "miss.txt", "absent"}, stdout: "miss.txt\n", stderr: absent, exit: 2},
		{argv: []string{"-lm0", "needle", "absent"}, exit: 1},
		{argv: []string{"-m0", "--files-without-match", "needle", "absent"}, exit: 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + cell.stderr + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q produced %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}

	empty := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, nil), nil)
	const noFiles = "rg: No files were searched, which means ripgrep probably applied a filter you didn't expect.\n" +
		"Running with --debug will show why files are being skipped.\n[sidecar] Looked only in the workspace, which is empty.\nexit 2\n"
	noWorkspace := harnessRgTestAgent(t, nil, nil)
	for _, flag := range []string{"-l", "--files-without-match"} {
		zero := harnessRgTestCall(t, noWorkspace, flag, "-m0", "[", "absent")
		if zero.text != harnessRgNoMatch {
			t.Errorf("rg %s -m0 attempted to compile or open a source: %q", flag, zero.text)
		}
		harnessRgTestStatus(t, zero, 1, "")
		implicit := harnessRgTestCall(t, empty, flag, "needle")
		explicit := harnessRgTestCall(t, empty, flag, "needle", ".")
		if implicit.text != noFiles || explicit.text != harnessRgNoMatch {
			t.Errorf("rg %s on empty roots produced implicit %q and explicit %q", flag, implicit.text, explicit.text)
		}
		harnessRgTestStatus(t, implicit, 2, "")
		harnessRgTestStatus(t, explicit, 1, "")
	}
}

// Pinned ripgrep 15.2.0 binary summary receipt SHA-256
// 3cc20b334641b441703ed5669b2ace72b482fff8e7cb562ca53f50e02eb68dd4.
func TestHarnessRgWorkspaceNameSummaryBinaryReference(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"empty/data": "\x00\n", "matching/data": "\x00zz\n", "late/data": "zz\n\x00\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		flags  []string
		path   string
		stdout string
		exit   int
	}{
		{flags: []string{"-l"}, path: "empty", exit: 1},
		{flags: []string{"-l"}, path: "empty/data", exit: 1},
		{flags: []string{"-l"}, path: "matching", exit: 1},
		{flags: []string{"-l"}, path: "matching/data", stdout: "matching/data\n", exit: 0},
		{flags: []string{"-l"}, path: "late", stdout: "late/data\n", exit: 0},
		{flags: []string{"-l"}, path: "late/data", stdout: "late/data\n", exit: 0},
		{flags: []string{"--files-without-match"}, path: "empty", exit: 0},
		{flags: []string{"--files-without-match"}, path: "empty/data", stdout: "empty/data\n", exit: 0},
		{flags: []string{"--files-without-match"}, path: "matching", exit: 0},
		{flags: []string{"--files-without-match"}, path: "matching/data", exit: 1},
		{flags: []string{"--files-without-match"}, path: "late", exit: 0},
		{flags: []string{"--files-without-match"}, path: "late/data", exit: 1},
		{flags: []string{"-lA1"}, path: "late", stdout: "late/data\n", exit: 0},
		{flags: []string{"--files-without-match", "-m1"}, path: "late", exit: 1},
		{flags: []string{"--files-without-match", "-m1", "-A1"}, path: "late", exit: 0},
	} {
		argv := append(cell.flags, "zz", cell.path)
		result := harnessRgTestCall(t, agent, argv...)
		if want := cell.stdout + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q on binary %s produced %q, want %q", cell.flags, cell.path, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Decoded line selections drive summaries while the file read is charged in raw bytes.
func TestHarnessRgWorkspaceNameSummaryEncoding(t *testing.T) {
	little := harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune("needle 😀\n")), "")
	big := harnessRgTestUTF16(binary.BigEndian, utf16.Encode([]rune("miss €\n")), "")
	wideBinary := harnessRgTestUTF16(binary.BigEndian, utf16.Encode([]rune("\x00needle\n")), "")
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"bom": "\ufeffneedle\n", "le": little, "be": big, "sub/data": wideBinary,
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"-l", "needle", "bom", "be", "le", "sub/data"}, text: "bom\nle\nsub/data\n", exit: 0},
		{argv: []string{"--files-without-match", "needle", "bom", "be", "le", "sub/data"}, text: "be\n", exit: 0},
		{argv: []string{"-l", "needle", "sub"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"--files-without-match", "needle", "sub"}, exit: 0},
		{argv: []string{"-l", "\ufeff", "bom", "be", "le"}, text: harnessRgNoMatch, exit: 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg %q on encoded files produced %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Exact output and raw-read caps stop before the next operand, with whole name records.
func TestHarnessRgWorkspaceNameSummaryLimits(t *testing.T) {
	const path = "file-é"
	const record = path + "\n"
	wide := harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune("needle 😀\n")), "")
	workspace := rgWalkWorkspaceFixture(t, map[string]string{path: wide})
	for _, flags := range [][]string{{"-l", "needle"}, {"--files-without-match", "missing pattern"}} {
		for _, cell := range []struct {
			outputBytes int
			readBytes   int64
			prefix      string
			stop        string
			exit        int
		}{
			{outputBytes: len(record), readBytes: int64(len(wide) + 1), prefix: record, stop: harnessRgOutputLimit, exit: 0},
			{outputBytes: len(record) - 1, readBytes: int64(len(wide) + 1), stop: harnessRgOutputLimit, exit: 0},
			{outputBytes: len(record) + 1, readBytes: int64(len(wide)), prefix: record, stop: harnessRgReadLimit, exit: 0},
			{outputBytes: len(record) + 1, readBytes: int64(len(wide) - 1), stop: harnessRgReadLimit, exit: 1},
		} {
			settings := DefaultHarnessSettings()
			settings.OutputByteCount = harnessRgResultFooterBytes + cell.outputBytes
			agent := harnessRgTestAgent(t, workspace, settings)
			tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
			tool.(*harnessRgTool).search.readByteCount = cell.readBytes
			result := harnessRgTestCall(t, agent, append(flags, path, "absent")...)
			want := cell.prefix + harnessRgStopPrefix + cell.stop + harnessRgStopSuffix + harnessRgStatusText(cell.exit)
			if wire := result.message(0, true).Text(); result.text != want || wire != want || len(wire) > settings.OutputByteCount {
				t.Errorf("rg %q with summary allowances %+v produced %q, model text %q, want %q", flags, cell, result.text, wire, want)
			}
			harnessRgTestStatus(t, result, cell.exit, cell.stop)
		}
	}
}

// A positive name settles before a long tail, but an incomplete negative search emits no name.
func TestHarnessRgWorkspaceNameSummaryCancellation(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"dir/data": "hit\n" + strings.Repeat("quiet\n", 12000)})
	agent := harnessRgTestScanAgent(t, workspace, nil)
	for _, cell := range []struct {
		input    string
		text     string
		canceled bool
	}{
		{input: `{"args":["-l","hit","dir"]}`, text: "dir/data\n"},
		{input: `{"args":["--files-without-match","absent","dir"]}`, text: context.Canceled.Error(), canceled: true},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		scan := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
		result := agent.runCall(scan, nil, &HarnessPiToolCall{Id: "rg-names", Name: HarnessToolRg, Arguments: []byte(cell.input)})
		canceled := errors.Is(ctx.Err(), context.Canceled)
		cancel()
		if canceled != cell.canceled || result.isError != cell.canceled || result.text != cell.text {
			t.Errorf("rg %s produced %q (canceled %t, error %t), want %q (canceled %t)",
				cell.input, result.text, canceled, result.isError, cell.text, cell.canceled)
		}
		if !cell.canceled {
			harnessRgTestStatus(t, result, 0, "")
		}
	}
}

// These 36 path and binary decisions use the pinned 15.2.0 multiline summary fixtures.
// Receipt SHA-256 d9cc7d244d3314694f0d8e050e484f8ea64dc59921aff8ddf9cd1cba6fae3720.
func TestHarnessRgWorkspaceNameSummaryMultilineReference(t *testing.T) {
	const pattern = `BEGIN\nMI[^\n]*D\nEND`
	const before, group, after = "outer-before\n", "BEGIN\nMID\nEND\n", "outer-after\n"
	cells := []struct {
		name   string
		body   string
		match  bool
		binary bool
	}{
		{name: "text", body: before + group + after, match: true},
		{name: "nul-before", body: "outer-be\x00fore\n" + group + after, match: true, binary: true},
		{name: "nul-inside", body: before + "BEGIN\nMI\x00D\nEND\n" + after, match: true, binary: true},
		{name: "nul-after", body: before + group + "outer-a\x00fter\n", match: true, binary: true},
		{name: "nul-on-start-line", body: before + "\x00" + group + after, match: true, binary: true},
		{name: "nul-on-end-line", body: before + "BEGIN\nMID\nEND\x00\n" + after, match: true, binary: true},
		{name: "no-group-text", body: before + "BEGIN\nMI\nEND\n" + after},
		{name: "no-group-nul", body: before + "BEGIN\nMI\x00\nEND\n" + after, binary: true},
		{name: "two-groups", body: before + group + "between\x00groups\n" + group + after, match: true, binary: true},
	}
	files := map[string]string{}
	for _, cell := range cells {
		files["fixtures/"+cell.name+"/sample.txt"] = cell.body
	}
	workspace := rgWalkWorkspaceFixture(t, files)
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range cells {
		directory := "fixtures/" + cell.name
		file := directory + "/sample.txt"
		for _, path := range []string{file, directory} {
			for _, with := range []bool{true, false} {
				flags := []string{"-U", "--files-without-match"}
				if with {
					flags = []string{"-Ul"}
				}
				stdout, exit := "", 1
				if path == directory && cell.binary {
					if !with {
						exit = 0
					}
				} else if with == cell.match {
					stdout, exit = file+"\n", 0
				}
				argv := append(flags, pattern, "--", path)
				result := harnessRgTestCall(t, agent, argv...)
				if want := stdout + harnessRgStatusText(exit); result.text != want {
					t.Errorf("rg %q produced %q, want %q", argv, result.text, want)
				}
				harnessRgTestStatus(t, result, exit, "")
			}
		}
		if cell.match {
			limited := harnessRgTestCall(t, agent, "-Ul", "-m1", pattern, "--", file)
			if limited.text != file+"\n" {
				t.Errorf("rg -Ul -m1 on %s produced %q", file, limited.text)
			}
			harnessRgTestStatus(t, limited, 0, "")
		}
	}
}

// Makes the same decoded late-binary fixtures for both summary modes.
func harnessRgTestLateSummaryFiles() map[string]string {
	const before, group, after = "BEFORE\n", "BEGIN\nMID\nEND\n", "AFTER\n"
	pad := strings.Repeat("pad-"+strings.Repeat(".", 59)+"\n", 1050)
	bom := harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune(pad+before+group+after)), "")
	return map[string]string{
		"fixtures/adjacent/sample.txt":    pad + before + group + "BEGIN\nMI\x00D\nEND\n" + after,
		"fixtures/tail/sample.txt":        before + group + after + pad + "UNMATCHED\x00TAIL\n",
		"fixtures/owed-after/sample.txt":  pad + before + group + "CONTEXT\x00AFTER\nENDTAIL\n",
		"fixtures/owed-before/sample.txt": pad + "CONTEXT\x00BEFORE\n" + group + after,
		"fixtures/bom/sample.txt":         bom,
	}
}

// A true multiline search visits only its binary probe, selected spans and owed context.
// Receipts SHA-256 84e5f4a438cd15368b53845b1d2e7e3a16e6a5654094799b65e664434b3831f9,
// ab6c4ce4268c81ab8248ef4dcfe83645860cbd374abad6e4475269d3caf9e319 and
// f19ff5c75352fdba63dd37fad02608b6c23424077cbc7c316525cba217fb2c02.
func TestHarnessRgWorkspaceNameSummaryMultilineLateBinary(t *testing.T) {
	const pattern = `BEGIN\nMI[^\n]*D\nEND`
	workspace := rgWalkWorkspaceFixture(t, harnessRgTestLateSummaryFiles())
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		flags  []string
		path   string
		stdout string
		exit   int
	}{
		{flags: []string{"-Ul"}, path: "adjacent/sample.txt", stdout: "adjacent/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match"}, path: "adjacent/sample.txt", exit: 1},
		{flags: []string{"-Ul"}, path: "adjacent", exit: 1},
		{flags: []string{"-U", "--files-without-match"}, path: "adjacent", exit: 0},
		{flags: []string{"-Ul", "-m1"}, path: "adjacent", stdout: "adjacent/sample.txt\n", exit: 0},
		{flags: []string{"-Ul", "-m2"}, path: "adjacent", exit: 1},
		{flags: []string{"-Ul"}, path: "tail/sample.txt", stdout: "tail/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match"}, path: "tail/sample.txt", exit: 1},
		{flags: []string{"-Ul"}, path: "tail", stdout: "tail/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match"}, path: "tail", exit: 1},
		{flags: []string{"-Ul"}, path: "owed-after/sample.txt", stdout: "owed-after/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match"}, path: "owed-after/sample.txt", exit: 1},
		{flags: []string{"-Ul"}, path: "owed-before/sample.txt", stdout: "owed-before/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match"}, path: "owed-before/sample.txt", exit: 1},
		{flags: []string{"-Ul", "-A1"}, path: "owed-after/sample.txt", stdout: "owed-after/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match", "-A1"}, path: "owed-after/sample.txt", exit: 1},
		{flags: []string{"-Ul", "-B1"}, path: "owed-before/sample.txt", stdout: "owed-before/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match", "-B1"}, path: "owed-before/sample.txt", exit: 1},
		{flags: []string{"-Ul", "-A1"}, path: "owed-after", stdout: "owed-after/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match", "-A1"}, path: "owed-after", exit: 0},
		{flags: []string{"-Ul", "-B1"}, path: "owed-before", exit: 1},
		{flags: []string{"-U", "--files-without-match", "-B1"}, path: "owed-before", exit: 0},
		{flags: []string{"-Ul", "-v"}, path: "tail/sample.txt", stdout: "tail/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match", "-v"}, path: "tail/sample.txt", exit: 1},
		{flags: []string{"-Ul", "-v"}, path: "tail", stdout: "tail/sample.txt\n", exit: 0},
		{flags: []string{"-U", "--files-without-match", "-v"}, path: "tail", exit: 0},
		{flags: []string{"-Ul"}, path: "bom", stdout: "bom/sample.txt\n", exit: 0},
	} {
		argv := append(cell.flags, pattern, "--", "fixtures/"+cell.path)
		result := harnessRgTestCall(t, agent, argv...)
		stdout := cell.stdout
		if stdout != "" {
			stdout = "fixtures/" + stdout
		}
		if want := stdout + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q beyond its binary probe produced %q, want %q", argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Owed context can be checked for NUL without matching its text after the quota.
func TestHarnessRgWorkspaceNameSummaryMultilineContextFrontier(t *testing.T) {
	body := "hit\n" + strings.Repeat("q", 70000) + "\nUNMATCHED\x00TAIL\n"
	agent := harnessRgTestScanAgent(t, rgWalkWorkspaceFixture(t, map[string]string{"fixtures/data": body}), nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scan := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
	result := agent.runCall(scan, nil, &HarnessPiToolCall{
		Id: "rg-context-names", Name: HarnessToolRg,
		Arguments: []byte(`{"args":["-U","--files-without-match","-m1","-A1","hit|\nZ","fixtures"]}`),
	})
	if ctx.Err() != nil || result.isError || result.text != harnessRgNoMatch {
		t.Fatalf("settled multiline name result was %q with context error %v", result.text, ctx.Err())
	}
	harnessRgTestStatus(t, result, 1, "")
}

// Count output uses the original invocation shape, matching legacy path spelling and diagnostics.
func TestHarnessRgWorkspaceCountModes(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"walk/one.txt": "aa aa\nnone\n", "zero.txt": "zz\n", "input.txt": "aa aa\naa\naa\nnone\nzz\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const missing = "rg: missing: No such file or directory (os error 2)\n"
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"-c", "aa", "walk/one.txt"}, text: "1\n", exit: 0},
		{argv: []string{"--count", "aa", "./walk"}, text: "./walk/one.txt:1\n", exit: 0},
		{argv: []string{"-c", "aa", "input.txt", "zero.txt", "./walk/one.txt"}, text: "input.txt:3\n./walk/one.txt:1\n", exit: 0},
		{argv: []string{"-c", "aa", "zero.txt"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-c", "aa", "walk/one.txt", "missing"}, text: "walk/one.txt:1\n" + missing + "exit 2\n", exit: 2},
		{argv: []string{"-co", "aa", "walk/one.txt"}, text: "2\n", exit: 0},
		{argv: []string{"-cov", "aa", "input.txt"}, text: "2\n", exit: 0},
		{argv: []string{"-cv", "aa", "input.txt"}, text: "2\n", exit: 0},
		{argv: []string{"-Uc", "aa", "input.txt"}, text: "3\n", exit: 0},
		{argv: []string{"-Uco", "aa", "input.txt"}, text: "4\n", exit: 0},
		{argv: []string{"-Uc", "aa\naa", "input.txt"}, text: "1\n", exit: 0},
		{argv: []string{"-Uco", "aa\naa", "input.txt"}, text: "1\n", exit: 0},
		// ripgrep 15.2.0 counts a line of the context after the last one that -m allows, where it matches too
		{argv: []string{"-nc", "-m1", "-A1", "aa", "input.txt"}, text: "2\n", exit: 0},
		{argv: []string{"-c", "--files", "walk"}, text: "walk/one.txt\n", exit: 0},
		{argv: []string{"-lc", "aa", "input.txt"}, text: "3\n", exit: 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg %q count produced %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
	zero := harnessRgTestCall(t, harnessRgTestAgent(t, nil, nil), "-cm0", "[", "missing")
	if zero.text != harnessRgNoMatch {
		t.Fatalf("rg -cm0 attempted to compile or open a source: %q", zero.text)
	}
	harnessRgTestStatus(t, zero, 1, "")
}

// Matches the pinned 15.2.0 range/count receipt, including EOF and the post-probe buffer origin.
// Receipt SHA-256 fd6e45868919324c4fc0dd638c0edf8aa332fb57a39e0a406bb4ec2b851408c2.
func TestHarnessRgWorkspaceCountReferenceRanges(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"fixtures/pi-lf.txt": "π\n", "fixtures/pi-eof.txt": "π", "fixtures/blank.txt": "\n", "fixtures/empty.txt": "",
		"fixtures/anchor-after-probe.txt": "q\nxx\nx\n", "fixtures/repeated.txt": "aaa\na\n",
		"fixtures/multi.txt": "probe\na\nxzz\na\nxz\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		flags   []string
		pattern string
		path    string
		text    string
		exit    int
	}{
		{flags: []string{"-c"}, pattern: "a*", path: "pi-lf.txt", text: "1\n", exit: 0},
		{flags: []string{"-co"}, pattern: "a*", path: "pi-lf.txt", text: "3\n", exit: 0},
		{flags: []string{"-co"}, pattern: "$", path: "pi-lf.txt", text: "1\n", exit: 0},
		{flags: []string{"-c"}, pattern: "a*", path: "pi-eof.txt", text: "1\n", exit: 0},
		{flags: []string{"-co"}, pattern: "a*", path: "pi-eof.txt", text: "2\n", exit: 0},
		{flags: []string{"-co"}, pattern: "$", path: "pi-eof.txt", text: "1\n", exit: 0},
		{flags: []string{"-co"}, pattern: "$", path: "blank.txt", text: "1\n", exit: 0},
		{flags: []string{"-co"}, pattern: "^$", path: "blank.txt", text: "1\n", exit: 0},
		{flags: []string{"-co"}, pattern: "$", path: "empty.txt", text: harnessRgNoMatch, exit: 1},
		{flags: []string{"-co"}, pattern: "^$", path: "empty.txt", text: harnessRgNoMatch, exit: 1},
		{flags: []string{"-co", "-m1"}, pattern: "a", path: "repeated.txt", text: "3\n", exit: 0},
		{flags: []string{"-co"}, pattern: `\Axx|x`, path: "anchor-after-probe.txt", text: "2\n", exit: 0},
		{flags: []string{"-Uc", "-m1"}, pattern: `a\nx|z`, path: "multi.txt", text: "3\n", exit: 0},
		{flags: []string{"-Uco", "-m1"}, pattern: `a\nx|z`, path: "multi.txt", text: "3\n", exit: 0},
	} {
		argv := append(cell.flags, cell.pattern, "--", "fixtures/"+cell.path)
		result := harnessRgTestCall(t, agent, argv...)
		if result.text != cell.text {
			t.Errorf("rg %q produced %q, want %q", argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Ripgrep counts explicit binary selections and squashes a discovered quit before emitting a row.
// Binary and decoded multiline count receipt SHA-256 3b3861eeab1f6af3130cfa918bc6a9df64d52375b39ddc9955fc6598c7ee9104.
func TestHarnessRgWorkspaceCountBinaryEncoding(t *testing.T) {
	const pattern = `BEGIN\nMI[^\n]*D\nEND`
	files := harnessRgTestLateSummaryFiles()
	files["first/data"] = "\x00zz\n"
	files["late/data"] = "zz\n\x00\n"
	files["wide"] = harnessRgTestUTF16(binary.BigEndian, utf16.Encode([]rune("zz zz\n")), "")
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"-c", "zz", "first/data"}, text: "1\n", exit: 0},
		{argv: []string{"-co", "zz", "first/data"}, text: "1\n", exit: 0},
		{argv: []string{"-c", "zz", "first"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-c", "zz", "late/data"}, text: "1\n", exit: 0},
		{argv: []string{"-co", "zz", "late/data"}, text: "1\n", exit: 0},
		{argv: []string{"-c", "zz", "late"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-co", "zz", "late"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-c", "-m1", "zz", "late"}, text: "late/data:1\n", exit: 0},
		{argv: []string{"-c", "zz", "wide"}, text: "1\n", exit: 0},
		{argv: []string{"-co", "zz", "wide"}, text: "2\n", exit: 0},
		{argv: []string{"-Uc", pattern, "fixtures/bom/sample.txt"}, text: "1\n", exit: 0},
		{argv: []string{"-Uc", pattern, "fixtures/adjacent/sample.txt"}, text: "2\n", exit: 0},
		{argv: []string{"-Uc", pattern, "fixtures/adjacent"}, text: harnessRgNoMatch, exit: 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg %q count across binary or encoding produced %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// A count row reserves its full path and value, and an incomplete body cannot settle a count.
func TestHarnessRgWorkspaceCountLimits(t *testing.T) {
	const path, record = "file-é", "file-é:3\n"
	wide := harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune("aaa\n")), "")
	workspace := rgWalkWorkspaceFixture(t, map[string]string{path: wide})
	for _, cell := range []struct {
		outputBytes int
		readBytes   int64
		prefix      string
		stop        string
		exit        int
	}{
		{outputBytes: len(record), readBytes: int64(len(wide) + 1), prefix: record, stop: harnessRgOutputLimit, exit: 0},
		{outputBytes: len(record) - 1, readBytes: int64(len(wide) + 1), stop: harnessRgOutputLimit, exit: 0},
		{outputBytes: len(record) + 1, readBytes: int64(len(wide)), prefix: record, stop: harnessRgReadLimit, exit: 0},
		{outputBytes: len(record) + 1, readBytes: int64(len(wide) - 1), stop: harnessRgReadLimit, exit: 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.outputBytes
		agent := harnessRgTestAgent(t, workspace, settings)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = cell.readBytes
		result := harnessRgTestCall(t, agent, "-co", "a", path, "missing")
		want := cell.prefix + harnessRgStopPrefix + cell.stop + harnessRgStopSuffix + harnessRgStatusText(cell.exit)
		if wire := result.message(0, true).Text(); result.text != want || wire != want || len(wire) > settings.OutputByteCount {
			t.Errorf("rg count with summary allowances %+v produced %q, model text %q, want %q", cell, result.text, wire, want)
		}
		harnessRgTestStatus(t, result, cell.exit, cell.stop)
	}
}

// The count reducer does not publish a partial match count after cancellation.
func TestHarnessRgWorkspaceCountCancellation(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"dir/data": "hit\n" + strings.Repeat("quiet\n", 12000)})
	agent := harnessRgTestScanAgent(t, workspace, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scan := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
	result := agent.runCall(scan, nil, &HarnessPiToolCall{Id: "rg-count", Name: HarnessToolRg, Arguments: []byte(`{"args":["-co","hit","dir"]}`)})
	if !errors.Is(ctx.Err(), context.Canceled) || !result.isError || result.text != context.Canceled.Error() {
		t.Fatalf("canceled rg count returned %q, error %t, context %v", result.text, result.isError, ctx.Err())
	}
}

// Exercises the pinned ripgrep 15.2.0 type fixture through the opt-in Harness registry.
// Receipts SHA-256 f05103b9b0c67d68e67ad9d5993543091cf10392ba643515efc79761c87b47cf and
// c3dc8fcfd26816de88cff1b74d549434546e166e8453e74a7f54458352168c53.
func TestHarnessRgWorkspaceFileTypeOptions(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore": "blocked.go\n!.kept.go\npruned.go/\n", ".kept.go": "needle kept\n",
		"blocked.go": "needle blocked\n", "main.go": "needle main\n", "miss.go": "something else\n",
		"nested/code.go": "needle nested\n", "pruned.go/body.go": "needle pruned\n", "README.md": "needle readme\n",
		"build.bat": "needle lower-case batch\n", "upper/build.BAT": "needle upper-case batch\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const goFiles = "./.kept.go\n./main.go\n./miss.go\n./nested/code.go\n"
	const goLines = "./.kept.go:needle kept\n./main.go:needle main\n./nested/code.go:needle nested\n"
	const goMatches = "./.kept.go\n./main.go\n./nested/code.go\n"
	const goCounts = "./.kept.go:1\n./main.go:1\n./nested/code.go:1\n"
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"--files", "-tgo", "--", "README.md"}, text: "README.md\n", exit: 0},
		{argv: []string{"--files", "-Tgo", "--", "main.go"}, text: "main.go\n", exit: 0},
		{argv: []string{"--files", "-tgo", "."}, text: goFiles, exit: 0},
		{argv: []string{"--files", "-tgo", "-Tgo", "."}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"--files", "-Tgo", "-tgo", "."}, text: goFiles, exit: 0},
		{argv: []string{"--files", "--type-not=go", "."}, text: "./README.md\n./build.bat\n./upper/build.BAT\n", exit: 0},
		{argv: []string{"--files", "--type=batch", "."}, text: "./build.bat\n", exit: 0},
		{argv: []string{"--files", "--type=batch", "--", "build.bat", "upper/build.BAT"}, text: "build.bat\nupper/build.BAT\n", exit: 0},
		{argv: []string{"--files", "-tgo", "--no-ignore", "."}, text: "./.kept.go\n./blocked.go\n./main.go\n./miss.go\n./nested/code.go\n./pruned.go/body.go\n", exit: 0},
		{argv: []string{"-tgo", "needle", "."}, text: goLines, exit: 0},
		{argv: []string{"-tgo", "-Tgo", "needle", "."}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-Tgo", "-tgo", "needle", "."}, text: goLines, exit: 0},
		{argv: []string{"--type=batch", "needle", "."}, text: "./build.bat:needle lower-case batch\n", exit: 0},
		{argv: []string{"-tgo", "needle", "README.md"}, text: "needle readme\n", exit: 0},
		{argv: []string{"-tgo", "-l", "needle", "."}, text: goMatches, exit: 0},
		{argv: []string{"-tgo", "--files-without-match", "needle", "."}, text: "./miss.go\n", exit: 0},
		{argv: []string{"-tgo", "-c", "needle", "."}, text: goCounts, exit: 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg %q with file types produced %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}

	tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
	tool.(*harnessRgTool).search.readByteCount = 0
	listed := harnessRgTestCall(t, agent, "--files", "-tgo", ".")
	if listed.text != goFiles {
		t.Fatalf("rg --files with no body allowance produced %q, want %q", listed.text, goFiles)
	}
	harnessRgTestStatus(t, listed, 0, "")
}

// Rejects invalid selectors before compiling patterns, accepting -m0, or opening workspaces.
func TestHarnessRgWorkspaceFileTypePreflight(t *testing.T) {
	agent := harnessRgTestAgent(t, nil, nil)
	const unknown = "rg: unrecognized file type: not-a-type\n"
	const noPattern = "rg: ripgrep requires at least one pattern to execute a search\n"
	for _, cell := range []struct {
		argv   []string
		stderr string
	}{
		{argv: []string{"-tnot-a-type", "-m0", "needle", "."}, stderr: unknown},
		{argv: []string{"-tnot-a-type", "-m0", "[", "."}, stderr: unknown},
		{argv: []string{"-tnot-a-type", "-m0"}, stderr: noPattern},
		{argv: []string{"-tnot-a-type", "[", "."}, stderr: unknown},
		{argv: []string{"-tnot-a-type"}, stderr: noPattern},
		{argv: []string{"--type=", "needle", "."}, stderr: "rg: unrecognized file type: \n"},
		{argv: []string{"--type"}, stderr: "rg: missing value for flag --type: missing argument for option '--type'\n"},
		{argv: []string{"--files", "-Tnot-a-type", "-tgo", "."}, stderr: unknown},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stderr + "exit 2\n"; result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, 2, "")
	}
	zero := harnessRgTestCall(t, agent, "-cm0", "-tgo", "[", ".")
	if zero.text != harnessRgNoMatch {
		t.Fatalf("valid type at a zero match limit required a search: %q", zero.text)
	}
	harnessRgTestStatus(t, zero, 1, "")
}

// Uses the normal Harness entry point with the 15.2.0 portable glob fixture.
// Receipt SHA-256 a0abc1d372cbb0bee91e1576d4621cabc72a4fc5582eeb05eadbc1d6bffa5824.
func TestHarnessRgWorkspaceGlobOverrides(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".ignore": "ignored.go\nignored/\n", ".rgignore": "pruned/\n", ".hidden.go": "needle\n",
		".hidden/body.go": "needle\n", "blocked.go": "needle\n", "ignored.go": "needle\n",
		"ignored/body.go": "needle\n", "miss.go": "quiet\n", "plain.txt": "needle\n", "pruned/body.go": "needle\n",
		"src/blocked.go": "needle\n", "src/kept.go": "needle\n", "src/leaf.txt": "needle\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const rootGo = ".hidden.go\nblocked.go\nignored.go\nmiss.go\n"
	const srcGo = "src/blocked.go\nsrc/kept.go\n"
	for _, cell := range []struct {
		argv   []string
		stdout string
		exit   int
	}{
		{argv: []string{"--files", "-g", "*.go"}, stdout: rootGo + srcGo},
		{argv: []string{"--files", "--glob=/*.go"}, stdout: rootGo},
		{argv: []string{"--files", "-g*.go", "-g!blocked.go", "-g/src/blocked.go"}, stdout: ".hidden.go\nignored.go\nmiss.go\n" + srcGo},
		{argv: []string{"--files", "-g*.go", "-g/src/blocked.go", "-g!blocked.go"}, stdout: ".hidden.go\nignored.go\nmiss.go\nsrc/kept.go\n"},
		{argv: []string{"--files", "-g", "src/kept.go", "-g", "!src/kept.go"}, exit: 1},
		{argv: []string{"--files", "-Tgo", "-g", "/src/*.go"}, stdout: srcGo},
		{argv: []string{"--files", "-tgo", "-g", "!*.go"}, exit: 1},
		{argv: []string{"--files", "-tgo", "-g", "plain.txt"}, stdout: "plain.txt\n"},
		{argv: []string{"--files", "-g", ".hidden.go", "-g", "ignored.go"}, stdout: ".hidden.go\nignored.go\n"},
		{argv: []string{"--files", "-g", "!src/", "-g", "/src/kept.go"}, exit: 1},
		{argv: []string{"--files", "-g", "body.go"}, exit: 1},
		{argv: []string{"--files", "-g", "ignored/", "-g", ".hidden/", "-g", "pruned/", "-g", "**/body.go"}, stdout: ".hidden/body.go\nignored/body.go\npruned/body.go\n"},
		{argv: []string{"--files", "-g", "src/"}, exit: 1},
		{argv: []string{"--files", "-g", "/src/*.go", "././src"}, stdout: "././src/blocked.go\n././src/kept.go\n"},
		{argv: []string{"--files", "-g", "/kept.go", "src"}, exit: 1},
		{argv: []string{"--files", "-g", "/src/./kept.go", "src/."}, stdout: "src/./kept.go\n"},
		{argv: []string{"--files", "-g", "/src//kept.go", "src//"}, stdout: "src//kept.go\n"},
		{argv: []string{"--files", "-g", "/src/kept.go", "src/."}, exit: 1},
		{argv: []string{"--files", "-g", "src/**"}, stdout: srcGo + "src/leaf.txt\n"},
		{argv: []string{"--files", "-g", "!*.go"}, stdout: "plain.txt\nsrc/leaf.txt\n"},
		{argv: []string{"--files", "--no-ignore", "-g", "!src/", "-g", "body.go"}, stdout: "ignored/body.go\npruned/body.go\n"},
		{argv: []string{"--files", "-g", "!*.go", "ignored.go"}, stdout: "ignored.go\n"},
		{argv: []string{"--files", "-g", "!src/", "src"}, stdout: srcGo + "src/leaf.txt\n"},
		{argv: []string{"-ng/src/kept.go", "needle"}, stdout: "src/kept.go:1:needle\n"},
		{argv: []string{"-l", "-g", "/src/kept.go", "needle"}, stdout: "src/kept.go\n"},
		{argv: []string{"--files-without-match", "-g", "miss.go", "needle"}, stdout: "miss.go\n"},
		{argv: []string{"-c", "-g", "/src/kept.go", "needle"}, stdout: "src/kept.go:1\n"},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}

	tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
	tool.(*harnessRgTool).search.readByteCount = 0
	listed := harnessRgTestCall(t, agent, "--files", "-g", "/src/*.go")
	if listed.text != srcGo {
		t.Fatalf("glob listing with no body allowance returned %q", listed.text)
	}
	harnessRgTestStatus(t, listed, 0, "")
	tool.(*harnessRgTool).search.readByteCount = int64(len("needle\n") + 1)
	line := harnessRgTestCall(t, agent, "-ng/src/kept.go", "needle")
	if line.text != "src/kept.go:1:needle\n" {
		t.Fatalf("an excluded file spent the body allowance: %q", line.text)
	}
	harnessRgTestStatus(t, line, 0, "")
}

// Invalid globs stop before workspace access and use the ordinary complete stderr record budget.
// Receipt SHA-256 db7c5035079904c49b6417c22fcc612bbaf4b83c2641bcb3870473ef662ef8de.
func TestHarnessRgWorkspaceGlobPreflight(t *testing.T) {
	const malformed = "rg: error parsing glob '[': unclosed character class; missing ']'\n"
	agent := harnessRgTestAgent(t, nil, nil)
	for _, cell := range []struct {
		argv   []string
		stderr string
	}{
		{argv: []string{"-g", "[", "["}, stderr: malformed},
		{argv: []string{"-l", "-m0", "-g", "[", "needle"}, stderr: malformed},
		{argv: []string{"--files", "-g", "[", "missing"}, stderr: malformed},
		{argv: []string{"-tmissing", "-g", "[", "-m0", "["}, stderr: "rg: unrecognized file type: missing\n"},
		{argv: []string{"-g", "["}, stderr: "rg: ripgrep requires at least one pattern to execute a search\n"},
		{argv: []string{"--files", "-g"}, stderr: "rg: missing value for flag -g: missing argument for option '-g'\n"},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stderr + "exit 2\n"; result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, 2, "")
	}
	for _, cell := range []struct {
		usable int
		stderr string
	}{
		{usable: len(malformed), stderr: malformed},
		{usable: len(malformed) - 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.usable
		result := harnessRgTestCall(t, harnessRgTestAgent(t, nil, settings), "--files", "-g", "[")
		want := cell.stderr + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix + "exit 2\n"
		if result.text != want {
			t.Errorf("rg glob diagnostic with %d bytes returned %q, want %q", cell.usable, result.text, want)
		}
		harnessRgTestStatus(t, result, 2, harnessRgOutputLimit)
	}
}

// A positive glob never authorizes protected names or a link, and an excluded directory is not entered.
// Ripgrep 15.2.0 link and directory controls are in receipts 77b9dfa81b24fc8b027854aefaa7fe868481c9ab6aec20c5cd3d715d815187f5
// and b2967f398d2dda8de4d3bd6d056d3d77baa3223222ad29e26df574236fb17c8a.
func TestHarnessRgWorkspaceGlobKeepsPathAuthority(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"prune/.rgignore": "{\n", "prune/body": "needle\n", "visible": "needle\n",
	})
	if err := workspace.root.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.WriteFile(".git/config", []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rgWalkWorkspaceLinksSupported {
		if err := workspace.root.Symlink("visible", "alias"); err != nil {
			t.Fatal(err)
		}
	}
	agent := harnessRgTestAgent(t, workspace, nil)
	const ignoreWarning = "rg: ./prune/.rgignore: line 1: error parsing glob '{': unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"--files", "--hidden", "--no-ignore", "-g", ".git/", "-g", ".git/**"}, exit: 1},
		{argv: []string{"--files", "--no-ignore", "-g", "alias"}, exit: 1},
		{argv: []string{"--files", "--no-ignore", "-g", "alias", "-g", "visible"}, text: "visible\n"},
		{argv: []string{"--files", "-g", "prune/body", "."}, text: "./prune/body\n" + ignoreWarning},
		{argv: []string{"--files", "-g", "!prune/", "-g", "prune/body", "."}, exit: 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.text + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Uses ripgrep's implicit dot for ignore warnings while retaining the caller's match and explicit path spellings.
// Ripgrep 15.2.0 receipt SHA-256 f32167b47e2697e9cae063392fbface7b17d34d1a1497705c70aaf894140e583.
func TestHarnessRgWorkspaceIgnoreDiagnosticPaths(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"root.txt": "needle root\n", "sub/.rgignore": "x{\n", "sub/body.txt": "needle body\n",
		"sub/nested/.rgignore": "n{\n", "sub/nested/deep.txt": "needle deep\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const reason = "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	warnings := func(prefix string) string {
		return "rg: " + prefix + "sub/.rgignore: line 1: error parsing glob 'x{': " + reason +
			"rg: " + prefix + "sub/nested/.rgignore: line 1: error parsing glob 'n{': " + reason
	}
	const children = "sub/body.txt\nsub/nested/deep.txt\n"
	const dottedChildren = "./sub/body.txt\n./sub/nested/deep.txt\n"
	for _, cell := range []struct {
		argv   []string
		stdout string
		stderr string
		exit   int
	}{
		{argv: []string{"--files"}, stdout: "root.txt\n" + children, stderr: warnings("./")},
		{argv: []string{"--files", "."}, stdout: "./root.txt\n" + dottedChildren, stderr: warnings("./")},
		{argv: []string{"--files", "./"}, stdout: "./root.txt\n" + dottedChildren, stderr: warnings("./")},
		{argv: []string{"--files", "sub"}, stdout: children, stderr: warnings("")},
		{argv: []string{"--files", "./sub"}, stdout: dottedChildren, stderr: warnings("./")},
		{argv: []string{"--files", "././sub"}, stdout: "././sub/body.txt\n././sub/nested/deep.txt\n", stderr: warnings("././")},
		{argv: []string{"--files", "root.txt", "./sub", "root.txt"}, stdout: "root.txt\n" + dottedChildren + "root.txt\n", stderr: warnings("./")},
		{argv: []string{"--files", "sub/body.txt"}, stdout: "sub/body.txt\n"},
		{argv: []string{"--files", "-g", "sub/body.txt"}, stdout: "sub/body.txt\n", stderr: warnings("./")},
		{argv: []string{"--files", "--no-ignore", "-g", "sub/body.txt"}, stdout: "sub/body.txt\n"},
		{argv: []string{"--files", "-g", "!sub/", "-g", "sub/body.txt"}, exit: 1},
		{argv: []string{"-n", "-g", "sub/body.txt", "needle"}, stdout: "sub/body.txt:1:needle body\n", stderr: warnings("./")},
		{argv: []string{"-c", "-g", "sub/body.txt", "needle"}, stdout: "sub/body.txt:1\n", stderr: warnings("./")},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + cell.stderr + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}

	root := rgWalkWorkspaceFixture(t, map[string]string{".rgignore": "{\n", "root.txt": "needle root\n"})
	agent = harnessRgTestAgent(t, root, nil)
	const rootWarning = "rg: ./.rgignore: line 1: error parsing glob '{': " + reason
	for _, cell := range []struct {
		argv   []string
		stdout string
		exit   int
	}{
		{argv: []string{"--files"}, stdout: "root.txt\n"},
		{argv: []string{"--files", "."}, stdout: "./root.txt\n"},
		{argv: []string{"--files", "-g", "missing"}, exit: 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + rootWarning + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Charges the new prefix against the byte cap and keeps the whole warning or the stop notice.
func TestHarnessRgWorkspaceIgnoreDiagnosticOutputLimit(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"sub/.rgignore": "x{\n", "sub/body.txt": "needle body\n",
	})
	const warning = "rg: ./sub/.rgignore: line 1: error parsing glob 'x{': unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	for _, cell := range []struct {
		usable int
		stderr string
	}{
		{usable: len(warning), stderr: warning},
		{usable: len(warning) - 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.usable
		agent := harnessRgTestAgent(t, workspace, settings)
		result := harnessRgTestCall(t, agent, "--files", "-g", "missing")
		want := cell.stderr + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix + harnessRgNoMatch
		if result.text != want {
			t.Errorf("rg ignore warning with %d bytes returned %q, want %q", cell.usable, result.text, want)
		}
		harnessRgTestStatus(t, result, 1, harnessRgOutputLimit)
	}
}

// Groups warnings by visit, keeping family, line, directory and command operand order.
// Ripgrep 15.2.0 receipt SHA-256 d5d94d78bb7278ed40d2d8a7d666241cb48389127fbdb614795cd03a5256d124.
func TestHarnessRgWorkspaceIgnoreDiagnosticReports(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a/.rgignore": "{a\n*.skip\na}\n", "a/.ignore": "z}\n", "a/.gitignore": "j{\n",
		"a/a.txt": "needle a\n", "a/hidden.skip": "needle hidden\n",
		"a/nested/.rgignore": "{deep\ndeep}\n", "a/nested/deep.txt": "needle deep\n",
		"b/.rgignore": "{b\n", "b/.ignore": "{b-ignore\nb-ignore}\n", "b/b.txt": "needle b\n",
		"root.txt": "needle root\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const unopened = "unopened alternate group; missing '{' (maybe escape '}' with '[}]'?)\n"
	const unclosed = "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	reportA := func(prefix string) string {
		dir := prefix + "a/"
		return "rg: " + dir + ".rgignore: line 1: error parsing glob '{a': " + unclosed +
			dir + ".rgignore: line 3: error parsing glob 'a}': " + unopened +
			dir + ".ignore: line 1: error parsing glob 'z}': " + unopened +
			dir + ".gitignore: line 1: error parsing glob 'j{': " + unclosed +
			"rg: " + dir + "nested/.rgignore: line 1: error parsing glob '{deep': " + unclosed +
			dir + "nested/.rgignore: line 2: error parsing glob 'deep}': " + unopened
	}
	reportB := func(prefix string) string {
		dir := prefix + "b/"
		return "rg: " + dir + ".rgignore: line 1: error parsing glob '{b': " + unclosed +
			dir + ".ignore: line 1: error parsing glob '{b-ignore': " + unclosed +
			dir + ".ignore: line 2: error parsing glob 'b-ignore}': " + unopened
	}
	const files = "a/a.txt\na/nested/deep.txt\nb/b.txt\nroot.txt\n"
	const missing = "rg: missing: IO error for operation on missing: No such file or directory (os error 2)\n"
	dotted := reportA("./") + reportB("./")
	for _, cell := range []struct {
		argv   []string
		stdout string
		stderr string
		exit   int
	}{
		{argv: []string{"--files"}, stdout: files, stderr: dotted},
		{argv: []string{"--files", "."}, stdout: "./a/a.txt\n./a/nested/deep.txt\n./b/b.txt\n./root.txt\n", stderr: dotted},
		{argv: []string{"--files", "root.txt", "./b", "a", "root.txt"}, stdout: "root.txt\n./b/b.txt\na/a.txt\na/nested/deep.txt\nroot.txt\n", stderr: reportB("./") + reportA("")},
		{argv: []string{"--files", "b", "b"}, stdout: "b/b.txt\nb/b.txt\n", stderr: reportB("") + reportB("")},
		{argv: []string{"--files", "b", "./b"}, stdout: "b/b.txt\n./b/b.txt\n", stderr: reportB("") + reportB("./")},
		{argv: []string{"--files", "b", "missing", "a"}, stdout: "b/b.txt\na/a.txt\na/nested/deep.txt\n", stderr: reportB("") + missing + reportA(""), exit: 2},
		{argv: []string{"--files", "-g", "!a/", "-g", "*.txt"}, stdout: "b/b.txt\nroot.txt\n", stderr: reportB("./")},
		{argv: []string{"--files", "--no-ignore"}, stdout: "a/a.txt\na/hidden.skip\na/nested/deep.txt\nb/b.txt\nroot.txt\n"},
		{argv: []string{"-n", "needle"}, stdout: "a/a.txt:1:needle a\na/nested/deep.txt:1:needle deep\nb/b.txt:1:needle b\nroot.txt:1:needle root\n", stderr: dotted},
		{argv: []string{"-l", "needle"}, stdout: files, stderr: dotted},
		{argv: []string{"-c", "needle"}, stdout: "a/a.txt:1\na/nested/deep.txt:1\nb/b.txt:1\nroot.txt:1\n", stderr: dotted},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + cell.stderr + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Keeps untagged build errors and tagged parse errors in the same directory report.
// Ripgrep 15.2.0 receipt SHA-256 d5d94d78bb7278ed40d2d8a7d666241cb48389127fbdb614795cd03a5256d124.
func TestHarnessRgWorkspaceIgnoreDiagnosticReportOrder(t *testing.T) {
	const unopened = "unopened alternate group; missing '{' (maybe escape '}' with '[}]'?)\n"
	const unclosed = "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	const rootReport = "rg: ./.rgignore: line 1: error parsing glob '{root': " + unclosed +
		"./.rgignore: line 2: error parsing glob 'root}': " + unopened +
		"./.ignore: line 1: error parsing glob '{root-ignore': " + unclosed +
		"./.gitignore: line 1: error parsing glob '{root-git': " + unclosed
	const parseFirst = "rg: ./.rgignore: line 1: error parsing glob '{first': " + unclosed
	const next = "./.ignore: line 1: error parsing glob '{next': " + unclosed
	deep := strings.Repeat("{x,", 125) + "x" + strings.Repeat("}", 125) + "\n"
	root := map[string]string{
		".rgignore": "{root\nroot}\n", ".ignore": "{root-ignore\n", ".gitignore": "{root-git\n", "root.txt": "needle root\n",
	}
	for _, cell := range []struct {
		argv   []string
		files  map[string]string
		stdout string
		stderr string
	}{
		{argv: []string{"--files"}, files: root, stdout: "root.txt\n", stderr: rootReport},
		{argv: []string{"--files", "."}, files: root, stdout: "./root.txt\n", stderr: rootReport},
		{
			argv: []string{"--files"}, files: map[string]string{".rgignore": "{first\na?b\n" + deep, ".ignore": "{next\n", "root.txt": "needle root\n"},
			stdout: "root.txt\n", stderr: parseFirst + "error parsing pattern 1\n" + next,
		},
		{
			argv: []string{"--files"}, files: map[string]string{".rgignore": deep, ".ignore": "{next\n", "root.txt": "needle root\n"},
			stdout: "root.txt\n", stderr: "rg: error parsing pattern 0\n" + next,
		},
		{
			argv: []string{"--files"}, files: map[string]string{
				".rgignore": "{first\n\xff\nignored.txt\n", ".ignore": "{next\n", "root.txt": "needle root\n", "ignored.txt": "needle also root\n",
			},
			stdout: "ignored.txt\nroot.txt\n", stderr: parseFirst + "./.rgignore: line 2: stream did not contain valid UTF-8\n" + next,
		},
	} {
		agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, cell.files), nil)
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + cell.stderr; result.text != want {
			t.Errorf("rg %q with %q reported %q, want %q", cell.argv, cell.files[".rgignore"], result.text, want)
		}
		harnessRgTestStatus(t, result, 0, "")
	}
}

// Applies the output cap to complete warning lines, with the prefix charged once for each visit.
func TestHarnessRgWorkspaceIgnoreDiagnosticReportOutputLimit(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a/.rgignore": "{a\na}\n", "a/.ignore": "{a-last\n", "a/a.txt": "needle a\n",
		"b/.rgignore": "{b\n", "b/b.txt": "needle b\n",
	})
	const unclosed = "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	const first = "rg: ./a/.rgignore: line 1: error parsing glob '{a': " + unclosed
	const second = "./a/.rgignore: line 2: error parsing glob 'a}': unopened alternate group; missing '{' (maybe escape '}' with '[}]'?)\n"
	const third = "./a/.ignore: line 1: error parsing glob '{a-last': " + unclosed
	const fourth = "rg: ./b/.rgignore: line 1: error parsing glob '{b': " + unclosed
	const firstReport = first + second + third
	const all = firstReport + fourth
	for _, cell := range []struct {
		usable int
		stderr string
		stop   string
	}{
		{usable: len(first) - 1, stop: harnessRgOutputLimit},
		{usable: len(first), stderr: first, stop: harnessRgOutputLimit},
		{usable: len(first+second) - 1, stderr: first, stop: harnessRgOutputLimit},
		{usable: len(first + second), stderr: first + second, stop: harnessRgOutputLimit},
		{usable: len(firstReport), stderr: firstReport, stop: harnessRgOutputLimit},
		{usable: len(all) - 1, stderr: firstReport, stop: harnessRgOutputLimit},
		{usable: len(all), stderr: all, stop: harnessRgOutputLimit},
		{usable: len(all) + 1, stderr: all},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.usable
		result := harnessRgTestCall(t, harnessRgTestAgent(t, workspace, settings), "--files", "-g", "missing")
		want := cell.stderr
		if cell.stop != "" {
			want += harnessRgStopPrefix + cell.stop + harnessRgStopSuffix
		}
		want += harnessRgNoMatch
		if result.text != want {
			t.Errorf("rg diagnostic reports with %d bytes returned %q, want %q", cell.usable, result.text, want)
		}
		harnessRgTestStatus(t, result, 1, cell.stop)
	}
}

// Compares rooted parent reports with the ripgrep 15.2.0 oracle after projecting its workspace prefix to ./.
// Receipt SHA-256 fabf799dedebc0e4115f8eb8ec759e11d1856aa7198d6704dab7c68742cfb37e.
func TestHarnessRgWorkspaceParentIgnoreReports(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore": "{root\nomit-root.txt\n", ".ignore": "{root-dot\n", "a/.rgignore": "{a\nomit-a.txt\n",
		"a/l1/.rgignore": "{terminal\n", "a/l1/keep.txt": "needle one\n", "a/l1/omit-root.txt": "needle hidden root\n",
		"a/l1/omit-a.txt": "needle hidden a\n", "a/l2/keep.txt": "needle two\n", "a/l2/omit-a.txt": "needle hidden a\n",
		"b/.gitignore": "{b\n", "b/r1/keep.txt": "needle three\n", "file.txt": "needle file\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const unclosed = "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	const root = "rg: ./.rgignore: line 1: error parsing glob '{root': " + unclosed +
		"./.ignore: line 1: error parsing glob '{root-dot': " + unclosed
	const parentA = "./a/.rgignore: line 1: error parsing glob '{a': " + unclosed
	const parentB = "rg: ./b/.gitignore: line 1: error parsing glob '{b': " + unclosed
	const missing = "rg: absent: IO error for operation on absent: No such file or directory (os error 2)\n"
	terminal := func(display string) string {
		return "rg: " + display + "/.rgignore: line 1: error parsing glob '{terminal': " + unclosed
	}
	first := root + parentA + terminal("a/l1")
	for _, cell := range []struct {
		argv   []string
		stdout string
		stderr string
		exit   int
	}{
		{argv: []string{"--files", "a/l1", "a/l2"}, stdout: "a/l1/keep.txt\na/l2/keep.txt\n", stderr: first, exit: 2},
		{argv: []string{"--files", "a/l1", "./a/l1"}, stdout: "a/l1/keep.txt\n./a/l1/keep.txt\n", stderr: first + terminal("./a/l1"), exit: 2},
		{argv: []string{"--files", "a/l1", "b/r1", "a/l2"}, stdout: "a/l1/keep.txt\nb/r1/keep.txt\na/l2/keep.txt\n", stderr: first + parentB + "rg: " + parentA, exit: 2},
		{argv: []string{"--files", "a/l1", "file.txt", "a/l2"}, stdout: "a/l1/keep.txt\nfile.txt\na/l2/keep.txt\n", stderr: first + root + parentA, exit: 2},
		{argv: []string{"--files", "a/l1", "absent", "a/l2"}, stdout: "a/l1/keep.txt\na/l2/keep.txt\n", stderr: first + missing + root + parentA, exit: 2},
		{
			argv:   []string{"--files", "a/l1", ".", "a/l2"},
			stdout: "a/l1/keep.txt\n./a/l1/keep.txt\n./a/l2/keep.txt\n./b/r1/keep.txt\n./file.txt\na/l2/keep.txt\n",
			stderr: first + root + "rg: " + parentA + terminal("./a/l1") + parentB + root + parentA, exit: 2,
		},
		{
			argv: []string{"--files", "a", "a/l2"}, stdout: "a/l1/keep.txt\na/l2/keep.txt\na/l2/keep.txt\n",
			stderr: root + "rg: a/.rgignore: line 1: error parsing glob '{a': " + unclosed + terminal("a/l1") + "rg: " + parentA, exit: 2,
		},
		{argv: []string{"--files", "././a/./l1", "a//l2"}, stdout: "././a/./l1/keep.txt\na//l2/keep.txt\n", stderr: root + parentA + terminal("././a/./l1"), exit: 2},
		{argv: []string{"--files", "a/l1/keep.txt"}, stdout: "a/l1/keep.txt\n"},
		{argv: []string{"-n", "needle", "a/l1", "b/r1"}, stdout: "a/l1/keep.txt:1:needle one\nb/r1/keep.txt:1:needle three\n", stderr: first + parentB, exit: 2},
		{argv: []string{"-n", "something-absent", "a/l1"}, stderr: first, exit: 2},
		{argv: []string{"-l", "needle", "a/l1"}, stdout: "a/l1/keep.txt\n", stderr: first, exit: 2},
		{argv: []string{"-c", "needle", "a/l1"}, stdout: "a/l1/keep.txt:1\n", stderr: first, exit: 2},
		{argv: []string{"--files-without-match", "absent-text", "a/l1"}, stdout: "a/l1/keep.txt\n", stderr: first, exit: 2},
		{argv: []string{"-m0", "needle", "a/l1"}, exit: 1},
		{argv: []string{"--no-ignore", "--files", "a/l1", "a/l2"}, stdout: "a/l1/keep.txt\na/l1/omit-a.txt\na/l1/omit-root.txt\na/l2/keep.txt\na/l2/omit-a.txt\n"},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if want := cell.stdout + cell.stderr + harnessRgStatusText(cell.exit); result.text != want {
			t.Errorf("rg %q returned %q, want %q", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Preserves earlier output and a failing exit code when an ancestor diagnostic exhausts the cap.
func TestHarnessRgWorkspaceParentIgnoreOutputLimit(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore": "{root\n", "a/.rgignore": "{parent\n", "a/child/data": "needle\n", "first": "needle\n",
	})
	const first = "first\n"
	const warning = "rg: ./.rgignore: line 1: error parsing glob '{root': unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)\n"
	for _, cell := range []struct {
		usable int
		stderr string
	}{
		{usable: len(first + warning), stderr: warning},
		{usable: len(first+warning) - 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.usable
		result := harnessRgTestCall(t, harnessRgTestAgent(t, workspace, settings), "--files", "first", "a/child")
		want := first + cell.stderr + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix + "exit 2\n"
		if result.text != want {
			t.Errorf("rg ancestor report with %d bytes returned %q, want %q", cell.usable, result.text, want)
		}
		harnessRgTestStatus(t, result, 2, harnessRgOutputLimit)
	}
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
		{argv: []string{"--files", "ur://network.example/repo"}, text: "EVS paths require EVS search"},
		{argv: []string{"needle", "a.txt", "ur://network.example/repo"}, text: "EVS paths require EVS search"},
		{argv: []string{"--files", "ur://network.example/repo", "a.txt"}, text: "EVS paths require EVS search"},
		{argv: []string{"needle", "a.txt", "-"}, text: "standard input is unavailable"},
		{argv: []string{"--files", "-", "a.txt"}, text: "standard input is unavailable"},
		{argv: []string{"needle", "--", "-"}, text: "standard input is unavailable"},
		{argv: []string{"--files", "a.txt", "../escape"}, text: "a .. component"},
		{argv: []string{"--files", "a.txt", ""}, text: "an empty path"},
		{argv: []string{"--files", "--count-matches", "a.txt"}, text: `not supported by ur rg workspace: "--count-matches"`},
		{argv: []string{"--files", "--iglob=*.go", "a.txt"}, text: `not supported by ur rg workspace: "--iglob"`},
		{argv: []string{"--files", "--glob-case-insensitive", "a.txt"}, text: `not supported by ur rg workspace: "--glob-case-insensitive"`},
		{argv: []string{"--files", "--ur-untrusted=include", "a.txt"}, text: `not supported by ur rg workspace: "--ur-untrusted"`},
		{argv: []string{"-Uvc", "one\nneedle", "a.txt"}, text: "multiline counts require positive matching with zero context"},
		{argv: []string{"-UcA1", "one\nneedle", "a.txt"}, text: "multiline counts require positive matching with zero context"},
		{argv: []string{"--files", "-L", "a.txt"}, text: `not supported by ur rg workspace: "-L"`},
		{argv: []string{"-a", "needle", "a.txt"}, text: `not supported by ur rg workspace: "-a"`},
		{argv: []string{"--text", "needle", "a.txt"}, text: `not supported by ur rg workspace: "--text"`},
		{argv: []string{"--binary", "needle", "a.txt"}, text: `not supported by ur rg workspace: "--binary"`},
		// the nearest option there is, or all of them where it is near none (SKL-19)
		{argv: []string{"--iglob=*.go", "x"}, text: `not supported by ur rg workspace: "--iglob". The nearest it takes is --glob, and --help lists them all.`},
		{argv: []string{"--name", "washing machine warranty contact"}, text: `not supported by ur rg workspace: "--name". It takes --regexp, --fixed-strings, `},
		{argv: []string{"["}, text: "regex parse error"},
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
	if !strings.Contains(help.text, "--fixed-strings") || !strings.Contains(help.text, "--files-with-matches") ||
		!strings.Contains(help.text, "--files-without-match") ||
		!strings.Contains(help.text, "Use ./-") || !strings.Contains(help.text, "UTF-16 byte-order marks") ||
		!strings.Contains(help.text, "--count") || strings.Contains(help.text, "--count-matches") ||
		!strings.Contains(help.text, "-t, --type") || !strings.Contains(help.text, "--type-not") ||
		strings.Contains(help.text, "--type-list") || !strings.Contains(help.text, "-g, --glob") ||
		strings.Contains(help.text, "--iglob") || strings.Contains(help.text, "--glob-case-insensitive") ||
		!strings.Contains(help.text, "Multiline counts support positive matching with zero context") ||
		strings.Contains(help.text, "--ur-untrusted") || strings.Contains(help.text, "ur://") {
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

// A listing and a body read can borrow the same live workspace in successive invocations.
func TestHarnessRgKeepsWorkspaceRootAcrossCalls(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"sub/data": "hit\n"})
	agent := harnessRgTestAgent(t, workspace, nil)
	for range 2 {
		list := harnessRgTestCall(t, agent, "--files", "./sub")
		if list.text != "./sub/data\n" {
			t.Fatalf("rg listing returned %q", list.text)
		}
		harnessRgTestStatus(t, list, 0, "")
		match := harnessRgTestCall(t, agent, "-Fn", "hit", "sub/data")
		if match.text != "1:hit\n" {
			t.Fatalf("rg search returned %q", match.text)
		}
		harnessRgTestStatus(t, match, 0, "")
	}
}

func TestHarnessRgOutputLimitStopsBeforeNextOperand(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": "needle\n"})
	for _, fixture := range []struct {
		argv       []string
		usable     int
		firstBytes string
	}{
		{argv: []string{"needle", "a", "missing"}, usable: len("a:needle\n"), firstBytes: "a:needle\n"},
		{argv: []string{"needle", "a", "missing"}, usable: len("a:needle\n") - 1, firstBytes: ""},
		{argv: []string{"--files", "a", "missing"}, usable: len("a\n"), firstBytes: "a\n"},
		{argv: []string{"--files", "a", "missing"}, usable: len("a\n") - 1, firstBytes: ""},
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

// Preserves matches from the last admitted body and stops before the next operand.
// Binary warning oracle 359a7a0ed04c854b17b777ccabc30cbee0c55c0f148f1cbdabd86f7a544b6070.
func TestHarnessRgReadLimitStopsBeforeNextOperand(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"plain": "needle\n", "binary": "needle\x00"})
	for _, fixture := range []struct {
		file   string
		limit  int64
		prefix string
		exit   int
	}{
		{file: "plain", limit: 7, prefix: "plain:needle\n", exit: 0},
		{file: "plain", limit: 6, prefix: "", exit: 1},
		{file: "binary", limit: 7, prefix: `binary: binary file matches (found "\0" byte around offset 6)` + "\n", exit: 0},
		{file: "binary", limit: 6, prefix: "", exit: 1},
	} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = fixture.limit
		result := harnessRgTestCall(t, agent, "needle", fixture.file, "missing")
		want := fixture.prefix + harnessRgStopPrefix + harnessRgReadLimit + harnessRgStopSuffix
		if fixture.exit == 1 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg read stop at %d bytes for %s = %q, want %q", fixture.limit, fixture.file, result.text, want)
		}
		harnessRgTestStatus(t, result, fixture.exit, harnessRgReadLimit)
	}
}

// Encodes fixture code units and any incomplete tail behind the requested BOM.
func harnessRgTestUTF16(order binary.ByteOrder, units []uint16, tail string) string {
	input := make([]byte, 2*(len(units)+1))
	order.PutUint16(input, 0xfeff)
	for index, unit := range units {
		order.PutUint16(input[2*(index+1):], unit)
	}
	return string(input) + tail
}

// Matches the BOM and malformed-sequence oracle through the ordinary Harness call and model result.
// Receipts a023fda5eebd44e6dc75e44808d2982479518b817eaee521d427d3118b92d845
// and a45a4ec5b669f23029ed80868f737877bac2640976d47ee76d4c9d21632d796b.
func TestHarnessRgWorkspaceEncodingReference(t *testing.T) {
	orders := []struct {
		name  string
		order binary.ByteOrder
	}{
		{name: "be", order: binary.BigEndian},
		{name: "le", order: binary.LittleEndian},
	}
	utf16Cases := []struct {
		name  string
		units []uint16
		tail  string
		text  string
	}{
		{name: "odd", tail: "\xff", text: "�\n"},
		{name: "high", units: []uint16{0xd800}, text: "�\n"},
		{name: "high-odd", units: []uint16{0xd800}, tail: "\xff", text: "�\n"},
		{name: "low-odd", units: []uint16{0xdc00}, tail: "\xff", text: "��\n"},
		{name: "low-low", units: []uint16{0xdc00, 0xdc01}, text: "��\n"},
		{name: "low-high-low", units: []uint16{0xdc00, 0xd83d, 0xde00}, text: "�😀\n"},
		{name: "high-high-low", units: []uint16{0xd800, 0xd83d, 0xde00}, text: "�😀\n"},
		{name: "high-ascii", units: []uint16{0xd800, 'A'}, text: "�A\n"},
		{name: "two-bom", units: []uint16{0xfeff, 'A'}, text: "A\n"},
		{name: "three-bom", units: []uint16{0xfeff, 0xfeff, 'A'}, text: "\ufeffA\n"},
		{name: "opposite-second-bom", units: []uint16{0xfffe, 'A'}, text: "\ufffeA\n"},
		{name: "bom-after-line", units: []uint16{'A', '\n', 0xfeff, 'B'}, text: "A\n\ufeffB\n"},
		{name: "only-bom"},
		{name: "two-bom-only", units: []uint16{0xfeff}},
	}
	files := map[string]string{
		"utf8-double-bom": "\ufeff\ufeffneedle\n",
		"utf8-raw-octets": "\ufeffneedle\xff\xfe\n",
		"raw-octets":      "needle\xff\xfe\n",
		"decoded-nul":     harnessRgTestUTF16(binary.LittleEndian, []uint16{'a', 0, '\n'}, ""),
	}
	for _, endian := range orders {
		files["encoded/"+endian.name] = harnessRgTestUTF16(endian.order, utf16.Encode([]rune("one\r\nneedle café 😀\r\nlast\n")), "")
		for _, cell := range utf16Cases {
			files[endian.name+"-"+cell.name] = harnessRgTestUTF16(endian.order, cell.units, cell.tail)
		}
	}
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for _, endian := range orders {
		for _, cell := range utf16Cases {
			path := endian.name + "-" + cell.name
			result := harnessRgTestCall(t, agent, "^", path)
			want, status := cell.text, 0
			if want == "" {
				want, status = harnessRgNoMatch, 1
			}
			if result.text != want || result.message(0, true).Text() != want {
				t.Errorf("rg UTF-16 %s = %q, want %q", path, result.text, want)
			}
			harnessRgTestStatus(t, result, status, "")
		}
	}
	for _, cell := range []struct {
		argv []string
		text string
		wire string
		exit int
	}{
		{argv: []string{"-nF", "needle", "encoded/be"}, text: "2:needle café 😀\r\n"},
		{argv: []string{"-nF", "needle", "encoded/le"}, text: "2:needle café 😀\r\n"},
		{argv: []string{"-noF", "café 😀", "encoded"}, text: "encoded/be:2:café 😀\nencoded/le:2:café 😀\n"},
		{argv: []string{"-F", "needle", "utf8-double-bom"}, text: "\ufeffneedle\n"},
		{argv: []string{"-F", "needle", "utf8-raw-octets"}, text: "needle\xff\xfe\n", wire: "needle��\n"},
		{argv: []string{"-F", "needle", "raw-octets"}, text: "needle\xff\xfe\n", wire: "needle��\n"},
		{argv: []string{"a", "decoded-nul"}, text: `binary file matches (found "\0" byte around offset 1)` + "\n"},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		wire := cell.wire
		if wire == "" {
			wire = cell.text
		}
		if result.text != cell.text || result.message(0, true).Text() != wire {
			t.Errorf("rg %q produced %q (model text %q), want %q (%q)", cell.argv, result.text,
				result.message(0, true).Text(), cell.text, wire)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// The body grant measures UTF-16 bytes, while the result cap measures a complete UTF-8 output record.
func TestHarnessRgWorkspaceEncodingBudgets(t *testing.T) {
	const decoded = "€€€€\n"
	raw := harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune(decoded)), "")
	const record = "wide:" + decoded
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"wide": raw})
	for _, cell := range []struct {
		readByteCount   int64
		recordByteCount int
		prefix          string
		stop            string
		exit            int
	}{
		{readByteCount: int64(len(raw)), recordByteCount: len(record) + 1, prefix: record, stop: harnessRgReadLimit, exit: 0},
		{readByteCount: int64(len(raw)) - 1, recordByteCount: len(record) + 1, prefix: "", stop: harnessRgReadLimit, exit: 1},
		{readByteCount: int64(len(raw)) + 1, recordByteCount: len(record), prefix: record, stop: harnessRgOutputLimit, exit: 0},
		{readByteCount: int64(len(raw)) + 1, recordByteCount: len(record) - 1, prefix: "", stop: harnessRgOutputLimit, exit: 0},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.recordByteCount
		agent := harnessRgTestAgent(t, workspace, settings)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = cell.readByteCount
		result := harnessRgTestCall(t, agent, "€", "wide", "missing")
		want := cell.prefix + harnessRgStopPrefix + cell.stop + harnessRgStopSuffix
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		wire := result.message(0, true).Text()
		if result.text != want || wire != want || len(wire) > settings.OutputByteCount {
			t.Errorf("rg at %d read and %d record bytes = %q (model text %q), want %q",
				cell.readByteCount, cell.recordByteCount, result.text, wire, want)
		}
		harnessRgTestStatus(t, result, cell.exit, cell.stop)
	}
}

// Expansion, including a replacement for the odd tail, fits the decoder's first allocation.
// UTF-8 input continues to borrow the original file buffer.
func TestHarnessRgWorkspaceEncodingAllocation(t *testing.T) {
	for _, cell := range []struct {
		name string
		unit uint16
		text string
	}{
		{name: "three-byte scalar", unit: 0x20ac, text: "€"},
		{name: "unpaired low surrogate", unit: 0xdc00, text: "�"},
	} {
		units := make([]uint16, 4096)
		for index := range units {
			units[index] = cell.unit
		}
		input := []byte(harnessRgTestUTF16(binary.LittleEndian, units, "\xff"))
		want := strings.Repeat(cell.text, len(units)) + "�"
		var decoded []byte
		var err error
		allocations := testing.AllocsPerRun(10, func() {
			decoded, err = harnessRgDecodeText(input)
		})
		if err != nil || string(decoded) != want {
			t.Errorf("%s expansion produced %d bytes and error %v", cell.name, len(decoded), err)
		}
		if allocations != 1 {
			t.Errorf("%s expansion used %g allocations, want 1", cell.name, allocations)
		}
	}

	bom := []byte("\ufeffraw\xff")
	raw := bom[3:]
	for _, input := range [][]byte{raw, bom} {
		decoded, err := harnessRgDecodeText(input)
		if err != nil || len(decoded) != len(raw) || &decoded[0] != &raw[0] {
			t.Fatalf("UTF-8 input did not reuse the raw text bytes: %q, %v", decoded, err)
		}
	}
}

// Raw pipe bytes are retained internally. Each complete result must fit in the Harness model text.
func TestHarnessRgWorkspaceInvalidUTF8OutputBudget(t *testing.T) {
	badBytes := strings.Repeat("\xff", 128)
	const valid = "€�😀"
	rawLine := "x" + badBytes + valid + "\n"
	modelLine := "x" + strings.Repeat("�", len(badBytes)) + valid + "\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"raw": "\ufeff" + rawLine})
	rawRecord := "raw:" + rawLine
	modelRecord := "raw:" + modelLine
	tail := harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
	for _, cell := range []struct {
		budget int
		raw    string
		model  string
	}{
		{budget: len(modelRecord), raw: rawRecord + tail, model: modelRecord + tail},
		{budget: len(modelRecord) - 1, raw: tail, model: tail},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.budget
		result := harnessRgTestCall(t, harnessRgTestAgent(t, workspace, settings), "x", "raw", "missing")
		model := result.message(0, true).Text()
		if result.text != cell.raw || model != cell.model || len(model) > settings.OutputByteCount {
			t.Errorf("rg at %d record bytes produced %q (model %q), want %q (%q)",
				cell.budget, result.text, model, cell.raw, cell.model)
		}
		harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)
	}
}

// Verifies stdout, stderr and status for Darwin ripgrep 15.2.0 line-buffer searches.
// Oracle receipts 531ebcb0ef63259c416ea8ed8ffbfa9f9ec999e568f5aa016e3f0f785dda3bf6
// eb9a68699e1da211d56a603323afdccf767d381a361263e084f11f18580c96d6,
// and 6e1ce7b3e5134023a0843618df308ae088e85ab819cc951166f8d885dfc4ec2b.
func TestHarnessRgWorkspaceBinaryLineReference(t *testing.T) {
	early := "pre\nhit early\nnext\x00hit after\nlast\x00end\n"
	late := "pre\nhit early\n" + strings.Repeat("quiet\n", 12000) + "next\x00hit after\nlast\x00end\n"
	atOffset := func(offset int) string {
		const first = "hit first\n"
		padding := offset - len(first)
		return first + strings.Repeat("q\n", padding/2) + strings.Repeat("q", padding%2) + "\x00hit last\n"
	}
	grown := strings.Repeat("q", 65536) + "\n"
	files := map[string]string{
		"early/data":          early,
		"late/data":           late,
		"miss/data":           "pre\nnext\x00else\nlast\x00end\n",
		"clean/data":          "pre\nhit clean\nlast\n",
		"raw-peek/data":       "x\nx\x00later\n",
		"bom-peek/data":       "\ufeffx\nx\x00later\n",
		"offset-65535/data":   atOffset(65535),
		"offset-65536/data":   atOffset(65536),
		"bom-late/data":       "\ufeff" + atOffset(72000),
		"raw-late/data":       atOffset(72000),
		"large-clean":         grown,
		"large-cap/data":      atOffset(72000),
		"edge-run/one":        grown,
		"edge-run/two":        atOffset(72000),
		"early-first/data":    "hit\nafter\x00hit\n",
		"after/data":          strings.Repeat("q\n", 32763) + "hit\n" + strings.Repeat("q\n", 4) + "quiet\x00hit after\n",
		"raw-long-first/data": "hit before " + strings.Repeat("x", 131100) + "\x00hit after\n",
	}
	workspace := rgWalkWorkspaceFixture(t, files)
	agent := harnessRgTestAgent(t, workspace, nil)
	convert := func(offset string) string {
		return `binary file matches (found "\0" byte around offset ` + offset + ")\n"
	}
	quit := func(path, offset string) string {
		return path + `: WARNING: stopped searching binary file after match (found "\0" byte around offset ` + offset + ")\n"
	}
	for _, cell := range []struct {
		argv   []string
		stdout string
		exit   int
	}{
		{argv: []string{"hit", "early"}, stdout: "", exit: 1},
		{argv: []string{"hit", "early/data"}, stdout: convert("18"), exit: 0},
		{argv: []string{"^hit after", "early/data"}, stdout: convert("18"), exit: 0},
		{argv: []string{"hit", "miss/data"}, stdout: "", exit: 1},
		{argv: []string{"hit", "late"}, stdout: "late/data:hit early\n" + quit("late/data", "72018"), exit: 0},
		{argv: []string{"hit", "late/data"}, stdout: "hit early\n" + convert("72018"), exit: 0},
		{argv: []string{"-B2", "-n", "hit", "early/data"}, stdout: "", exit: 1},
		{argv: []string{"-B2", "-n", "hit", "late/data"}, stdout: "1-pre\n2:hit early\n--\n" + convert("72018"), exit: 0},
		{argv: []string{"-no", "hit", "late"}, stdout: "late/data:2:hit\n" + quit("late/data", "72018"), exit: 0},
		{argv: []string{"-m1", "hit", "late"}, stdout: "late/data:hit early\n", exit: 0},
		{argv: []string{"-m1", "hit", "late/data"}, stdout: "hit early\n", exit: 0},
		{argv: []string{"-m1", "hit", "early/data"}, stdout: convert("18"), exit: 0},
		{argv: []string{"-m1", "-A5", "hit", "after"}, stdout: "after/data:hit\nafter/data-q\nafter/data-q\nafter/data-q\n" + quit("after/data", "65543"), exit: 0},
		{argv: []string{"-m1", "-A5", "hit", "after/data"}, stdout: "hit\nq\nq\nq\n" + convert("65543"), exit: 0},
		{argv: []string{"-U", "hit", "late"}, stdout: "late/data:hit early\n" + quit("late/data", "72018"), exit: 0},
		{argv: []string{"hit", "early/data", "clean/data", "late/data"}, stdout: "early/data: " + convert("18") + "clean/data:hit clean\nlate/data:hit early\nlate/data: " + convert("72018"), exit: 0},
		{argv: []string{"hit", "early", "clean/data", "late/data"}, stdout: "clean/data:hit clean\nlate/data:hit early\nlate/data: " + convert("72018"), exit: 0},
		{argv: []string{"-C1", "hit", "early-first/data", "raw-late/data", "early-first/data"}, stdout: "early-first/data: " + convert("9") + "--\nraw-late/data:hit first\nraw-late/data-q\n--\nraw-late/data: " + convert("72000") + "early-first/data: " + convert("9"), exit: 0},
		{argv: []string{"hit", "offset-65535"}, stdout: "", exit: 1},
		{argv: []string{"hit", "offset-65535/data"}, stdout: convert("65535"), exit: 0},
		{argv: []string{"hit", "offset-65536"}, stdout: "offset-65536/data:hit first\n" + quit("offset-65536/data", "65536"), exit: 0},
		{argv: []string{"hit", "offset-65536/data"}, stdout: "hit first\n" + convert("65536"), exit: 0},
		{argv: []string{"hit", "raw-long-first"}, stdout: "", exit: 1},
		{argv: []string{"hit", "raw-long-first/data"}, stdout: convert("131111"), exit: 0},
		{argv: []string{"hit", "bom-late"}, stdout: "bom-late/data:hit first\n" + quit("bom-late/data", "72000"), exit: 0},
		{argv: []string{"hit", "bom-late/data"}, stdout: "hit first\n" + convert("72000"), exit: 0},
		{argv: []string{"x", "raw-peek"}, stdout: "raw-peek/data:x\n" + quit("raw-peek/data", "3"), exit: 0},
		{argv: []string{"x", "raw-peek/data"}, stdout: "x\n" + convert("3"), exit: 0},
		{argv: []string{"x", "bom-peek"}, stdout: "", exit: 1},
		{argv: []string{"x", "bom-peek/data"}, stdout: convert("3"), exit: 0},
		{argv: []string{"hit", "large-cap"}, stdout: "large-cap/data:hit first\n" + quit("large-cap/data", "72000"), exit: 0},
		{argv: []string{"hit", "large-clean", "large-cap"}, stdout: "", exit: 1},
		{argv: []string{"hit", "large-clean", "large-cap/data"}, stdout: "large-cap/data: " + convert("72000"), exit: 0},
		{argv: []string{"hit", "edge-run"}, stdout: "", exit: 1},
		{argv: []string{"--files", "early", "late/data", "miss"}, stdout: "early/data\nlate/data\nmiss/data\n", exit: 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		want := cell.stdout
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg %q = %q, want %q with no stderr", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}

	multiline := harnessRgTestCall(t, agent, "-U", "hit first\nq", "raw-late")
	const want = "raw-late/data:hit first\nraw-late/data:q\n"
	if multiline.text != want {
		t.Errorf("rg reported an unmatched NUL outside the multiline selection: %q", multiline.text)
	}
	harnessRgTestStatus(t, multiline, 0, "")
}

// Warnings are complete stdout records and the only file bytes charged are the authorized raw body.
func TestHarnessRgWorkspaceBinaryLineBudgets(t *testing.T) {
	const binary = "hit\x00after\n"
	const warning = "data: binary file matches (found \"\\0\" byte around offset 3)\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"data": binary})
	for _, cell := range []struct {
		readByteCount   int64
		recordByteCount int
		stdout          string
		stop            string
		exit            int
	}{
		{readByteCount: int64(len(binary)) + 1, recordByteCount: len(warning), stdout: warning, stop: harnessRgOutputLimit, exit: 0},
		{readByteCount: int64(len(binary)) + 1, recordByteCount: len(warning) - 1, stdout: "", stop: harnessRgOutputLimit, exit: 0},
		{readByteCount: int64(len(binary)), recordByteCount: len(warning) + 1, stdout: warning, stop: harnessRgReadLimit, exit: 0},
		{readByteCount: int64(len(binary)) - 1, recordByteCount: len(warning) + 1, stdout: "", stop: harnessRgReadLimit, exit: 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.recordByteCount
		agent := harnessRgTestAgent(t, workspace, settings)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = cell.readByteCount
		result := harnessRgTestCall(t, agent, "hit", "data", "missing")
		want := cell.stdout + harnessRgStopPrefix + cell.stop + harnessRgStopSuffix
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want || len(result.message(0, true).Text()) > settings.OutputByteCount {
			t.Errorf("rg with %d read and %d output bytes = %q, want %q",
				cell.readByteCount, cell.recordByteCount, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, cell.stop)
	}
}

// Anchors keep the compiler's whole-file semantics even when a clean file could grow the line buffer.
// Oracle 37b27e0cc29cbbbb8d5a042ba086a253777d1e7b0febe2af260850a9f8060d45.
func TestHarnessRgWorkspaceBinaryAnchorEligibility(t *testing.T) {
	filler := strings.Repeat("quiet\n", 12000)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"big":          "quiet\nneedle\n" + filler,
		"other":        "side context\n",
		"first":        "needle\n",
		"only-last":    "quiet\nneedle",
		"first-binary": "needle\n" + filler + "\x00tail\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"-nU", `\Aneedle`, "big"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-nU", `\Aneedle`, "big", "other"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"-nU", `\Aneedle`, "big", "first"}, text: "first:1:needle\n", exit: 0},
		{argv: []string{"-nU", `^needle$`, "big", "other"}, text: "big:2:needle\n", exit: 0},
		{argv: []string{"-nU", `needle\z`, "big", "only-last"}, text: "only-last:2:needle\n", exit: 0},
		{argv: []string{"-nU", `\bneedle\b`, "first-binary"}, text: "1:needle\nbinary file matches (found \"\\0\" byte around offset 72007)\n", exit: 0},
		{argv: []string{"-nU", `\Aneedle`, "first-binary"}, text: "1:needle\n", exit: 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg %q = %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

type harnessRgRollTestContext struct {
	context.Context
	cancel       context.CancelFunc
	cancelAfter  int
	statusChecks int
}

// Cancels on a fixed progress check without timing or another goroutine.
func (self *harnessRgRollTestContext) Err() error {
	self.statusChecks++
	if self.statusChecks == self.cancelAfter {
		self.cancel()
	}
	return self.Context.Err()
}

// Keeps a large context while admitting tiny fills and can stop during a large discard.
func TestHarnessRgWorkspaceBinaryLargeBeforeContext(t *testing.T) {
	const before = 32766
	const binaryOffset = 1024 * 1024
	text := []byte(strings.Repeat("q\n", binaryOffset/2) + "\x00")
	capacity := harnessRgReferenceLineBufferBytes
	buffer := harnessRgLineBuffer{
		text: text, capacity: &capacity, firstRead: 3, binaryAt: binaryOffset, keepContext: true,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bounded := &harnessRgRollTestContext{Context: ctx, cancel: cancel, cancelAfter: 4 * len(text)}
	for buffer.roll(bounded, before, 0) {
		if _, ok := buffer.fill(bounded); !ok {
			break
		}
	}
	if ctx.Err() != nil || !buffer.binarySeen || buffer.readEnd != len(text) ||
		buffer.lineEnd != binaryOffset || buffer.start != binaryOffset-2*(before+1) ||
		buffer.retainedLines != before+1 || capacity != harnessRgReferenceLineBufferBytes {
		t.Fatalf("unexpected retained context or fill work after %d checks: start %d line end %d read end %d lines %d capacity %d",
			bounded.statusChecks, buffer.start, buffer.lineEnd, buffer.readEnd, buffer.retainedLines, capacity)
	}

	fresh := harnessRgLineBuffer{text: text, capacity: &capacity, binaryAt: binaryOffset, keepContext: true}
	span, ok := fresh.fill(context.Background())
	if !ok || span.End != harnessRgReferenceLineBufferBytes {
		t.Fatalf("initial fill = %+v, %t", span, ok)
	}
	rolling, stopRolling := context.WithCancel(context.Background())
	defer stopRolling()
	interrupt := &harnessRgRollTestContext{Context: rolling, cancel: stopRolling, cancelAfter: 8}
	if fresh.roll(interrupt, before, span.End) || rolling.Err() != context.Canceled ||
		fresh.start == 0 || fresh.start >= span.End {
		t.Fatalf("rolled to %d of %d on cancellation after %d checks", fresh.start, span.End, interrupt.statusChecks)
	}
}

// Decoder frames affect the retained line-buffer size used by the next sorted file.
// Receipt fb2ce3d63a7a0a62ff125cd597e36e365a3d22c749bae1fb1654f963631f8f82.
func TestHarnessRgWorkspaceBinaryAfterLargeUTF16(t *testing.T) {
	const first = "needle first\n"
	const offset = 72000
	left := offset - len(first)
	binaryText := first + strings.Repeat("q\n", left/2) + strings.Repeat("q", left%2) + "\x00needle after\n"
	wide := func(text string, order binary.ByteOrder) string {
		return harnessRgTestUTF16(order, utf16.Encode([]rune(text)), "")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"wide-long/data":        wide(strings.Repeat("q", 65536)+"\n", binary.BigEndian),
		"wide-lines/data":       wide(strings.Repeat("q\n", 33000), binary.BigEndian),
		"wide-match-stop/data":  wide("needle before\n"+strings.Repeat("q", 65536)+"\n", binary.LittleEndian),
		"wide-binary-long/data": wide(strings.Repeat("q", 65536)+"\x00needle later\n", binary.LittleEndian),
		"raw-late/data":         binaryText,
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const walk = "raw-late/data:needle first\n" +
		`raw-late/data: WARNING: stopped searching binary file after match (found "\0" byte around offset 72000)` + "\n"
	const explicit = `raw-late/data: binary file matches (found "\0" byte around offset 72000)` + "\n"
	const wideExplicit = `wide-binary-long/data: binary file matches (found "\0" byte around offset 65536)` + "\n"
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{argv: []string{"needle", "raw-late"}, text: walk, exit: 0},
		{argv: []string{"needle", "wide-lines/data", "raw-late"}, text: walk, exit: 0},
		{argv: []string{"needle", "wide-long/data", "raw-late"}, text: harnessRgNoMatch, exit: 1},
		{argv: []string{"needle", "wide-long/data", "raw-late/data"}, text: explicit, exit: 0},
		{argv: []string{"needle", "raw-late", "wide-long/data"}, text: walk, exit: 0},
		{argv: []string{"-m1", "needle", "wide-match-stop/data", "raw-late"}, text: "wide-match-stop/data:needle before\nraw-late/data:needle first\n", exit: 0},
		{argv: []string{"needle", "wide-binary-long/data", "raw-late/data"}, text: wideExplicit + explicit, exit: 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg mixed line fills for %q returned %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Verifies the true multiline probe and the exact scope of selected and context span checks.
// Receipts 7a71203c250711d65bfb6c21126f5defc174da97f8599b104cf59167bc076fb9
// and e441d1f6c609eae6dcbb8fca30134accf90ef35627fa6695737eaa4e78ad07e0.
func TestHarnessRgWorkspaceTrueMultilineBinaryReference(t *testing.T) {
	filler := strings.Repeat("q\n", 36000)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"early/data":            "quiet\nneedle\nsecond\nq\x00q\n",
		"early-first/data":      "needle\nsecond\nq\x00q\n",
		"late-gap/data":         "needle\nsecond\n" + filler + "q\x00q\nneedle\nsecond\n",
		"late-selected/data":    "needle\nsecond\n" + filler + "text\x00needle\nsecond\n",
		"late-second-only/data": filler + "text\x00needle\nsecond\n",
		"late-context/data":     filler + "q\x00q\nneedle\nsecond\n",
		"late-after/data":       filler + "needle\nsecond\nq\x00q\n",
		"late-group/data":       filler + "needle\nsecond\nneedle\nsecond\x00text\n",
		"second-nul/data":       filler + "q\x00q\ntext\x00needle\nsecond\n",
		"inverted/data":         "before\n" + strings.Repeat("Q", 65537) + "\nneedle\nsecond\nx\x00z\nlast\n",
		"utf16-true/data": harnessRgTestUTF16(binary.BigEndian,
			utf16.Encode([]rune(filler+"q\x00q\nneedle\nsecond\n")), ""),
		"utf16-early/data": harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune("quiet\nneedle\nsecond\nq\x00q\n")), ""),
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const needle = "needle\nsecond"
	convert := func(offset string) string {
		return `binary file matches (found "\0" byte around offset ` + offset + ")\n"
	}
	quit := func(path, offset string) string {
		return path + `: WARNING: stopped searching binary file after match (found "\0" byte around offset ` + offset + ")\n"
	}
	for _, cell := range []struct {
		argv   []string
		stdout string
		exit   int
	}{
		{argv: []string{"-nU", needle, "early"}, stdout: "", exit: 1},
		{argv: []string{"-nU", needle, "early/data"}, stdout: convert("21"), exit: 0},
		{argv: []string{"-nU", "-C1", needle, "early/data"}, stdout: "", exit: 1},
		{argv: []string{"-nU", "-C1", needle, "early-first/data"}, stdout: convert("15"), exit: 0},
		{argv: []string{"-nU", needle, "late-gap"}, stdout: "late-gap/data:1:needle\nlate-gap/data:2:second\nlate-gap/data:36004:needle\nlate-gap/data:36005:second\n", exit: 0},
		{argv: []string{"-noU", needle, "late-gap/data"}, stdout: "1:needle\n2:second\n36004:needle\n36005:second\n", exit: 0},
		{argv: []string{"-nU", needle, "late-selected/data"}, stdout: "1:needle\n2:second\n" + convert("72018"), exit: 0},
		{argv: []string{"-noU", needle, "late-selected"}, stdout: "late-selected/data:1:needle\nlate-selected/data:2:second\n" + quit("late-selected/data", "72018"), exit: 0},
		{argv: []string{"-nUm1", needle, "late-selected/data"}, stdout: "1:needle\n2:second\n", exit: 0},
		{argv: []string{"-nU", needle, "late-second-only"}, stdout: "", exit: 1},
		{argv: []string{"-nU", needle, "late-second-only/data"}, stdout: convert("72004"), exit: 0},
		{argv: []string{"-nU", needle, "late-context/data"}, stdout: "36002:needle\n36003:second\n", exit: 0},
		{argv: []string{"-nU", "-C1", needle, "late-context"}, stdout: "", exit: 1},
		{argv: []string{"-nU", "-C1", needle, "late-context/data"}, stdout: "", exit: 1},
		{argv: []string{"-nU", "-C1", needle, "late-after"}, stdout: "late-after/data-36000-q\nlate-after/data:36001:needle\nlate-after/data:36002:second\n" + quit("late-after/data", "72015"), exit: 0},
		{argv: []string{"-nUm1", "-A1", needle, "late-after/data"}, stdout: "36001:needle\n36002:second\n" + convert("72015"), exit: 0},
		{argv: []string{"-nU", needle, "late-group"}, stdout: "", exit: 1},
		{argv: []string{"-nU", needle, "late-group/data"}, stdout: convert("72027"), exit: 0},
		{argv: []string{"-nU", needle, "second-nul/data"}, stdout: convert("72008"), exit: 0},
		{argv: []string{"-nvU", "(?m)^Q.*$|needle\nsecond", "inverted/data"}, stdout: "1:before\n" + convert("65560"), exit: 0},
		{argv: []string{"-nvU", "(?m)^Q.*$|needle\nsecond", "inverted"}, stdout: "inverted/data:1:before\n" + quit("inverted/data", "65560"), exit: 0},
		{argv: []string{"-nU", needle, "utf16-true"}, stdout: "utf16-true/data:36002:needle\nutf16-true/data:36003:second\n", exit: 0},
		{argv: []string{"-nU", "-C1", needle, "utf16-true/data"}, stdout: "", exit: 1},
		{argv: []string{"-nU", needle, "utf16-early"}, stdout: "", exit: 1},
		{argv: []string{"-nU", needle, "utf16-early/data"}, stdout: convert("21"), exit: 0},
		{argv: []string{"-nU", "-C1", needle, "utf16-early/data"}, stdout: "", exit: 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		want := cell.stdout
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg %q produced %q, want %q with no stderr", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// The probe measures decoded UTF-8 bytes even if their UTF-16 source occupied more than 64 KiB.
// Receipt 6825b4647ec31ac03285e5d0a46523a9ad345536846d09d73b04c89ae2d970b0.
func TestHarnessRgWorkspaceTrueMultilineDecodedProbe(t *testing.T) {
	const prefix = "é😀\nneedle\nsecond\n"
	files := make(map[string]string)
	for _, offset := range []int{65535, 65536} {
		left := offset - len(prefix)
		text := prefix + strings.Repeat("q\n", left/2) + strings.Repeat("q", left%2) + "\x00q\n"
		path := fmt.Sprintf("edge-%d/data", offset)
		files[path] = harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune(text)), "")
	}
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for _, cell := range []struct {
		path string
		text string
		exit int
	}{
		{path: "edge-65535", text: harnessRgNoMatch, exit: 1},
		{path: "edge-65535/data", text: `binary file matches (found "\0" byte around offset 65535)` + "\n", exit: 0},
		{path: "edge-65536", text: "edge-65536/data:2:needle\nedge-65536/data:3:second\n", exit: 0},
		{path: "edge-65536/data", text: "2:needle\n3:second\n", exit: 0},
	} {
		result := harnessRgTestCall(t, agent, "-nU", "needle\nsecond", cell.path)
		if result.text != cell.text {
			t.Errorf("decoded probe for %s returned %q, want %q", cell.path, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// An unobserved NUL elsewhere does not change the cap for complete records in a selected group.
// Receipt 2d292424b3ff2ab7c9c9cb45b29614098c5321195b345e351a691f04391522b6.
func TestHarnessRgWorkspaceTrueMultilineBinaryRecordBudget(t *testing.T) {
	const pattern = "needle\nsecond"
	first := strings.Repeat("q\n", 36000) + pattern + "\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"text": first + "qqq\n",
		"data": first + "q\x00q\n",
	})
	const record = "36001:needle\n"
	settings := DefaultHarnessSettings()
	settings.OutputByteCount = harnessRgResultFooterBytes + len(record)
	agent := harnessRgTestAgent(t, workspace, settings)
	for _, path := range []string{"text", "data"} {
		result := harnessRgTestCall(t, agent, "-nU", pattern, path)
		want := record + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
		if result.text != want || len(result.message(0, true).Text()) > settings.OutputByteCount {
			t.Errorf("rg on %s at one record emitted %q, want %q", path, result.text, want)
		}
		harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)
	}
}

// Only-matching rediscovery still applies to selections made by multiline inversion.
// Receipt f4ef6cb036a20896cca3670560a204eb27721a96dd4594c661c5bf727c9186a9.
func TestHarnessRgWorkspaceTrueMultilineBinaryInvertedOnlyMatching(t *testing.T) {
	const text = "x\npre a\nb\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"clean":       text,
		"binary/data": text + strings.Repeat("q", 65536) + "\x00\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		path string
		text string
	}{
		{path: "clean", text: "2:a\n3:b\n"},
		{path: "binary/data", text: "2:a\n3:b\n" + `binary file matches (found "\0" byte around offset 65546)` + "\n"},
		{path: "binary", text: "binary/data:2:a\nbinary/data:3:b\n" + `binary/data: WARNING: stopped searching binary file after match (found "\0" byte around offset 65546)` + "\n"},
	} {
		result := harnessRgTestCall(t, agent, "-Unvom1", "x|a\nb", cell.path)
		if result.text != cell.text {
			t.Errorf("inverted only-matching rg on %s produced %q, want %q", cell.path, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, 0, "")
	}
}

// Settles the selected group and its after-context before searching a long nonmatching tail.
// Receipt e2593a82b73a5432d8899bfb83abf882b77924395337b5a46d6b8a256b464afe.
func TestHarnessRgWorkspaceTrueMultilineBinaryStopsBeforeTail(t *testing.T) {
	tail := strings.Repeat("x", 70000) + "\x00"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"late":    "hit\ncontext\n" + tail,
		"limited": "hit\nsecond\n" + tail,
	})
	const stdout = "1:hit\n2-context\n"
	settings := DefaultHarnessSettings()
	settings.OutputByteCount = harnessRgResultFooterBytes + len(stdout)
	agent := harnessRgTestScanAgent(t, workspace, settings)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scanCtx := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
	call := &HarnessPiToolCall{
		Id: "rg-frontier", Name: HarnessToolRg,
		Arguments: []byte(`{"args":["-UnoA1","hit|\nq","late"]}`),
	}
	result := agent.runCall(scanCtx, nil, call)
	want := stdout + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
	if result.isError || ctx.Err() != nil || result.text != want {
		t.Fatalf("rg at the exact frontier cap produced %q with context error %v, want %q", result.text, ctx.Err(), want)
	}
	harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)

	quotaCtx, cancelQuota := context.WithCancel(t.Context())
	defer cancelQuota()
	quotaScan := &rgPrintLineTestScanContext{Context: quotaCtx, cancel: cancelQuota, checksLeft: 1024}
	quotaCall := &HarnessPiToolCall{
		Id: "rg-frontier-quota", Name: HarnessToolRg,
		Arguments: []byte(`{"args":["-Unom2","-A1","hit|\nq","late"]}`),
	}
	result = agent.runCall(quotaScan, nil, quotaCall)
	if result.isError || quotaCtx.Err() != nil || result.text != want {
		t.Fatalf("rg at the exact frontier cap with a finite match quota produced %q with context error %v, want %q",
			result.text, quotaCtx.Err(), want)
	}
	harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)

	open := harnessRgTestScanAgent(t, workspace, nil)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	scanCtx = &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
	if result := open.runCall(scanCtx, nil, call); !result.isError || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("the uncapped control did not reach the late cancellation: %+v, %v", result, ctx.Err())
	}

	limited := harnessRgTestCall(t, open, "-Uno", "-m1", "-A1", "hit|second|\nq", "limited")
	if want := "1:hit\n2:second\n"; limited.text != want {
		t.Errorf("rg after its match quota produced %q, want %q", limited.text, want)
	}
	harnessRgTestStatus(t, limited, 0, "")
}

// A later raw hit can reclassify the preceding group's owed context under the -m quota.
// Receipts 8a0bd7eac458c8765bf57426d7310728c71d954d16dcd1821bcf9a4060db0de8
// 5883caede2c88ac5bb9b1d027cd8f34ac3eeccc78e7ac7f1c5ea6f186cd6094f,
// and 6420e855267707766fa43e1bbc4619bcd27caab8d9f3346e9ec0733b43d4877c.
func TestHarnessRgWorkspaceTrueMultilineBinaryContextQuota(t *testing.T) {
	const prefix = "hit\ncontext\nspacer\nhit\n"
	tail := strings.Repeat("x", 70000) + "\x00\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"two":   prefix + tail,
		"three": prefix + "spacer\nhit\n" + tail,
		"four":  "hit\ncontext\ngap\nhit\ncontext\ngap\nhit\ngap\nhit\n" + tail,
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		flag string
		path string
		text string
	}{
		{flag: "-Unm2", path: "two", text: "1:hit\n2:context\n--\n4:hit\n" +
			`binary file matches (found "\0" byte around offset 70023)` + "\n"},
		{flag: "-Unm3", path: "two", text: "1:hit\n2-context\n--\n4:hit\n" +
			`binary file matches (found "\0" byte around offset 70023)` + "\n"},
		{flag: "-Unm3", path: "three", text: "1:hit\n2:context\n--\n4:hit\n5-spacer\n6:hit\n" +
			`binary file matches (found "\0" byte around offset 70034)` + "\n"},
		{flag: "-Unm4", path: "three", text: "1:hit\n2-context\n--\n4:hit\n5-spacer\n6:hit\n" +
			`binary file matches (found "\0" byte around offset 70034)` + "\n"},
		{flag: "-Unm4", path: "four", text: "1:hit\n2-context\n--\n4:hit\n5:context\n--\n7:hit\n8-gap\n9:hit\n" +
			`binary file matches (found "\0" byte around offset 70044)` + "\n"},
		{flag: "-Unm5", path: "four", text: "1:hit\n2-context\n--\n4:hit\n5-context\n--\n7:hit\n8-gap\n9:hit\n" +
			`binary file matches (found "\0" byte around offset 70044)` + "\n"},
	} {
		result := harnessRgTestCall(t, agent, cell.flag, "-A1", "hit|\\Acontext|\nq", cell.path)
		if result.text != cell.text {
			t.Errorf("rg %s on %s returned %q, want %q", cell.flag, cell.path, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, 0, "")
	}
}

// A capped before-context record keeps the match status only for an eligible selection.
// Receipts c64ee5fcb686a00b218629f2b3353dcf53494b93ee83088a501d7dbb648eca38
// and bd9b193868c229d497aa3e21c94d27064b09ac0b53cc7f8126164b1f7c5fa792.
func TestHarnessRgWorkspaceTrueMultilineContextCapStatus(t *testing.T) {
	const prefix = "ctx\nhit\nmore\n"
	tail := strings.Repeat("x", 70000)
	lines := strings.Repeat("x\n", 35000)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"clean":         prefix + tail + "\n",
		"unobserved":    prefix + tail + "\x00\n",
		"selected/data": lines + "ctx\nhit\x00more\n",
		"d/data":        lines + "ctxA\nctx\x00B\nhit\n",
		"outside/data":  lines + "other\x00\nctxA\nctx B\nhit\n",
	})
	for _, cell := range []struct {
		flag             string
		path             string
		text             string
		extraResultBytes int
		exit             int
	}{
		{flag: "-UnB1", path: "clean", text: "1-ctx\n", extraResultBytes: 0, exit: 0},
		{flag: "-UnB1", path: "unobserved", text: "1-ctx\n", extraResultBytes: 0, exit: 0},
		{flag: "-UnB1", path: "selected", text: "selected/data-35001-ctx\n", extraResultBytes: 0, exit: 1},
		{flag: "-UnB2", path: "d", text: "d/data-35001-ctxA\n", extraResultBytes: 0, exit: 1},
		{flag: "-UnB2", path: "d", text: "d/data-35001-ctxA\n", extraResultBytes: 1, exit: 1},
		{flag: "-UnB2", path: "outside", text: "outside/data-35002-ctxA\n", extraResultBytes: 0, exit: 0},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + len(cell.text) + cell.extraResultBytes
		agent := harnessRgTestAgent(t, workspace, settings)
		result := harnessRgTestCall(t, agent, cell.flag, "hit|\nq", cell.path)
		want, stop := cell.text, ""
		if cell.extraResultBytes == 0 {
			stop = harnessRgOutputLimit
			want += harnessRgStopPrefix + stop + harnessRgStopSuffix
		}
		if cell.exit == 1 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg capped before-context on %s with %d extra bytes produced %q, want %q",
				cell.path, cell.extraResultBytes, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, stop)
	}
}

// Tests the first two raw decoder frames, a repeated BOM and code units spanning frames.
// Receipt fb2ce3d63a7a0a62ff125cd597e36e365a3d22c749bae1fb1654f963631f8f82.
func TestHarnessRgWorkspaceUTF16BinaryFrames(t *testing.T) {
	type fixture struct {
		name        string
		rawUnits    []uint16
		offset      int
		printsFirst bool
	}
	padded := func(units int, filler string) []uint16 {
		const first = "needle\n"
		left := units - len(first)
		return utf16.Encode([]rune(first + strings.Repeat(filler+"\n", left/2) + strings.Repeat(filler, left%2)))
	}
	after := utf16.Encode([]rune("\x00needle after\n"))
	frames := []fixture{
		{name: "ascii-first", rawUnits: padded(4095, "q"), offset: 4095, printsFirst: false},
		{name: "ascii-second", rawUnits: padded(4096, "q"), offset: 4096, printsFirst: true},
		{name: "ascii-third", rawUnits: padded(8192, "q"), offset: 8192, printsFirst: true},
		{name: "bom-first", rawUnits: append([]uint16{0xfeff}, padded(4094, "q")...), offset: 4094, printsFirst: false},
		{name: "bom-second", rawUnits: append([]uint16{0xfeff}, padded(4095, "q")...), offset: 4095, printsFirst: true},
		{name: "euro-first", rawUnits: padded(4095, "€"), offset: 8183, printsFirst: false},
		{name: "euro-second", rawUnits: padded(4096, "€"), offset: 8186, printsFirst: true},
		{name: "pair-across", rawUnits: append(padded(4095, "q"), 0xd83d, 0xde00, '\n', 'q'), offset: 4101, printsFirst: true},
		{name: "high-first", rawUnits: append(padded(4094, "q"), 0xd800), offset: 4097, printsFirst: false},
		{name: "high-second", rawUnits: append(padded(4095, "q"), 0xd800), offset: 4098, printsFirst: true},
	}
	files := make(map[string]string)
	orders := map[string]binary.ByteOrder{"le": binary.LittleEndian, "be": binary.BigEndian}
	for name, order := range orders {
		for _, frame := range frames {
			files[name+"-"+frame.name+"/data"] = harnessRgTestUTF16(order, append(frame.rawUnits, after...), "")
		}
	}
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for name := range orders {
		for _, frame := range frames {
			folder := name + "-" + frame.name
			file := folder + "/data"
			tail := fmt.Sprintf(` (found "\0" byte around offset %d)`+"\n", frame.offset)
			explicit := harnessRgTestCall(t, agent, "-n", "needle", file)
			explicitText := "binary file matches" + tail
			if frame.printsFirst {
				explicitText = "1:needle\n" + explicitText
			}
			if explicit.text != explicitText {
				t.Errorf("explicit %s produced %q, want %q", file, explicit.text, explicitText)
			}
			harnessRgTestStatus(t, explicit, 0, "")

			walked := harnessRgTestCall(t, agent, "-n", "needle", folder)
			walkedText, exit := harnessRgNoMatch, 1
			if frame.printsFirst {
				walkedText = file + ":1:needle\n" + file + ": WARNING: stopped searching binary file after match" + tail
				exit = 0
			}
			if walked.text != walkedText {
				t.Errorf("walk %s produced %q, want %q", file, walked.text, walkedText)
			}
			harnessRgTestStatus(t, walked, exit, "")
		}
	}
}

// Tests tiny decoder fills after a retained long line and both complete and partial replacement bytes.
// Receipt 10d65f9d3629540d2ed4b77a4b20e011c4a63c889f1289d2ccf579850cfd9bff.
func TestHarnessRgWorkspaceUTF16TinyFrames(t *testing.T) {
	longLine := func(extra int) string {
		return strings.Repeat("¢", extra) + strings.Repeat("q", 61440-extra-1) + "\n"
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		cells := []struct {
			name   string
			extra  int
			token  string
			prefix string
			offset int
		}{
			{name: "ascii", extra: 4094, token: "h", prefix: "2:h\n", offset: 65537},
			{name: "bmp-admitted", extra: 4093, token: "é", prefix: "2:é\n", offset: 65537},
			{name: "bmp-withheld", extra: 4094, token: "é", prefix: "", offset: 65538},
			{name: "surrogate", extra: 4095, token: "😀", prefix: "", offset: 65541},
		}
		files := make(map[string]string)
		for _, cell := range cells {
			text := longLine(cell.extra) + cell.token + "\nq\x00q\n"
			files[cell.name] = harnessRgTestUTF16(order, utf16.Encode([]rune(text)), "")
		}
		for room := 1; room <= 3; room++ {
			units := utf16.Encode([]rune(longLine(4096 - room)))
			files[fmt.Sprintf("eof-%d", room)] = harnessRgTestUTF16(order, append(units, 0xd800), "\xff")
		}
		agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
		for _, cell := range cells {
			result := harnessRgTestCall(t, agent, "-nF", "-A1", cell.token, cell.name)
			want := cell.prefix + fmt.Sprintf(`binary file matches (found "\0" byte around offset %d)`+"\n", cell.offset)
			if result.text != want {
				t.Errorf("%s tiny %s produced %q, want %q", order, cell.name, result.text, want)
			}
			harnessRgTestStatus(t, result, 0, "")
		}
		for room := 1; room <= 3; room++ {
			path := fmt.Sprintf("eof-%d", room)
			unicode := harnessRgTestCall(t, agent, "-nF", "-A1", "�", path)
			raw := harnessRgTestCall(t, agent, "-nv", "-A1", "^.*$", path)
			unicodeText, rawText, modelText := harnessRgNoMatch, "2:"+"�"[:room]+"\n", "2:"+strings.Repeat("�", room)+"\n"
			unicodeExit, rawExit := 1, 0
			if room == 3 {
				unicodeText, rawText, modelText = "2:�\n", harnessRgNoMatch, harnessRgNoMatch
				unicodeExit, rawExit = 0, 1
			}
			if unicode.text != unicodeText || raw.text != rawText || raw.message(0, true).Text() != modelText {
				t.Errorf("%s tiny EOF at %d bytes returned %q with Unicode search and %q raw, want %q and %q",
					order, room, unicode.text, raw.text, unicodeText, rawText)
			}
			harnessRgTestStatus(t, unicode, unicodeExit, "")
			harnessRgTestStatus(t, raw, rawExit, "")
		}
	}
}

// A partial surrogate at EOF is decoded only after its whole raw file has been admitted.
func TestHarnessRgWorkspaceUTF16MixedRawGrants(t *testing.T) {
	units := append(utf16.Encode([]rune("needle 😀")), 0xd800)
	wide := harnessRgTestUTF16(binary.BigEndian, units, "\xff")
	const raw = "needle\x00"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"wide": wide, "raw": raw})
	const wideRecord = "wide:1:needle 😀�\n"
	const warning = `raw: binary file matches (found "\0" byte around offset 6)` + "\n"
	for _, cell := range []struct {
		grant int
		text  string
		exit  int
	}{
		{grant: len(wide) + len(raw), text: wideRecord + warning, exit: 0},
		{grant: len(wide) + len(raw) - 1, text: wideRecord, exit: 0},
		{grant: len(wide), text: wideRecord, exit: 0},
		{grant: len(wide) - 1, text: "", exit: 1},
	} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = int64(cell.grant)
		result := harnessRgTestCall(t, agent, "-nF", "needle", "wide", "raw", "missing")
		want := cell.text + harnessRgStopPrefix + harnessRgReadLimit + harnessRgStopSuffix
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg at %d raw bytes produced %q, want %q", cell.grant, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, harnessRgReadLimit)
	}
}

// Reads the model-visible repair independently through the JSON encoder.
func harnessRgTestRepairedText(t *testing.T, input string) string {
	t.Helper()
	wire, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var repaired string
	if err := json.Unmarshal(wire, &repaired); err != nil {
		t.Fatal(err)
	}
	return repaired
}

// The shared trusted collector budgets the joined diagnostic and keeps whole records.
func TestHarnessRgSharedDiagnosticUtf8Budget(t *testing.T) {
	for _, parts := range [][]string{
		{"path: ", "a message", "\n"},
		{"path: \xf0", "\x9f", "\x98", "\x80\n"},
		{"path: \xe0", "\x80", "\xff\n"},
	} {
		raw := strings.Join(parts, "")
		exact := len(harnessRgTestRepairedText(t, raw))
		for _, allowance := range []int{exact, exact - 1} {
			output := harnessRgOutput{remaining: allowance}
			if output.diagnostic(false, parts...) || output.stop != harnessRgOutputLimit {
				t.Fatalf("diagnostic %q did not exhaust allowance %d", raw, allowance)
			}
			want := ""
			if allowance == exact {
				want = raw
			}
			if string(output.stderr) != want {
				t.Fatalf("diagnostic allowance %d kept %q, want %q", allowance, output.stderr, want)
			}
		}
	}
}

// The agent's own rg and grep show no part of a value on the person's redaction list, in a file of the workspace: a
// line that holds one shows whole with its marker.
func TestHarnessRgWorkspacePartsKeepHiddenValuesHidden(t *testing.T) {
	const hidden = "hunter2-orchard"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"key.txt": "key " + hidden + " end\nnext line\n"})
	agent := harnessRgTestAgent(t, workspace, nil)
	list := newTestRedactionList(t, nil, 71)
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agent.harness.liveCheck = check
	if _, err := list.Redact([]byte(hidden)); err != nil {
		t.Fatal(err)
	}
	grep, err := HarnessGnuGrepToolSpec().New(agent.harness)
	if err != nil {
		t.Fatal(err)
	}
	ctx := harnessGrepTestContext(t, workspace)
	for _, cell := range []struct {
		argv []string
		// what the lines with nothing hidden print
		rest string
	}{
		{argv: []string{"-o", ".{5}"}, rest: "next \n"},
		{argv: []string{"-o", "key .{8}"}},
		{argv: []string{"-on", ".{5}"}, rest: "2:next \n"},
	} {
		input, err := json.Marshal(map[string][]string{"args": append([]string{"-E"}, append(cell.argv, "key.txt")...)})
		if err != nil {
			t.Fatal(err)
		}
		searched, err := grep.Execute(ctx, "grep-test", input, nil)
		if err != nil {
			t.Fatalf("grep %q: %v", cell.argv, err)
		}
		for name, text := range map[string]string{"rg": harnessRgTestCall(t, agent, append(cell.argv, "key.txt")...).text, "grep": searched.Text} {
			line, rest, _ := strings.Cut(text, "\n")
			if part := testRgPartOf(text, hidden); part != "" || !strings.Contains(line, "key [REDACTED:") || !strings.HasSuffix(line, "] end") || !strings.HasSuffix(rest, cell.rest) || (rest == "") != (cell.rest == "") {
				t.Errorf("%s %q showed %q of a hidden value in %q", name, cell.argv, part, text)
			}
		}
	}
}

// Only a search over refs has its whole output checked, so only it keeps the lines that print in parts, and one copy of
// them until the live check hid something in one. What each check reads is the same as with two.
func TestHarnessRgKeepsNoSecondCopyOfALine(t *testing.T) {
	first, second, third := []byte("a long first line\n"), []byte("key hunter2-orchard end\n"), []byte("a long third line\n")
	shown := []byte("key [REDACTED:1] end\n")
	output := harnessRgOutput{remaining: 1024}
	output.trustedFile().wholeLine([]byte("x\n"), first, first)
	output.trustedFile().wholeLine([]byte("x\n"), second, shown)
	if len(output.read) != 0 || len(output.shown) != 0 {
		t.Fatalf("a search of the workspace keeps %q and %q", output.read, output.shown)
	}
	output = harnessRgOutput{remaining: 1024, checked: true}
	output.trustedFile().wholeLine([]byte("x\n"), first, first)
	if string(output.read) != string(first) || len(output.shown) != 0 || string(output.shownLines()) != string(first) {
		t.Fatalf("a line with nothing hidden is kept as %q and %q", output.read, output.shown)
	}
	output.trustedFile().wholeLine([]byte("x\n"), second, shown)
	output.trustedFile().wholeLine([]byte("x\n"), third, third)
	if string(output.read) != string(first)+string(second)+string(third) || string(output.shownLines()) != string(first)+string(shown)+string(third) {
		t.Fatalf("the lines are kept as %q and %q", output.read, output.shownLines())
	}
}
