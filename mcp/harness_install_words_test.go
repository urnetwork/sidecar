//go:build !js && !ios && !android && !sdk_mobile_bind

// The who-reads line `ur install <binary>` prints (DESIGN-COMPUTE §47.7; D-FL-4, D-FL-7; FL-7): each install adapter's
// words held to DESIGN-COMPUTE §2.8's <harness>, <vendor> and <readers> lists, the line they make for each binary, a plan
// that carries it, a user's and a project's, and an install whose words are incomplete refused before anything is read.

package mcp

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// DESIGN-COMPUTE §2.8's fill lists by harness, "<harness>", "<vendor>" and "<readers>", each binary to its words, a
// wrapped item's lines joined with a space.
func testHarnessWordsDesign(t *testing.T) map[string]map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "DESIGN-COMPUTE.md"))
	if err != nil {
		t.Fatal(err)
	}
	design := string(data)
	start := strings.Index(design, "\n### 2.8 ")
	if start < 0 {
		t.Fatal("DESIGN-COMPUTE.md has no §2.8")
	}
	section := design[start+1:]
	if end := strings.Index(section, "\n### 2.9 "); 0 <= end {
		section = section[:end]
	}
	lists := map[string]map[string]string{}
	list, binary := "", ""
	for _, line := range strings.Split(section, "\n") {
		switch {
		case strings.HasSuffix(line, ", by harness:"):
			list, binary = strings.TrimSuffix(line, ", by harness:"), ""
			lists[list] = map[string]string{}
		case list == "":
		case strings.HasPrefix(line, "- "):
			name, value, found := strings.Cut(strings.TrimPrefix(line, "- "), ": ")
			if !found {
				t.Fatalf("§2.8's %s list holds a line without its binary: %q", list, line)
			}
			binary = name
			lists[list][binary] = value
		case strings.HasPrefix(line, "  ") && binary != "":
			lists[list][binary] += " " + strings.TrimSpace(line)
		default:
			list, binary = "", ""
		}
	}
	return lists
}

// Every install adapter's words are §2.8's for its binary, one list entry for each of the six binaries and an adapter
// for each, and the readers name the vendor first; the registry's name and models are not those words.
func TestHarnessInstallWordsAreTheDisclosuresFills(t *testing.T) {
	lists := testHarnessWordsDesign(t)
	binaries := slices.Sorted(maps.Keys(harnessInstallAdapters))
	if want := []string{"agy", "claude", "codex", "copilot", "gemini", "grok"}; !slices.Equal(binaries, want) {
		t.Fatalf("install adapters for %v, want %v", binaries, want)
	}
	for _, list := range []string{"<harness>", "<vendor>", "<readers>"} {
		if names := slices.Sorted(maps.Keys(lists[list])); !slices.Equal(names, binaries) {
			t.Fatalf("§2.8's %s list names %v, the install adapters %v", list, names, binaries)
		}
	}
	for _, binary := range binaries {
		words := harnessInstallAdapters[binary].words()
		got := map[string]string{"<harness>": words.harness, "<vendor>": words.vendor, "<readers>": words.readers}
		for list, value := range got {
			if value != lists[list][binary] {
				t.Errorf("%s's %s is %q, §2.8's %q", binary, list, value, lists[list][binary])
			}
		}
		if !words.complete() {
			t.Errorf("%s's words are incomplete: %+v", binary, words)
		}
	}
	// "Grok Build (formerly Cursor)" is the registry's name; §2.8's is "Grok Build"
	if words := harnessInstallAdapters[grokHookHarness].words(); words.harness == HarnessDisplayName(grokHookHarness) {
		t.Errorf("grok's words take the registry's name %q", words.harness)
	}
}

// The line for each binary: FL-7's for Claude Code word for word, its company alone where the readers are the vendor,
// and every reader as its subject where the harness runs other companies' models, the account's terms the vendor's.
func TestHarnessInstallWhoReadsLine(t *testing.T) {
	lines := map[string]string{}
	for binary, adapter := range harnessInstallAdapters {
		lines[binary] = adapter.words().whoReadsLine()
	}
	// INTEGRATION FL-7 step 1, and DESIGN-COMPUTE §47.7's line
	if want := "Anthropic reads what Claude Code reads through ur: the files, mail and history it opens with ur's tools, under " +
		"your Anthropic account's terms. Claude Code also reads this computer's files without ur."; lines["claude"] != want {
		t.Errorf("claude's line:\n%s\nwant:\n%s", lines["claude"], want)
	}
	want := map[string]string{
		"codex": "OpenAI reads what Codex reads through ur: the files, mail and history it opens with ur's tools, under your " +
			"OpenAI account's terms. Codex also reads this computer's files without ur.",
		"gemini": "Google reads what Gemini CLI reads through ur: the files, mail and history it opens with ur's tools, under " +
			"your Google account's terms. Gemini CLI also reads this computer's files without ur.",
		"grok": "SpaceXSI, and for another company's model, that company, reads what Grok Build reads through ur: the files, " +
			"mail and history it opens with ur's tools, under your SpaceXSI account's terms. Grok Build also reads this " +
			"computer's files without ur.",
		"agy": "Google, and for another company's model, that company, reads what Antigravity reads through ur: the files, " +
			"mail and history it opens with ur's tools, under your Google account's terms. Antigravity also reads this " +
			"computer's files without ur.",
		"copilot": "GitHub, and for another company's model, that company, reads what Copilot CLI reads through ur: the " +
			"files, mail and history it opens with ur's tools, under your GitHub account's terms. Copilot CLI also reads " +
			"this computer's files without ur.",
	}
	for binary, line := range want {
		if lines[binary] != line {
			t.Errorf("%s's line:\n%s\nwant:\n%s", binary, lines[binary], line)
		}
	}
	for binary, line := range lines {
		if strings.Contains(line, "\n") || strings.Contains(line, "<") || strings.Contains(line, "TEE") {
			t.Errorf("%s's line is not one line of filled words that leaves TEE only to the second pass: %q", binary, line)
		}
	}
}

// A plan carries its harness's line, the six binaries' user installs (the dark three as a live conformance run's release
// list installs them) and a project install alike.
func TestHarnessInstallPlanCarriesWhoReads(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.InstallHarnesses = slices.Sorted(maps.Keys(harnessInstallAdapters))
	for binary, adapter := range harnessInstallAdapters {
		args := testHarnessArgs(binary, t.TempDir(), t.TempDir())
		args.Ingest = ingest
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatalf("%s: %v", binary, err)
		}
		if want := adapter.words().whoReadsLine(); plan.WhoReads != want {
			t.Errorf("%s's plan carries %q, want %q", binary, plan.WhoReads, want)
		}
		plan.Close()
	}
	args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
	args.ProjectDirectory = t.TempDir()
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if !strings.HasPrefix(plan.WhoReads, "Anthropic reads what Claude Code reads through ur: ") {
		t.Errorf("the project plan carries %q", plan.WhoReads)
	}
}

// An adapter whose words leave out its company or name a reader before the vendor.
type testHarnessWordsAdapter struct {
	claudeInstallAdapter
	given harnessWords
}

// The words the test gives it.
func (self *testHarnessWordsAdapter) words() harnessWords {
	return self.given
}

// An install whose words name no company, or readers that do not start with the vendor, is refused before any file
// is read or planned.
func TestHarnessInstallRefusesIncompleteWords(t *testing.T) {
	release := harnessInstallAdapters[claudeHookHarness]
	t.Cleanup(func() { harnessInstallAdapters[claudeHookHarness] = release })
	for _, words := range []harnessWords{
		{},
		{harness: "Claude Code", readers: "Anthropic"},
		{harness: "Claude Code", vendor: "Anthropic"},
		{vendor: "Anthropic", readers: "Anthropic"},
		{harness: "Claude Code", vendor: "Anthropic", readers: "another company, and Anthropic"},
		{harness: "Claude Code", vendor: "Anthropic", readers: "Anthropicx"},
	} {
		harnessInstallAdapters[claudeHookHarness] = &testHarnessWordsAdapter{given: words}
		home := t.TempDir()
		if _, err := PlanHarnessInstall(testHarnessArgs(claudeHookHarness, home, t.TempDir())); err == nil ||
			!strings.Contains(err.Error(), "names no company") {
			t.Errorf("%+v: %v", words, err)
		}
		if entries, _ := os.ReadDir(home); 0 < len(entries) {
			t.Errorf("%+v: the refused install wrote into its home", words)
		}
	}
}
