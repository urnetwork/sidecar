package main

// `ur status`'s harness lines (MCP-M6-04): a harness installed fail-closed is named with what the form does there,
// one installed fail-open is not.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Name only supported fail-closed installs and count a misplaced receipt as unreadable.
func TestStatusNamesFailClosedHarnesses(t *testing.T) {
	directory := shortTestDirectory(t)
	cli, stdout, _ := newTestUrCli(filepath.Join(directory, "s"))
	cli.instance = sidecar.DefaultSidecarSettings().Instance
	state := t.TempDir()
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	statusHome := t.TempDir()
	previousHome := urHarnessHome
	urHarnessHome = func() (string, error) { return statusHome, nil }
	t.Cleanup(func() { urHarnessHome = previousHome })
	install := func(harness string, required bool) {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
			t.Fatal(err)
		}
		plan, err := mcp.PlanHarnessInstall(&mcp.HarnessInstallArgs{
			Harness:        harness,
			Home:           home,
			UrPath:         "/opt/ur/bin/ur",
			StateDirectory: state,
			RecordRequired: required,
			Ingest:         sidecar.DefaultSidecarSettings().Ingest,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	install("claude", true)
	writeTestFormerClaudeReceipt(t, state, true)
	install("codex", true)
	install("grok", false)
	printUrStatusHarnesses(context.Background(), cli)
	out := stdout.String()
	if !strings.Contains(out, "claude in your own files: fail-closed") || !strings.Contains(out, "codex in your own files: fail-closed only while each hook runs") {
		t.Errorf("the fail-closed harnesses are not named: %q", out)
	}
	if strings.Contains(out, "harness:    grok") || strings.Contains(out, "harness:    claude-code") {
		t.Errorf("the status reported protection from a fail-open or obsolete receipt: %q", out)
	}

	sealDirectory := filepath.Join(state, "harness")
	if err := os.Rename(filepath.Join(sealDirectory, "codex.json"), filepath.Join(sealDirectory, "other.json")); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	printUrStatusHarnesses(t.Context(), cli)
	out = stdout.String()
	if strings.Contains(out, "harness:    codex") || !strings.Contains(out, "claude in your own files: fail-closed") ||
		!strings.Contains(out, "harnesses:  1 seals do not read: run ur install again\n") {
		t.Errorf("status after the Codex receipt moved: %q", out)
	}
}

// Writes a readable development receipt beside the current one for status tests.
func writeTestFormerClaudeReceipt(t *testing.T, state string, required bool) {
	t.Helper()
	directory := filepath.Join(state, "harness")
	current, err := os.ReadFile(filepath.Join(directory, "claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	var obsolete mcp.HarnessSeal
	if err := json.Unmarshal(current, &obsolete); err != nil {
		t.Fatal(err)
	}
	obsolete.Harness = "claude-code"
	obsolete.RecordRequired = required
	raw, err := json.Marshal(obsolete)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "claude-code.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	seals, unread, err := mcp.ReadHarnessSeals(state, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
	if err != nil || unread != 0 || !slices.ContainsFunc(seals, func(seal *mcp.HarnessSeal) bool {
		return seal.Harness == obsolete.Harness && seal.RecordRequired == required
	}) {
		t.Fatalf("the raw receipt was never admitted to status input: unread %d, error %v", unread, err)
	}
}

func TestUrStatusListsInstalledHarnessSkills(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the install names POSIX paths")
	}
	state, home := t.TempDir(), t.TempDir()
	const executable = "/opt/ur/bin/ur"
	previousHome, previousExecutable := urHarnessHome, urHarnessExecutable
	urHarnessHome = func() (string, error) { return home, nil }
	urHarnessExecutable = func() (string, error) { return executable, nil }
	t.Cleanup(func() { urHarnessHome, urHarnessExecutable = previousHome, previousExecutable })
	project := filepath.Join(home, "example")
	for _, directory := range []string{filepath.Join(home, ".codex"), project} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, directory := range []string{"", project, t.TempDir()} {
		plan, err := mcp.PlanHarnessInstall(&mcp.HarnessInstallArgs{
			Harness:          "codex",
			Home:             home,
			ProjectDirectory: directory,
			UrPath:           executable,
			StateDirectory:   state,
			Ingest:           sidecar.DefaultSidecarSettings().Ingest,
			SupportSkill:     directory == "",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(state, "harness", "codex.json")); err != nil {
		t.Fatal(err)
	}
	projectSkill := filepath.Join(project, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	const edit = "owner's project edit\n"
	if err := os.WriteFile(projectSkill, []byte(edit), 0o644); err != nil {
		t.Fatal(err)
	}

	daemon := startTestControlDaemon(t, &testUrDaemonTarget{}, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	if code := cli.main(context.Background(), []string{"ur", "status"}); code != urExitOk {
		t.Fatalf("status exited %d: %s", code, stderr.String())
	}
	out := stdout.String()
	// the project's install wrote only the core, as an install that takes no set does; the release's set lacks the rest
	lacking := testUrSkillNames(sidecar.SkillSet(urHarnessSkillSettings()))[1:]
	for _, line := range []string{
		"skills:     shared skills in your own files, 2 installed (sidecar, sidecar-support)\n",
		"skills:     codex in project \"example\", 0 installed, differs from this release (sidecar), lacks this release's (" +
			strings.Join(lacking, ", ") + ")\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("status missing %q: %s", line, out)
		}
	}
	if strings.Count(out, "skills:     ") != 2 || strings.Contains(out, "harness:    codex") || strings.Contains(out, home) {
		t.Errorf("unexpected status output: %s", out)
	}
	if content, err := os.ReadFile(projectSkill); err != nil || string(content) != edit {
		t.Fatalf("status changed the edited project skill: got %q, %v", content, err)
	}

	userSkill := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	if err := os.WriteFile(userSkill, []byte(edit), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "status"}); code != urExitOk {
		t.Fatalf("status exited %d: %s", code, stderr.String())
	}
	const different = "skills:     shared skills in your own files, 1 installed (sidecar-support), differs from this release (sidecar)\n"
	if !strings.Contains(stdout.String(), different) {
		t.Errorf("different plain file: %s", stdout.String())
	}
}
