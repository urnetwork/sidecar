//go:build !js && !ios && !android && !sdk_mobile_bind

// The install side of the person's mcp_mail switch (QD-1658, S-REACH-4; tools_mail_switch.go holds the daemon's side):
// no install, user or project, of any harness, Cursor's among them, asks anything of mail or writes a leave-out of the
// mail tools into the harness's files, and no seal holds an answer; a seal an install wrote while the per-install ask
// stood still reads, and its answer is not acted on.

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The marks the retired leave-out wrote: Claude Code's deny rules and Codex's disabled_tools.
var testRetiredMailLeaveOuts = []string{"mcp__ur__mail_list", "mcp__ur__mail_read", "mcp__ur__calendar_list", "disabled_tools"}

// Every harness installs, user and project alike, Cursor's with nothing refused: its files hold no leave-out of the
// mail tools, its seal no answer, and the daemon's check reads it unchanged.
func TestInstallAsksNoMailQuestion(t *testing.T) {
	for _, harness := range HarnessNames() {
		for _, project := range []bool{false, true} {
			home, state := testHarnessHome(t, harness), t.TempDir()
			args := testHarnessArgs(harness, home, state)
			if project {
				args.ProjectDirectory = t.TempDir()
			}
			plan, err := PlanHarnessInstall(args)
			if err != nil {
				t.Fatalf("%s project %v: %v", harness, project, err)
			}
			if err := plan.Write(); err != nil {
				t.Fatalf("%s project %v: %v", harness, project, err)
			}
			for _, file := range plan.Files {
				content, err := os.ReadFile(file.Path)
				if err != nil {
					continue
				}
				for _, mark := range testRetiredMailLeaveOuts {
					if strings.Contains(string(content), mark) {
						t.Errorf("%s project %v: %s holds %s", harness, project, file.Path, mark)
					}
				}
			}
			seals, _, err := ReadHarnessSeals(state, args.Ingest.HarnessConfigByteCount)
			if err != nil || len(seals) != 1 || seals[0].RetiredMailAsk != "" {
				t.Fatalf("%s project %v: the seals %+v, %v", harness, project, seals, err)
			}
			if raw := testSealFileText(t, state); strings.Contains(raw, "mail_ask") {
				t.Errorf("%s project %v: the seal names a mail answer:\n%s", harness, project, raw)
			}
			cwd := home
			if project {
				cwd = args.ProjectDirectory
			}
			if testHarnessChanged(t, testHarnessCheck(state), harness, cwd) {
				t.Errorf("%s project %v: a fresh install reads changed", harness, project)
			}
		}
	}
}

// A seal written while the per-install ask stood, holding its yes, still reads and still holds its install, since that
// answer wrote nothing into the harness's files; the next install seals it again without the answer.
func TestSealWithRetiredMailAnswerReads(t *testing.T) {
	home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
	testInstallHarness(t, testHarnessArgs(codexHookHarness, home, state))
	path := testSealFilePath(t, state)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sealed := map[string]any{}
	if err := json.Unmarshal(content, &sealed); err != nil {
		t.Fatal(err)
	}
	sealed["mail_ask"] = "allow"
	retired, err := json.MarshalIndent(sealed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, retired, 0o600); err != nil {
		t.Fatal(err)
	}
	seals, unreadable, err := ReadHarnessSeals(state, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
	if err != nil || unreadable != 0 || len(seals) != 1 || seals[0].RetiredMailAsk != "allow" {
		t.Fatalf("the retired seal reads %+v, %d unreadable, %v", seals, unreadable, err)
	}
	if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, home) {
		t.Fatal("a seal holding the ask's yes reads changed")
	}
	plan := testInstallHarness(t, testHarnessArgs(codexHookHarness, home, state))
	if changed, err := plan.Changed(); err != nil || changed {
		t.Fatalf("the install again changes its files: %v, %v", changed, err)
	}
	if raw := testSealFileText(t, state); strings.Contains(raw, "mail_ask") {
		t.Errorf("the seal written again names the answer:\n%s", raw)
	}
}

// The one seal file under state's harness directory.
func testSealFilePath(t *testing.T, state string) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(state, harnessSealDirectoryName, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	seals := []string{}
	for _, path := range paths {
		if filepath.Base(path) != harnessTelemetryFileName {
			seals = append(seals, path)
		}
	}
	if len(seals) != 1 {
		t.Fatalf("seals %v", seals)
	}
	return seals[0]
}

// The one seal file's text.
func testSealFileText(t *testing.T, state string) string {
	t.Helper()
	content, err := os.ReadFile(testSealFilePath(t, state))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}
