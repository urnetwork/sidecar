//go:build !js && !ios && !android && !sdk_mobile_bind

// The record of an install being written: what it says of a grant, and what a write that failed leaves.

package mcp

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func testInstallRead(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// A grant is named before the daemon makes it, and until it is revoked or its install stands.
func TestHarnessGatewayGrantRecorded(t *testing.T) {
	state := t.TempDir()
	ingest := sidecar.DefaultSidecarSettings().Ingest
	standing := sidecar.NewId()
	gateway := &HarnessUnfinishedGateway{Network: "home", Harness: codexHookHarness, Agent: "builder", Standing: []sidecar.Id{standing}}
	if err := RecordHarnessGatewayGrant(state, gateway, ingest); err != nil {
		t.Fatal(err)
	}
	read := func() []*HarnessUnfinishedInstall {
		t.Helper()
		installs, err := UnfinishedHarnessInstalls(state, ingest)
		if err != nil {
			t.Fatal(err)
		}
		return installs
	}
	installs := read()
	if len(installs) != 1 || installs[0].Gateway == nil || installs[0].Gateway.Network != "home" || installs[0].Gateway.Agent != "builder" ||
		len(installs[0].Gateway.Standing) != 1 || installs[0].Gateway.Standing[0] != standing {
		t.Fatalf("the grant's record: %+v", installs)
	}
	// not revoked: still named
	if err := installs[0].Undo(false); err != nil {
		t.Fatal(err)
	}
	if installs = read(); len(installs) != 1 || installs[0].Gateway == nil {
		t.Fatalf("a grant that stands is forgotten: %+v", installs)
	}
	if err := installs[0].Undo(true); err != nil {
		t.Fatal(err)
	}
	if installs = read(); len(installs) != 0 {
		t.Fatalf("a revoked grant is still named: %+v", installs[0])
	}

	if err := RecordHarnessGatewayGrant(state, gateway, ingest); err != nil {
		t.Fatal(err)
	}
	if err := ForgetHarnessGatewayGrant(state, codexHookHarness, ingest); err != nil {
		t.Fatal(err)
	}
	if installs = read(); len(installs) != 0 {
		t.Fatalf("a forgotten grant is still named: %+v", installs[0])
	}
	if err := ForgetHarnessGatewayGrant(state, codexHookHarness, ingest); err != nil {
		t.Errorf("nothing to forget: %v", err)
	}
}

// Writes plan as Write does, killed between its seal and its record's end.
func testInstallSealedOnly(t *testing.T, plan *HarnessInstallPlan) {
	t.Helper()
	record, err := plan.beginRecord()
	if err != nil {
		t.Fatal(err)
	}
	plan.record = record
	if err := plan.writeInstall(plan.usesOwnership()); err != nil {
		t.Fatal(err)
	}
}

// The grant that a stopped install made stays named when the install after it has no gateway, or another agent's, whether
// that one ends or is killed once its seal is on disk. The install that uses the grant ends the naming.
func TestHarnessGatewayGrantOutlivesAnInstallWithoutIt(t *testing.T) {
	for _, one := range []struct {
		name   string
		agent  string
		plain  bool
		killed bool
		stands bool
	}{
		{name: "plain", plain: true, stands: true},
		{name: "plain, killed after its seal", plain: true, killed: true, stands: true},
		{name: "another agent's", agent: "builder", stands: true},
		{name: "another agent's, killed after its seal", agent: "builder", killed: true, stands: true},
		{name: "its own"},
		{name: "its own, killed after its seal", killed: true},
	} {
		t.Log(one.name)
		home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
		args := testHarnessArgs(codexHookHarness, home, state)
		if err := RecordHarnessGatewayGrant(state, &HarnessUnfinishedGateway{Harness: codexHookHarness, Agent: codexHookHarness}, args.Ingest); err != nil {
			t.Fatal(err)
		}
		if !one.plain {
			args.Gateway = testHarnessGateway()
			args.Gateway.Agent, args.Agent = one.agent, one.agent
		}
		if one.killed {
			plan, err := PlanHarnessInstall(args)
			if err != nil {
				t.Fatal(err)
			}
			testInstallSealedOnly(t, plan)
		} else {
			testInstallHarness(t, args)
		}
		for range 2 {
			// the first call ends the record of an install whose seal stands
			installs, err := UnfinishedHarnessInstalls(state, args.Ingest)
			if err != nil {
				t.Fatal(err)
			}
			if !one.stands {
				if len(installs) != 0 {
					t.Errorf("still named: %+v", installs[0])
				}
				continue
			}
			if len(installs) != 1 || installs[0].Gateway == nil || 0 < len(installs[0].Restored)+len(installs[0].Removed)+len(installs[0].Changed) {
				t.Fatalf("nobody names the grant: %+v", installs)
			}
		}
	}
}

// One record names one grant. A second try at the same one keeps what stood before the first, and one for another agent
// or network waits until the first is revoked.
func TestHarnessGatewayGrantRecordedOnce(t *testing.T) {
	state, ingest := t.TempDir(), sidecar.DefaultSidecarSettings().Ingest
	standing := sidecar.NewId()
	if err := RecordHarnessGatewayGrant(state, &HarnessUnfinishedGateway{Harness: codexHookHarness, Agent: "builder", Standing: []sidecar.Id{standing}}, ingest); err != nil {
		t.Fatal(err)
	}
	made := sidecar.NewId()
	if err := RecordHarnessGatewayGrant(state, &HarnessUnfinishedGateway{Harness: codexHookHarness, Agent: "builder", Standing: []sidecar.Id{standing, made}}, ingest); err != nil {
		t.Fatal(err)
	}
	for _, other := range []*HarnessUnfinishedGateway{{Harness: codexHookHarness, Agent: "reviewer"}, {Harness: codexHookHarness, Agent: "builder", Network: "work"}} {
		if err := RecordHarnessGatewayGrant(state, other, ingest); err == nil || !strings.Contains(err.Error(), "ur uninstall codex") {
			t.Errorf("%+v takes the first one's place: %v", other, err)
		}
	}
	installs, err := UnfinishedHarnessInstalls(state, ingest)
	if err != nil || len(installs) != 1 || !slices.Equal(installs[0].Gateway.Standing, []sidecar.Id{standing}) {
		t.Fatalf("the record: %+v %v", installs, err)
	}
}

// A project whose folder is gone gets nothing back, not even a file that ur had removed, and the folder is not made
// again. ur's own files go back, so that no other install trips over them.
func TestHarnessInstallUndoOfAProjectThatIsGone(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	project := filepath.Join(t.TempDir(), "site")
	removed := filepath.Join(project, ".claude", "skills", "old", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(removed), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(removed, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := testHarnessArgs(claudeHookHarness, home, state)
	args.ProjectDirectory = project
	args.SetSkills(sidecar.DefaultSidecarSettings())
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	record, err := plan.beginRecord()
	if err != nil {
		t.Fatal(err)
	}
	// ur removes a skill that left the release, publishes its inventory, and is killed
	file, err := record.stand(removed, args.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	record.add(&record.Files, file, "")
	if err := record.write(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}
	if err := plan.publishSkillInventory(); err != nil {
		t.Fatal(err)
	}
	inventory := harnessSkillRecordPath(plan.Seal, state)
	if _, err := os.Stat(inventory); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(project); err != nil {
		t.Fatal(err)
	}

	installs, err := UnfinishedHarnessInstalls(state, args.Ingest)
	if err != nil || len(installs) != 1 || !installs[0].In(project) || 0 < len(installs[0].Restored)+len(installs[0].Removed) {
		t.Fatalf("a project that is gone: %+v %v", installs, err)
	}
	if err := installs[0].Undo(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(project); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder is there again: %v", err)
	}
	for _, path := range []string{inventory, harnessInstallRecordPath(state, claudeHookHarness, project)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left: %v", path, err)
		}
	}
}

// The same for a folder of the person's own that they removed since: ur removes files, never a folder.
func TestHarnessInstallUndoOfAFolderThatIsGone(t *testing.T) {
	state := t.TempDir()
	directory := filepath.Join(t.TempDir(), "skills", "old")
	removed := filepath.Join(directory, "SKILL.md")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(removed, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	record, err := openHarnessInstallRecord(harnessInstallRecordPath(state, claudeHookHarness, ""), claudeHookHarness, "", ingest)
	if err != nil {
		t.Fatal(err)
	}
	file, err := record.stand(removed, ingest)
	if err != nil {
		t.Fatal(err)
	}
	record.add(&record.Files, file, "")
	if err := record.write(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}
	installs, err := UnfinishedHarnessInstalls(state, ingest)
	if err != nil || len(installs) != 1 || !slices.Equal(installs[0].Changed, []string{removed}) {
		t.Fatalf("a folder that is gone: %+v %v", installs, err)
	}
	if err := installs[0].Undo(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder is there again: %v", err)
	}
}

// A record that does not read, or that a newer ur wrote, says so for its own harness and project, with the file and what
// to do. The others are listed as ever, and a file that does not read now is one that changed.
func TestUnfinishedHarnessInstallsPastOneThatDoesNotRead(t *testing.T) {
	state, home := t.TempDir(), t.TempDir()
	ingest := sidecar.DefaultSidecarSettings().Ingest
	project := filepath.Join(home, "site")
	write := func(harness string, project string, content string) string {
		t.Helper()
		path := harnessInstallRecordPath(state, harness, project)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	damaged := write(claudeHookHarness, project, "{\"fixture-secret\": ")
	newer := write(codexHookHarness, "", "{\"version\": 2, \"harness\": \"codex\", \"fixture-secret\": true}")
	folder := filepath.Join(home, "hooks.json")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	record, err := openHarnessInstallRecord(harnessInstallRecordPath(state, "grok", ""), "grok", "", ingest)
	if err != nil {
		t.Fatal(err)
	}
	record.Files = []*harnessInstallRecordFile{{Path: folder, Directory: home, After: harnessWrittenSkill([]byte("ur's"))}}
	if err := record.write(); err != nil {
		t.Fatal(err)
	}

	installs, err := UnfinishedHarnessInstalls(state, ingest)
	if err != nil || len(installs) != 3 {
		t.Fatalf("%d installs: %v", len(installs), err)
	}
	for _, install := range installs {
		says, in := "", ""
		switch install.Harness {
		case claudeHookHarness:
			says, in = damaged+". It holds what the files were before ur install: check them, then delete it", project
		case codexHookHarness:
			says = newer + ": update ur, then try again"
		default:
			if install.Unreadable != nil || !slices.Equal(install.Changed, []string{folder}) {
				t.Errorf("the one that reads: %+v", install)
			}
			continue
		}
		if install.Unreadable == nil || !strings.Contains(install.Unreadable.Error(), says) || strings.Contains(install.Unreadable.Error(), "fixture-secret") {
			t.Errorf("%s: %v", install.Harness, install.Unreadable)
		}
		if !install.In(in) || install.In(home) {
			t.Errorf("%s: whose it is", install.Harness)
		}
		if err := install.Undo(true); err == nil {
			t.Errorf("%s: put back from a record that does not read", install.Harness)
		}
	}
	for _, path := range []string{damaged, newer} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("the record is gone: %v", err)
		}
	}
}

// A write that failed before any file leaves no record. One that failed after some leaves it, and says what puts them
// back.
func TestHarnessInstallFailureSaysWhatPutsItBack(t *testing.T) {
	home, state := testHarnessHome(t, claudeHookHarness), t.TempDir()
	plan, err := PlanHarnessInstall(testHarnessArgs(claudeHookHarness, home, state))
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("synthetic failure")
	before := testInstallRead(t, filepath.Join(home, ".claude", "settings.json"))
	if err := plan.recorded(func() error { return broken }); !errors.Is(err, broken) || strings.Contains(err.Error(), "ur uninstall") {
		t.Errorf("nothing written: %v", err)
	}
	if installs, err := UnfinishedHarnessInstalls(state, plan.args.Ingest); err != nil || len(installs) != 0 {
		t.Errorf("nothing written, and unfinished: %+v %v", installs, err)
	}
	err = plan.recorded(func() error {
		for _, file := range plan.Files {
			if file.Path == filepath.Join(home, ".claude", "settings.json") {
				if err := plan.writeFile(file); err != nil {
					t.Fatal(err)
				}
			}
		}
		return broken
	})
	if !errors.Is(err, broken) || !strings.Contains(err.Error(), "ur uninstall claude puts back what was written") {
		t.Errorf("one file written: %v", err)
	}
	installs, err := UnfinishedHarnessInstalls(state, plan.args.Ingest)
	if err != nil || len(installs) != 1 || len(installs[0].Restored) != 1 {
		t.Fatalf("one file written: %+v %v", installs, err)
	}
	if err := installs[0].Undo(true); err != nil {
		t.Fatal(err)
	}
	if after := testInstallRead(t, filepath.Join(home, ".claude", "settings.json")); after != before {
		t.Errorf("put back:\n%s", after)
	}
}

// Codex's install says in ur's own files what it is about to write before it writes any of Codex's. When the first of
// those fails, nothing of Codex's has changed: ur's own is put back, no stopped install is left for the person to undo, and
// the same install goes through once nothing is in its way.
func TestHarnessInstallThatFailsBeforeItsFirstFileLeavesNothing(t *testing.T) {
	home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
	plan, err := PlanHarnessInstall(testHarnessArgs(codexHookHarness, home, state))
	if err != nil {
		t.Fatal(err)
	}
	ownership := filepath.Join(state, harnessSealDirectoryName, codexOwnershipDomain.recordName())
	broken := errors.New("synthetic failure")
	err = plan.recorded(func() error {
		stateRoot, err := os.OpenRoot(state)
		if err != nil {
			return err
		}
		defer stateRoot.Close()
		homeRoot, err := os.OpenRoot(home)
		if err != nil {
			return err
		}
		defer homeRoot.Close()
		if _, err := plan.prepareOwnedInstall(stateRoot, homeRoot, nil, nil); err != nil {
			return err
		}
		if _, err := os.Stat(ownership); err != nil {
			t.Errorf("ur's own says nothing before the first file: %v", err)
		}
		return broken
	})
	if !errors.Is(err, broken) || strings.Contains(err.Error(), "ur uninstall") {
		t.Errorf("none of Codex's files written: %v", err)
	}
	if _, err := os.Stat(ownership); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ur's own still says that an install is being written: %v", err)
	}
	if installs, err := UnfinishedHarnessInstalls(state, plan.args.Ingest); err != nil || len(installs) != 0 {
		t.Errorf("none of Codex's files written, and unfinished: %+v %v", installs, err)
	}
	again, err := PlanHarnessInstall(testHarnessArgs(codexHookHarness, home, state))
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Write(); err != nil {
		t.Errorf("the second install: %v", err)
	}
}

// A repair whose first write is refused changes nothing and leaves nothing that stops the next one: Codex's ownership,
// which says that an install begins before the first of Codex's files is written, is as it was.
func TestHarnessInstallRefusedAtItsFirstFile(t *testing.T) {
	home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
	args := testHarnessArgs(codexHookHarness, home, state)
	testInstallHarness(t, args)
	tree := func(folder string) map[string]string {
		t.Helper()
		files := map[string]string{}
		if err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() {
				files[path] = testInstallRead(t, path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return files
	}
	codex := filepath.Join(home, ".codex")
	files, own := tree(home), tree(state)
	if _, owned := own[filepath.Join(state, harnessSealDirectoryName, codexOwnershipDomain.recordName())]; !owned {
		t.Fatalf("the install recorded no ownership: %d files", len(own))
	}

	// ur has moved, so both of Codex's files change
	moved := testHarnessArgs(codexHookHarness, home, state)
	moved.UrPath = "/usr/local/bin/ur"
	plan, err := PlanHarnessInstall(moved)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(codex, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(codex, 0o700)
	if err := plan.Write(); !errors.Is(err, fs.ErrPermission) || strings.Contains(err.Error(), "ur uninstall") {
		t.Errorf("the refused repair says %v", err)
	}
	if installs, err := UnfinishedHarnessInstalls(state, moved.Ingest); err != nil || len(installs) != 0 {
		t.Errorf("nothing written, and unfinished: %+v %v", installs, err)
	}
	if now := tree(home); !maps.Equal(now, files) {
		t.Errorf("the refused repair changed the home's files: %d, and %d before", len(now), len(files))
	}
	if now := tree(state); !maps.Equal(now, own) {
		t.Errorf("the refused repair changed ur's own files: %d, and %d before", len(now), len(own))
	}

	if err := os.Chmod(codex, 0o700); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, moved)
	for _, name := range []string{"config.toml", "hooks.json"} {
		if text := testInstallRead(t, filepath.Join(codex, name)); strings.Contains(text, testHarnessUrPath) || !strings.Contains(text, moved.UrPath) {
			t.Errorf("the next repair left %s:\n%s", name, text)
		}
	}
}

// A record that does not read stops an install before its first write, naming the file and nothing in it.
func TestHarnessInstallRecordUnreadable(t *testing.T) {
	home, state := testHarnessHome(t, claudeHookHarness), t.TempDir()
	args := testHarnessArgs(claudeHookHarness, home, state)
	path := harnessInstallRecordPath(state, claudeHookHarness, "")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"fixture-secret\": "), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	before := testInstallRead(t, filepath.Join(home, ".claude", "settings.json"))
	if err := plan.Write(); err == nil || !strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "fixture-secret") {
		t.Errorf("over an unreadable record: %v", err)
	}
	if after := testInstallRead(t, filepath.Join(home, ".claude", "settings.json")); after != before {
		t.Error("it wrote")
	}
}
