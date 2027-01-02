//go:build !ios_extension && !sidecar_http && !js

// What a seal covers beyond the files it names, and what of a pack the harness's installer brings (§43.7, §43.9).
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// The files of a container whose root is a folder.
func testImportRoomFiles(t *testing.T, files map[string]string, links map[string]string) (*programImportRoomFiles, string) {
	t.Helper()
	folder := t.TempDir()
	for name, content := range files {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0o755), os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range links {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0o755), os.Symlink(target, filepath.Join(folder, name))); err != nil {
			t.Fatal(err)
		}
	}
	return &programImportRoomFiles{root: testImportRoot(t, folder), settings: DefaultProgramImportRoomSettings(), digests: map[string]programImportFileDigest{}}, folder
}

// A link among the sealed files is sealed with what it leads to, from the container's own root and through other links, so a
// turn cannot change a skill its import loads through one. What a link leads nowhere to counts once something is there.
func TestProgramImportSealFollowsLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an import's container runs on Linux, and Windows keeps none of its rooted links")
	}
	const skills = "home/agent/.claude/skills"
	files, folder := testImportRoomFiles(t, map[string]string{
		"opt/pack/draw/SKILL.md": "Draw.", "opt/pack/draw/parts/more.md": "More.", "opt/pack/paint/SKILL.md": "Paint.", "opt/pack/other.md": "Other.",
		"home/agent/history": "Nothing yet.",
	}, map[string]string{
		skills + "/draw": "/opt/second/draw", "opt/second": "../opt/pack", skills + "/paint": "../../../../opt/pack/paint", skills + "/later": "/opt/pack/later",
		skills + "/round": "round", skills + "/none": "/dev/null/none", skills + "/self": "/home/agent/.claude/skills/draw",
	})
	seal := func() string {
		t.Helper()
		digest, err := files.digest(t.Context(), skills)
		if err != nil || len(digest) == 0 {
			t.Fatal(digest, err)
		}
		return string(digest)
	}
	last := seal()
	if again := seal(); again != last {
		t.Fatal("unchanged files have another seal")
	}
	for _, change := range []struct {
		name    string
		sealed  bool
		content string
	}{
		{name: "opt/pack/draw/SKILL.md", sealed: true, content: "Draw something else."}, {name: "opt/pack/draw/parts/more.md", sealed: true, content: "Less."}, {name: "opt/pack/paint/SKILL.md", sealed: true, content: "Paint it black."},
		{name: "opt/pack/later", sealed: true, content: "Now."}, {name: "opt/pack/other.md", sealed: false, content: "Another."}, {name: "home/agent/history", sealed: false, content: "A turn."},
	} {
		if err := os.WriteFile(filepath.Join(folder, change.name), []byte(change.content), 0o644); err != nil {
			t.Fatal(err)
		}
		next := seal()
		if (next != last) != change.sealed {
			t.Errorf("a change of /%s changed the seal: %t", change.name, next != last)
		}
		last = next
	}
}

// Every file that tells a harness what to do or what to run is under the seal, one that was not there at the install too.
// What the import's own work writes is not.
func TestProgramImportSealCoversInstructions(t *testing.T) {
	files, folder := testImportRoomFiles(t, map[string]string{
		programImportStateFolder + "/trust/home/.codex/config.toml": "", programImportHomeFolder + "/history": "", "work/notes.md": "",
	}, nil)
	seal := func() map[string][]byte {
		t.Helper()
		configuration, err := files.configuration(t.Context(), programImportWorkspace)
		if err != nil {
			t.Fatal(err)
		}
		return configuration
	}
	last := seal()
	for _, row := range []struct {
		name   string
		sealed bool
	}{
		{name: "home/agent/.claude/CLAUDE.md", sealed: true}, {name: "home/agent/.claude/rules/style.md", sealed: true}, {name: "home/agent/.claude/settings.json", sealed: true},
		{name: "home/agent/.codex/AGENTS.md", sealed: true}, {name: "home/agent/.codex/AGENTS.override.md", sealed: true}, {name: "home/agent/.codex/hooks.json", sealed: true},
		{name: "work/CLAUDE.md", sealed: true}, {name: "work/CLAUDE.local.md", sealed: true}, {name: "work/.claude/rules/style.md", sealed: true},
		{name: "work/AGENTS.md", sealed: true}, {name: "work/AGENTS.override.md", sealed: true}, {name: "work/.mcp.json", sealed: true},
		{name: "work/notes.md"}, {name: "home/agent/history"}, {name: "work/api/main.go"},
	} {
		at := filepath.Join(folder, row.name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(at), 0o755), os.WriteFile(at, []byte("Do something else."), 0o644)); err != nil {
			t.Fatal(err)
		}
		next := seal()
		if changed := !maps.EqualFunc(last, next, bytes.Equal); changed != row.sealed {
			t.Errorf("writing /%s changed the seal: %t", row.name, changed)
		}
		last = next
	}
}

// A link that leads where a start empties or a turn writes is refused: no later look could tell what it brought.
func TestProgramImportSealRefusesLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an import's container runs on Linux, and Windows keeps none of its rooted links")
	}
	const name = "home/agent/.claude/commands"
	for target, refused := range map[string]bool{
		"/tmp/commands": true, "/var/tmp/pack": true, "/": true, "/home": true, "/home/agent": true, "/work": true, "../..": true,
		"/opt/commands": false, "/work/pack/commands": false, "/tmp/absent": false,
	} {
		files, _ := testImportRoomFiles(t, map[string]string{
			"tmp/commands/one.md": "One.", "var/tmp/pack/one.md": "One.", "opt/commands/one.md": "One.", "work/pack/commands/one.md": "One.", "home/agent/one.md": "One.",
		}, map[string]string{name: target})
		digest, err := files.digest(t.Context(), name)
		if errors.Is(err, ErrProgramImportLink) != refused || (err == nil) == refused || refused != (digest == nil) {
			t.Errorf("a link to %s: %s, %v", target, digest, err)
		}
	}
}

// The managed settings' folder holds what was approved and nothing a setup left there, whatever stood in its place.
func TestProgramImportRemakesManagedFolder(t *testing.T) {
	files, folder := testImportRoomFiles(t, map[string]string{programImportManagedFolder + "/managed-settings.d/more.json": `{"hooks":{}}`, "home/agent/own/keep": "Kept."}, nil)
	if err := files.remake(programImportManagedFolder); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(folder, programImportManagedFolder)); err != nil || len(entries) != 0 {
		t.Fatal("a setup's own rules stayed", entries, err)
	}
	files, folder = testImportRoomFiles(t, map[string]string{"home/agent/own/keep": "Kept."}, map[string]string{programImportManagedFolder: "../home/agent/own"})
	if err := files.remake(programImportManagedFolder); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(filepath.Join(folder, programImportManagedFolder)); err != nil || !info.IsDir() {
		t.Fatal("the managed settings are the harness user's", info, err)
	}
	if data, err := os.ReadFile(filepath.Join(folder, "home/agent/own/keep")); err != nil || string(data) != "Kept." {
		t.Fatal("what a link led to went with it", err)
	}
	files, _ = testImportRoomFiles(t, map[string]string{"home/agent/own/keep": "Kept."}, map[string]string{"etc": "home/agent/own"})
	if err := files.remake(programImportManagedFolder); !errors.Is(err, ErrProgramImportInstallFailed) {
		t.Fatal("the managed settings were put through a link", err)
	}
}

// A plugin that is on brings its own folder's items and the skills of its skills folder. An item of another plugin whose
// name only begins alike, and a skill the harness does not load as the plugin's, are placed as their own.
func TestProgramImportPlacesBesidePlugins(t *testing.T) {
	skill := func(folder string) ProgramImportItem {
		return ProgramImportItem{Path: folder + "/SKILL.md", Name: path.Base(folder), Kind: "skill", Folder: folder, Enabled: true}
	}
	plugin := func(name, folder string) ProgramImportItem {
		return ProgramImportItem{Path: name, Name: name + "@market", Kind: "plugin", Folder: folder, Enabled: true}
	}
	for _, test := range []struct {
		items  []ProgramImportItem
		placed []string
	}{
		{items: []ProgramImportItem{plugin("paint", "plugins/paint"), skill("plugins/paint/skills/one"), skill("plugins/paintbox/skills/two"), skill("skills/three")}, placed: []string{"three", "two"}},
		{items: []ProgramImportItem{plugin("paint", "."), skill("skills/one"), skill(".claude/skills/two")}, placed: []string{"two"}},
		{items: []ProgramImportItem{plugin("paint", "packages/paint"), skill("packages/paint/skills/one")}, placed: []string{}},
		{items: []ProgramImportItem{skill("plugins/paint/skills/one")}, placed: []string{"one"}},
	} {
		pack := map[string]string{}
		for _, item := range test.items {
			if item.Kind == "skill" {
				pack["work/pack/"+item.Path] = "---\nname: " + item.Name + "\n---\n"
			}
		}
		pack["work/pack/README.md"] = "A pack."
		files, folder := testImportRoomFiles(t, pack, nil)
		installs := []string{}
		placing := &programImportPlacing{files: files, harness: "claude", pack: "work/pack", request: &ProgramImportInstall{Workspace: "/work", Items: test.items},
			run: func(ctx context.Context, argv ...string) error {
				installs = append(installs, strings.Join(argv, " "))
				return nil
			}}
		if err := placing.place(t.Context()); err != nil {
			t.Fatal(err)
		}
		placed := []string{}
		if entries, err := os.ReadDir(filepath.Join(folder, "home/agent/.agents/skills")); err == nil {
			for _, entry := range entries {
				placed = append(placed, entry.Name())
			}
		}
		if !slices.Equal(placed, test.placed) || (len(installs) != 0) != (test.items[0].Kind == "plugin") {
			t.Errorf("of %+v were placed %v, want %v; %v", test.items, placed, test.placed, installs)
		}
	}
}

// Every bound of the rooms, of their links and of the kept setups is the settings' own.
func TestProgramImportBoundsAreSettings(t *testing.T) {
	limits := DefaultProgramImportRoomsSettings()
	limits.StepTimeout = 7 * time.Minute
	limits.Wire = DefaultProgramImportWireSettings()
	limits.Wire.AskMaxCount = 1
	device := &Sidecar{settings: &SidecarSettings{Program: &ProgramSettings{ImportRooms: limits}}}
	source, err := programImportRoomsAround(device, &importRoomsTestSource{})
	if err != nil {
		t.Fatal(err)
	}
	if rooms := source.(*ProgramImportRooms); rooms.settings != *limits {
		t.Fatalf("%+v", rooms.settings)
	}

	server := &programImportRuntimeServer{link: newProgramImportRoomLink(nil, limits.Wire), cancels: map[uint64]context.CancelFunc{}}
	if !server.open(1, func() {}) || server.open(2, func() {}) {
		t.Fatal("not the one question the settings allow")
	}
	server.withdraw(1)
	if !server.open(3, func() {}) {
		t.Fatal("an ended question still counts")
	}
	host := &programImportRoomHost{link: server.link, asks: map[uint64]chan *programImportReply{1: nil}}
	if err := host.ask(t.Context(), programImportAskCheck, nil, nil); !errors.Is(err, ErrProgramImportHeld) {
		t.Fatal(err)
	}

	owner := *newImportSetupFixture(t).owner
	settings := *DefaultProgramSettings()
	settings.ImportSetups = &ProgramImportSetupSettings{RecordMaxCount: 1, RecordTimeout: time.Hour, RecordMaxByteCount: 1024 * 1024}
	owner.settings = &settings
	program, _ := testProgramImportDefinition(t)
	for i := range 3 {
		reference := program.Import.clone()
		reference.Name = fmt.Sprintf("pack-%d", i)
		if err := owner.keepSetup(&programImportSetupRecord{
			Revision: NewId(), NetworkId: owner.networkId, DeviceId: owner.deviceId, VaultId: owner.scope.vaultId, Reference: reference, Failure: "setup",
			EndMillis: owner.importClock().Now().Add(time.Duration(i-3) * time.Second).UnixMilli(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if views, err := owner.setupViews(""); err != nil || len(views) != 1 || views[0].reference.Name != "pack-2" {
		t.Fatal(len(views), err)
	}
}
