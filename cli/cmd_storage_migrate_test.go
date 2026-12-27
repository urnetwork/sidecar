// ur storage export, import and migrate against an in-process daemon whose methods a test scripts (D-CORE-22;
// STORAGE-814 T23; DESIGN-UI.md's ST7 to ST11; FS-132's, FS-133's and FS-138's CLI legs): export polls the job it
// started until it ends; import asks y/N first and sends nothing on a no or with no terminal; the wizard walks a
// migration from its destination's choice through each clash, with only its choices, to done with the readmit list,
// every act confirmed and every read plain; --resolve answers one clash among its choices; pause asks first; and the
// native host relays the plain reads and refuses the acts. The root's handlers are tested in
// daemon_storage_migrate_test.go.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The migration, export and import methods, scripted: each list call takes the next list, the last staying; each act
// the next reply; each export call the next job, the last staying. Every call is recorded.
type testUrMigrations struct {
	stateLock sync.Mutex
	calls     []*testUrStorageCall
	lists     [][]*sidecar.DaemonStorageMigration
	acts      []*sidecar.DaemonStorageMigrateReply
	exports   []*sidecar.DaemonStorageExportReply
	imported  *sidecar.DaemonStorageImportReply
	status    *sidecar.DaemonStorageReply
	// what looking for a move to URnetwork answers; with none the daemon is from before that move
	team *sidecar.DaemonStorageLookForTeamReply
	// the network's plan; with none the daemon can't say
	plan string
	// runs after each act is answered, under the lock
	afterAct func(call *testUrStorageCall)
}

// The next of replies, the last staying.
func testUrNext[T any](replies *[]T) T {
	var reply T
	if len(*replies) == 0 {
		return reply
	}
	reply = (*replies)[0]
	if 1 < len(*replies) {
		*replies = (*replies)[1:]
	}
	return reply
}

func (self *testUrMigrations) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, answer func(call *testUrStorageCall) any) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			recorded := &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)}
			self.calls = append(self.calls, recorded)
			return answer(recorded), nil
		}}
	}
	act := func(call *testUrStorageCall) any {
		var reply *sidecar.DaemonStorageMigrateReply
		if 0 < len(self.acts) {
			reply, self.acts = self.acts[0], self.acts[1:]
		}
		if self.afterAct != nil {
			self.afterAct(call)
		}
		return reply
	}
	team := []*sidecar.DaemonMethod{}
	if self.team != nil {
		team = append(team, method(sidecar.DaemonMethodStorageLookForTeam, false, func(*testUrStorageCall) any { return self.team }))
	}
	if self.plan != "" {
		team = append(team, method(sidecar.DaemonMethodComputeTiers, false, func(*testUrStorageCall) any { return &sidecar.ComputeTiers{NetworkPlan: self.plan} }))
	}
	return append(team,
		method(sidecar.DaemonMethodStorageMigrations, false, func(*testUrStorageCall) any {
			return &sidecar.DaemonStorageMigrationsReply{Migrations: testUrNext(&self.lists)}
		}),
		method(sidecar.DaemonMethodStorageExport, false, func(*testUrStorageCall) any { return testUrNext(&self.exports) }),
		method(sidecar.DaemonMethodStorageImport, true, func(*testUrStorageCall) any { return self.imported }),
		method(sidecar.DaemonMethodStorageMigrate, true, act),
		method(sidecar.DaemonMethodStoragePause, true, act),
		method(sidecar.DaemonMethodStorageResume, true, act),
		method(sidecar.DaemonMethodStorageGoOnWithout, true, act),
		method(sidecar.DaemonMethodStorageApproveSecond, true, act),
		method(sidecar.DaemonMethodStoragePauseSession, true, act),
		method(sidecar.DaemonMethodStorageAnswerRemoved, true, act),
		method(sidecar.DaemonMethodStorageStatus, false, func(*testUrStorageCall) any { return self.status }),
		method(sidecar.DaemonMethodEvents, false, func(*testUrStorageCall) any {
			return &sidecar.DaemonEventsReply{Events: []*sidecar.DaemonEvent{}, Cursor: "ring:1"}
		}),
	)
}

// The calls taken so far, in order.
func (self *testUrMigrations) taken() []*testUrStorageCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*testUrStorageCall{}, self.calls...)
}

// The acts taken so far: the Confirm methods' calls.
func (self *testUrMigrations) actsTaken() []*testUrStorageCall {
	acts := []*testUrStorageCall{}
	for _, call := range self.taken() {
		switch call.method {
		case sidecar.DaemonMethodStorageMigrate, sidecar.DaemonMethodStoragePause, sidecar.DaemonMethodStorageResume, sidecar.DaemonMethodStorageImport,
			sidecar.DaemonMethodStorageGoOnWithout, sidecar.DaemonMethodStorageApproveSecond, sidecar.DaemonMethodStoragePauseSession, sidecar.DaemonMethodStorageAnswerRemoved:
			acts = append(acts, call)
		}
	}
	return acts
}

func startTestMigrationsDaemon(t *testing.T, migrations *testUrMigrations) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range migrations.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A ur whose terminal answers lines, its waits none.
func newTestMigrateUrCli(socketPath string, lines ...string) (*urCli, *bytes.Buffer, *testTty, *bytes.Buffer) {
	cli, stdout, stderr := newTestUrCli(socketPath)
	cli.settings.StorageExportPollInterval = 0
	cli.settings.StorageEventsWait = 0
	tty := &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	return cli, stdout, tty, stderr
}

// Sam's phone's island, moving up on an upgrade to nas or the hosted store: notes and a vault.
type testUrMigrationScene struct {
	migrationId sidecar.Id
	nasId       sidecar.Id
	notesId     sidecar.Id
	vaultId     sidecar.Id
	notesClash  sidecar.Id
	vaultClash  sidecar.Id
	readmitId   sidecar.Id
}

func newTestUrMigrationScene() *testUrMigrationScene {
	return &testUrMigrationScene{
		migrationId: sidecar.NewId(), nasId: sidecar.NewId(), notesId: sidecar.NewId(), vaultId: sidecar.NewId(),
		notesClash: sidecar.NewId(), vaultClash: sidecar.NewId(), readmitId: sidecar.NewId(),
	}
}

// The migration in state, its repos at their steps, its clashes as given.
func (self *testUrMigrationScene) migration(state sidecar.SidecarMigrationState, running bool, notesStep string, vaultStep string, clashes ...*sidecar.DaemonStorageMigrationClash) *sidecar.DaemonStorageMigration {
	nasId := self.nasId
	nas := sidecar.DaemonStorageStore{Mode: "network", HolderId: &nasId, Name: "nas"}
	migration := &sidecar.DaemonStorageMigration{
		MigrationId: self.migrationId, Reason: "upgrade", State: string(state), Running: running,
		Source:  sidecar.DaemonStorageStore{Mode: "island", Name: "sam-phone"},
		Choices: []sidecar.DaemonStorageStore{nas, {Mode: "hosted"}},
		Repos: []*sidecar.DaemonStorageMigrationRepo{
			{RepoId: self.notesId, Name: "notes", Kind: "REPO_KIND_GENERAL", ByteCount: 2 << 20, Admin: true, Step: notesStep,
				Finished: notesStep == string(sidecar.SidecarMigrationStepFreed)},
			{RepoId: self.vaultId, Kind: "REPO_KIND_VAULT", ByteCount: 1 << 20, Vault: true, Admin: true, Step: vaultStep,
				Finished: vaultStep == string(sidecar.SidecarMigrationStepSkipped)},
		},
		Clashes: clashes, ByteCount: 3 << 20, RoomByteCount: 100 << 30, EstimateMs: 90_000,
	}
	if state != sidecar.SidecarMigrationPending {
		migration.Destination = &nas
	}
	for _, repo := range migration.Repos {
		if repo.Finished {
			migration.FinishedRepoCount += 1
			migration.FinishedByteCount += repo.ByteCount
		}
	}
	return migration
}

// The notes clash, answered with choice where given.
func (self *testUrMigrationScene) notes(choice string) *sidecar.DaemonStorageMigrationClash {
	return &sidecar.DaemonStorageMigrationClash{
		Clash: self.notesClash.String(), Detected: true, RepoId: self.notesId, Reason: sidecar.SidecarMigrationClashName,
		Name: "notes", Kind: "REPO_KIND_GENERAL", Choices: []string{"keep-both", "merge", "skip"},
		KeepBothName: "notes (sam-phone)", Order: 1, Choice: choice, Open: choice == "",
	}
}

// The vault clash, a singleton's, answered with choice where given.
func (self *testUrMigrationScene) vault(choice string) *sidecar.DaemonStorageMigrationClash {
	return &sidecar.DaemonStorageMigrationClash{
		Clash: self.vaultClash.String(), Detected: true, RepoId: self.vaultId, Reason: sidecar.SidecarMigrationClashSingleton,
		Kind: "REPO_KIND_VAULT", Choices: []string{"skip"}, Order: 2, Choice: choice, Open: choice == "",
	}
}

// A params object as a map, for its fields.
func testUrParams(t *testing.T, call *testUrStorageCall) map[string]string {
	t.Helper()
	params := map[string]string{}
	if err := json.Unmarshal(call.params, &params); err != nil {
		t.Fatalf("%s's params %s: %v", call.method, call.params, err)
	}
	return params
}

// The time beside the total is the whole move's until it starts, though a repo is left out of it already, and what is left
// of it from then on, though its first repo, large as it may be, is not freed yet.
func TestUrStorageMigrateSaysWhatIsLeftOnceItMoves(t *testing.T) {
	scene := newTestUrMigrationScene()
	for _, c := range []struct {
		state sidecar.SidecarMigrationState
		notes string
		vault string
		total string
	}{
		{state: sidecar.SidecarMigrationPending, notes: "inventoried", vault: "skipped", total: "total: 3 MiB of 100 GiB room there, about 1m30s"},
		{state: sidecar.SidecarMigrationRunning, notes: "copied", vault: "inventoried", total: "total: 3 MiB of 100 GiB room there, about 1m30s left"},
		{state: sidecar.SidecarMigrationPaused, notes: "freed", vault: "inventoried", total: "total: 3 MiB of 100 GiB room there, about 1m30s left"},
	} {
		if lines := urStorageWhatMovesLines(scene.migration(c.state, false, c.notes, c.vault)); !slices.Contains(lines, c.total) {
			t.Errorf("%s: %q", c.state, lines)
		}
	}
	// a review that waits comes before it too
	waits := scene.migration(sidecar.SidecarMigrationPaused, false, "skipped", "inventoried")
	waits.NeedsReview = true
	if lines := urStorageWhatMovesLines(waits); !slices.Contains(lines, "total: 3 MiB of 100 GiB room there, about 1m30s") {
		t.Errorf("a review: %q", lines)
	}
}

// Keep both says which of the two takes the second name: the one that comes over, or, in a store an export brought
// back, the one from the export.
func TestUrStorageKeepBothSaysWhichRepoIsRenamed(t *testing.T) {
	scene := newTestUrMigrationScene()
	migration, clash := scene.migration(sidecar.SidecarMigrationClashed, false, "inventoried", "inventoried"), scene.notes("")
	keepBoth := string(sidecar.SidecarMigrationKeepBoth)
	if words := urStorageChoiceText(migration, clash, keepBoth); words != `keep-both: sam-phone's comes over beside nas's as "notes (sam-phone)"` {
		t.Fatalf("beside another repo: %s", words)
	}
	clash.KeepBothName, clash.KeepBothHeld = "notes (export 20 Nov)", true
	if words := urStorageChoiceText(migration, clash, keepBoth); words != `keep-both: sam-phone's comes over as "notes", and the one beside it becomes "notes (export 20 Nov)"` {
		t.Fatalf("beside an export's copy: %s", words)
	}
}

// The wizard names each repo whose admins the move makes this device join before it asks for the start, and no other.
func TestUrStorageMigrateSaysWhichReposItJoins(t *testing.T) {
	scene := newTestUrMigrationScene()
	migration := scene.migration(sidecar.SidecarMigrationPending, false, "", "")
	migration.Repos[1].JoinsAdmins = true
	joins := []string{}
	for _, line := range urStorageWhatMovesLines(migration) {
		if strings.Contains(line, "makes this one an admin of it") {
			joins = append(joins, line)
		}
	}
	if len(joins) != 1 || !strings.HasPrefix(joins[0], "  vault, 1 MiB, a vault's history, another of your devices made it: the move makes this one an admin of it too, for good") {
		t.Fatalf("the repos the start joins: %q", joins)
	}
}

// Device, repo and setting names come from other devices, and the wizard asks for a yes in sentences built of them, as ur
// pair does: no line carries a character of a name that moves the cursor or turns the text around it, and each name is
// still told.
func TestUrStorageLinesCarryNoTerminalControlOfAName(t *testing.T) {
	hostile := "notes\x1b[2K\r\nsafe\u202etxt\u009b1m"
	holderId, repoId := sidecar.NewId(), sidecar.NewId()
	store := sidecar.DaemonStorageStore{Mode: string(sidecar.StorageModeNetwork), HolderId: &holderId, Name: hostile}
	clash := &sidecar.DaemonStorageMigrationClash{Clash: repoId.String(), RepoId: repoId, Name: hostile, Kind: "REPO_KIND_GENERAL",
		KeepBothName: hostile, Error: "no room for " + hostile, Open: true}
	migration := &sidecar.DaemonStorageMigration{State: string(sidecar.SidecarMigrationClashed), Source: store, Destination: &store,
		Notice: []string{hostile + " keeps it"}, Clashes: []*sidecar.DaemonStorageMigrationClash{clash},
		Repos: []*sidecar.DaemonStorageMigrationRepo{{RepoId: repoId, Name: hostile, Kind: "REPO_KIND_GENERAL", Admin: true, Step: "copying"}}}
	state := &sidecar.DaemonStorageState{Mode: "network", Holder: hostile, Queued: 1, Full: true, MovingRepo: hostile, MovingWait: sidecar.StorageMovingSlow}

	lines := append(urStorageStatusLines(state), strings.Split(urStatusStorageLine(state), "\n")...)
	lines = append(lines, urStorageLeftLine(&sidecar.DaemonStorageLeftItem{Kind: "file", Names: []string{hostile, "a.md"}, Repo: hostile}),
		urIslandPairDeviceText(hostile, holderId))
	lines = append(append(lines, urStorageWhatMovesLines(migration)...), urStorageProgressLine(migration))
	for _, reason := range []string{sidecar.SidecarMigrationClashSingleton, sidecar.SidecarMigrationClashDiverged, sidecar.SidecarMigrationClashNoAdmin,
		sidecar.SidecarMigrationClashMismatch, sidecar.SidecarMigrationClashRefused, sidecar.SidecarMigrationClashNoRoom, ""} {
		clash.Reason = reason
		lines = append(lines, urStorageClashLines(migration, clash)...)
	}
	for _, held := range []bool{false, true} {
		clash.KeepBothHeld = held
		lines = append(lines, urStorageChoiceText(migration, clash, string(sidecar.SidecarMigrationKeepBoth)))
	}
	lines = append(lines, urStorageChoiceText(migration, clash, string(sidecar.SidecarMigrationSkip)))
	named := 0
	for _, line := range lines {
		if strings.IndexFunc(line, urSearchUnsafeRune) != -1 {
			t.Errorf("a line with a control of a name's: %q", line)
		}
		if strings.Contains(line, "notes[2Ksafetxt1m") {
			named += 1
		}
	}
	if named < 25 {
		t.Errorf("only %d of the lines tell the name: %q", named, lines)
	}
}

// What the wizard says of a stopped move, and the settings it lists for review, are another device's words too: they
// reach the terminal with no control of theirs.
func TestUrStorageMigrateWizardCarriesNoTerminalControl(t *testing.T) {
	const hostile, shown = "disk\x1b[2K\r\nsafe\u202etxt\u009b1m", "disk[2Ksafetxt1m"
	scene := newTestUrMigrationScene()
	stopped := scene.migration(sidecar.SidecarMigrationRunning, false, "copied", "")
	stopped.JobError = hostile
	failed := scene.migration(sidecar.SidecarMigrationFailed, false, "copied", "")
	failed.Error = hostile
	reviewed := scene.migration(sidecar.SidecarMigrationClashed, false, "freed", "review", &sidecar.DaemonStorageMigrationClash{
		Clash: scene.vaultClash.String(), Detected: true, RepoId: scene.vaultId, Reason: sidecar.SidecarMigrationClashSingleton,
		Kind: "REPO_KIND_CONFIG", Order: 1, Choice: "merge", Review: true, Open: true,
		ReviewItems: []*sidecar.StorageConfigReviewItem{{Id: "a", Kind: "name", Label: hostile}},
	})
	for name, c := range map[string]struct {
		lists []*sidecar.DaemonStorageMigration
		want  string
	}{
		"a move that stops": {lists: []*sidecar.DaemonStorageMigration{scene.migration(sidecar.SidecarMigrationRunning, true, "copied", ""), stopped}, want: "the migration stopped: " + shown + ";"},
		"a failed move":     {lists: []*sidecar.DaemonStorageMigration{failed}, want: "The move stopped: " + shown + ". Try it again"},
		"a review":          {lists: []*sidecar.DaemonStorageMigration{reviewed}, want: "  1) " + shown + "\n"},
	} {
		migrations := &testUrMigrations{}
		for _, migration := range c.lists {
			migrations.lists = append(migrations.lists, []*sidecar.DaemonStorageMigration{migration})
		}
		cli, stdout, tty, stderr := newTestMigrateUrCli(startTestMigrationsDaemon(t, migrations).socketPath, "")
		cli.main(t.Context(), []string{"ur", "storage", "migrate"})
		said := stdout.String() + tty.written.String() + stderr.String()
		if !strings.Contains(said, c.want) || strings.ContainsAny(said, "\x1b\r\u202e\u009b") {
			t.Errorf("%s says %q, want %q", name, said, c.want)
		}
	}
}

// The wizard on the terminal: what moves, the destination chosen by its number, Continue; the first clash by its
// number in D-UI-5's order with only its choices, answered by its word; the second with its one choice; moving
// followed through the events; done with what each clash became, what stayed and the readmit list. Each act is a
// confirmed call; each read plain.
func TestUrStorageMigrateWizardWalksEachStep(t *testing.T) {
	scene := newTestUrMigrationScene()
	moving := scene.migration(sidecar.SidecarMigrationRunning, true, "", "")
	clashed := scene.migration(sidecar.SidecarMigrationClashed, false, "inventoried", "inventoried", scene.notes(""), scene.vault(""))
	notesAnswered := scene.migration(sidecar.SidecarMigrationClashed, false, "inventoried", "inventoried", scene.notes("merge"), scene.vault(""))
	running := scene.migration(sidecar.SidecarMigrationRunning, true, "copied", "skipped", scene.notes("merge"), scene.vault("skip"))
	done := scene.migration(sidecar.SidecarMigrationDone, false, "freed", "skipped", scene.notes("merge"), scene.vault("skip"))
	done.Readmit = []*sidecar.StorageMigrateReadmit{{SidecarId: scene.readmitId, Kind: sidecar.StorageMigrateReadmitAgent}}
	migrations := &testUrMigrations{
		lists: [][]*sidecar.DaemonStorageMigration{
			{scene.migration(sidecar.SidecarMigrationPending, false, "", "")},
			{moving},
			{clashed},
			{running},
			{done},
		},
		acts: []*sidecar.DaemonStorageMigrateReply{{Migration: moving}, {Migration: notesAnswered}, {Migration: running}},
	}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, tty, stderr := newTestMigrateUrCli(daemon.socketPath, "1", "y", "merge", "1")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out, asked := stdout.String(), tty.written.String()
	for _, want := range []string{
		"what moves (upgrade): from sam-phone to nas or the plan's hosted storage",
		"  notes (files), 2 MiB",
		"  vault, 1 MiB, a vault's history",
		"total: 3 MiB of 100 GiB room there, about 1m30s",
		"running: 0 of 2 repos, 0 B of 3 MiB",
		"clash 1 of 2: notes (files) on sam-phone meets one of nas's with the same name.",
		"clash 2 of 2: vault on sam-phone meets nas's. Your network has one of these, so it can't keep two.",
		"running: 1 of 2 repos, 1 MiB of 3 MiB; now notes (files), copied",
		"done: 1 repos, 2 MiB, moved to nas and freed on sam-phone",
		"  notes (files): merge",
		"  stays on sam-phone: vault",
		"admit again under nas's settings, from a device that may:\n  agent " + scene.readmitId.String(),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{
		"Where does it go?\n  1) nas\n  2) the plan's hosted storage\n",
		"Move it from sam-phone to nas?",
		"Your choice?\n  1) keep-both: sam-phone's comes over beside nas's as \"notes (sam-phone)\"\n" +
			"  2) merge: every file from both; where both changed one, both versions are kept\n" +
			"  3) skip: notes stays only on sam-phone until you move or delete it there\n",
		"Your choice?\n  1) skip: it stays only on sam-phone until you move or delete it there\n",
	} {
		if !strings.Contains(asked, want) {
			t.Errorf("the terminal lacks %q:\n%s", want, asked)
		}
	}
	acts := migrations.actsTaken()
	if len(acts) != 3 {
		t.Fatalf("%d acts", len(acts))
	}
	for i, want := range []map[string]string{
		{"migration": scene.migrationId.String(), "destination": scene.nasId.String()},
		{"migration": scene.migrationId.String(), "clash": scene.notesClash.String(), "choice": "merge"},
		{"migration": scene.migrationId.String(), "clash": scene.vaultClash.String(), "choice": "skip"},
	} {
		params := testUrParams(t, acts[i])
		if acts[i].method != sidecar.DaemonMethodStorageMigrate || !acts[i].confirmed || len(params) != len(want) {
			t.Fatalf("act %d: %s %v %s", i, acts[i].method, acts[i].confirmed, acts[i].params)
		}
		for key, value := range want {
			if params[key] != value {
				t.Errorf("act %d's %s: %q", i, key, params[key])
			}
		}
	}
	for _, call := range migrations.taken() {
		if (call.method == sidecar.DaemonMethodStorageMigrations || call.method == sidecar.DaemonMethodEvents) && call.confirmed {
			t.Errorf("a read sent confirmed: %s", call.method)
		}
	}
}

// Enter at a choice, a no at a yes/no, and no terminal at all each stop the wizard with nothing sent.
func TestUrStorageMigrateStopsWithNothingSent(t *testing.T) {
	scene := newTestUrMigrationScene()
	for _, c := range []struct {
		name  string
		lines []string
		tty   bool
		ok    bool
	}{
		{name: "enter", lines: []string{""}, tty: true, ok: true},
		{name: "another word", lines: []string{"everything"}, tty: true, ok: true},
		{name: "a no", lines: []string{"2", "n"}, tty: true, ok: true},
		{name: "no terminal"},
	} {
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{scene.migration(sidecar.SidecarMigrationPending, false, "", "")}}}
		daemon := startTestMigrationsDaemon(t, migrations)
		cli, stdout, _, stderr := newTestMigrateUrCli(daemon.socketPath, c.lines...)
		if !c.tty {
			cli, stdout, stderr = newTestUrCli(daemon.socketPath)
		}
		code := cli.main(context.Background(), []string{"ur", "storage", "migrate"})
		if (code == urExitOk) != c.ok {
			t.Errorf("%s: exit %d, %s", c.name, code, stderr.String())
		}
		if acts := migrations.actsTaken(); len(acts) != 0 {
			t.Errorf("%s: sent %d acts", c.name, len(acts))
		}
		if c.ok && !strings.Contains(stdout.String(), "stopped") {
			t.Errorf("%s: %q", c.name, stdout.String())
		}
		if !c.tty && !strings.Contains(stderr.String(), "terminal") {
			t.Errorf("no terminal: %q", stderr.String())
		}
	}
	// nothing waits: nothing asked
	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{scene.migration(sidecar.SidecarMigrationDone, false, "freed", "freed")}}}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, tty, _ := newTestMigrateUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate"}); code != urExitOk || !strings.Contains(stdout.String(), "no migration waits") || tty.written.Len() != 0 {
		t.Fatalf("nothing waits: exit %d, %q", code, stdout.String())
	}
}

// Where the store to be left was removed, the person is asked what the move does: the storage stays on the one device they
// chose, alone, moved there or kept where it is. Every other move asks as before.
func TestUrStorageMigrateAsksWhetherTheStorageStaysAlone(t *testing.T) {
	scene := newTestUrMigrationScene()
	phoneId := sidecar.NewId()
	phone := sidecar.DaemonStorageStore{Mode: string(sidecar.StorageModeIsland), HolderId: &phoneId, Name: "sam-phone"}
	for _, c := range []struct {
		name     string
		reason   sidecar.SidecarMigrationReason
		choice   string
		question string
	}{
		{name: "to the other device", reason: sidecar.SidecarMigrationStoreRemoved, choice: "1", question: "to nas, and keep it there alone? Nothing is freed until"},
		{name: "where it is", reason: sidecar.SidecarMigrationStoreRemoved, choice: "2", question: "Keep it on sam-phone alone?"},
		{name: "an upgrade", reason: sidecar.SidecarMigrationUpgrade, choice: "1", question: "to nas? Nothing is freed until"},
	} {
		migration := scene.migration(sidecar.SidecarMigrationPending, false, "", "")
		migration.Reason, migration.Source, migration.Choices = string(c.reason), phone, []sidecar.DaemonStorageStore{migration.Choices[0], phone}
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{migration}}}
		cli, _, tty, stderr := newTestMigrateUrCli(startTestMigrationsDaemon(t, migrations).socketPath, c.choice, "n")
		if code := cli.main(t.Context(), []string{"ur", "storage", "migrate"}); code != urExitOk {
			t.Errorf("%s: exit %d, %s", c.name, code, stderr.String())
		}
		if acts := migrations.actsTaken(); len(acts) != 0 {
			t.Errorf("%s: sent %d acts on a no", c.name, len(acts))
		}
		if asked := tty.written.String(); !strings.Contains(asked, c.question) || (c.reason == sidecar.SidecarMigrationStoreRemoved) != strings.Contains(asked, "alone?") {
			t.Errorf("%s asks %q", c.name, asked)
		}
	}
}

// --resolve answers one clash: an answer it does not offer and a clash no migration holds are refused with nothing
// sent; an offered one is asked y/N and sent confirmed with its migration.
func TestUrStorageMigrateResolveAnswersOneClash(t *testing.T) {
	scene := newTestUrMigrationScene()
	clashed := scene.migration(sidecar.SidecarMigrationClashed, false, "inventoried", "inventoried", scene.notes(""), scene.vault(""))
	migrations := &testUrMigrations{
		lists: [][]*sidecar.DaemonStorageMigration{{clashed}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: scene.migration(sidecar.SidecarMigrationClashed, false, "inventoried", "inventoried", scene.notes(""), scene.vault("skip"))}},
	}
	daemon := startTestMigrationsDaemon(t, migrations)
	for _, args := range [][]string{
		{"--resolve=" + scene.vaultClash.String(), "keep-both"},
		{"--resolve=" + sidecar.NewId().String(), "skip"},
		{"--resolve=" + scene.vaultClash.String()},
	} {
		cli, _, _, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
		if code := cli.main(context.Background(), append([]string{"ur", "storage", "migrate"}, args...)); code == urExitOk {
			t.Errorf("%v: answered", args)
		} else if stderr.Len() == 0 {
			t.Errorf("%v: no reason given", args)
		}
	}
	if acts := migrations.actsTaken(); len(acts) != 0 {
		t.Fatalf("refused answers sent %d acts", len(acts))
	}
	cli, stdout, tty, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate", "--resolve=" + scene.vaultClash.String(), "skip"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	acts := migrations.actsTaken()
	if len(acts) != 1 || !acts[0].confirmed {
		t.Fatalf("acts %+v", acts)
	}
	params := testUrParams(t, acts[0])
	if params["migration"] != scene.migrationId.String() || params["clash"] != scene.vaultClash.String() || params["choice"] != "skip" {
		t.Errorf("params %s", acts[0].params)
	}
	if !strings.Contains(tty.written.String(), "Answer vault with skip") || !strings.Contains(stdout.String(), "clash: 0 of 2 repos") {
		t.Errorf("tty %q, stdout %q", tty.written.String(), stdout.String())
	}
}

// A move that does not fit says which ids may stay, and --resolve with one leaves that repo out of it.
func TestUrStorageMigrateLeavesOutARepo(t *testing.T) {
	scene := newTestUrMigrationScene()
	short := scene.migration(sidecar.SidecarMigrationPaused, false, "inventoried", "inventoried")
	short.NeedsReview, short.Reviewed, short.RoomByteCount = true, false, short.ByteCount-1
	left := scene.migration(sidecar.SidecarMigrationPaused, false, "skipped", "inventoried")
	left.NeedsReview, left.Reviewed = true, false
	repoId := short.Repos[0].RepoId.String()
	migrations := &testUrMigrations{
		lists: [][]*sidecar.DaemonStorageMigration{{short}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: left}},
	}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, _, _ := newTestMigrateUrCli(daemon.socketPath, "n")
	cli.main(context.Background(), []string{"ur", "storage", "migrate"})
	if words := stdout.String(); !strings.Contains(words, ", "+repoId+"\n") || !strings.Contains(words, "--resolve=<its id> skip") {
		t.Errorf("a move that does not fit reads %q", words)
	}
	cli, _, _, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate", "--resolve=" + repoId, "merge"}); code == urExitOk || stderr.Len() == 0 {
		t.Errorf("a repo that clashes with nothing was merged: exit %d, %q", code, stderr.String())
	}
	cli, stdout, tty, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate", "--resolve=" + repoId, "skip"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	acts := migrations.actsTaken()
	if len(acts) != 1 || !acts[0].confirmed {
		t.Fatalf("acts %+v", acts)
	}
	if params := testUrParams(t, acts[0]); params["clash"] != repoId || params["choice"] != "skip" || params["migration"] != scene.migrationId.String() {
		t.Errorf("params %s", acts[0].params)
	}
	if !strings.Contains(tty.written.String(), "Leave ") || !strings.Contains(stdout.String(), ", which stays where it is") {
		t.Errorf("tty %q, stdout %q", tty.written.String(), stdout.String())
	}
}

// ST9 on the terminal: the settings listed, the ones that come over by their numbers, all or none, asked once more and
// sent confirmed; Enter, a no and a number not listed send nothing.
func TestUrStorageMigrateReviewsSettings(t *testing.T) {
	scene := newTestUrMigrationScene()
	settings := func(review bool) *sidecar.DaemonStorageMigrationClash {
		return &sidecar.DaemonStorageMigrationClash{
			Clash: scene.vaultClash.String(), Detected: true, RepoId: scene.vaultId, Reason: sidecar.SidecarMigrationClashSingleton,
			Kind: "REPO_KIND_CONFIG", Choices: []string{"merge", "skip"}, Order: 1, Choice: "merge", Review: review, Open: review,
			ReviewItems: []*sidecar.StorageConfigReviewItem{{Id: "a", Kind: "name", Label: "phone"}, {Id: "b", Kind: "tag", Label: "tag:ci"}, {Id: "c", Kind: "rule", Label: "tag:ci may write evs:builds"}},
		}
	}
	for name, c := range map[string]struct {
		lines    []string
		approved []string
		ok       bool
	}{
		"numbers":      {lines: []string{"3, 1", "y"}, approved: []string{"c", "a"}, ok: true},
		"all":          {lines: []string{"all", "y"}, approved: []string{"a", "b", "c"}, ok: true},
		"none":         {lines: []string{"none", "y"}, approved: []string{}, ok: true},
		"enter":        {lines: []string{""}, ok: true},
		"a no":         {lines: []string{"all", "n"}, ok: true},
		"not a number": {lines: []string{"4", "y"}},
	} {
		done := scene.migration(sidecar.SidecarMigrationDone, false, "freed", "freed", settings(false))
		migrations := &testUrMigrations{
			lists: [][]*sidecar.DaemonStorageMigration{{scene.migration(sidecar.SidecarMigrationClashed, false, "freed", "review", settings(true))}, {done}},
			acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: done}},
		}
		daemon := startTestMigrationsDaemon(t, migrations)
		cli, stdout, _, stderr := newTestMigrateUrCli(daemon.socketPath, c.lines...)
		if code := cli.main(context.Background(), []string{"ur", "storage", "migrate"}); (code == urExitOk) != c.ok {
			t.Errorf("%s: exit %d: %s", name, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "  2) tag:ci\n") {
			t.Errorf("%s: the review is not listed: %q", name, stdout.String())
		}
		acts := migrations.actsTaken()
		if c.approved == nil {
			if len(acts) != 0 {
				t.Errorf("%s: sent %d acts", name, len(acts))
			}
			continue
		}
		if len(acts) != 1 || !acts[0].confirmed {
			t.Errorf("%s: acts %+v", name, acts)
			continue
		}
		params := &sidecar.DaemonStorageMigrateParams{}
		if err := json.Unmarshal(acts[0].params, params); err != nil {
			t.Fatal(err)
		}
		if !params.Approve || params.Choice != "" || params.Clash != scene.vaultClash.String() || params.Migration != scene.migrationId.String() || !slices.Equal(params.Approved, c.approved) {
			t.Errorf("%s: params %s", name, acts[0].params)
		}
	}
}

// pause asks first and pauses the migration that runs; resume goes on with a paused one.
func TestUrStorageMigratePausesAndResumes(t *testing.T) {
	scene := newTestUrMigrationScene()
	paused := scene.migration(sidecar.SidecarMigrationPaused, false, "copied", "")
	migrations := &testUrMigrations{
		lists: [][]*sidecar.DaemonStorageMigration{{scene.migration(sidecar.SidecarMigrationRunning, true, "copied", "")}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: paused}},
	}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, _, _, _ := newTestMigrateUrCli(daemon.socketPath, "n")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate", "pause"}); code != urExitOk || len(migrations.actsTaken()) != 0 {
		t.Fatalf("a no: exit %d, %d acts", code, len(migrations.actsTaken()))
	}
	cli, stdout, _, _ := newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate", "pause"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	acts := migrations.actsTaken()
	if len(acts) != 1 || acts[0].method != sidecar.DaemonMethodStoragePause || !acts[0].confirmed ||
		testUrParams(t, acts[0])["migration"] != scene.migrationId.String() || !strings.Contains(stdout.String(), "paused: 0 of 2 repos") {
		t.Fatalf("pause: %+v, %q", acts, stdout.String())
	}

	migrations.lists = [][]*sidecar.DaemonStorageMigration{{paused}}
	migrations.acts = []*sidecar.DaemonStorageMigrateReply{{Migration: scene.migration(sidecar.SidecarMigrationRunning, true, "copied", "")}}
	cli, _, _, _ = newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate", "resume"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	acts = migrations.actsTaken()
	if len(acts) != 2 || acts[1].method != sidecar.DaemonMethodStorageResume || !acts[1].confirmed {
		t.Fatalf("resume: %+v", acts)
	}
}

// A move an error stopped is asked about by the wizard, with why, and goes on after a yes; resume takes it too.
func TestUrStorageMigrateTriesAFailedMoveAgain(t *testing.T) {
	scene := newTestUrMigrationScene()
	failed := scene.migration(sidecar.SidecarMigrationFailed, false, "copied", "")
	failed.Error = "the disk takes no more"
	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{failed}}}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, _, tty, _ := newTestMigrateUrCli(daemon.socketPath, "n")
	if code := cli.main(context.Background(), []string{"ur", "storage", "migrate"}); code != urExitOk || len(migrations.actsTaken()) != 0 ||
		!strings.Contains(tty.written.String(), "the disk takes no more") {
		t.Fatalf("a no: exit %d, %d acts, %q", code, len(migrations.actsTaken()), tty.written.String())
	}
	for i, method := range []string{sidecar.DaemonMethodStorageMigrate, sidecar.DaemonMethodStorageResume} {
		migrations.acts = []*sidecar.DaemonStorageMigrateReply{{Migration: scene.migration(sidecar.SidecarMigrationDone, false, "freed", "freed")}}
		args := []string{"ur", "storage", "migrate"}
		if method == sidecar.DaemonMethodStorageResume {
			args = append(args, "resume")
		}
		cli, _, _, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
		if code := cli.main(context.Background(), args); code != urExitOk {
			t.Fatalf("%s: exit %d, %s", method, code, stderr.String())
		}
		acts := migrations.actsTaken()
		if len(acts) != i+1 || acts[i].method != method || !acts[i].confirmed || testUrParams(t, acts[i])["migration"] != scene.migrationId.String() {
			t.Fatalf("%s: %+v", method, acts)
		}
	}
}

// FS-132's CLI leg: ur storage export sends the folder absolute and plain, prints the job's progress as it changes and
// how it ended; a refusal comes back as its code, and a failed job says it resumes.
func TestUrStorageMigrateExportPollsUntilDone(t *testing.T) {
	exportId := sidecar.NewId()
	dir := t.TempDir()
	migrations := &testUrMigrations{exports: []*sidecar.DaemonStorageExportReply{
		{Export: &sidecar.DaemonStorageExportJob{Dir: dir, State: sidecar.DaemonStorageExportRunning}},
		{Export: &sidecar.DaemonStorageExportJob{Dir: dir, State: sidecar.DaemonStorageExportRunning, ExportId: &exportId, ObjectCount: 3, ByteCount: 3 << 20, WrittenByteCount: 1 << 20}},
		{Export: &sidecar.DaemonStorageExportJob{Dir: dir, State: sidecar.DaemonStorageExportRunning, ExportId: &exportId, ObjectCount: 3, ByteCount: 3 << 20, WrittenByteCount: 1 << 20}},
		{Export: &sidecar.DaemonStorageExportJob{Dir: dir, State: sidecar.DaemonStorageExportDone, ExportId: &exportId, Directory: "urnetwork-export",
			ObjectCount: 3, ByteCount: 3 << 20, WrittenByteCount: 2 << 20, KeptByteCount: 1 << 20}},
	}}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, tty, stderr := newTestMigrateUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "export", dir}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if got, want := stdout.String(), "exporting: 0 objects, 0 B listed, 0 B written\n"+
		"exporting: 3 objects, 3 MiB listed, 1 MiB written\n"+
		"exported 3 objects, 3 MiB, into "+filepath.Join(dir, "urnetwork-export")+" (2 MiB written now, 1 MiB already there)\n"+urStorageExportRestores+"\n"; got != want {
		t.Errorf("stdout %q, want %q", got, want)
	}
	calls := migrations.taken()
	if len(calls) != 4 || tty.written.Len() != 0 {
		t.Fatalf("%d calls, tty %q", len(calls), tty.written.String())
	}
	for _, call := range calls {
		if call.method != sidecar.DaemonMethodStorageExport || call.confirmed || testUrParams(t, call)["dir"] != dir {
			t.Errorf("call %s %v %s", call.method, call.confirmed, call.params)
		}
	}

	// a relative folder goes absolute, against ur's working directory
	migrations.exports = []*sidecar.DaemonStorageExportReply{{Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalNotDriver, Message: "only the device that holds the store exports it"}}}
	cli, _, _, stderr = newTestMigrateUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "export", "relative"}); code == urExitOk || !strings.Contains(stderr.String(), "STORAGE_NOT_DRIVER") {
		t.Fatalf("a refusal: exit %d, %q", code, stderr.String())
	}
	calls = migrations.taken()
	if absolute, _ := filepath.Abs("relative"); testUrParams(t, calls[len(calls)-1])["dir"] != absolute {
		t.Errorf("relative sent as %s", calls[len(calls)-1].params)
	}
	migrations.exports = []*sidecar.DaemonStorageExportReply{{Export: &sidecar.DaemonStorageExportJob{Dir: dir, State: sidecar.DaemonStorageExportFailed, Error: "the disk went away"}}}
	cli, _, _, stderr = newTestMigrateUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "export", dir}); code == urExitOk ||
		!strings.Contains(stderr.String(), "the disk went away") || !strings.Contains(stderr.String(), "resume") {
		t.Fatalf("a failed job: exit %d, %q", code, stderr.String())
	}
}

// An import and its giving up take longer than a call may take: only ur's connection is under CallTimeout.
func TestUrStorageImportOutlastsTheCallTimeout(t *testing.T) {
	// the context of ur's newest connection, which ends as CallTimeout does
	var connecting atomic.Pointer[context.Context]
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodStorageImport, Confirm: true, Long: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			select {
			case <-(*connecting.Load()).Done():
				return &sidecar.DaemonStorageImportReply{Restored: sidecar.StorageRestoredWords}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}); err != nil {
			t.Fatal(err)
		}
	})
	for argument, want := range map[string]string{t.TempDir(): "ur login --recover", "--give-up": "deleted"} {
		cli, stdout, _, stderr := newTestMigrateUrCli(started.socketPath, "y")
		cli.settings.CallTimeout = 2 * time.Second
		dial := cli.dialDaemon
		cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			connecting.Store(&ctx)
			return dial(ctx, socketPath, hello)
		}
		if code := cli.main(t.Context(), []string{"ur", "storage", "import", argument}); code != urExitOk || !strings.Contains(stdout.String(), want) {
			t.Errorf("ur storage import %s: %d, %q, %q", argument, code, stdout.String(), stderr.String())
		}
	}
}

// ur storage import asks y/N first: a no and no terminal send nothing; a yes sends the folder confirmed, prints the
// check, and fails with the daemon's refusal of what is not built.
func TestUrStorageMigrateImportAsksFirst(t *testing.T) {
	networkId, exportId := sidecar.NewId(), sidecar.NewId()
	dir := t.TempDir()
	migrations := &testUrMigrations{imported: &sidecar.DaemonStorageImportReply{
		Import:  &sidecar.DaemonStorageImportCheck{Directory: "urnetwork-export", NetworkId: networkId, ExportId: &exportId, RepoCount: 2, ObjectCount: 7},
		Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalRefused, Message: "the export checked whole, but importing it as a migration source is not built yet"},
	}}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, _, _ := newTestMigrateUrCli(daemon.socketPath, "n")
	if code := cli.main(context.Background(), []string{"ur", "storage", "import", dir}); code != urExitOk || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d, %q", code, stdout.String())
	}
	cli, _, _ = newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "storage", "import", dir}); code == urExitOk {
		t.Fatal("import ran with no terminal")
	}
	if len(migrations.taken()) != 0 {
		t.Fatalf("calls %+v", migrations.taken())
	}
	cli, stdout, tty, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "import", dir}); code == urExitOk || !strings.Contains(stderr.String(), "STORAGE_REFUSED") {
		t.Fatalf("a yes: exit %d, %q", code, stderr.String())
	}
	calls := migrations.taken()
	if len(calls) != 1 || calls[0].method != sidecar.DaemonMethodStorageImport || !calls[0].confirmed || testUrParams(t, calls[0])["dir"] != dir {
		t.Fatalf("calls %+v", calls)
	}
	if !strings.Contains(tty.written.String(), "never changed or deleted") ||
		!strings.Contains(stdout.String(), "checked whole: "+filepath.Join(dir, "urnetwork-export")+", network "+networkId.String()+", 2 repos, 7 objects") {
		t.Errorf("tty %q, stdout %q", tty.written.String(), stdout.String())
	}

	// a store that came back says what opens it, and giving it up asks first too
	migrations.imported = &sidecar.DaemonStorageImportReply{
		Import: &sidecar.DaemonStorageImportCheck{Directory: "urnetwork-export", NetworkId: networkId}, Restored: sidecar.StorageRestoredWords,
	}
	cli, stdout, _, _ = newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "import", dir}); code != urExitOk || !strings.Contains(stdout.String(), "ur login --recover") {
		t.Fatalf("a store brought back: exit %d, %q", code, stdout.String())
	}
	// the export's own directory given, as an export prints it: said as it was typed
	migrations.imported = &sidecar.DaemonStorageImportReply{Import: &sidecar.DaemonStorageImportCheck{NetworkId: networkId}, Restored: sidecar.StorageRestoredWords}
	cli, stdout, _, _ = newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "import", dir}); code != urExitOk || !strings.Contains(stdout.String(), "checked whole: "+dir+", network") {
		t.Fatalf("the export's own directory: exit %d, %q", code, stdout.String())
	}
	migrations.imported = &sidecar.DaemonStorageImportReply{}
	cli, stdout, _, _ = newTestMigrateUrCli(daemon.socketPath, "y")
	if code := cli.main(context.Background(), []string{"ur", "storage", "import", "--give-up"}); code != urExitOk || !strings.Contains(stdout.String(), "deleted") {
		t.Fatalf("giving it up: exit %d, %q", code, stdout.String())
	}
	calls = migrations.taken()
	given := &sidecar.DaemonStorageImportParams{}
	if err := json.Unmarshal(calls[len(calls)-1].params, given); err != nil || !given.GiveUp || given.Dir != "" {
		t.Fatalf("giving it up asked %+v", calls[len(calls)-1])
	}
}

// An import of an export, and a write of what is left, that take longer than a call may take still end well: the daemon's
// methods have no request bound, and only ur's connection is under CallTimeout (DESIGN 5.8's RequestTimeout; HOME-6).
func TestUrStorageImportAndLeftOutlastTheCallTimeout(t *testing.T) {
	// the context of ur's newest connection, which ends as CallTimeout does
	var connecting atomic.Pointer[context.Context]
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range slices.Concat(sidecar.DaemonStorageMigrateMethods(daemon), sidecar.DaemonStorageLeftMethods(daemon)) {
			var ended any
			switch method.Name {
			case sidecar.DaemonMethodStorageImport:
				ended = &sidecar.DaemonStorageImportReply{Import: &sidecar.DaemonStorageImportCheck{}, Restored: sidecar.StorageRestoredWords}
			case sidecar.DaemonMethodStorageLeftExport:
				ended = &sidecar.DaemonStorageLeftReply{Dir: "kept-synthetic"}
			case sidecar.DaemonMethodStorageLeft:
				ended = &sidecar.DaemonStorageLeftReply{Items: []*sidecar.DaemonStorageLeftItem{{Kind: "message", Count: 1}}}
			default:
				continue
			}
			if long := method.Name != sidecar.DaemonMethodStorageLeft; method.Long != long {
				t.Errorf("%s is long: %t", method.Name, method.Long)
			}
			// the method as it ships, but for the network this daemon does not host and its work
			method.Network = false
			long := method.Long
			method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if !long {
					return ended, nil
				}
				select {
				case <-(*connecting.Load()).Done():
					return ended, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, c := range []struct{ part, says string }{
		{part: "import", says: "ur login --recover"},
		{part: "left", says: "written into kept-synthetic"},
	} {
		cli, stdout, _, stderr := newTestMigrateUrCli(started.socketPath, "y")
		cli.settings.CallTimeout = 2 * time.Second
		dial := cli.dialDaemon
		cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			connecting.Store(&ctx)
			return dial(ctx, socketPath, hello)
		}
		if code := cli.main(t.Context(), []string{"ur", "storage", c.part, t.TempDir()}); code != urExitOk || !strings.Contains(stdout.String(), c.says) {
			t.Errorf("ur storage %s: %d, %q, %q", c.part, code, stdout.String(), stderr.String())
		}
	}
}

// FS-141's CLI part: the extension's native host relays storage.migrations and storage.export, the bar's wizard list and
// an export that changes no store, and refuses storage.migrate and storage.import, the person's acts, before the daemon.
func TestNativeHostRelaysMigrationsAndRefusesMigrate(t *testing.T) {
	scene := newTestUrMigrationScene()
	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{scene.migration(sidecar.SidecarMigrationPending, false, "", "")}}}
	daemon := startTestMigrationsDaemon(t, migrations)
	stdout, _, code := runTestNativeHost(t, daemon.socketPath, nil, []string{"chrome-extension://" + testNativeHostChromeId + "/"},
		`{"jsonrpc":"2.0","id":1,"method":"storage.migrations"}`,
		`{"jsonrpc":"2.0","id":2,"method":"storage.migrate","params":{"migration":"`+scene.migrationId.String()+`"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"storage.import","params":{"dir":"/x"}}`,
	)
	if code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	replies := testNativeHostReplies(t, stdout)
	if len(replies) != 3 {
		t.Fatalf("%d replies", len(replies))
	}
	result, _ := replies[0]["result"].(map[string]any)
	if listed, _ := result["migrations"].([]any); len(listed) != 1 {
		t.Errorf("migrations relayed %v", replies[0])
	}
	for _, reply := range replies[1:] {
		if code, message := testNativeHostError(reply); code != -32601 || !strings.Contains(message, "does not relay") {
			t.Errorf("an act answered %d %q", code, message)
		}
	}
	if acts := migrations.actsTaken(); len(acts) != 0 {
		t.Errorf("an act reached the daemon: %+v", acts)
	}
}
