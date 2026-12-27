package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The migrations' daemon with the move to URnetwork beside them: look_for_team answers team, go_on_without the next act.
func startTestUrMoveDaemon(t *testing.T, migrations *testUrMigrations, team *sidecar.DaemonStorageLookForTeamReply) *testUrDaemon {
	t.Helper()
	migrations.team = team
	return startTestMigrationsDaemon(t, migrations)
}

// Runs ur storage migrate, answering its questions with answers, and gives what it printed and asked.
func testUrMove(t *testing.T, daemon *testUrDaemon, answers ...string) (string, string) {
	t.Helper()
	cli, stdout, tty, stderr := newTestMigrateUrCli(daemon.socketPath, answers...)
	home := t.TempDir()
	cli.unitEnv = func() (*unitEnv, error) { return &unitEnv{goos: "linux", home: home}, nil }
	if code := cli.main(t.Context(), []string{"ur", "storage", "migrate"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	return stdout.String(), tty.written.String()
}

func (self *testUrMigrationScene) move(state sidecar.SidecarMigrationState, running bool, logStep string) *sidecar.DaemonStorageMigration {
	move := self.migration(state, running, "", "")
	move.Choices, move.Destination, move.LogStep = []sidecar.DaemonStorageStore{{Mode: "hosted"}}, nil, logStep
	stage := map[string]sidecar.StorageMoveStage{sidecar.StorageMoveAccount: sidecar.StorageMoveStageLog, sidecar.StorageMoveUnpaid: sidecar.StorageMoveStagePay, "": sidecar.StorageMoveStageFiles}
	move.Stage = string(stage[logStep])
	return move
}

// The same move as another device of the network sees it: sizes and no repo.
func (self *testUrMigrationScene) moveElsewhere(logStep string) *sidecar.DaemonStorageMigration {
	move := self.move(sidecar.SidecarMigrationRunning, false, logStep)
	move.Holder, move.RepoCount, move.Repos, move.Stage = &self.nasId, len(move.Repos), nil, ""
	return move
}

// A no sends nothing. A yes starts the move into the hosted store; the settings move, and the command ends with the files
// still here, saying so and where the Team is paid. No credit is asked for before that.
func TestUrStorageMoveOffersThenStopsAtThePayment(t *testing.T) {
	scene := newTestUrMigrationScene()
	offer := scene.move(sidecar.SidecarMigrationPending, false, sidecar.StorageMoveOffer)
	offer.MonthNanoUsd = 500_000_000
	for _, answer := range []string{"n", ""} {
		migrations := &testUrMigrations{}
		out, asked := testUrMove(t, startTestUrMoveDaemon(t, migrations, &sidecar.DaemonStorageLookForTeamReply{Migration: offer}), answer)
		if len(migrations.actsTaken()) != 0 || asked != "Move and continue? [y/N] " || !strings.HasSuffix(out, "your mail, sessions and files stay on this computer.\nstopped; nothing moved\n") {
			t.Errorf("%q: %d acts, asked %q, said:\n%s", answer, len(migrations.actsTaken()), asked, out)
		}
	}

	account := scene.move(sidecar.SidecarMigrationRunning, true, sidecar.StorageMoveAccount)
	unpaid := scene.move(sidecar.SidecarMigrationRunning, false, sidecar.StorageMoveUnpaid)
	migrations := &testUrMigrations{
		lists: [][]*sidecar.DaemonStorageMigration{{}, {account}, {unpaid}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: account}},
	}
	out, _ := testUrMove(t, startTestUrMoveDaemon(t, migrations, &sidecar.DaemonStorageLookForTeamReply{Migration: offer}), "y")
	for _, want := range []string{
		urStorageMoveWhy + " They're on this computer now (3 MiB).\n",
		"follow after you've paid. It takes about 1m30s, and you can use everything meanwhile.\n",
		"  Storage with URnetwork is paid from your credit: about $0.50 a month.\n",
		"\n" + urStorageMoveAccountWords + "\n",
		"Your mail, sessions and files stay on this computer until you've paid for the Team. Everything works as before.\n",
		urAdminTeamPageUrl,
		"\n" + urStorageMoveRunsWords + "\n" + urStorageMoveStartWords + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "0 of 2 repos") {
		t.Errorf("a number before the files move:\n%s", out)
	}
	acts := migrations.actsTaken()
	if len(acts) != 1 || acts[0].method != sidecar.DaemonMethodStorageMigrate || !acts[0].confirmed ||
		testUrParams(t, acts[0])["destination"] != sidecar.DaemonStorageDestinationHosted || testUrParams(t, acts[0])["migration"] != scene.migrationId.String() {
		t.Errorf("acts %+v", acts)
	}
}

// The person may take longer at the computer's own prompt than a call takes.
func TestUrStorageMoveWaitsForThePersonAtThePrompt(t *testing.T) {
	scene := newTestUrMigrationScene()
	asks, done := scene.move(sidecar.SidecarMigrationRunning, false, ""), scene.move(sidecar.SidecarMigrationDone, false, "")
	asks.Stage = string(sidecar.StorageMoveStageAsk)
	const callTimeout = time.Second
	migrations := &testUrMigrations{
		lists:    [][]*sidecar.DaemonStorageMigration{{asks}},
		acts:     []*sidecar.DaemonStorageMigrateReply{{Migration: done}},
		afterAct: func(call *testUrStorageCall) { time.Sleep(2 * callTimeout) },
	}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, _, stderr := newTestMigrateUrCli(daemon.socketPath, "y")
	cli.settings.CallTimeout = callTimeout
	if code := cli.main(t.Context(), []string{"ur", "storage", "migrate"}); code != urExitOk || !strings.Contains(stdout.String(), "done: ") {
		t.Errorf("exit %d: %q, %q", code, stdout, stderr)
	}
}

// A paid plan's files follow by themselves, so nobody is asked to pay on the way. The offer names each device that follows
// and each that the yes gives full access.
func TestUrStorageMoveOfAPaidPlan(t *testing.T) {
	scene := newTestUrMigrationScene()
	offer := scene.move(sidecar.SidecarMigrationPending, false, sidecar.StorageMoveOffer)
	offer.IncludedByteCount, offer.MonthNanoUsd, offer.EstimateMs, offer.InApp = 10_000_000_000, 1_000_000, 0, true
	offer.Devices = []*sidecar.StorageMoveDevice{
		{This: true, State: sidecar.StorageMoveDeviceWaiting},
		{Name: "nas\u202e", State: sidecar.StorageMoveDeviceWaiting},
		{Name: "sam-tablet", State: sidecar.StorageMoveDeviceNone, LetIn: true, PairedMillis: 1_800_000_000_000},
	}
	account := scene.move(sidecar.SidecarMigrationRunning, true, sidecar.StorageMoveAccount)
	files := scene.move(sidecar.SidecarMigrationRunning, true, "")
	files.TrashNames = []string{"plans.md", "old\nnotes"}
	done := scene.move(sidecar.SidecarMigrationDone, false, "")
	done.KeptByteCount, done.ReconnectNames, done.DepositingNames = 1<<20, []string{"calendar", "scanner"}, []string{"scanner"}
	done.Devices = []*sidecar.StorageMoveDevice{{This: true, State: sidecar.StorageMoveDeviceMoved}, {Name: "nas", State: sidecar.StorageMoveDeviceWaiting, WaitsFor: sidecar.StorageMoveWaitDevice}}
	migrations := &testUrMigrations{
		plan:  "network_pro",
		lists: [][]*sidecar.DaemonStorageMigration{{}, {account}, {scene.move(sidecar.SidecarMigrationRunning, true, sidecar.StorageMoveUnpaid)}, {files}, {files}, {done}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: account}},
	}
	out, _ := testUrMove(t, startTestUrMoveDaemon(t, migrations, &sidecar.DaemonStorageLookForTeamReply{Migration: offer, NeedsSecond: true}), "y")
	for _, want := range []string{
		urStorageMoveEncrypted + " They're on this computer now (3 MiB).\n",
		"  Your mail, sessions and files follow right after. You can use everything meanwhile.\n",
		"  " + urStorageMoveInAppWords + "\n",
		"  10 GB of storage with URnetwork is included in your plan.\n  What's above that is paid from your credit: less than $0.01 a month.\n",
		"  What's on nas follows once you open URnetwork there and agree.",
		"  sam-tablet gets full access: it can then read all your mail, sessions and files. To take that back, you remove the device. Paired on 2027-01-15T08:00:00Z.\n",
		"  Another admin has to approve it too.\n",
		"can't be restored once it has changed over: plans.md, old notes. Restore now",
		"Some of it couldn't be read or compared and stays on this computer (1 MiB).\nConnect these again: calendar, scanner\nThese can't deliver into the folders of this computer until you've connected them again: scanner.\nYour devices:\n  this computer: moved\n  nas: starts once you agree there\n",
	} {
		if strings.Count(out, want) != 1 {
			t.Errorf("%q isn't there once:\n%s", want, out)
		}
	}
	for _, no := range []string{"What's on sam-tablet", "nas gets full access", urStorageMoveRunsWords, "paid for the Team"} {
		if strings.Contains(out, no) {
			t.Errorf("%q in:\n%s", no, out)
		}
	}

	// paid after an earlier run ended at the payment: this one has the daemon ask at once and goes on
	migrations = &testUrMigrations{plan: "team", lists: [][]*sidecar.DaemonStorageMigration{{scene.move(sidecar.SidecarMigrationRunning, true, sidecar.StorageMoveUnpaid)}, {done}}}
	out, _ = testUrMove(t, startTestUrMoveDaemon(t, migrations, &sidecar.DaemonStorageLookForTeamReply{}))
	looked := 0
	for _, call := range migrations.taken() {
		if call.method == sidecar.DaemonMethodStorageLookForTeam {
			looked += 1
		}
	}
	if !strings.HasPrefix(out, "done: ") || looked != 1 {
		t.Errorf("looked %d times, said:\n%s", looked, out)
	}
}

// Where this device can't move the storage, or there is nothing to move, nothing is asked and the person reads why.
func TestUrStorageMoveSaysWhatStandsInTheWay(t *testing.T) {
	for _, test := range []struct {
		team *sidecar.DaemonStorageLookForTeamReply
		says string
	}{
		{team: &sidecar.DaemonStorageLookForTeamReply{}, says: "no migration waits\n"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "device", BlockedName: "sam\n phone\u202e"}, says: " Only sam phone can move it. Open URnetwork there and choose Team, or"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "device"}, says: " Only the device that holds it can move it."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "owner"}, says: " Only an Owner of this network"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "update", BlockedName: "nas"}, says: " Update URnetwork on nas first."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "let_in", BlockedName: "nas"}, says: " Let nas into your network first, or remove it."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "repo_admin", BlockedName: "nas"}, says: " First nas has to allow this computer"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "room", NeedByteCount: 1 << 30, Migration: newTestUrMigrationScene().move(sidecar.SidecarMigrationPending, false, sidecar.StorageMoveOffer)}, says: " Free up 1 GiB on this computer first."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "room"}, says: " Free up some space on this computer first."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "busy"}, says: " Another move isn't finished yet."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "connection"}, says: " This computer is offline."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "server"}, says: " URnetwork doesn't answer right now."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "a_later_one"}, says: " URnetwork can't take this storage over. Nothing is lost"},
	} {
		migrations := &testUrMigrations{}
		out, asked := testUrMove(t, startTestUrMoveDaemon(t, migrations, test.team))
		if !strings.HasPrefix(out, "no migration waits\n") || !strings.Contains(out, test.says) || asked != "" || len(migrations.actsTaken()) != 0 {
			t.Errorf("%+v: asked %q, said %q", test.team, asked, out)
		}
	}
	// somebody whose plan is paid reads nothing of a Team
	paid := &testUrMigrations{plan: "network_pro"}
	if out, _ := testUrMove(t, startTestUrMoveDaemon(t, paid, &sidecar.DaemonStorageLookForTeamReply{Blocked: "device", BlockedName: "nas"})); strings.Contains(out, "Team") || !strings.Contains(out, "choose \"Move to URnetwork\" under Storage") {
		t.Errorf("a paid plan: %q", out)
	}
	// a daemon from before the move
	migrations := &testUrMigrations{}
	if out, _ := testUrMove(t, startTestMigrationsDaemon(t, migrations)); out != "no migration waits\n" {
		t.Errorf("an older daemon: %q", out)
	}
}

// What a move waits for stands beside its progress. The command ends where only the person can help, and follows the move
// where it goes on by itself.
func TestUrStorageMoveSaysWhatItWaitsFor(t *testing.T) {
	scene := newTestUrMigrationScene()
	waiting := func(waits string) *sidecar.DaemonStorageMigration {
		move := scene.move(sidecar.SidecarMigrationRunning, true, "")
		move.WaitsFor = waits
		return move
	}
	credit := waiting("credit")
	credit.NeedNanoUsd = 1_230_000_001
	first := waiting("")
	first.Stage = string(sidecar.StorageMoveStageWait)
	for _, test := range []struct {
		move *sidecar.DaemonStorageMigration
		says string
	}{
		{move: credit, says: "Add $1.24 with ur compute buy, and the move goes on.\n"},
		{move: waiting("credit"), says: "Add credit with ur compute buy"},
		{move: waiting("room"), says: "Free up some space on this computer"},
		{move: waiting("payment"), says: "The move goes on once you've paid.\nPay for it in the URnetwork app or at " + urAdminTeamPageUrl},
		{move: waiting("approval"), says: "waits for another admin to approve it.\n"},
		{move: first, says: "follows once your first device's storage has moved.\n" + urStorageMoveRunsWords},
	} {
		out, asked := testUrMove(t, startTestMigrationsDaemon(t, &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{test.move}}}))
		if want := "running: 0 of 2 repos, 0 B of 3 MiB. "; !strings.HasPrefix(out, want) || !strings.Contains(out, test.says) || strings.Count(out, "running: ") != 1 || asked != "" {
			t.Errorf("%s: asked %q, said %q", test.move.WaitsFor, asked, out)
		}
	}

	done := scene.move(sidecar.SidecarMigrationDone, false, "")
	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{waiting("connection")}, {waiting("connection")}, {waiting("server")}, {waiting("a_later_one")}, {done}}}
	out, _ := testUrMove(t, startTestMigrationsDaemon(t, migrations))
	for _, want := range []string{"The move goes on when this computer is online again.\n", "The move tries again by itself.\n", "The move waits and goes on by itself.\n", "done: 0 repos, "} {
		if strings.Count(out, want) != 1 {
			t.Errorf("%q isn't there once:\n%s", want, out)
		}
	}
}

// A session or a removed device that the move waits for is asked about once, however long the daemon takes to go on with the
// answer; without an answer nothing is sent. A move that failed goes on from its record.
func TestUrStorageMoveAsksWhatOnlyThePersonKnows(t *testing.T) {
	scene := newTestUrMigrationScene()
	waiting := func(waits string, name string, count int) *sidecar.DaemonStorageMigration {
		move := scene.move(sidecar.SidecarMigrationRunning, true, "")
		move.WaitsFor, move.WaitsForName, move.WaitsForCount = waits, name, count
		return move
	}
	done, running := scene.move(sidecar.SidecarMigrationDone, false, ""), scene.move(sidecar.SidecarMigrationRunning, true, "")
	two, one := waiting("session", "fix\nthe build", 2), waiting("session", "write docs", 1)
	removed := waiting("removed_device", "old-phone", 1)
	failed := scene.move(sidecar.SidecarMigrationFailed, false, "")
	failed.Error = "a repo's list\ncouldn't be read"
	for _, test := range []struct {
		lists   []*sidecar.DaemonStorageMigration
		acts    []*sidecar.DaemonStorageMigration
		answers []string
		methods []string
		says    string
		asked   int
	}{
		{lists: []*sidecar.DaemonStorageMigration{two}, answers: []string{"n"}, says: "paused or finished: fix the build and 1 more.\nnothing paused;", asked: 1},
		{lists: []*sidecar.DaemonStorageMigration{two, two, running, one, one, done}, acts: []*sidecar.DaemonStorageMigration{two, one}, answers: []string{"y", "y"},
			methods: []string{sidecar.DaemonMethodStoragePauseSession, sidecar.DaemonMethodStoragePauseSession}, says: "once this session is paused or finished: write docs.\n", asked: 2},
		{lists: []*sidecar.DaemonStorageMigration{removed}, answers: []string{""}, says: "You removed old-phone on this computer, but it's still in your network's list.\nstopped;", asked: 1},
		{lists: []*sidecar.DaemonStorageMigration{removed, done}, acts: []*sidecar.DaemonStorageMigration{running}, answers: []string{"2"}, methods: []string{sidecar.DaemonMethodStorageAnswerRemoved}, says: "done: ", asked: 1},
		{lists: []*sidecar.DaemonStorageMigration{failed}, answers: []string{"n"}, says: "The move stopped: a repo's list couldn't be read\n" + urStorageMoveStaysWords, asked: 1},
		{lists: []*sidecar.DaemonStorageMigration{failed, done}, acts: []*sidecar.DaemonStorageMigration{running}, answers: []string{"y"}, methods: []string{sidecar.DaemonMethodStorageMigrate}, says: "done: ", asked: 1},
	} {
		migrations := &testUrMigrations{}
		for _, move := range test.lists {
			migrations.lists = append(migrations.lists, []*sidecar.DaemonStorageMigration{move})
		}
		for _, move := range test.acts {
			migrations.acts = append(migrations.acts, &sidecar.DaemonStorageMigrateReply{Migration: move})
		}
		out, asked := testUrMove(t, startTestMigrationsDaemon(t, migrations), test.answers...)
		methods := []string{}
		for _, act := range migrations.actsTaken() {
			// the one answer about a device that is given here keeps it
			params := &sidecar.DaemonStorageAnswerRemovedParams{Remove: true}
			err := json.Unmarshal(act.params, params)
			if err != nil || !act.confirmed || params.Migration != scene.migrationId.String() || params.Remove != (act.method != sidecar.DaemonMethodStorageAnswerRemoved) {
				t.Errorf("%s, confirmed %t: %s %v", act.method, act.confirmed, act.params, err)
			}
			methods = append(methods, act.method)
		}
		if !slices.Equal(methods, test.methods) || !strings.Contains(out, test.says) || strings.Count(asked, "[") != test.asked {
			t.Errorf("%v: acts %v, asked %q, said:\n%s", test.answers, methods, asked, out)
		}
	}
}

// The person's second device brings in what it stores after their own yes on it, once they read what of it is lost. Status
// says that it waits for that, and there is nothing to pause before it.
func TestUrStorageMoveAsksOnTheSecondDevice(t *testing.T) {
	scene := newTestUrMigrationScene()
	asks := scene.move(sidecar.SidecarMigrationRunning, false, "")
	asks.Stage, asks.TrashNames, asks.ReconnectNames = string(sidecar.StorageMoveStageAsk), []string{"old\nnotes"}, []string{"calendar"}
	asks.ReaderNames, asks.DepositingNames = []string{"backup agent"}, []string{"calendar"}
	asks.Devices = []*sidecar.StorageMoveDevice{{This: true, State: sidecar.StorageMoveDeviceWaiting}, {Name: "sam-phone", State: sidecar.StorageMoveDeviceMoving, ByteCount: 1 << 20}}
	files, done := scene.move(sidecar.SidecarMigrationRunning, true, ""), scene.move(sidecar.SidecarMigrationDone, false, "")
	for _, test := range []struct {
		answer string
		says   string
		acts   int
	}{{answer: "n", says: "stopped; nothing on this computer moved, and it works as before\n"}, {answer: "", says: "stopped; nothing"}, {answer: "y", says: "done: ", acts: 1}} {
		migrations := &testUrMigrations{
			lists: [][]*sidecar.DaemonStorageMigration{{asks}, {files}, {done}},
			acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: files}},
		}
		out, asked := testUrMove(t, startTestMigrationsDaemon(t, migrations), test.answer)
		acts := migrations.actsTaken()
		if !strings.HasPrefix(out, "What's on this computer (3 MiB) then joins what's already with URnetwork") || strings.Count(out, "changed over: old notes. Restore now") != 1 ||
			!strings.Contains(out, "can read the folders of this computer once they're there: backup agent.\nConnect these again afterwards: calendar\nThese can't deliver into the folders of this computer until you've connected them again: calendar.\n"+urStorageMoveRunsWords+"\n") || !strings.Contains(out, test.says) ||
			asked != "Move this computer's storage to URnetwork too? [y/N] " || len(acts) != test.acts {
			t.Errorf("%q: %d acts, asked %q, said:\n%s", test.answer, len(acts), asked, out)
		}
		for _, act := range acts {
			if act.method != sidecar.DaemonMethodStorageApproveSecond || !act.confirmed || !strings.Contains(string(act.params), scene.migrationId.String()) ||
				!strings.Contains(string(act.params), `"reader_names":["backup agent"],"depositing_names":["calendar"]`) {
				t.Errorf("act %+v: %s", act, act.params)
			}
		}
	}

	// it asks again where it names another reader by then
	more := *asks
	more.ReaderNames = []string{"backup agent", "indexer"}
	again := &testUrMigrations{
		lists: [][]*sidecar.DaemonStorageMigration{{asks}, {files}, {done}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: &more}, {Migration: files}},
	}
	out, asked := testUrMove(t, startTestMigrationsDaemon(t, again), "y", "y")
	if acts := again.actsTaken(); len(acts) != 2 || !strings.Contains(out, "backup agent, indexer.") || strings.Count(asked, "[") != 2 || !strings.Contains(string(acts[len(acts)-1].params), `"indexer"`) {
		t.Errorf("a second reader: %d acts, asked %q, said:\n%s", len(acts), asked, out)
	}

	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{asks}}, status: testUrStorageIsland()}
	daemon := startTestMigrationsDaemon(t, migrations)
	cli, stdout, _, stderr := newTestMigrateUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "storage", "status"}); code != urExitOk || !strings.Contains(stdout.String(), "move:       "+urStorageMoveAskWords+"\n") || !strings.Contains(stdout.String(), "  this computer: starts once you agree here\n") {
		t.Errorf("status, exit %d %q:\n%s", code, stderr, stdout)
	}
	cli, stdout, _, stderr = newTestMigrateUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "storage", "migrate", "pause"}); code != urExitOk || stdout.String() != "no migration is moving\n" || len(migrations.actsTaken()) != 0 {
		t.Errorf("pause, exit %d: %q %q", code, stdout, stderr)
	}
}

// Another device's move is only shown. Once that device counts as lost, the person reads what would be gone before the
// question, and only a yes goes on without it.
func TestUrStorageMoveOfAnotherDevice(t *testing.T) {
	scene := newTestUrMigrationScene()
	moving := scene.moveElsewhere("")
	moving.HeardAtMs = 1_800_000_000_000
	unpaid := scene.moveElsewhere(sidecar.StorageMoveUnpaid)
	away := scene.moveElsewhere("")
	away.HeardAtMs, away.WaitsFor = moving.HeardAtMs, "device"
	stopped := scene.moveElsewhere("")
	stopped.State = string(sidecar.SidecarMigrationFailed)
	for _, test := range []struct {
		move *sidecar.DaemonStorageMigration
		says []string
	}{
		{move: moving, says: []string{"running: 0 of 2 repos, 0 B of 3 MiB\n", "sam-phone does the moving.", "Last heard from it: 2027-01-15T08:00:00Z\n"}},
		{move: unpaid, says: []string{"stay on sam-phone until you've paid", urAdminTeamPageUrl}},
		{move: stopped, says: []string{"The move stopped on sam-phone. Open URnetwork there to go on.\n"}},
		{move: away, says: []string{"The move waits for sam-phone. Turn it on and start URnetwork there.\n", "Last heard from it: 2027-01-15T08:00:00Z\n"}},
	} {
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{test.move}}}
		out, asked := testUrMove(t, startTestMigrationsDaemon(t, migrations))
		if asked != "" || len(migrations.actsTaken()) != 0 || strings.Contains(out, urStorageMoveRunsWords) ||
			slices.ContainsFunc(test.says, func(want string) bool { return !strings.Contains(out, want) }) {
			t.Errorf("asked %q, said:\n%s", asked, out)
		}
	}

	lost := scene.moveElsewhere("")
	lost.HeardAtMs, lost.WaitsFor, lost.Lost = moving.HeardAtMs, "device", true
	for _, test := range []struct {
		answer  string
		changes bool
		acts    int
	}{{answer: "n"}, {answer: "", changes: true}, {answer: "y", changes: true, acts: 1}} {
		lost.LostChanges, lost.SignOut = test.changes, sidecar.DeviceSignOutNone
		says := "It will be removed from your network.\nWhat was only on sam-phone is gone: "
		if test.changes {
			lost.SignOut = sidecar.DeviceSignOutEnds
			says = "It will be removed from your network.\nIt's also signed out of URnetwork. Its VPN and providing stop until you sign in there again.\nWhat was only on sam-phone is gone: "
		}
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{lost}}, acts: []*sidecar.DaemonStorageMigrateReply{{}}}
		out, asked := testUrMove(t, startTestUrMoveDaemon(t, migrations, nil), test.answer)
		acts := migrations.actsTaken()
		if asked != "Continue without sam-phone? [y/N] " || !strings.Contains(out, says) ||
			strings.Contains(out, "Changes made after 2027-01-15T08:00:00Z could be missing too") != test.changes || len(acts) != test.acts {
			t.Errorf("%+v: %d acts, asked %q, said:\n%s", test, len(acts), asked, out)
		}
		for _, act := range acts {
			if act.method != sidecar.DaemonMethodStorageGoOnWithout || !act.confirmed || testUrParams(t, act)["migration"] != scene.migrationId.String() {
				t.Errorf("act %+v", act)
			}
		}
	}
}

// What can't be kept is named with its reason, and a second yes sends it along. A no gives nothing up.
func TestUrStorageGoesOnWithoutWhatCantBeKept(t *testing.T) {
	scene := newTestUrMigrationScene()
	lost, closed, keyless := scene.moveElsewhere(""), sidecar.NewId(), sidecar.NewId()
	lost.WaitsFor, lost.Lost = "device", true
	refused := &sidecar.DaemonStorageMigrateReply{
		Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalRefused, Message: "not everything"},
		Left:    []*sidecar.DaemonStorageLeft{{RepoId: closed}, {RepoId: keyless, Keyless: true}},
	}
	for _, yes := range []bool{false, true} {
		answers := []string{"y", "n"}
		if yes {
			answers[1] = "y"
		}
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{lost}}, acts: []*sidecar.DaemonStorageMigrateReply{refused, {}}}
		out, _ := testUrMove(t, startTestUrMoveDaemon(t, migrations, nil), answers...)
		acts := migrations.actsTaken()
		if !strings.Contains(out, closed.String()+"  it didn't arrive whole") || !strings.Contains(out, keyless.String()+"  only sam-phone can read it") ||
			strings.Contains(out, "the move goes on without sam-phone") != yes || (len(acts) == 2) != yes {
			t.Fatalf("yes %t: %d acts, said:\n%s", yes, len(acts), out)
		}
		if _, named := testUrParams(t, acts[0])["leave"]; named {
			t.Error("the first yes names folders")
		}
		if yes && !strings.Contains(string(acts[1].params), closed.String()) {
			t.Errorf("the second yes says %s", acts[1].params)
		}
	}
}

// Where another computer may have the keys, the page names it, and no question to give folders up follows.
func TestUrStorageNamesTheComputersToTurnOnFirst(t *testing.T) {
	lost := newTestUrMigrationScene().moveElsewhere("")
	lost.WaitsFor, lost.Lost = "device", true
	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{lost}}, acts: []*sidecar.DaemonStorageMigrateReply{{
		Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalRefused, Message: "turn them on"},
		TurnOn:  []*sidecar.DaemonStorageTurnOn{{Name: "nas"}, {Phone: true}},
	}}}
	out, _ := testUrMove(t, startTestUrMoveDaemon(t, migrations, nil), "y", "y")
	if acts := migrations.actsTaken(); len(acts) != 1 || !strings.Contains(out, "Turn these on first") || !strings.Contains(out, "\n  nas\n  a device without a name (phone)\n") ||
		!strings.Contains(out, "No folder was given up") || strings.Contains(out, "the move goes on without") {
		t.Fatalf("%d acts, said:\n%s", len(acts), out)
	}
}

// ur storage status says how the move stands under the state, and pause refuses what can't be paused here.
func TestUrStorageStatusAndPauseOfTheMove(t *testing.T) {
	scene := newTestUrMigrationScene()
	for _, test := range []struct {
		move  *sidecar.DaemonStorageMigration
		shows string
		pause string
	}{
		{move: scene.migration(sidecar.SidecarMigrationPending, false, "", "")},
		{move: scene.move(sidecar.SidecarMigrationRunning, true, sidecar.StorageMoveAccount), shows: "move:       " + urStorageMoveAccountWords + "\n", pause: "can't be paused"},
		{move: scene.move(sidecar.SidecarMigrationRunning, false, sidecar.StorageMoveUnpaid), shows: "move:       Your settings and your list of devices are with URnetwork now."},
		{move: scene.moveElsewhere(""), shows: "move:       running: 0 of 2 repos, 0 B of 3 MiB\n            sam-phone does the moving.", pause: "pause it there"},
	} {
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{test.move}}, status: testUrStorageIsland()}
		daemon := startTestMigrationsDaemon(t, migrations)
		cli, stdout, _, stderr := newTestMigrateUrCli(daemon.socketPath)
		if code := cli.main(t.Context(), []string{"ur", "storage", "status"}); code != urExitOk || strings.Contains(stdout.String(), "move:") != (test.shows != "") || !strings.Contains(stdout.String(), test.shows) {
			t.Errorf("status, exit %d %q:\n%s", code, stderr, stdout)
		}
		cli, stdout, _, stderr = newTestMigrateUrCli(daemon.socketPath, "y")
		code := cli.main(t.Context(), []string{"ur", "storage", "migrate", "pause"})
		if (code == urExitOk) != (test.pause == "") || !strings.Contains(stderr.String(), test.pause) || len(migrations.actsTaken()) != 0 {
			t.Errorf("pause, exit %d: %q %q", code, stdout, stderr)
		}
	}
}
