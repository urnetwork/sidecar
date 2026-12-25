package cli

import (
	"slices"
	"strings"
	"testing"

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
	return move
}

// The same move as another device of the network sees it: sizes and no repo.
func (self *testUrMigrationScene) moveElsewhere(logStep string) *sidecar.DaemonStorageMigration {
	move := self.move(sidecar.SidecarMigrationRunning, false, logStep)
	move.Holder, move.RepoCount, move.Repos = &self.nasId, len(move.Repos), nil
	return move
}

// A no sends nothing. A yes starts the move into the hosted store; the settings move, and the command ends with the files
// still here, saying so and where the Team is paid. No credit is asked for before that.
func TestUrStorageMoveOffersThenStopsAtThePayment(t *testing.T) {
	scene := newTestUrMigrationScene()
	offer := scene.move(sidecar.SidecarMigrationPending, false, urStorageMoveOffer)
	offer.MonthNanoUsd = 500_000_000
	for _, answer := range []string{"n", ""} {
		migrations := &testUrMigrations{}
		out, asked := testUrMove(t, startTestUrMoveDaemon(t, migrations, &sidecar.DaemonStorageLookForTeamReply{Migration: offer}), answer)
		if len(migrations.actsTaken()) != 0 || asked != "Move and continue? [y/N] " || !strings.HasSuffix(out, "You pay nothing before your settings have arrived.\nstopped; nothing moved\n") {
			t.Errorf("%q: %d acts, asked %q, said:\n%s", answer, len(migrations.actsTaken()), asked, out)
		}
	}

	account := scene.move(sidecar.SidecarMigrationRunning, true, urStorageMoveAccount)
	unpaid := scene.move(sidecar.SidecarMigrationRunning, false, urStorageMoveUnpaid)
	migrations := &testUrMigrations{
		// an offer that an earlier look left in the records isn't a migration that waits
		lists: [][]*sidecar.DaemonStorageMigration{{offer}, {account}, {unpaid}},
		acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: account}},
	}
	out, _ := testUrMove(t, startTestUrMoveDaemon(t, migrations, &sidecar.DaemonStorageLookForTeamReply{Migration: offer}), "y")
	for _, want := range []string{
		urStorageMoveWhy + " Yours are on this computer now (3 MiB).\n",
		"follow after you've paid. It takes about 1m30s, and you can use everything meanwhile.\n",
		"paid from your credit: about $0.50 a month for 3 MiB.\n",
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

// Where this device can't move the storage, or there is nothing to move, nothing is asked and the person reads why.
func TestUrStorageMoveSaysWhatStandsInTheWay(t *testing.T) {
	for _, test := range []struct {
		team *sidecar.DaemonStorageLookForTeamReply
		says string
	}{
		{team: &sidecar.DaemonStorageLookForTeamReply{}, says: "no migration waits\n"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "device", BlockedName: "sam\n phone\u202e"}, says: " Only sam phone can move yours. Open URnetwork there"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "device"}, says: " Only the device that holds it can move yours."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "owner"}, says: " Only an Owner of this network"},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "update", BlockedName: "nas"}, says: " Update URnetwork on nas first."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "busy"}, says: " Another move isn't finished yet."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "connection"}, says: " This computer is offline."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "server"}, says: " URnetwork doesn't answer right now."},
		{team: &sidecar.DaemonStorageLookForTeamReply{Blocked: "a_later_one"}, says: " URnetwork can't take yours over. Nothing is lost"},
	} {
		migrations := &testUrMigrations{}
		out, asked := testUrMove(t, startTestUrMoveDaemon(t, migrations, test.team))
		if !strings.HasPrefix(out, "no migration waits\n") || !strings.Contains(out, test.says) || asked != "" || len(migrations.actsTaken()) != 0 {
			t.Errorf("%+v: asked %q, said %q", test.team, asked, out)
		}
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
	for _, test := range []struct {
		move *sidecar.DaemonStorageMigration
		says string
	}{
		{move: credit, says: "Add $1.24 with ur compute buy, and the move goes on.\n"},
		{move: waiting("credit"), says: "Add credit with ur compute buy"},
		{move: waiting("room"), says: "Free up some space on this computer"},
	} {
		out, asked := testUrMove(t, startTestMigrationsDaemon(t, &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{test.move}}}))
		if want := "running: 0 of 2 repos, 0 B of 3 MiB. "; !strings.HasPrefix(out, want) || !strings.Contains(out, test.says) || strings.Count(out, "the move goes on") != 1 || asked != "" {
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

// Another device's move is only shown. Once that device counts as lost, the person reads what would be gone before the
// question, and only a yes goes on without it.
func TestUrStorageMoveOfAnotherDevice(t *testing.T) {
	scene := newTestUrMigrationScene()
	moving := scene.moveElsewhere("")
	moving.HeardAtMs = 1_800_000_000_000
	unpaid := scene.moveElsewhere(urStorageMoveUnpaid)
	away := scene.moveElsewhere("")
	away.HeardAtMs, away.WaitsFor = moving.HeardAtMs, "device"
	for _, test := range []struct {
		move *sidecar.DaemonStorageMigration
		says []string
	}{
		{move: moving, says: []string{"running: 0 of 2 repos, 0 B of 3 MiB\n", "sam-phone does the moving.", "Last heard from it: 2027-01-15T08:00:00Z\n"}},
		{move: unpaid, says: []string{"stay on sam-phone until you've paid", urAdminTeamPageUrl}},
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
		lost.LostChanges = test.changes
		migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{lost}}, acts: []*sidecar.DaemonStorageMigrateReply{{Migration: scene.move(sidecar.SidecarMigrationRunning, true, "")}}}
		out, asked := testUrMove(t, startTestUrMoveDaemon(t, migrations, nil), test.answer)
		acts := migrations.actsTaken()
		if asked != "Continue without sam-phone? [y/N] " || !strings.Contains(out, "It will be removed from your network.\nWhat was only on sam-phone is gone: ") ||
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

// ur storage status says how the move stands under the state, and pause refuses what can't be paused here.
func TestUrStorageStatusAndPauseOfTheMove(t *testing.T) {
	scene := newTestUrMigrationScene()
	for _, test := range []struct {
		move  *sidecar.DaemonStorageMigration
		shows string
		pause string
	}{
		{move: scene.move(sidecar.SidecarMigrationPending, false, urStorageMoveOffer)},
		{move: scene.move(sidecar.SidecarMigrationRunning, true, urStorageMoveAccount), shows: "move:       " + urStorageMoveAccountWords + "\n", pause: "can't be paused"},
		{move: scene.move(sidecar.SidecarMigrationRunning, false, urStorageMoveUnpaid), shows: "move:       Your settings and your list of devices are with URnetwork now."},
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
