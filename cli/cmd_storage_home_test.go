package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Runs ur storage with args, answering its questions with answers, and gives what it printed and asked, or its refusal.
func testUrStorageHome(t *testing.T, daemon *testUrDaemon, args []string, answers ...string) (stdout string, asked string, refusal string) {
	t.Helper()
	cli, out, tty, stderr := newTestMigrateUrCli(daemon.socketPath, answers...)
	home := t.TempDir()
	cli.unitEnv = func() (*unitEnv, error) { return &unitEnv{goos: "linux", home: home}, nil }
	if code := cli.main(t.Context(), append([]string{"ur", "storage"}, args...)); code != urExitOk {
		return out.String(), tty.written.String(), stderr.String()
	}
	return out.String(), tty.written.String(), ""
}

// The move in state to the device of holderId, done by it.
func (self *testUrMigrationScene) moveHome(state sidecar.SidecarMigrationState, running bool, phase sidecar.StorageHomeStage, holderId sidecar.Id, name string) *sidecar.DaemonStorageMigration {
	move := self.migration(state, running, "", "")
	driverId := self.readmitId
	move.Reason, move.Driver, move.Direction, move.Phase = string(sidecar.SidecarMigrationDowngrade), &driverId, string(sidecar.StorageHomeFromServers), string(phase)
	move.Source, move.Destination = sidecar.DaemonStorageStore{Mode: "hosted"}, &sidecar.DaemonStorageStore{Mode: "network", HolderId: &holderId, Name: name}
	move.CanCancel = phase == sidecar.StorageHomeStageFetch
	return move
}

func (self *testUrMigrationScene) lookHome(places ...*sidecar.DaemonStoragePlace) *sidecar.DaemonStorageLookHomeReply {
	return &sidecar.DaemonStorageLookHomeReply{Migration: self.moveHome(sidecar.SidecarMigrationPending, false, "", self.readmitId, ""), Places: places}
}

func TestUrStorageHomeSaysWhatOneCopyMeansThenBringsItHere(t *testing.T) {
	scene := newTestUrMigrationScene()
	look := map[string]*sidecar.DaemonStorageLookHomeReply{"home": scene.lookHome(&sidecar.DaemonStoragePlace{ClientId: scene.readmitId, This: true, JoinsAdmins: true})}
	for _, answer := range []string{"n", ""} {
		migrations := &testUrMigrations{home: look}
		out, asked, _ := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"home"}, answer)
		if len(migrations.actsTaken()) != 0 || asked != "Move your storage to this computer? [y/N] " || !strings.HasSuffix(out, "Nothing moves until you say yes.\nstopped; nothing moved\n") {
			t.Errorf("%q: %d acts, asked %q, said:\n%s", answer, len(migrations.actsTaken()), asked, out)
		}
	}

	at := func(state sidecar.SidecarMigrationState, running bool, phase sidecar.StorageHomeStage) *sidecar.DaemonStorageMigration {
		return scene.moveHome(state, running, phase, scene.readmitId, "sam-laptop")
	}
	migrations := &testUrMigrations{
		home: look,
		lists: [][]*sidecar.DaemonStorageMigration{{}, {at(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch)},
			{at(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageArrive)}, {at(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageCheck)},
			{at(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageClear)}, {at(sidecar.SidecarMigrationDone, false, sidecar.StorageHomeStageClear)}},
		acts: []*sidecar.DaemonStorageMigrateReply{{Migration: at(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch)}},
	}
	out, _, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"home"}, "y")
	last := 0
	for _, want := range []string{
		"Your settings, mail, sessions and files move to this computer (3 MiB).\n", "It takes about 1m30s", urStorageMoveRunsWords,
		"From then on this computer alone holds it. If it breaks or gets lost, everything that's only there is lost too.\n", urStorageHomeSecondCopy,
		"The move makes this computer an admin of what your other devices made, too, for good. So it does for the Team's mail settings, if nobody else is one any more.\n",
		"deleted only once the new one was read back whole and both are the same.\n",
		"Copying everything: 0 B of 3 MiB.\n", "Changing over.", "Checking that nothing is missing", "Deleting the old copy.\n",
		"done: your storage is on this computer now (3 MiB)\n" + urStorageHomeSecondCopy,
	} {
		index := strings.Index(out[last:], want)
		if index < 0 {
			t.Fatalf("no %q in order in:\n%s%s", want, out, refusal)
		}
		last += index
	}
	acts := migrations.actsTaken()
	if len(acts) != 1 || acts[0].method != sidecar.DaemonMethodStorageMigrate || !acts[0].confirmed ||
		testUrParams(t, acts[0])["destination"] != scene.readmitId.String() || testUrParams(t, acts[0])["migration"] != scene.migrationId.String() {
		t.Errorf("acts %+v", acts)
	}
}

// As a plan ends, this computer writes down by itself that the storage may come here. That is no move under way: both ways
// in ask with the same words, and the yes is to what was looked at.
func TestUrStorageHomeAsksForWhatThisComputerOnlyWroteDown(t *testing.T) {
	scene := newTestUrMigrationScene()
	for _, reason := range []sidecar.SidecarMigrationReason{sidecar.SidecarMigrationDowngrade, sidecar.SidecarMigrationLapse} {
		for _, command := range []string{"home", "migrate"} {
			proposed := scene.migration(sidecar.SidecarMigrationPending, false, "", "")
			proposed.Reason, proposed.MigrationId = string(reason), sidecar.NewId()
			proposed.Source = sidecar.DaemonStorageStore{Mode: "hosted"}
			migrations := &testUrMigrations{
				home:  map[string]*sidecar.DaemonStorageLookHomeReply{"home": scene.lookHome(&sidecar.DaemonStoragePlace{ClientId: scene.readmitId, This: true})},
				lists: [][]*sidecar.DaemonStorageMigration{{proposed}},
				acts: []*sidecar.DaemonStorageMigrateReply{
					{Migration: scene.moveHome(sidecar.SidecarMigrationDone, false, sidecar.StorageHomeStageClear, scene.readmitId, "sam-laptop")},
				},
			}
			out, asked, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{command}, "y")
			acts := migrations.actsTaken()
			if refusal != "" || asked != "Move your storage to this computer? [y/N] " || !strings.Contains(out, "From then on this computer alone holds it.") {
				t.Fatalf("%s, %s: asked %q, %q, said:\n%s", command, reason, asked, refusal, out)
			}
			if len(acts) != 1 || testUrParams(t, acts[0])["migration"] != scene.migrationId.String() {
				t.Errorf("%s, %s: acts %+v", command, reason, acts)
			}
		}
	}
}

// Without a device ur lists them. One that is named, by its name or id, is asked about at once.
func TestUrStorageMoveToADeviceThatIsNamedOrPicked(t *testing.T) {
	scene := newTestUrMigrationScene()
	places := []*sidecar.DaemonStoragePlace{
		{ClientId: sidecar.NewId(), Name: "sam-tower"},
		{ClientId: scene.nasId, Name: "sam-phone\u202e", Phone: true, HeardAtMs: 1_800_000_000_000},
		{ClientId: sidecar.NewId(), Name: "old laptop", Blocked: sidecar.StorageHomeBlockedAway},
		{ClientId: sidecar.NewId(), Name: "sealed", Enclave: true},
	}
	look := map[string]*sidecar.DaemonStorageLookHomeReply{"device": scene.lookHome(places...)}
	waits := scene.moveHome(sidecar.SidecarMigrationRunning, false, sidecar.StorageHomeStageFetch, scene.nasId, "sam-phone")
	waits.WaitsFor = string(sidecar.StorageMoveWaitDevice)
	for name, test := range map[string]struct {
		args    []string
		answers []string
		listed  bool
	}{
		"picked": {args: []string{"move"}, answers: []string{"2", "y"}, listed: true},
		"named":  {args: []string{"move", scene.nasId.String()}, answers: []string{"y"}},
	} {
		migrations := &testUrMigrations{home: look, lists: [][]*sidecar.DaemonStorageMigration{{}, {waits}}, acts: []*sidecar.DaemonStorageMigrateReply{{Migration: waits}}}
		out, asked, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), test.args, test.answers...)
		if strings.Contains(asked, "sam-tower, ") != test.listed || strings.Contains(asked, "an enclave in your cloud account") != test.listed || strings.Contains(asked+out, "\u202e") {
			t.Errorf("%s: asked %q", name, asked)
		}
		for _, want := range []string{"keep it open until your storage has moved.\n", "only while URnetwork is open on sam-phone",
			"sam-phone isn't online. Open URnetwork there, and the move goes on", "To take it back: ur storage cancel\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in:\n%s%s", name, want, out, refusal)
			}
		}
		if strings.Contains(out, urStorageMoveRunsWords) {
			t.Errorf("%s: this computer has nothing to do for it:\n%s", name, out)
		}
		if acts := migrations.actsTaken(); len(acts) != 1 || testUrParams(t, acts[0])["destination"] != scene.nasId.String() {
			t.Errorf("%s: acts %+v", name, acts)
		}
	}

	// a move that comes to this computer waits for the device it comes from
	comes := scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch, scene.readmitId, "sam-laptop")
	comes.Source, comes.WaitsFor = sidecar.DaemonStorageStore{Mode: "network", HolderId: &scene.nasId, Name: "sam-tower"}, string(sidecar.StorageMoveWaitDevice)
	if line := urStorageHomeProgressLine(comes); !strings.HasPrefix(line, "sam-tower isn't online. Open URnetwork there, and the move goes on") {
		t.Errorf("a move that waits for the device it comes from: %q", line)
	}

	for device, want := range map[string]string{"old laptop": "old laptop isn't online", "tablet": "no device that can hold your storage"} {
		migrations := &testUrMigrations{home: look}
		if _, _, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"move", device}, "y"); !strings.Contains(refusal, want) || len(migrations.actsTaken()) != 0 {
			t.Errorf("%s: refused with %q", device, refusal)
		}
	}
}

// Before the yes to an enclave ur says that it restarts and stays locked until the person unlocks it, and before the one to
// our servers by which way it goes and what a missing plan means.
func TestUrStorageMoveIntoAnEnclaveAndOutToURnetwork(t *testing.T) {
	scene := newTestUrMigrationScene()
	enclaveId := sidecar.NewId()
	places := []*sidecar.DaemonStoragePlace{
		{ClientId: scene.readmitId, Name: "sam-laptop", This: true},
		{ClientId: sidecar.StorageHomeServersId, Servers: true},
		{ClientId: enclaveId, Name: "sealed", Enclave: true},
	}
	look := map[string]*sidecar.DaemonStorageLookHomeReply{"device": scene.lookHome(places...)}
	restarts := scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch, enclaveId, "sealed")
	restarts.Direction, restarts.WaitsFor = string(sidecar.StorageHomeToEnclave), string(sidecar.StorageMoveWaitEnclaveRestart)
	thenUp := scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch, scene.readmitId, "sam-laptop")
	thenUp.Direction, thenUp.ThenUp = string(sidecar.StorageHomeToDevice), true
	// ur follows a move until it runs no more. One into an enclave waits for the person there, and ur leaves it then
	ended := func(move *sidecar.DaemonStorageMigration) *sidecar.DaemonStorageMigration {
		done := *move
		done.State, done.Running, done.WaitsFor = string(sidecar.SidecarMigrationDone), false, ""
		done.Phase, done.CanCancel = string(sidecar.StorageHomeStageClear), false
		return &done
	}
	for name, test := range map[string]struct {
		device      string
		move        *sidecar.DaemonStorageMigration
		destination sidecar.Id
		asked       string
		said        []string
		unsaid      string
	}{
		"an enclave": {
			device: "sealed", move: restarts, destination: enclaveId, asked: "Move your storage to sealed? [y/N] ",
			said: []string{
				"sealed restarts once first", "each time your cloud provider restarts it", "encrypted for your devices",
				"After a restart, only one of your own devices can unlock it. If you lose your only device, everything on it is lost, and a recovery code doesn't help.",
				"Sign in on a second device first, or write a copy to a drive: ur storage export <dir>",
				"The enclave restarts once, to show that your storage opens there again. After a few minutes, unlock it: ur storage unlock.",
			},
			unsaid: "by then",
		},
		"our servers": {
			device: "urnetwork", move: thenUp, destination: sidecar.StorageHomeServersId, asked: "Move your storage to URnetwork? [y/N] ",
			said:   []string{"From there they go on to URnetwork by themselves, if you have a plan with storage.", "and then on to URnetwork by itself."},
			unsaid: "restarts",
		},
	} {
		migrations := &testUrMigrations{home: look, lists: [][]*sidecar.DaemonStorageMigration{{}, {test.move}, {ended(test.move)}}, acts: []*sidecar.DaemonStorageMigrateReply{{Migration: test.move}}}
		out, asked, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"move", test.device}, "y")
		if !strings.HasPrefix(asked, test.asked) || strings.Contains(out, test.unsaid) {
			t.Errorf("%s: asked %q, said:\n%s%s", name, asked, out, refusal)
		}
		for _, want := range test.said {
			if !strings.Contains(out+strings.Join(urStorageMoveLines(test.move), "\n"), want) {
				t.Errorf("%s: no %q in:\n%s%s", name, want, out, refusal)
			}
		}
		if acts := migrations.actsTaken(); len(acts) != 1 || testUrParams(t, acts[0])["destination"] != test.destination.String() {
			t.Errorf("%s: acts %+v", name, acts)
		}
	}

	// one that the storage has to leave again by a day: that sentence takes a yes of its own, and the move goes with the day
	endsMs := time.Date(2027, time.March, 27, 12, 0, 0, 0, time.Local).UnixMilli()
	look["device"].Places[2].EndsMs = endsMs
	ends := "sealed can hold your storage only until 27 March 2027. Move your storage out by then, or it's lost for good."
	for name, test := range map[string]struct {
		answers []string
		moves   bool
	}{
		"no to the day":      {answers: []string{"n", "y"}},
		"no to the move":     {answers: []string{"y", "n"}},
		"yes to the two":     {answers: []string{"y", "y"}, moves: true},
		"one yes, then none": {answers: []string{"y"}},
	} {
		migrations := &testUrMigrations{home: look, lists: [][]*sidecar.DaemonStorageMigration{{}, {restarts}, {ended(restarts)}}, acts: []*sidecar.DaemonStorageMigrateReply{{Migration: restarts}}}
		out, asked, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"move", "sealed"}, test.answers...)
		if !strings.Contains(out, "  "+ends+"\n") || !strings.HasPrefix(asked, ends+" Do you want to go on? [y/N] ") {
			t.Errorf("%s: asked %q, said:\n%s%s", name, asked, out, refusal)
		}
		acts := migrations.actsTaken()
		if (len(acts) == 1) != test.moves {
			t.Errorf("%s: acts %+v", name, acts)
		} else if params := (&sidecar.DaemonStorageMigrateParams{}); test.moves &&
			(json.Unmarshal(acts[0].params, params) != nil || params.EndsMs != endsMs || params.Destination != enclaveId.String()) {
			t.Errorf("%s: params %+v", name, params)
		}
	}
	for code, want := range map[string]string{
		sidecar.StorageRefusalEnclaveUnconfirmed: "didn't open your storage again", sidecar.StorageRefusalEnclaveGone: "was deleted before",
		sidecar.StorageRefusalEnclaveBack: "was taken back", sidecar.StorageRefusalEnclaveOpens: "delete the enclave first",
	} {
		stopped := scene.moveHome(sidecar.SidecarMigrationFailed, false, sidecar.StorageHomeStageFetch, enclaveId, "sealed")
		stopped.Direction, stopped.StoppedCode = string(sidecar.StorageHomeToEnclave), code
		if lines := strings.Join(urStorageMoveLines(stopped), "\n"); !strings.Contains(lines, want) {
			t.Errorf("%s: %q", code, lines)
		}
	}
}

func TestUrStorageHomeSaysWhatIsInTheWay(t *testing.T) {
	scene := newTestUrMigrationScene()
	for want, look := range map[string]*sidecar.DaemonStorageLookHomeReply{
		"your plan keeps its storage with URnetwork": {Migration: scene.lookHome().Migration, Blocked: sidecar.StorageHomeBlockedPlan},
		"none of your other devices can hold":        {Migration: scene.lookHome().Migration, Blocked: sidecar.StorageHomeBlockedNoDevice},
		"Free up 2 MiB on this computer first":       {Migration: scene.lookHome().Migration, Blocked: sidecar.StorageMoveBlockedRoom, NeedByteCount: 2 << 20},
		"Only an Owner of this network":              {Migration: scene.lookHome().Migration, Blocked: sidecar.StorageMoveBlockedOwner},
	} {
		migrations := &testUrMigrations{home: map[string]*sidecar.DaemonStorageLookHomeReply{"home": look}}
		if _, asked, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"home"}, "y"); !strings.Contains(refusal, want) || asked != "" || len(migrations.actsTaken()) != 0 {
			t.Errorf("%s: asked %q, refused with %q", want, asked, refusal)
		}
	}
	migrations := &testUrMigrations{home: map[string]*sidecar.DaemonStorageLookHomeReply{"home": {}, "device": {}}}
	daemon := startTestMigrationsDaemon(t, migrations)
	if out, _, _ := testUrStorageHome(t, daemon, []string{"home"}); !strings.Contains(out, "ur storage move") {
		t.Errorf("a storage at home says %q", out)
	}
	if out, _, _ := testUrStorageHome(t, daemon, []string{"move"}); !strings.Contains(out, "ur storage home") {
		t.Errorf("a storage at our servers says %q", out)
	}
}

// Taking it back asks, sends the cancel alone, and is refused once the change-over has begun.
func TestUrStorageCancelTakesBackWhatHasChangedNothing(t *testing.T) {
	scene := newTestUrMigrationScene()
	fetching := scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch, scene.readmitId, "")
	migrations := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{fetching}}, acts: []*sidecar.DaemonStorageMigrateReply{{}}}
	daemon := startTestMigrationsDaemon(t, migrations)
	if out, _, _ := testUrStorageHome(t, daemon, []string{"cancel"}, "n"); out != "nothing changed; the move goes on\n" || len(migrations.actsTaken()) != 0 {
		t.Errorf("a no says %q", out)
	}
	out, asked, refusal := testUrStorageHome(t, daemon, []string{"cancel"}, "y")
	acts := migrations.actsTaken()
	if out != "cancelled; your storage stays where it is\n" || !strings.HasPrefix(asked, "Cancel the move? ") ||
		len(acts) != 1 || acts[0].method != sidecar.DaemonMethodStorageCancelMove || !acts[0].confirmed {
		t.Errorf("a yes says %q %q, asked %q, acts %+v", out, refusal, asked, acts)
	}

	committed := scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageArrive, scene.readmitId, "")
	migrations = &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{committed}}}
	if _, asked, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"cancel"}, "y"); !strings.Contains(refusal, urStorageHomeCommitted) || asked != "" || len(migrations.actsTaken()) != 0 {
		t.Errorf("after the change-over: asked %q, refused with %q", asked, refusal)
	}
	if lines := urStorageMoveLines(committed); slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "cancel") }) {
		t.Errorf("the status offers it still: %q", lines)
	}
	up := &testUrMigrations{lists: [][]*sidecar.DaemonStorageMigration{{scene.move(sidecar.SidecarMigrationRunning, true, "")}}}
	if out, _, _ := testUrStorageHome(t, startTestMigrationsDaemon(t, up), []string{"cancel"}, "y"); !strings.HasPrefix(out, "no move to a device") || len(up.actsTaken()) != 0 {
		t.Errorf("a move to URnetwork: %q", out)
	}
}
