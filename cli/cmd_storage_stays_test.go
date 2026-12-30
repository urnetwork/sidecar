package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Whose folders a move leaves is said before the yes and once it is done, with what brings them and until when. A name that
// a person wrote stays on its line.
func TestUrStorageMovesSayWhatOnlyItsOwnerCanMove(t *testing.T) {
	scene := newTestUrMigrationScene()
	stays := []*sidecar.StorageStaysMember{{Name: "Kim\n\u202e"}, {Name: "Jo"}, {Name: "Jo"}, {Name: "old-laptop", Device: true}, {Name: "Lee", NoDevice: true}, {NoDevice: true}}
	deleteTime := time.Date(2027, time.March, 27, 9, 0, 0, 0, time.UTC)

	look := scene.lookHome(&sidecar.DaemonStoragePlace{ClientId: scene.readmitId, This: true, Stays: stays})
	look.Migration.StaysDeleteTime = &deleteTime
	done := scene.moveHome(sidecar.SidecarMigrationDone, false, sidecar.StorageHomeStageClear, scene.readmitId, "sam-laptop")
	done.Stays = stays[:1]
	migrations := &testUrMigrations{
		home: map[string]*sidecar.DaemonStorageLookHomeReply{"home": look}, lists: [][]*sidecar.DaemonStorageMigration{{}, {done}},
		acts: []*sidecar.DaemonStorageMigrateReply{{Migration: scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageFetch, scene.readmitId, "sam-laptop")}},
	}
	out, _, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"home"}, "y")
	before, after, _ := strings.Cut(out, "Nothing moves until you say yes.")
	for _, want := range []string{
		"  What only its owner can move stays with URnetwork: passwords, mail, sessions and folders of Kim, Jo. It follows by itself once they open URnetwork on a device of theirs.\n",
		"  Some of your own folders stay with URnetwork until old-laptop has moved them. Open URnetwork there.\n",
		"  Some folders of Lee stay with URnetwork, since no device that's left can open or move them.\n",
		"  No person's device can open or move some folders any more. They stay with URnetwork.\n",
		"  URnetwork deletes what's still there on Mar 27, 2027.\n",
	} {
		if strings.Count(before, want) != 1 {
			t.Errorf("%q isn't there once before the yes:\n%s%s", want, before, refusal)
		}
	}
	if !strings.Contains(after, "sessions and folders of Kim. It follows") || strings.Contains(out, " on until then.") {
		t.Errorf("at the end:\n%s", after)
	}

	offer := scene.move(sidecar.SidecarMigrationPending, false, sidecar.StorageMoveOffer)
	offer.Source, offer.JoinsAdmins, offer.Stays = sidecar.DaemonStorageStore{Mode: "network", Name: "nas"}, true, stays[:1]
	up := &testUrMigrations{plan: "network_pro", lists: [][]*sidecar.DaemonStorageMigration{{}}}
	out, _ = testUrMove(t, startTestUrMoveDaemon(t, up, &sidecar.DaemonStorageLookForTeamReply{Migration: offer}), "n")
	for _, want := range []string{
		"  The move makes this computer an admin of what your other devices made, too, for good. So it does for the Team's mail settings, if nobody else is one any more.\n",
		"  What only its owner can move stays on this computer: passwords, mail, sessions and folders of Kim.",
		"  Keep this computer on until then.\n",
	} {
		if strings.Count(out, want) != 1 {
			t.Errorf("%q isn't there once:\n%s", want, out)
		}
	}
}

// What was deleted and can be restored only until the storage moves is named before the yes, by what ur evs restore takes,
// and nothing is said where there is none.
func TestUrStorageSaysWhatCanOnlyBeRestoredBeforeTheMove(t *testing.T) {
	scene := newTestUrMigrationScene()
	look := scene.lookHome(&sidecar.DaemonStoragePlace{ClientId: scene.readmitId, This: true})
	for _, repoIds := range [][]sidecar.Id{nil, {scene.nasId, scene.readmitId}} {
		look.DeletedRepoIds = repoIds
		migrations := &testUrMigrations{home: map[string]*sidecar.DaemonStorageLookHomeReply{"home": look}}
		out, _, refusal := testUrStorageHome(t, startTestMigrationsDaemon(t, migrations), []string{"home"}, "n")
		want := 0
		if len(repoIds) != 0 {
			want = 1
		}
		line := "  What was deleted in the last 7 days doesn't move and can't be restored afterwards: " + scene.nasId.String() + ", " + scene.readmitId.String() +
			". Restore now what you want to keep: ur evs restore <repo_id>\n"
		if strings.Count(out, line) != want || strings.Count(out, "ur evs restore") != want || !strings.HasSuffix(out, "Nothing moves until you say yes.\nstopped; nothing moved\n") {
			t.Errorf("with %d deleted ones:\n%s%s", len(repoIds), out, refusal)
		}
	}
}

// What a member's device brings by itself is said as that, and is nothing that ur storage cancel takes back.
func TestUrStorageSaysTheMembersOwnPart(t *testing.T) {
	scene := newTestUrMigrationScene()
	for place, destination := range map[string]*sidecar.DaemonStorageStore{
		"nas": {Mode: "network", HolderId: &scene.nasId, Name: "nas"}, "URnetwork": {Mode: "hosted"},
	} {
		part := scene.moveHome(sidecar.SidecarMigrationRunning, true, sidecar.StorageHomeStageClear, scene.nasId, "nas")
		part.Direction, part.Destination = string(sidecar.StorageHomeOwnPart), destination
		lines := urStorageHomeLines(part)
		if len(lines) == 0 || lines[0] != "Your own passwords, mail and sessions are moving to "+place+", where the network's storage is now." {
			t.Errorf("a part to %s: %q", place, lines)
		}
		if urStorageOwnPart(part) != true {
			t.Errorf("a part to %s isn't known as one", place)
		}
	}
}
