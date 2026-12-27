package evsservice

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One of evs's blocks may stand behind the log that a statement was signed at, as after a restart, while another block took
// it or its caller's token names an older position. Wants 503, which the mover sends the same call again after: it ends a
// migration on a refusal.
func requireAskedAgain(t *testing.T, what string, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusServiceUnavailable {
		t.Errorf("%s: %d %s", what, response.Code, refusalOf(t, response).GetCode())
	}
}

// A merge's boundary signed past where evs stands, one another block took there, and the group's form are each asked for
// again, and the same calls go through once evs has read on.
func TestMigrateMergeWaitsForTheLogOfItsWitnesses(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	world.requireCommitted(world.take(world.sourceOnlyPush(check.refId, 0, sidecar.EvsChainStart(check.repoId, check.refId))), 1)
	behind := check.auth
	older := &protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}
	newest := world.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, world.adminId)
	boundary := &protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}

	check.auth = behind
	requireAskedAgain(t, "a boundary signed past evs's log", world.take(boundary))
	check.auth = newest
	world.requireCommitted(world.take(boundary), 1)
	check.auth = behind
	requireAskedAgain(t, "a boundary offered beside the one another block took", world.take(older))
	requireAskedAgain(t, "an activation over the boundary another block took", world.activate())

	check.auth = newest
	world.retainGroupForm()
	check.auth = behind
	requireAskedAgain(t, "an activation over a group's form signed past evs's log", world.activate())
	check.auth = newest
	if response := world.activate(); response.Code != http.StatusOK {
		t.Fatalf("activate once evs has read on: %d %s", response.Code, refusalOf(t, response).GetCode())
	}
}

// A whole move carries an earlier merge's EvsMoved and group form, signed past where the destination stands yet. Each call
// over them is asked for again, and the move goes through once the destination has read on.
func TestMigrateWholeWaitsForTheLogOfWhatItCarries(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	repoId, refId := check.repoId, check.refId
	start := sidecar.EvsChainStart(repoId, refId)
	first := world.sourceOnlyPush(refId, 0, start)
	statement, err := sidecar.ParseEvsStatement(first.GetStatement())
	if err != nil {
		t.Fatal(err)
	}
	behind := check.auth
	newest := world.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, world.adminId)
	signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(check.otherKey, world.adminId)), &sidecar.EvsMovedArgs{
		RepoId: repoId, RefId: refId, Version: 1, Chain: sidecar.EvsChainNext(start, sidecar.Id(statement.Push.GetPushId()), statement.Sha256),
		MigrationId: world.migrationId, SourceGenesisSha256: world.genesis[:], Auth: newest.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	world.retainGroupForm()
	world.migrationId = testId("whole move after the merge")
	world.wholeArriving()
	path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
	world.bindWhole(path, 1)

	witness := &protocol.EvsMigrateRequest{Moved: signed}
	for _, step := range []struct {
		what string
		call func() *httptest.ResponseRecorder
	}{
		{"staging the witness", func() *httptest.ResponseRecorder {
			return world.call(world.token, http.MethodPost, path+"&prior_witness=stage", witness)
		}},
		{"a push up to the staged witness", func() *httptest.ResponseRecorder {
			return world.call(world.token, http.MethodPost, path+"&prior_version=1", first)
		}},
		{"counting the witness as arrived", func() *httptest.ResponseRecorder {
			return world.call(world.token, http.MethodPost, path+"&prior_witness=verify", witness)
		}},
		{"the activation", world.activateWhole},
	} {
		lines := []string{}
		logged := world.engine.log
		world.engine.log = &capturingLogger{lines: &lines}
		check.auth = behind
		requireAskedAgain(t, step.what, step.call())
		check.auth = newest
		world.engine.log = logged
		if alarms := slices.DeleteFunc(lines, func(line string) bool { return !strings.Contains(line, "[evs] alarm ") }); len(alarms) != 0 {
			t.Errorf("%s raised an alarm where evs only waits for its log: %q", step.what, alarms)
		}
		if response := step.call(); response.Code != http.StatusOK {
			t.Fatalf("%s once evs has read on: %d %s", step.what, response.Code, refusalOf(t, response).GetCode())
		}
	}
	reply := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if len(reply.objects) != 1 || sha256.Sum256(reply.objects[0].GetBody()) != sha256.Sum256(signed) {
		t.Fatal("the moved ref does not serve the witness it came with")
	}
}
