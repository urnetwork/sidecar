//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The person's word that the computer their storage was moving to is gone, where its cloud lets nobody look
// (storage_push_enclave_lost.go), and the last day of one that has the storage (enclave_store_reopen_end.go).
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the wizard told the storage's old holder of an enclave that a move waits for.
type testReopenLost struct {
	gone, lost []Id
	// until when a yes may open its disk, and what the holder answers the word with
	until             time.Time
	untilErr, lostErr error
}

func newTestReopenLost(t *testing.T) *testReopenLost {
	t.Helper()
	told := &testReopenLost{}
	moveWaits, gone, lost, opensUntil := enclaveStoreMoveWaits, enclaveStoreGone, enclaveStoreLost, enclaveStoreOpensUntil
	t.Cleanup(func() {
		enclaveStoreMoveWaits, enclaveStoreGone, enclaveStoreLost, enclaveStoreOpensUntil = moveWaits, gone, lost, opensUntil
	})
	enclaveStoreMoveWaits = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error) { return true, nil }
	enclaveStoreGone = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
		told.gone = append(told.gone, enclaveId)
		return nil
	}
	enclaveStoreLost = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
		told.lost = append(told.lost, enclaveId)
		return told.lostErr
	}
	enclaveStoreOpensUntil = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (time.Time, error) {
		return told.until, told.untilErr
	}
	return told
}

// With a cloud that lets nobody look, the word ends the move only once no signed yes counts any more. Refused, it leaves
// the computer's record, so that it can be given again. Where the cloud answers, its own answer counts.
func TestTheWordThatAComputerIsGoneEndsItsMove(t *testing.T) {
	for _, one := range []struct {
		name      string
		left      time.Duration
		untilErr  error
		lostErr   error
		answers   bool
		code      string
		says      string
		told      bool
		isDropped bool
	}{
		{name: "a yes may open it", left: 20 * time.Minute, code: CloudCodeConflict, says: "in 20 minutes"},
		{name: "nobody says until when", untilErr: ErrStorageStoreUnreachable, code: CloudCodeUnavailable, says: "turn it on"},
		{name: "the holder's clock is behind", left: -time.Second, lostErr: ErrStorageEnclaveOpens, code: CloudCodeConflict, says: "again", told: true},
		{name: "its sign-in stands", left: -time.Second, lostErr: errEnclaveClientStands, code: CloudCodeUnavailable, says: "online", told: true},
		{name: "no yes counts", left: -time.Second, told: true, isDropped: true},
		{name: "the cloud answers", left: 20 * time.Minute, answers: true, isDropped: true},
	} {
		world, told := newTestReopenCloud(t), newTestReopenLost(t)
		wizard, stackId, enclaveId := world.currentWizard(), world.first.StackId, *world.first.EnclaveId
		told.until, told.untilErr, told.lostErr = wizard.args.Now().Add(one.left), one.untilErr, one.lostErr
		if !one.answers {
			world.adapter.failOnce["status"] = cloudRefusal(CloudCodeAccessRemoved, "synthetic")
		}
		// the old holder's log is held for as long as the move waits, so it takes no removal of the enclave's device
		world.admit.delta.answersNext("away", "away", "away")
		err := wizard.DeleteRemoved(t.Context(), stackId, false)
		if CloudErrorCode(err) != one.code || (err == nil) != one.isDropped || err != nil && !strings.Contains(err.Error(), one.says) {
			t.Fatalf("%s: the word: %v", one.name, err)
		}
		want := []Id{}
		if one.told {
			want = append(want, enclaveId)
		}
		if !slices.Equal(told.lost, want) {
			t.Fatalf("%s: the holder was told %v", one.name, told.lost)
		}
		if one.answers != slices.Equal(told.gone, []Id{enclaveId}) || one.answers != (world.adapter.count("delete") == 1) {
			t.Fatalf("%s: the cloud answers %t: told that %v are gone, %d deletes", one.name, one.answers, told.gone, world.adapter.count("delete"))
		}
		read, err := wizard.args.Stacks.Read(t.Context(), stackId)
		if err != nil || (read.Record == nil) != one.isDropped {
			t.Fatalf("%s: the record after it: %+v, %v", one.name, read, err)
		}
	}
}

// Each yes counts for an hour from when it was allowed, or for as long as it says itself, and the last one decides. A move
// that is proven has none to wait for.
func TestAnEnclaveOpensUntilItsLastYesIsOver(t *testing.T) {
	now := time.UnixMilli(testConfigStartMs)
	enclave, first, second := &SidecarMigrationEnclave{}, NewId(), NewId()
	if until := enclave.opensUntil(false); !until.IsZero() {
		t.Fatalf("with no yes: %s", until)
	}
	enclave.allow(&StorageEnclaveOpening{StartId: first, NotAfterMs: now.Add(10 * time.Minute).UnixMilli()}, now)
	enclave.allow(&StorageEnclaveOpening{StartId: first, NotAfterMs: now.Add(20 * time.Minute).UnixMilli()}, now.Add(10*time.Minute))
	if until := enclave.opensUntil(false); !until.Equal(now.Add(70*time.Minute)) || !slices.Equal(enclave.OpenIds, []Id{first}) || !enclave.Allowed {
		t.Fatalf("after two for one start: %s, %+v", until, enclave)
	}
	// a clock that went back doesn't shorten it, and a yes signed by one far ahead counts as long as it says
	enclave.allow(&StorageEnclaveOpening{StartId: second, NotAfterMs: now.Add(5 * time.Minute).UnixMilli()}, now.Add(-time.Hour))
	if until := enclave.opensUntil(false); !until.Equal(now.Add(70 * time.Minute)) {
		t.Fatalf("after a clock that went back: %s", until)
	}
	enclave.allow(&StorageEnclaveOpening{StartId: second, NotAfterMs: now.Add(5 * time.Hour).UnixMilli()}, now)
	if until := enclave.opensUntil(false); !until.Equal(now.Add(5*time.Hour)) || !slices.Equal(enclave.OpenIds, []Id{first, second}) {
		t.Fatalf("after a yes from a clock ahead: %s, %+v", until, enclave)
	}
	if until := enclave.opensUntil(true); !until.IsZero() {
		t.Fatalf("once the log went on: %s", until)
	}
	enclave.ProvenId = &second
	if until := enclave.opensUntil(false); !until.IsZero() {
		t.Fatalf("once it is proven: %s", until)
	}
}

// A device with the storage whose log is really held for an enclave that a move goes into.
type testHeldPush struct {
	t           *testing.T
	phone       *storageBackTestPhone
	engine      *StorageMigrationEngine
	sequencer   *ConfigSequencer
	networkId   Id
	tagId       Id
	migrationId Id
}

func newTestHeldPush(t *testing.T) *testHeldPush {
	t.Helper()
	phone, ctx := newStorageBackTestPhone(t, nil), t.Context()
	phone.ownExport()
	device := phone.sidecar
	installTestStorageNoMerge(t, device)
	engine := device.StorageMigrations()
	sequencer, networkId, err := device.pushedLog()
	if err != nil {
		t.Fatal(err)
	}
	state, err := sequencer.State(ctx, networkId)
	if err != nil {
		t.Fatal(err)
	}
	tagId, firstId := NewId(), NewId()
	migration, err := device.beginStorePush(ctx, engine, state, storageHomeRef(state, phone.device.sidecarId), firstId, tagId,
		[]*SidecarMigrationRepo{{RepoId: testConfigId("a folder"), Admin: true}})
	if err != nil {
		t.Fatal(err)
	}
	tip, err := sequencer.Tip(ctx, networkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := sequencer.stopFor(ctx, networkId, firstId, tip, true, func(*ConfigState) error { return nil },
		func(context.Context) (Id, error) { return migration.MigrationId, nil }); err != nil {
		t.Fatal(err)
	}
	push := &testHeldPush{t: t, phone: phone, engine: engine, sequencer: sequencer, networkId: networkId, tagId: tagId, migrationId: migration.MigrationId}
	push.change(func(migration *SidecarMigration) {
		migration.Home.Enclave.Ready, migration.Home.Enclave.HeldAtMs = true, device.clock.Now().UnixMilli()
	})
	return push
}

func (self *testHeldPush) change(change func(migration *SidecarMigration)) {
	self.t.Helper()
	if _, err := self.engine.updateRecordInTurn(self.t.Context(), self.migrationId, change); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testHeldPush) requireHeld(step string, want bool) {
	self.t.Helper()
	if held, err := self.sequencer.HeldFor(self.t.Context(), self.networkId); err != nil || (held != nil) != want {
		self.t.Fatalf("%s: the log is held for %+v, %v", step, held, err)
	}
}

// At the device that has the storage, with the network's log really held: the word is refused while a yes counts, and while a
// start that it allowed wasn't ended. Then the log is held no longer, and the move waits for the person.
func TestALostEnclaveGivesTheNetworksLogBack(t *testing.T) {
	push, ctx, startId := newTestHeldPush(t), t.Context(), NewId()
	phone, engine, requireHeld := push.phone, push.engine, push.requireHeld
	device := phone.sidecar
	act := func(call *StorageMigrateDriverRequest) error {
		_, err := device.takePushAct(ctx, engine, push.migrationId, call)
		return err
	}
	if err := act(&StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveRestart}); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("a yes for no start: %v", err)
	}
	if err := act(&StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveRestart, Opening: &StorageEnclaveOpening{
		StartId: startId, NotAfterMs: device.clock.Now().Add(enclaveStoreReopenLifetime).UnixMilli(),
	}}); err != nil {
		t.Fatal(err)
	}
	requireHeld("a yes was allowed", true)
	lost := func(endedIds ...Id) error {
		return act(&StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveLost, EndedIds: endedIds})
	}
	if err := lost(startId); !errors.Is(err, ErrStorageEnclaveOpens) {
		t.Fatalf("while the yes counts: %v", err)
	}
	phone.clock.advance(enclaveOpeningTime)
	if err := lost(); !errors.Is(err, ErrStorageEnclaveOpens) {
		t.Fatalf("a start that wasn't ended: %v", err)
	}
	requireHeld("the word was refused", true)
	if err := lost(startId); err != nil {
		t.Fatal(err)
	}
	requireHeld("the word counts", false)
	if err := lost(startId); err != nil {
		t.Fatalf("given again: %v", err)
	}
	ended, err := engine.Get(push.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if enclave := ended.pushedInto(); ended.State != SidecarMigrationFailed || enclave.opens() || enclave.held() || enclave.Ready || !enclave.Stopped || len(enclave.OpenIds) != 0 {
		t.Fatalf("the move after it: %+v, %+v", ended, enclave)
	}
}

// The same where the enclave had proven its restart and was lost before the log went over: each start that a yes was for and
// the proven one lose their sign-in, each once, and the log is held no longer. The settings' folder, which closes right
// before the log goes, opens again, and what another move closed stays closed.
func TestAProvenEnclaveThatIsLostGivesTheLogBack(t *testing.T) {
	for _, isAmongOpened := range []bool{true, false} {
		push, ctx := newTestHeldPush(t), t.Context()
		device, firstOpenId, provenId := push.phone.sidecar, NewId(), NewId()
		settingsId, otherId := NewId(), NewId()
		cluster, err := device.storageComponent().Service().backend.BlobStore().FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		for repoId, migrationId := range map[Id]Id{settingsId: push.migrationId, otherId: NewId()} {
			object := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_MOVING, "")
			object.RepoId, object.NetworkId, object.MigrationId = repoId.Bytes(), push.networkId.Bytes(), migrationId.Bytes()
			content, err := MarshalEvsRepoObject(object)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cluster.PutIfNoneMatch(ctx, EvsRepoObjectKey(repoId), content, nil); err != nil {
				t.Fatal(err)
			}
		}
		push.change(func(migration *SidecarMigration) {
			enclave := migration.Home.Enclave
			enclave.allow(&StorageEnclaveOpening{StartId: firstOpenId}, device.clock.Now())
			if isAmongOpened {
				enclave.allow(&StorageEnclaveOpening{StartId: provenId}, device.clock.Now())
			}
			enclave.ProvenId, migration.Home.Committed = &provenId, true
		})
		ended, endErr := []Id{}, errEnclaveClientStands
		device.storageCopies().endSignIns = func(ctx context.Context, signInIds []Id, succession *storageSuccession) error {
			if succession != nil {
				t.Errorf("a push that is given up names %+v", succession)
			}
			ended = append(ended, signInIds...)
			return endErr
		}
		if err := device.losePush(ctx, push.tagId); !errors.Is(err, errEnclaveClientStands) {
			t.Fatalf("with the enclave signed in: %v", err)
		}
		push.requireHeld("the enclave is signed in", true)
		ended, endErr = nil, nil
		if err := device.losePush(ctx, push.tagId); err != nil {
			t.Fatal(err)
		}
		push.requireHeld("the word counts", false)
		if !slices.Equal(ended, []Id{firstOpenId, provenId}) {
			t.Fatalf("signed out: %v", ended)
		}
		for repoId, want := range map[Id]protocol.EvsRepoState{settingsId: protocol.EvsRepoState_EVS_REPO_ACTIVE, otherId: protocol.EvsRepoState_EVS_REPO_MOVING} {
			if object, _, err := ReadEvsRepoObject(ctx, cluster, repoId); err != nil || object.GetState() != want {
				t.Errorf("the folder is %v, not %s: %v", object, want, err)
			}
		}
		migration, err := push.engine.Get(push.migrationId)
		if err != nil {
			t.Fatal(err)
		}
		if enclave := migration.pushedInto(); migration.State != SidecarMigrationFailed || migration.Home.Committed || !enclave.Stopped || enclave.ProvenId != nil || len(enclave.OpenIds) != 0 {
			t.Fatalf("the move after it: %+v, %+v", migration, enclave)
		}

		// with the log gone over, the word ends no sign-in: the enclave has the storage
		push.change(func(migration *SidecarMigration) {
			migration.Home.Enclave.ProvenId, migration.Home.Enclave.Stopped = &provenId, false
		})
		if went, err := device.pushedLogWentOver(ctx, push.sequencer, push.networkId, migration); err != nil || !went {
			t.Fatalf("a log that is held for nobody: went over %t, %v", went, err)
		}
	}
}

// A device that is killed while the enclave's entries go into its log can't hold that log back any more, and the enclave may be
// gone by the next start: the rest of them is in the move's record, and the log goes over with it.
func TestALogThatWasCutOnItsWayGoesOverWithoutTheEnclave(t *testing.T) {
	push, ctx := newTestHeldPush(t), t.Context()
	device, net := push.phone.sidecar, push.phone.own
	held, err := push.sequencer.HeldFor(ctx, push.networkId)
	if err != nil || held == nil || held.Tip.GetVersion() != uint64(len(net.entries)) {
		t.Fatalf("held at %+v with %d entries: %v", held, len(net.entries), err)
	}
	start := net.device("the enclave's proven start", net.ownerMemberId)
	net.admitDevice(net.owner, start, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(start))
	tail := &storageEnclaveTail{after: held.Tip.GetVersion(), Entries: net.entries[held.Tip.GetVersion():]}
	push.change(func(migration *SidecarMigration) {
		migration.Home.Enclave.ProvenId, migration.Home.Enclave.Tail = &start.sidecarId, tail
	})
	wentOver := func() (bool, error) {
		t.Helper()
		migration, err := push.engine.Get(push.migrationId)
		if err != nil {
			t.Fatal(err)
		}
		if kept := migration.pushedInto().Tail; kept == nil || !slices.EqualFunc(kept.Entries, tail.Entries, slices.Equal[[]byte]) {
			t.Fatalf("the record keeps %+v", kept)
		}
		return device.pushedLogWentOver(ctx, push.sequencer, push.networkId, migration)
	}
	if went, err := wentOver(); err != nil || went {
		t.Fatalf("with none of them in the log: went over %t, %v", went, err)
	}

	state, err := push.sequencer.State(ctx, push.networkId)
	if err != nil {
		t.Fatal(err)
	}
	first, err := device.enclaveTailRun(ctx, push.sequencer, push.networkId, state, &storageEnclaveTail{after: tail.after, Entries: tail.Entries[:1]})
	if err != nil {
		t.Fatal(err)
	}
	if err := push.sequencer.WriteRun(ctx, push.networkId, first); err != nil {
		t.Fatal(err)
	}
	if err := push.sequencer.ContinueHeld(ctx, push.networkId, push.migrationId); !errors.Is(err, ErrConfigHeldPast) {
		t.Fatalf("holding it back after the first: %v", err)
	}
	if went, err := wentOver(); err != nil || !went {
		t.Fatalf("with the first in the log: went over %t, %v", went, err)
	}
	moved, err := push.sequencer.HandedOff(ctx, push.networkId)
	if err != nil || moved == nil || moved.HolderId != start.sidecarId || moved.Tip.GetVersion() != uint64(len(net.entries)) {
		t.Fatalf("the log went to %+v: %v", moved, err)
	}
}

// Every start that a yes was signed for loses its sign-in at our servers by a signed removal that the network's log never
// sees, and only their answer lets the move end. Where another device went on with the storage of one of them, those after that
// one stay signed in, and nothing of them is left to be sent.
func TestTheStartsOfALostEnclaveLoseTheirSignIn(t *testing.T) {
	for _, one := range []struct {
		answers []string
		isEnded bool
		// the second of them had the storage, and another device went on with it before
		isTaken bool
		// the first of them had it
		isFirst bool
	}{
		{answers: nil, isEnded: true}, {answers: []string{"ok", "lost"}, isEnded: false}, {answers: []string{"unavailable"}, isEnded: false}, {answers: []string{"ok", "refused"}, isEnded: false},
		{answers: []string{"ok", "storage_taken"}, isEnded: false, isTaken: true},
		{answers: nil, isEnded: true, isFirst: true}, {answers: []string{"storage_taken"}, isEnded: false, isTaken: true, isFirst: true},
		{answers: []string{"unavailable"}, isEnded: false, isFirst: true}, {answers: []string{"ok", "refused"}, isEnded: false, isFirst: true},
	} {
		world, api := newRemoveTestWorld(t, true)
		api.answers = one.answers
		starts, successorId := []Id{NewId(), NewId()}, NewId()
		api.successorId = NewId()
		holderIndex := 1
		if one.isFirst {
			holderIndex = 0
		}
		err := world.sidecar.endEnclaveStarts(t.Context(), starts, &storageSuccession{HolderId: starts[holderIndex], SuccessorId: successorId})
		taken := (*storageSuccessorError)(nil)
		if (err == nil) != one.isEnded || errors.As(err, &taken) != one.isTaken || err != nil && !one.isTaken && !errors.Is(err, errEnclaveClientStands) {
			t.Fatalf("%v: %v", one.answers, err)
		}
		if one.isTaken && taken.SuccessorId != api.successorId {
			t.Errorf("the device that went on: %s, not %s", taken.SuccessorId, api.successorId)
		}
		for i, storageTo := range api.storageTo {
			// only the removal of the one that had the storage says where it goes on
			if (storageTo != nil) != (i == holderIndex) || storageTo != nil && *storageTo != successorId {
				t.Errorf("%v: removal %d says that the storage goes on at %v", one.answers, i, storageTo)
			}
		}
		if removes, err := world.sidecar.pendingRemoves(); err != nil || one.isFirst && one.isTaken && (len(removes) != 0 || len(api.removesSoFar()) != 1) {
			t.Fatalf("%v: %d sent, %d left to send, %v", one.answers, len(api.removesSoFar()), len(removes), err)
		}
		if pending, err := world.sidecar.pendingStatements(); err != nil || len(pending) != 0 || len(world.deltaApi.postsSoFar()) != 0 {
			t.Fatalf("%v: %d statements for the network's log, %v", one.answers, len(pending), err)
		}
		if !one.isEnded {
			continue
		}
		removed := []Id{}
		for _, signed := range api.removesSoFar() {
			revoke := removeTestRevoke(t, signed)
			if revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED {
				t.Fatalf("the reason: %s", revoke.GetReason())
			}
			removed = append(removed, Id(revoke.GetSidecarId()))
		}
		if !slices.Equal(removed, starts) {
			t.Fatalf("removed %v, not %v", removed, starts)
		}
	}
}

// The last day is the admission's end, or the image's in the newest policy where that comes first, and now for an image
// that the policy names no more.
func TestTheStoragesLastDayIsItsImagesEnd(t *testing.T) {
	world := newTestReopenCloud(t)
	wizard, profile := world.currentWizard(), world.verify.profile
	state, err := world.admit.sidecar.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	row, now, day := state.SidecarRow(*world.first.SidecarId), wizard.args.Now(), (24 * time.Hour).Milliseconds()
	admittedMs := row.GetNotAfter()
	if admittedMs <= now.UnixMilli()+day {
		t.Fatalf("the enclave's admission ends at %d", admittedMs)
	}
	for _, one := range []struct{ imageMs, atMs int64 }{
		{imageMs: admittedMs, atMs: admittedMs}, {imageMs: admittedMs - day, atMs: admittedMs - day}, {imageMs: admittedMs + day, atMs: admittedMs},
	} {
		profile.ExpiresMs = one.imageMs
		if end := wizard.storeEnd(row, world.first); end.AtMs != one.atMs || !end.Renews || end.imageEndsMs != one.imageMs {
			t.Fatalf("an image that ends at %d: %+v, not %d", one.imageMs, end, one.atMs)
		}
	}
	for _, one := range []struct {
		left time.Duration
		soon bool
	}{{left: 8 * 24 * time.Hour, soon: false}, {left: 6 * 24 * time.Hour, soon: true}} {
		profile.ExpiresMs = now.Add(one.left).UnixMilli()
		if status, err := wizard.EnclaveStore(t.Context()); err != nil || status.EndsSoon != one.soon || status.EndsMs != profile.ExpiresMs || !status.Renews || status.Ended {
			t.Fatalf("%s before its end: %+v, %v", one.left, status, err)
		}
	}
	// the same computer where nothing brings it to a newer image, whose cloud the policy says nothing of
	elsewhere := cloneCloudStackRecord(world.first)
	elsewhere.Cloud = CloudAws
	if end := wizard.storeEnd(row, elsewhere); end.AtMs != admittedMs-day || end.Renews || end.imageEndsMs != 0 {
		t.Fatalf("with no policy for its cloud: %+v", end)
	}
	// told as a date, it is still open at that date's end, wherever the person is
	for _, zone := range []*time.Location{time.UTC, time.FixedZone("west", -12*3600), time.FixedZone("east", 14*3600)} {
		told := time.UnixMilli(wizard.storeEnd(row, elsewhere).AtMs).In(zone)
		if next := time.Date(told.Year(), told.Month(), told.Day()+1, 0, 0, 0, 0, zone); admittedMs < next.UnixMilli() {
			t.Fatalf("by %s, and it ends at %s", told.Format(time.DateOnly), time.UnixMilli(admittedMs).In(zone))
		}
	}
	if end := wizard.storeEnd(&bridge.SidecarRow{}, elsewhere); end.AtMs != 0 {
		t.Fatalf("an end that nothing names: %+v", end)
	}

	newer := world.releaseImage()
	newer.ExpiresMs = admittedMs + day
	world.verify.provider.Profiles = []*ComputePolicyProfile{newer}
	if end := wizard.storeEnd(row, world.first); end.AtMs < now.UnixMilli() || now.Add(time.Hour).UnixMilli() < end.AtMs {
		t.Fatalf("an image that the policy names no more: %+v at %d", end, now.UnixMilli())
	}
}

// Said a month ahead where the storage has to be moved out, and a week ahead where a yes renews it, from then on for good.
func TestTheLastDayIsSaidInTime(t *testing.T) {
	now, day := time.UnixMilli(testConfigStartMs), 24*time.Hour
	for _, one := range []struct {
		left   time.Duration
		renews bool
		soon   bool
	}{
		{left: 31 * day, renews: false, soon: false}, {left: 30 * day, renews: false, soon: true}, {left: -day, renews: false, soon: true},
		{left: 30 * day, renews: true, soon: false}, {left: 8 * day, renews: true, soon: false}, {left: 7 * day, renews: true, soon: true}, {left: -day, renews: true, soon: true},
	} {
		end := &EnclaveStoreEnd{AtMs: now.Add(one.left).UnixMilli(), Renews: one.renews}
		if end.soon(now) != one.soon {
			t.Errorf("%s ahead, renewed %t: %t", one.left, one.renews, end.soon(now))
		}
	}
	if (&EnclaveStoreEnd{}).soon(now) {
		t.Error("an end that nothing names")
	}
	for cloud, adapter := range map[string]any{CloudGcp: (*CloudGcpAdapter)(nil), CloudAws: (*cloudAwsAdapter)(nil)} {
		if _, moves := adapter.(CloudVmMover); cloudRenewsEnclaves(cloud) != moves {
			t.Errorf("%s moves a running enclave to a newer image: %t", cloud, moves)
		}
	}
}
