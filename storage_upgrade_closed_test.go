//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// How long a repo stays closed on the device that a move takes it from (storage_upgrade_closed.go), and what a move does
// with a repo or a log that an earlier cut left, over two stores and an api that stand in.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One repo's place at a store: its repo/ and its objects.
type testUpgradeStore struct {
	t         *testing.T
	stateLock sync.Mutex
	state     protocol.EvsRepoState
	migration Id
	objects   []*protocol.EvsListedObject
	// answers nothing that says anything
	down bool
	// answers moves alone, and no read
	unread bool
	// the moves it was asked for, and how many writes of other devices it took
	moves  []protocol.EvsRepoState
	writes int
}

func (self *testUpgradeStore) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

// Another device writes to the repo: only an active one takes it.
func (self *testUpgradeStore) write() (taken bool) {
	self.set(func() {
		if taken = self.state == protocol.EvsRepoState_EVS_REPO_ACTIVE; taken {
			self.writes += 1
		}
	})
	return
}

func (self *testUpgradeStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reply := func(status int, message proto.Message) {
		body, err := proto.Marshal(message)
		if err != nil {
			self.t.Error(err)
		}
		writer.Header().Set("Content-Type", evsHttpContentType)
		writer.WriteHeader(status)
		writer.Write(body)
	}
	refuse := func(code protocol.EvsRefusalCode) {
		status, _ := EvsRefusalStatus(code)
		reply(status, &protocol.EvsRefusalReply{Code: code})
	}
	if self.down || self.unread && request.Method == http.MethodGet {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	switch {
	case strings.HasSuffix(request.URL.Path, "/objects"):
		reply(http.StatusOK, &protocol.EvsObjectsReply{Objects: self.objects})
	case strings.HasSuffix(request.URL.Path, "/refs"):
		writer.Header().Set(EvsMigrationRefsNextHeader, EvsMigrationRefsEnd)
		reply(http.StatusOK, &protocol.EvsRefsReply{Format: EvsRepoFormat1, All: true})
	case strings.HasSuffix(request.URL.Path, "/move"):
		body, _ := io.ReadAll(request.Body)
		move := &protocol.EvsMoveRequest{}
		if err := proto.Unmarshal(body, move); err != nil {
			self.t.Error(err)
		}
		self.moves = append(self.moves, move.GetTo())
		if self.state == protocol.EvsRepoState_EVS_REPO_ACTIVE && move.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVED ||
			self.state != protocol.EvsRepoState_EVS_REPO_ACTIVE && !bytes.Equal(self.migration.Bytes(), move.GetMigrationId()) {
			refuse(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
			return
		}
		self.state, self.migration = move.GetTo(), Id(move.GetMigrationId())
		writer.WriteHeader(http.StatusOK)
	case request.Method == http.MethodPut:
		refuse(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	case self.state == protocol.EvsRepoState_EVS_REPO_ACTIVE, self.state == protocol.EvsRepoState_EVS_REPO_MOVING:
		reply(http.StatusOK, &protocol.EvsRepoObject{RepoId: evsTestId("repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: self.state, Format: EvsRepoFormat1})
	case self.state == protocol.EvsRepoState_EVS_REPO_MOVED:
		refuse(protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	default:
		refuse(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	}
}

// A move at its files, its repo active here and hidden with the hosted store.
func newTestUpgradeRun(t *testing.T) (run *storageUpgradeRun, repo *SidecarMigrationRepo, home *testUpgradeStore, hosted *testUpgradeStore) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	running := newTestStorageSidecar(t, instance, NewId())
	engine := running.StorageMigrations()
	if engine == nil {
		t.Fatal("the migration engine did not open")
	}
	if _, err := engine.List(); err != nil {
		t.Fatal(err)
	}
	migration := testStorageMove(StorageMoveStageFiles)
	migration.Upgrade = &SidecarMigrationToHosted{LogMoveId: NewId()}
	repo = migration.Repos[0]
	repo.RepoId = evsTestId("repo")
	home = &testUpgradeStore{t: t, state: protocol.EvsRepoState_EVS_REPO_ACTIVE}
	hosted = &testUpgradeStore{t: t, state: protocol.EvsRepoState_EVS_REPO_ARRIVING, migration: migration.MigrationId}
	if err := engine.save(migration); err != nil {
		t.Fatal(err)
	}
	return &storageUpgradeRun{
		mover: &storageTeamMover{sidecar: running}, engine: engine, migration: migration,
		source: evsTestPipeClient(t, home, evsTestDiskStore(t), nil), destination: evsTestPipeClient(t, hosted, evsTestDiskStore(t), nil),
	}, repo, home, hosted
}

// Closes repo at home as a cut does, its record at step.
func (self *storageUpgradeRun) closeForTest(t *testing.T, repo *SidecarMigrationRepo, home *testUpgradeStore, step SidecarMigrationStep) {
	t.Helper()
	home.set(func() { home.state, home.migration = protocol.EvsRepoState_EVS_REPO_MOVING, self.migration.MigrationId })
	repo.Step = step
	if err := self.recordClosed(repo, true); err != nil {
		t.Fatal(err)
	}
}

// Whatever keeps a closed repo from its end, at each step from the cut to its opening there: a refusal and a full disk open
// it here before the call ends, and so does anything else after ten minutes with nothing more of it arriving. Then another
// device's write is taken. While our servers don't answer it stays closed, and once they do, the next call opens it.
func TestStorageUpgradeOpensAClosedRepoBeforeItWaits(t *testing.T) {
	busy := errors.Join(ErrStorageMoveAway, errors.New("busy"))
	for _, step := range []SidecarMigrationStep{SidecarMigrationStepCopied, SidecarMigrationStepCut, SidecarMigrationStepFinal, SidecarMigrationStepVerified} {
		for _, c := range []struct {
			name  string
			cause error
			held  time.Duration
			down  bool
			opens bool
		}{
			{name: "unpaid", cause: &EvsError{Status: http.StatusPaymentRequired, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT}, opens: true},
			{name: "over a limit", cause: &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT}, opens: true},
			{name: "no credit", cause: &SidecarApiError{Status: http.StatusPaymentRequired}, opens: true},
			{name: "a full disk", cause: ErrStorageDiskFull, opens: true},
			{name: "a first hold", cause: busy},
			{name: "a hold of nine minutes", cause: busy, held: storageUpgradeHeldMax - time.Minute},
			{name: "a hold of ten minutes", cause: busy, held: storageUpgradeHeldMax, opens: true},
			{name: "unpaid without an answer", cause: ErrStorageMoveUnpaid, down: true},
		} {
			t.Log(string(step) + " " + c.name)
			run, repo, home, hosted := newTestUpgradeRun(t)
			run.closeForTest(t, repo, home, step)
			if c.held != 0 {
				repo.Closed.HeldMillis = run.nowMillis() - c.held.Milliseconds()
			}
			hosted.set(func() { hosted.down = c.down })
			if home.write() {
				t.Fatal("a closed repo took a write")
			}
			stays, err := run.try(t.Context(), repo, func(context.Context, *SidecarMigrationRepo) error { return c.cause })
			if err == nil || stays != nil {
				t.Fatalf("the call ends with %v, and the repo stays for %v", err, stays)
			}
			recorded, getErr := run.engine.Get(run.migration.MigrationId)
			if getErr != nil {
				t.Fatal(getErr)
			}
			if home.write() != c.opens || (recorded.closedRepo() == nil) != c.opens {
				t.Fatalf("open %t, wanted %t; the record: %+v", !c.opens, c.opens, recorded.closedRepo())
			}
			if c.opens {
				if hosted.state != protocol.EvsRepoState_EVS_REPO_MOVED || repo.Step != SidecarMigrationStepNone || repo.ArrivalId == nil {
					t.Fatalf("the hidden copy is %s, the repo at %q", hosted.state, repo.Step)
				}
			}
			if !c.down {
				continue
			}
			// they answer again: the record says that it opens here, whatever the first cause is by now
			hosted.set(func() { hosted.down = false })
			if err := run.step(t.Context(), repo); err != nil || !home.write() || repo.Closed != nil {
				t.Fatalf("the next call: %v, the repo %+v", err, repo)
			}
		}
	}
}

// The repo opened with the hosted store and the answer was lost, then a later try is refused. The hosted store takes nothing
// back, and where it doesn't say why, the one here stays closed: opened again, two stores would take writes. Once it says
// that the repo is open there, the move goes on.
func TestStorageUpgradeOpensNothingHereThatMayBeOpenThere(t *testing.T) {
	run, repo, home, hosted := newTestUpgradeRun(t)
	run.closeForTest(t, repo, home, SidecarMigrationStepVerified)
	hosted.set(func() { hosted.state, hosted.unread = protocol.EvsRepoState_EVS_REPO_ACTIVE, true })
	unpaid := &EvsError{Status: http.StatusPaymentRequired, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT}
	stays, err := run.try(t.Context(), repo, func(context.Context, *SidecarMigrationRepo) error { return unpaid })
	if err == nil || stays != nil || home.write() || repo.Step != SidecarMigrationStepVerified {
		t.Fatalf("without an answer: %v, %v, the repo here is %s, the record %+v", stays, err, home.state, repo)
	}
	hosted.set(func() { hosted.unread = false })
	if err := run.step(t.Context(), repo); err != nil || home.write() || repo.Step != SidecarMigrationStepActivated || repo.Closed != nil {
		t.Fatalf("with an answer: %v, the repo here is %s, the record %+v", err, home.state, repo)
	}
}

// A hold ends where more of the repo arrives, so a slow connection doesn't send all of it anew.
func TestStorageUpgradeHoldsOnlyWhereNothingArrives(t *testing.T) {
	run, repo, home, _ := newTestUpgradeRun(t)
	run.closeForTest(t, repo, home, SidecarMigrationStepCut)
	for arrived := uint64(1); arrived <= 3; arrived += 1 {
		repo.Closed.HeldMillis = run.nowMillis() - 2*storageUpgradeHeldMax.Milliseconds()
		run.arrivedVersionCount = arrived
		if goesOn, err := run.hold(t.Context(), repo, ErrStorageMoveAway); goesOn || !errors.Is(err, ErrStorageMoveAway) || repo.Closed == nil {
			t.Fatalf("at %d versions: %v, %+v", arrived, err, repo)
		}
	}
	repo.Closed.HeldMillis = run.nowMillis() - storageUpgradeHeldMax.Milliseconds()
	if _, err := run.hold(t.Context(), repo, ErrStorageMoveAway); !errors.Is(err, ErrStorageMoveAway) || repo.Closed != nil || !home.write() {
		t.Fatalf("nothing more arrived: %v, %+v", err, repo)
	}
}

// The app ends in the middle: the repo stays closed as recorded, and nothing is given up for that.
func TestStorageUpgradeAppsEndKeepsAClosedRepo(t *testing.T) {
	for _, step := range []SidecarMigrationStep{SidecarMigrationStepCut, SidecarMigrationStepFinal, SidecarMigrationStepVerified} {
		run, repo, home, hosted := newTestUpgradeRun(t)
		run.closeForTest(t, repo, home, step)
		ctx, cancel := context.WithCancel(t.Context())
		_, err := run.try(ctx, repo, func(ctx context.Context, _ *SidecarMigrationRepo) error {
			cancel()
			return ctx.Err()
		})
		recorded, getErr := run.engine.Get(run.migration.MigrationId)
		if !errors.Is(err, context.Canceled) || getErr != nil || recorded.closedRepo() == nil || recorded.closedRepo().Step != step || len(hosted.moves) != 0 {
			t.Fatalf("%s: %v, %v, %+v, %v", step, err, getErr, recorded, hosted.moves)
		}
	}
}

// Nothing closes while the files may not go, or in a paused move, and the record doesn't say that it did.
func TestStorageUpgradeClosesNothingThatWouldWait(t *testing.T) {
	for _, door := range []*storageMoveDoor{
		{mayGo: func(context.Context) bool { return false }},
		{closedOnly: true},
	} {
		run, repo, home, _ := newTestUpgradeRun(t)
		run.door, repo.Step, repo.WholeArrival = door, SidecarMigrationStepCopied, true
		if err := run.step(t.Context(), repo); !errors.Is(err, errStorageMoveStopped) || repo.Closed != nil || door.closed.Load() || !home.write() {
			t.Fatalf("%v, %+v", err, repo)
		}
	}
}

// Both stores hold the repo open, and this device's has something that ours lacks, as after a backup: the move ends for
// that repo alone, named, at every try. Neither store's repo is touched.
func TestStorageUpgradeLeavesARepoThatBothHoldOpen(t *testing.T) {
	run, repo, home, hosted := newTestUpgradeRun(t)
	object := func(key string, text string) *protocol.EvsListedObject {
		return &protocol.EvsListedObject{Key: key, ByteCount: uint64(len(text)), Sha256: evsTestBytes(text, 32)}
	}
	hosted.state, hosted.objects = protocol.EvsRepoState_EVS_REPO_ACTIVE, []*protocol.EvsListedObject{object("head/1", "ours")}
	home.objects = []*protocol.EvsListedObject{object("head/1", "this device's")}
	for range 2 {
		stays, err := run.try(t.Context(), repo, run.moveRepo)
		if err != nil || !errors.Is(stays, errStorageUpgradeBothOpen) || repo.Error == "" || repo.MismatchKey != "head/1" {
			t.Fatalf("%v, %v, %+v", stays, err, repo)
		}
		if hosted.state != protocol.EvsRepoState_EVS_REPO_ACTIVE || !home.write() || len(home.moves) != 0 {
			t.Fatalf("ours is %s, this device's %s after %v", hosted.state, home.state, home.moves)
		}
	}
}

// A cut between the reservation and the log's stop, and then the move is ended elsewhere: the reservation goes first, and
// the record stays with the reason until the next yes. Where api can't be asked, nothing is recorded.
func TestStorageUpgradeCancelsAReservationThatACutLeft(t *testing.T) {
	run, _, _, _ := newTestUpgradeRun(t)
	server, api := newTestConfigLogMoveServer(t, `200 {}`)
	run.held = &storageUpgradeSource{api: api}
	server.err = errors.New("no connection")
	if err := run.endBeforeStop(t.Context(), errStorageUpgradeEnded, false); err == nil || errors.Is(err, errStorageUpgradeEnded) || run.migration.Upgrade.Ended {
		t.Fatalf("without an answer: %v", err)
	}
	server.err = nil
	if err := run.endBeforeStop(t.Context(), errStorageUpgradeEnded, false); !errors.Is(err, errStorageUpgradeEnded) {
		t.Fatal(err)
	}
	if len(server.sent) != 1 || server.sent[0]["step"] != "cancel" || server.sent[0]["move_id"] != run.migration.Upgrade.LogMoveId.String() {
		t.Fatalf("api was sent %v", server.sent)
	}
	recorded, err := run.engine.updateRecord(run.migration.MigrationId, func(migration *SidecarMigration) { migration.State = SidecarMigrationFailed })
	if err != nil || !recorded.endedBeforeStop() {
		t.Fatalf("the record: %+v, %v", recorded, err)
	}
}

// A repo that is closed here goes on over a connection that costs, through a pause and through a failure, and nothing after
// it does. The page names it while its changes wait.
func TestAMoveGoesOnForARepoThatIsClosedHere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, _ := newTestStorageMoves(t, ctx)
		var metered sync.Map
		moves.metered = func() bool { _, on := metered.Load("on"); return on }
		migration := testStorageMove(StorageMoveStageFiles)
		migration.Repos[0].Name = "Notes"
		if err := mover.engine.save(migration); err != nil {
			t.Fatal(err)
		}
		closed := func(at *SidecarMigrationClosed) {
			if _, err := mover.engine.updateRecord(migration.MigrationId, func(migration *SidecarMigration) { migration.Repos[0].Closed = at }); err != nil {
				t.Error(err)
			}
		}
		open, away := make(chan struct{}), make(chan struct{})
		mover.set(func() {
			mover.goOn = func(ctx context.Context, _ Id) error {
				door := storageMoveDoorOf(ctx)
				if !door.closed.Load() {
					door.closed.Store(true)
					if !door.allows(ctx) {
						door.set(false)
						return errStorageMoveStopped
					}
					closed(&SidecarMigrationClosed{AtMillis: 1})
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-away:
					return ErrStorageMoveAway
				case <-open:
				}
				closed(nil)
				door.set(false)
				// the next repo's files
				<-ctx.Done()
				return ctx.Err()
			}
		})
		moves.goOn()
		synctest.Wait()
		metered.Store("on", true)
		moves.goOn()
		synctest.Wait()
		if view := moves.View(migration.MigrationId); view.WaitsFor != StorageMoveWaitNone || !view.Active {
			t.Fatalf("mobile data ended a closed repo's way: %+v", view)
		}
		away <- struct{}{}
		synctest.Wait()
		if view := moves.View(migration.MigrationId); view.WaitsFor != StorageMoveWaitServer || view.ClosedName != "Notes" {
			t.Fatalf("held: %+v", view)
		}
		if paused, err := moves.Pause(migration.MigrationId, SidecarActConfirmed); err != nil || paused.State != SidecarMigrationPaused {
			t.Fatalf("%+v, %v", paused, err)
		}
		synctest.Wait()
		if view := moves.View(migration.MigrationId); !view.Active {
			t.Fatal("a pause left the repo closed")
		}
		if _, err := moves.Resume(migration.MigrationId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		requireStorageMoveStage(t, moves, migration.MigrationId, SidecarMigrationRunning, StorageMoveStageFiles)
		close(open)
		synctest.Wait()
		if view := moves.View(migration.MigrationId); view.WaitsFor != StorageMoveWaitUnmetered || view.ClosedName != "" {
			t.Fatalf("open again over mobile data: %+v", view)
		}
	})
}

// A device that sends its request slowly, or answers for a long time, holds up neither another device's new repo nor the
// store's end of them for longer than the bound; after it no new repo gets in.
func TestStorageNewReposEndWithoutASlowRequest(t *testing.T) {
	service := &StorageService{}
	request := func(body io.Reader) *http.Request {
		return httptest.NewRequest(http.MethodPut, "/evs/v1/repos/"+evsUrlId(evsTestId("repo")), body)
	}
	slow, sending := io.Pipe()
	answered := make(chan bool)
	go func() {
		admitted, _ := service.admitNewRepo(httptest.NewRecorder(), request(slow))
		answered <- admitted != nil
	}()
	sending.Write([]byte("a"))
	admitted, leave := service.admitNewRepo(httptest.NewRecorder(), request(http.NoBody))
	if admitted == nil {
		t.Fatal("a slow request kept another one out")
	}
	if deadline, ok := admitted.Context().Deadline(); !ok || storageNewRepoTimeout < time.Until(deadline) {
		t.Fatalf("a request in the store ends at %s", deadline)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := service.CloseToNewRepos(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed while a request goes on: %v", err)
	}
	if service.newRepos.admit() {
		t.Fatal("a new repo got in after the end")
	}
	leave()
	if err := service.CloseToNewRepos(t.Context()); err != nil {
		t.Fatal(err)
	}
	sending.CloseWithError(errors.New("gone"))
	if <-answered {
		t.Fatal("a request that broke off went on")
	}
}

// The gates of moved and new repos stand before the engine, so they know a repo by each spelling of its id that the engine
// takes: with one of them read there alone, that spelling would go around both.
func TestStorageRepoGatesReadAnIdAsTheEngineDoes(t *testing.T) {
	service := &StorageService{}
	service.movedRepos.Store(&map[Id]bool{testIdOfTexts: true})
	service.logAtHosted.Store(true)
	request := func(method string, text string, rest string) *http.Request {
		return &http.Request{Method: method, URL: &url.URL{Path: "/evs/v1/repos/" + text + rest}}
	}
	refused := errors.New("no repo of the gate's")
	for _, rest := range []string{"", "/refs"} {
		checkIdReader(t, "the gate of moved repos"+rest, func(text string) (Id, error) {
			recorder := httptest.NewRecorder()
			if !service.answerMovedRepo(recorder, &StoragePeer{}, request(http.MethodGet, text, rest)) {
				return Id{}, refused
			}
			if recorder.Code != http.StatusConflict {
				t.Errorf("a moved repo answers %d", recorder.Code)
			}
			return testIdOfTexts, nil
		})
	}
	for _, call := range []struct{ method, rest string }{{method: http.MethodPut}, {method: http.MethodPost, rest: "/activate"}} {
		checkIdReader(t, "the gate of new repos, "+call.method, func(text string) (Id, error) {
			repoId, isNew := storageRequestNewRepo(request(call.method, text, call.rest))
			if !isNew {
				return repoId, refused
			}
			return repoId, nil
		})
	}
}

// A slow disk has a request to the device's own store wait for another one until its time is up. It changed nothing, so the
// move goes on later: it doesn't end, and no repo is given up for it.
func TestStorageUpgradeWaitsForItsOwnBusyStore(t *testing.T) {
	for _, busy := range []error{ErrBlobHeld, errStorageDeadline} {
		if err := storageUpgradeMissing(fmt.Errorf("the look at what is left: %w", busy)); !errors.Is(err, ErrStorageMoveAway) || storageUpgradeRepoFailed(err) {
			t.Errorf("%v ends the move: %v", busy, err)
		}
	}
	for _, wrong := range []error{ErrStorageDamaged, ErrStorageFailed, ErrBlobPrecondition} {
		if err := storageUpgradeMissing(wrong); errors.Is(err, ErrStorageMoveAway) {
			t.Errorf("%v is waited for", wrong)
		}
	}
}
