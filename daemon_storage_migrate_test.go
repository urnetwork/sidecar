//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// The daemon's migration, export and import methods (daemon_storage_migrate.go; D-CORE-22, D-CORE-23; STORAGE-814 T23;
// FS-132's, FS-133's and FS-138's daemon legs): storage.migrations and storage.export plain, the rest Confirm and
// refused before any handler without a person's confirmation; export answering at once, its progress on the repeat
// call, how it ended once, and a later call starting the job again, as a kill's resume would; a migration started,
// clashed, each clash answered with only its choices, the last answer running it as a job to done; and RetireIndexer
// refusing a store designation on Community with nothing signed. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The migration methods by name over daemon.
func daemonStorageMigrateMethodsByName(daemon *Daemon) map[string]*DaemonMethod {
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonStorageMigrateMethods(daemon) {
		methods[method.Name] = method
	}
	return methods
}

// Runs method's handler on sidecar with params, confirmed or not, as the dispatch would after its checks.
func callDaemonStorageMigrate(t *testing.T, method *DaemonMethod, sidecar *Sidecar, params any, confirmed bool) (any, error) {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return method.Handler(context.Background(), &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: sidecar, NetworkId: testNetworkId, Confirmed: confirmed,
	})
}

// Runs storage.migrate, storage.pause or storage.resume, requiring a reply.
func callDaemonStorageMigrateReply(t *testing.T, method *DaemonMethod, sidecar *Sidecar, params any) *DaemonStorageMigrateReply {
	t.Helper()
	result, err := callDaemonStorageMigrate(t, method, sidecar, params, true)
	if err != nil {
		t.Fatalf("%s: %v", method.Name, err)
	}
	return result.(*DaemonStorageMigrateReply)
}

// Runs storage.export, requiring a reply.
func callDaemonStorageExport(t *testing.T, method *DaemonMethod, sidecar *Sidecar, dir string) *DaemonStorageExportReply {
	t.Helper()
	result, err := callDaemonStorageMigrate(t, method, sidecar, &DaemonStorageFolderParams{Dir: dir}, false)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	return result.(*DaemonStorageExportReply)
}

// The migration storage.migrations lists for sidecar.
func listDaemonStorageMigration(t *testing.T, methods map[string]*DaemonMethod, sidecar *Sidecar) *DaemonStorageMigration {
	t.Helper()
	result, err := callDaemonStorageMigrate(t, methods[DaemonMethodStorageMigrations], sidecar, &DaemonStorageMigrationsParams{}, false)
	if err != nil {
		t.Fatal(err)
	}
	reply := result.(*DaemonStorageMigrationsReply)
	if len(reply.Migrations) != 1 {
		t.Fatalf("%d migrations listed", len(reply.Migrations))
	}
	return reply.Migrations[0]
}

// Installs engine as sidecar's migration engine, as StorageMigrations would make one, for the test's life.
func installDaemonStorageMigrateEngine(t *testing.T, sidecar *Sidecar, engine *StorageMigrationEngine) {
	t.Helper()
	engine.enrollment = sidecar.migrationEnrollment()
	sidecar.migrationEngine.lock.Lock()
	sidecar.migrationEngine.value = engine
	sidecar.migrationEngine.lock.Unlock()
	if sidecar.StorageMigrations() != engine {
		t.Fatal("the test engine was not installed")
	}
}

func TestDaemonStorageMigrateMethodsAreRegisteredPlainAndConfirm(t *testing.T) {
	methods := daemonStorageMigrateMethodsByName(newDispatchTestDaemon(t))
	want := map[string]bool{
		DaemonMethodStorageMigrations: false,
		DaemonMethodStorageExport:     false,
		DaemonMethodStorageImport:     true,
		DaemonMethodStorageMigrate:    true,
		DaemonMethodStoragePause:      true,
		DaemonMethodStorageResume:     true,

		DaemonMethodStorageLookHome:      false,
		DaemonMethodStorageCancelMove:    true,
		DaemonMethodStorageLookForTeam:   false,
		DaemonMethodStorageGoOnWithout:   true,
		DaemonMethodStorageAnswerRemoved: true,
		DaemonMethodStoragePauseSession:  true,
		DaemonMethodStorageApproveSecond: true,
	}
	if len(methods) != len(want) {
		t.Fatalf("%d methods", len(methods))
	}
	for name, confirm := range want {
		method := methods[name]
		if method == nil || method.Confirm != confirm || !method.Network || method.Long != (name == DaemonMethodStorageImport) {
			t.Errorf("%s: %+v", name, method)
		}
	}
}

// The Confirm methods from an unconfirmed control call, a hook and mcp are refused before they reach a network or a
// handler; a handler reached without the confirmation refuses the act itself.
func TestDaemonStorageMigrateConfirmMethodsRefusedUnconfirmed(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	ran := 0
	for _, method := range DaemonStorageMigrateMethods(daemon) {
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
			ran += 1
			return handler(ctx, call)
		}
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	id := 0
	for _, name := range []string{DaemonMethodStorageImport, DaemonMethodStorageMigrate, DaemonMethodStoragePause, DaemonMethodStorageResume} {
		for _, c := range []struct {
			mode      string
			confirmed string
		}{
			{mode: DaemonModeControl},
			{mode: DaemonModeHook, confirmed: `,"ur_confirmed":true`},
			{mode: DaemonModeMcp, confirmed: `,"ur_confirmed":true`},
		} {
			id += 1
			line := `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"` + name + `","params":{"migration":"` + NewId().String() + `","dir":"/x"}` + c.confirmed + `}`
			response := dispatchTest(daemon, c.mode, line)
			if response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s: %+v", name, c.mode, response)
			}
		}
	}
	if ran != 0 {
		t.Fatalf("a refused act reached its handler %d times", ran)
	}
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	methods := daemonStorageMigrateMethodsByName(newDispatchTestDaemon(t))
	for name, params := range map[string]any{
		DaemonMethodStorageImport:  &DaemonStorageImportParams{GiveUp: true},
		DaemonMethodStorageMigrate: &DaemonStorageMigrateParams{Migration: NewId().String()},
		DaemonMethodStoragePause:   &DaemonStorageMigrationParams{Migration: NewId().String()},
		DaemonMethodStorageResume:  &DaemonStorageMigrationParams{Migration: NewId().String()},
	} {
		if _, err := callDaemonStorageMigrate(t, methods[name], sidecar, params, false); !errors.Is(err, ErrSidecarActRefused) {
			t.Errorf("%s unconfirmed: %v", name, err)
		}
	}
}

// An export whose runs a test steps: each run reports its progress, then waits for the test's word, a failure or its
// end.
type testDaemonStorageExport struct {
	stateLock sync.Mutex
	runs      int
	reported  chan struct{}
	end       chan error
}

func (self *testDaemonStorageExport) export(ctx context.Context, running *Sidecar, folder StorageFolder, progress func(StorageExportProgress)) (*StorageExportResult, error) {
	self.stateLock.Lock()
	self.runs += 1
	run := self.runs
	self.stateLock.Unlock()
	exportId := evsTestId("export")
	progress(StorageExportProgress{ExportId: exportId, ObjectCount: 3, ByteCount: 300, WrittenByteCount: int64(100 * run)})
	self.reported <- struct{}{}
	if err := <-self.end; err != nil {
		return nil, err
	}
	// a resumed run writes only what the killed one left
	return &StorageExportResult{ExportId: exportId, Directory: "export-dir", WrittenByteCount: 200, KeptByteCount: int64(100 * (run - 1))}, nil
}

// storage.export answers at once with the job running; a repeat call answers its progress; another folder while it runs
// is refused; how it ended is answered once; and a later call starts it again, a killed export's resume (FS-132's
// export leg). While the job runs the daemon keeps from idling out.
func TestDaemonStorageMigrateExportAnswersAtOnceAndResumes(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	daemon := newDispatchTestDaemon(t)
	jobs := daemonStorageJobsOf(daemon)
	export := &testDaemonStorageExport{reported: make(chan struct{}), end: make(chan error)}
	folders := []string{}
	jobs.export = export.export
	jobs.newFolder = func(dir string) (StorageFolder, error) {
		folders = append(folders, dir)
		return nil, nil
	}
	methods := daemonStorageMigrateMethodsByName(daemon)
	exportMethod := methods[DaemonMethodStorageExport]
	dir := t.TempDir()

	// a relative folder is a params error, which names nothing
	if _, err := callDaemonStorageMigrate(t, exportMethod, sidecar, &DaemonStorageFolderParams{Dir: "relative"}, false); !errors.Is(err, errDaemonStorageParams) {
		t.Fatalf("a relative folder: %v", err)
	}
	reply := callDaemonStorageExport(t, exportMethod, sidecar, dir)
	if reply.Refusal != nil || reply.Export == nil || reply.Export.State != DaemonStorageExportRunning || reply.Export.Dir != dir {
		t.Fatalf("the first call: %+v", reply)
	}
	<-export.reported
	if !jobs.active() || !daemon.busy() {
		t.Fatal("a running export lets the daemon idle out")
	}
	reply = callDaemonStorageExport(t, exportMethod, sidecar, dir)
	if job := reply.Export; job == nil || job.State != DaemonStorageExportRunning || job.ObjectCount != 3 || job.ByteCount != 300 ||
		job.WrittenByteCount != 100 || job.ExportId == nil {
		t.Fatalf("the repeat call: %+v", reply.Export)
	}
	if reply := callDaemonStorageExport(t, exportMethod, sidecar, t.TempDir()); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("another folder while it runs: %+v", reply)
	}

	// the first run killed: its end answered once, then the next call resumes into the same folder
	export.end <- errors.New("killed")
	jobs.wait()
	reply = callDaemonStorageExport(t, exportMethod, sidecar, dir)
	if job := reply.Export; job == nil || job.State != DaemonStorageExportFailed || job.Error != "killed" {
		t.Fatalf("the killed run's end: %+v", reply.Export)
	}
	reply = callDaemonStorageExport(t, exportMethod, sidecar, dir)
	if job := reply.Export; job == nil || job.State != DaemonStorageExportRunning {
		t.Fatalf("the call after: %+v", reply.Export)
	}
	<-export.reported
	export.end <- nil
	jobs.wait()
	reply = callDaemonStorageExport(t, exportMethod, sidecar, dir)
	if job := reply.Export; job == nil || job.State != DaemonStorageExportDone || job.Directory != "export-dir" ||
		job.WrittenByteCount != 200 || job.KeptByteCount != 100 {
		t.Fatalf("the resumed run's end: %+v", reply.Export)
	}
	if export.runs != 2 || !slices.Equal(folders, []string{dir, dir}) || jobs.active() || daemon.storageJobsActive() {
		t.Fatalf("%d runs into %v, active %v", export.runs, folders, jobs.active())
	}

	// the network's store another device holds is exported through its holder
	otherId := NewId()
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	if reply := callDaemonStorageExport(t, exportMethod, sidecar, dir); reply.Export == nil || reply.Export.State != DaemonStorageExportRunning {
		t.Fatalf("a store another device holds: %+v", reply)
	}
	<-export.reported
	export.end <- ErrStorageExportOwner
	jobs.wait()
	reply = callDaemonStorageExport(t, exportMethod, sidecar, dir)
	if job := reply.Export; job == nil || job.State != DaemonStorageExportFailed || job.Refusal == nil || job.Refusal.Code != StorageRefusalNotDriver {
		t.Fatalf("a device that may not export it: %+v", reply.Export)
	}
	// a hosted store's is refused before any job
	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	if reply := callDaemonStorageExport(t, exportMethod, sidecar, t.TempDir()); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("hosted: %+v", reply)
	}
	if export.runs != 3 {
		t.Fatalf("a refused export ran: %d runs", export.runs)
	}
}

// FS-133's daemon leg: a pending migration started into its one store runs as a job and stops at its clashes; each
// clash takes only its choices, an answer that leaves another open is recorded at once, and the last answer runs the
// migration as a job to done; a call on an ended migration is refused.
func TestDaemonStorageMigrateClashAnswers(t *testing.T) {
	test := newStorageClashTest(t)
	owner := evsTestId("owner")
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	vault := test.sourceRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "", 100)
	vault.OwnerId = &owner
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	test.heldRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "").OwnerId = &owner
	engine := test.engine()
	test.propose(engine)

	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	installDaemonStorageMigrateEngine(t, sidecar, engine)
	daemon := newDispatchTestDaemon(t)
	jobs := daemonStorageJobsOf(daemon)
	methods := daemonStorageMigrateMethodsByName(daemon)
	migrate := methods[DaemonMethodStorageMigrate]

	listed := listDaemonStorageMigration(t, methods, sidecar)
	if listed.MigrationId != test.migrationId || listed.State != string(SidecarMigrationPending) || len(listed.Choices) != 1 ||
		listed.Choices[0].Mode != string(StorageModeHosted) || listed.Driver == nil || *listed.Driver != thisId || listed.Running {
		t.Fatalf("the pending migration: %+v", listed)
	}
	// a destination it does not offer is a params error
	if _, err := callDaemonStorageMigrate(t, migrate, sidecar, &DaemonStorageMigrateParams{Migration: test.migrationId.String(), Destination: NewId().String()}, true); !errors.Is(err, errDaemonStorageParams) {
		t.Fatalf("an unoffered destination: %v", err)
	}
	// started into its one store: a job, answered at once
	reply := callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Migration: test.migrationId.String()})
	if reply.Refusal != nil || reply.Migration.State != string(SidecarMigrationRunning) || reply.Migration.Destination == nil ||
		reply.Migration.Destination.Mode != string(StorageModeHosted) {
		t.Fatalf("the start: %+v", reply)
	}
	jobs.wait()
	clashed := listDaemonStorageMigration(t, methods, sidecar)
	if clashed.State != string(SidecarMigrationClashed) || clashed.Running || clashed.JobError != "" || len(clashed.Clashes) != 2 {
		t.Fatalf("the clashed migration: %+v", clashed)
	}
	clashOf := func(migration *DaemonStorageMigration, repoId Id) *DaemonStorageMigrationClash {
		for _, clash := range migration.Clashes {
			if clash.RepoId == repoId {
				return clash
			}
		}
		t.Fatalf("no clash of %s", repoId)
		return nil
	}
	vaultClash, notesClash := clashOf(clashed, vault.RepoId), clashOf(clashed, notes.RepoId)
	if !vaultClash.Detected || !vaultClash.Open || !slices.Equal(vaultClash.Choices, []string{string(SidecarMigrationSkip)}) ||
		!notesClash.Detected || !slices.Equal(notesClash.Choices, []string{string(SidecarMigrationMerge), string(SidecarMigrationSkip)}) {
		t.Fatalf("the clashes' choices: %+v, %+v", vaultClash, notesClash)
	}

	// keep both of a singleton is not among its choices: refused, nothing recorded
	reply = callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: vaultClash.Clash, Choice: string(SidecarMigrationKeepBoth)})
	if reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("keep both of the vault: %+v", reply)
	}
	// a clash and a destination together are a params error
	if _, err := callDaemonStorageMigrate(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: notesClash.Clash, Choice: "skip", Destination: "hosted"}, true); !errors.Is(err, errDaemonStorageParams) {
		t.Fatalf("a clash with a destination: %v", err)
	}
	// the first answer, another clash still open: recorded at once, nothing runs
	reply = callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: notesClash.Clash, Choice: string(SidecarMigrationSkip)})
	if reply.Refusal != nil || reply.Migration.State != string(SidecarMigrationClashed) || reply.Migration.Running ||
		clashOf(reply.Migration, notes.RepoId).Choice != string(SidecarMigrationSkip) || !clashOf(reply.Migration, vault.RepoId).Open {
		t.Fatalf("the first answer: %+v", reply)
	}
	if jobs.active() {
		t.Fatal("an answer with a clash still open started a job")
	}
	// the last answer runs it as a job
	reply = callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{
		Migration: test.migrationId.String(), Clash: vaultClash.Clash, Choice: string(SidecarMigrationSkip),
	})
	if reply.Refusal != nil || reply.Migration.State != string(SidecarMigrationRunning) || !reply.Migration.Running {
		t.Fatalf("the last answer: %+v", reply)
	}
	jobs.wait()
	done := listDaemonStorageMigration(t, methods, sidecar)
	if done.State != string(SidecarMigrationDone) || done.Running || done.JobError != "" || done.FinishedRepoCount != 2 {
		t.Fatalf("the run: %+v", done)
	}
	for _, repo := range done.Repos {
		if repo.Step != string(SidecarMigrationStepSkipped) || !repo.Finished {
			t.Errorf("repo %s: %s", repo.RepoId, repo.Step)
		}
	}
	if moves := test.source.moves(); len(moves) != 0 {
		t.Fatalf("a skipped repo moved: %v", moves)
	}
	// an ended migration takes no act
	for _, method := range []string{DaemonMethodStorageMigrate, DaemonMethodStorageResume} {
		reply = callDaemonStorageMigrateReply(t, methods[method], sidecar, &DaemonStorageMigrateParams{Migration: test.migrationId.String()})
		if reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
			t.Errorf("%s of an ended migration: %+v", method, reply)
		}
	}
}

// A move that does not fit through the daemon: its start refused by name, a repo named by its id left out and taken in
// again with nothing run, and the start taken once what is left fits.
func TestDaemonStorageMigrateLeavesOutARepo(t *testing.T) {
	test := newStorageClashTest(t)
	test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	films := test.sourceRepo("films", protocol.RepoKind_REPO_KIND_GENERAL, "films", 100)
	engine := test.engine()
	engine.args.Room = func(ctx context.Context, ref StorageStoreRef) (int64, error) { return 50, nil }
	test.propose(engine)
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	installDaemonStorageMigrateEngine(t, sidecar, engine)
	daemon := newDispatchTestDaemon(t)
	jobs := daemonStorageJobsOf(daemon)
	migrate := daemonStorageMigrateMethodsByName(daemon)[DaemonMethodStorageMigrate]
	start := &DaemonStorageMigrateParams{Migration: test.migrationId.String()}
	if reply := callDaemonStorageMigrateReply(t, migrate, sidecar, start); reply.Refusal != nil {
		t.Fatalf("the start: %+v", reply)
	}
	jobs.wait()
	refused := func() {
		t.Helper()
		if reply := callDaemonStorageMigrateReply(t, migrate, sidecar, start); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalNoRoom {
			t.Fatalf("the start of a move that does not fit: %+v", reply)
		}
	}
	refused()
	for _, pick := range []struct {
		choice    SidecarMigrationResolution
		byteCount int64
	}{{choice: SidecarMigrationSkip, byteCount: 10}, {choice: SidecarMigrationRetry, byteCount: 110}, {choice: SidecarMigrationSkip, byteCount: 10}} {
		reply := callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{
			Migration: test.migrationId.String(), Clash: films.RepoId.String(), Choice: string(pick.choice),
		})
		if reply.Refusal != nil || reply.Migration.State != string(SidecarMigrationPaused) || reply.Migration.Running || reply.Migration.ByteCount != pick.byteCount {
			t.Fatalf("%s of the films: %+v", pick.choice, reply)
		}
		if pick.choice == SidecarMigrationRetry {
			refused()
		}
	}
	if reply := callDaemonStorageMigrateReply(t, migrate, sidecar, start); reply.Refusal != nil || reply.Migration.State != string(SidecarMigrationRunning) {
		t.Fatalf("the start of what fits: %+v", reply)
	}
	jobs.wait()
	if calls := test.source.callsOf(films.RepoId); len(calls) != 0 {
		t.Errorf("a repo left out was moved: %v", calls)
	}
}

// ST9's review through the daemon: a merged config's items listed, an item not of the review and an approval with a
// choice refused, none approved as good an answer as any, and the approval running the move on.
func TestDaemonStorageMigrateApprovesSettings(t *testing.T) {
	test := newStorageClashTest(t)
	seam, sourceId, destinationId := storageConfigTestSeam()
	test.config = seam
	test.merges = StorageMerges()
	test.repos = append(test.repos, &SidecarMigrationRepo{RepoId: sourceId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true})
	test.held = append(test.held, &SidecarMigrationRepo{RepoId: destinationId, Kind: protocol.RepoKind_REPO_KIND_CONFIG})
	engine := test.engine()
	test.propose(engine)
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	installDaemonStorageMigrateEngine(t, sidecar, engine)
	daemon := newDispatchTestDaemon(t)
	jobs, methods := daemonStorageJobsOf(daemon), daemonStorageMigrateMethodsByName(daemon)
	migrate := methods[DaemonMethodStorageMigrate]
	callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Migration: test.migrationId.String()})
	jobs.wait()
	clash := listDaemonStorageMigration(t, methods, sidecar).Clashes[0]
	if reply := callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: clash.Clash, Approve: true}); reply.Refusal == nil {
		t.Fatalf("an approval before the merge was chosen: %+v", reply)
	}
	callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: clash.Clash, Choice: string(SidecarMigrationMerge)})
	jobs.wait()
	waiting := listDaemonStorageMigration(t, methods, sidecar)
	clash = waiting.Clashes[0]
	if waiting.State != string(SidecarMigrationClashed) || !clash.Review || !clash.Open || len(clash.ReviewItems) != 5 {
		t.Fatalf("the review: %s %+v", waiting.State, clash)
	}
	for _, params := range []*DaemonStorageMigrateParams{
		{Clash: clash.Clash, Approve: true, Choice: string(SidecarMigrationMerge)},
		{Clash: clash.Clash, Approved: []string{clash.ReviewItems[0].Id}},
		{Migration: test.migrationId.String(), Approve: true},
	} {
		if _, err := callDaemonStorageMigrate(t, migrate, sidecar, params, true); !errors.Is(err, errDaemonStorageParams) {
			t.Fatalf("%+v: %v", params, err)
		}
	}
	if reply := callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: clash.Clash, Approve: true, Approved: []string{"other"}}); reply.Refusal == nil || len(seam.signed) != 0 {
		t.Fatalf("an item the review does not hold: %+v", reply)
	}
	approved := storageConfigTestItems(t, clash.ReviewItems)["name phone"]
	if reply := callDaemonStorageMigrateReply(t, migrate, sidecar, &DaemonStorageMigrateParams{Clash: clash.Clash, Approve: true, Approved: []string{approved}}); reply.Refusal != nil || !reply.Migration.Running {
		t.Fatalf("the approval: %+v", reply)
	}
	jobs.wait()
	done := listDaemonStorageMigration(t, methods, sidecar)
	if done.State != string(SidecarMigrationDone) || done.JobError != "" || !slices.Equal(done.Clashes[0].Approved, []string{approved}) {
		t.Fatalf("the run after the approval: %+v", done)
	}
	if len(seam.signed) != 1 || len(seam.signed[0].Names) != 1 || seam.signed[0].Names[0].Name != "phone" {
		t.Fatalf("signed %+v", seam.signed)
	}
}

// An act authority that also answers the designations a test sets (daemon_idle_test.go's testIndexerAuthority, which
// is off the windows leg).
type testStoreIndexerAuthority struct {
	*testActAuthority
	designations map[Id][]SidecarIndexerDesignation
}

func (self *testStoreIndexerAuthority) IndexerDesignations(sidecarId Id) []SidecarIndexerDesignation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]SidecarIndexerDesignation{}, self.designations[sidecarId]...)
}

// D-CORE-23 in the root: a store designation standing on Community, or on a tier not known yet, is no retire:
// RetireIndexer refuses with ErrStorageStoreHeld and signs nothing, and HoldsStoreDesignation says so. An upgrade to Team
// changes nothing of that while this device's store is still the one in use; once it has moved up the hosted store holds
// the network's data, and the same designation retires.
func TestDaemonStorageMigrateRetireRefusesAStoreDesignation(t *testing.T) {
	sidecar, actAuthority, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	authority := &testStoreIndexerAuthority{testActAuthority: actAuthority, designations: map[Id][]SidecarIndexerDesignation{
		identity.SidecarId: {{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}},
	}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	for _, tier := range []string{"", storageTierCommunity, "team"} {
		if tier != "" {
			sidecar.setStorageLimits(&QuotaLimits{Tier: tier})
		}
		if tier == storageTierCommunity {
			// the device's clients use its own store from here on
			if _, inUse := sidecar.StorageStoreRefs(); storageRefHosted(inUse) || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId {
				t.Fatalf("the store in use %+v", inUse)
			}
		}
		if holds, err := sidecar.HoldsStoreDesignation(); err != nil || !holds {
			t.Fatalf("tier %q: holds %v, %v", tier, holds, err)
		}
		if retired, err := sidecar.RetireIndexer(context.Background()); !errors.Is(err, ErrStorageStoreHeld) || retired != 0 {
			t.Fatalf("tier %q: retired %d, %v", tier, retired, err)
		}
		if posts := deltaApi.postsSoFar(); len(posts) != 0 {
			t.Fatalf("tier %q: %d posts for a refused retire", tier, len(posts))
		}
	}
	// the store's move up ends
	if inUse := sidecar.CompleteStoreMove(); inUse.Mode != StorageModeHosted {
		t.Fatalf("the store in use after the move %+v", inUse)
	}
	if holds, err := sidecar.HoldsStoreDesignation(); err != nil || holds {
		t.Fatalf("team: holds %v, %v", holds, err)
	}
	if retired, err := sidecar.RetireIndexer(context.Background()); err != nil || retired != 1 || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("team: retired %d, %v", retired, err)
	}
	// with no verified state, neither a hold nor its absence is guessed
	unverified, _, _ := newActTestSidecar(t)
	removeAuthority := unverified.InstallAuthority(nil)
	defer removeAuthority()
	if _, err := unverified.HoldsStoreDesignation(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Errorf("no verified state: %v", err)
	}
}

// A repo a whole move stopped at is offered what its run offers beside try again and leave it, and one the move joins the
// admins of by itself is shown as this device's to move, and that its start joins them.
func TestDaemonStorageMigrateOffersToJoinARepo(t *testing.T) {
	general, record, vault, driverId := NewId(), NewId(), NewId(), NewId()
	wire := newDaemonStorageMigration(&StorageMigrationJobState{Migration: &SidecarMigration{
		MigrationId: NewId(), State: SidecarMigrationClashed, Whole: true,
		Repos: []*SidecarMigrationRepo{{RepoId: general, Joins: true}, {RepoId: record}, {RepoId: vault, Joins: true, Own: true}},
		Clashes: []*SidecarMigrationClash{
			{RepoId: general, Reason: SidecarMigrationClashNoAdmin, Name: "Photos", Choices: []SidecarMigrationResolution{SidecarMigrationTake}},
			{RepoId: record, Reason: SidecarMigrationClashNoAdmin},
		},
	}}, &driverId)
	if len(wire.Clashes) != 2 || wire.Clashes[0].Name != "Photos" || wire.Clashes[0].Clash != general.String() || !wire.Clashes[0].Open ||
		!slices.Equal(wire.Clashes[0].Choices, []string{"retry", "skip", "take"}) || !slices.Equal(wire.Clashes[1].Choices, []string{"retry", "skip"}) {
		t.Fatalf("the clashes: %+v, %+v", wire.Clashes[0], wire.Clashes[1])
	}
	if wire.Repos[0].Admin || wire.Repos[1].Admin || !wire.Repos[2].Admin || wire.Repos[0].JoinsAdmins || wire.Repos[1].JoinsAdmins || !wire.Repos[2].JoinsAdmins {
		t.Fatalf("which repos this device moves: %+v, %+v, %+v", wire.Repos[0], wire.Repos[1], wire.Repos[2])
	}
}
