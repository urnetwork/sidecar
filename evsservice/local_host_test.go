package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

type localEvsTestAuthenticator func(context.Context, string, string) (*sidecar.Principal, error)

func (self localEvsTestAuthenticator) Authenticate(ctx context.Context, audience string, jwt string) (*sidecar.Principal, error) {
	return self(ctx, audience, jwt)
}

func TestEvsEnginePassesAnEmptyBearerToTheLocalAuthenticator(t *testing.T) {
	const path = "/evs/v1/probe"
	probe := newProbeRoute(http.MethodGet, path, 0, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	principal, err := fixture.host.Authenticator.Authenticate(t.Context(), EvsAudience, fixture.token(testId("sidecar")))
	if err != nil {
		t.Fatal(err)
	}
	type callerKey struct{}
	checks := 0
	fixture.engine.host.Authenticator = localEvsTestAuthenticator(func(ctx context.Context, audience string, jwt string) (*sidecar.Principal, error) {
		checks += 1
		if jwt != "" || audience != EvsAudience || ctx.Value(callerKey{}) != principal {
			return nil, sidecar.ErrAuthenticationRefused
		}
		return principal, nil
	})
	ctx := context.WithValue(t.Context(), callerKey{}, principal)
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	recorder := httptest.NewRecorder()
	fixture.engine.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || checks != 1 || probe.calls != 1 {
		t.Fatalf("context authenticated request returned %d, %d checks, %d route calls", recorder.Code, checks, probe.calls)
	}

	request = httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Basic invalid")
	recorder = httptest.NewRecorder()
	fixture.engine.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized || checks != 1 || probe.calls != 1 {
		t.Fatalf("malformed bearer returned %d, %d checks, %d route calls", recorder.Code, checks, probe.calls)
	}
}

type localTestTasks struct {
	sidecar.Tasks
	names []string
}

func (self *localTestTasks) Register(name string, function sidecar.TaskFunction) {
	self.names = append(self.names, name)
	self.Tasks.Register(name, function)
}

func localTestEvsDeps(host *sidecar.ServiceHost) LocalEvsDeps {
	return LocalEvsDeps{
		Revocations: evsDeletionRowRevocations{},
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return gkmservice.ShredGroup(ctx, host, cluster, repoId, final, nil)
		},
		DropVerifier: &fakeDropVerifier{events: &dropJobEvents{}},
	}
}

func TestLocalEnginesShareOneStoreAndRunMaintenance(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	hostSettings := sidecartest.DefaultFakeHostSettings()
	hostSettings.Blobs.MetadataClusterIds = []string{"local"}
	hostSettings.Blobs.SegmentClusterId = "local-segments"
	faults := sidecartest.NewFaultQueue()
	fake := sidecartest.NewFakeHost(ctx, clock, faults, nil, hostSettings)
	sidecartest.RegisterEvsTwins(fake.Redis)
	host := fake.ServiceHost()
	tasks := &localTestTasks{Tasks: host.Tasks}
	host.Tasks = tasks
	var err error
	host.Budget, err = NewLocalWriteOrder(clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := faults.Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpRedis, KeyPrefix: "{nvb_", Result: sidecartest.FailBeforeApply, Repeat: -1,
	}); err != nil {
		t.Fatal(err)
	}
	deps := localTestEvsDeps(host)
	evs, err := NewLocalEvs(ctx, host, nil, deps)
	if err != nil {
		t.Fatal(err)
	}
	defer evs.Close()
	gkm, err := gkmservice.NewLocalGkm(ctx, host, nil, gkmservice.LocalGkmDeps{NetworkId: testId("network"), Gate: evs.GateCache(), Revocations: deps.Revocations})
	if err != nil {
		t.Fatal(err)
	}
	defer gkm.Close()
	want := []string{
		EvsEvacuateTaskName, EvsNightlyTaskName, EvsCollectTaskName, localEvsLeaseSweepTaskName,
		EvsEpochCopyTaskName, localEpochRecoveryTaskName, EvsShredTaskName, EvsReconcileTaskName, EvsErasureFinishTaskName,
		EvsDropTaskName, EvsSweepTaskName,
		gkmservice.GkmReconcilerSweepTaskName,
	}
	slices.Sort(want)
	slices.Sort(tasks.names)
	if !slices.Equal(tasks.names, want) {
		t.Fatalf("registered %v, want %v", tasks.names, want)
	}
	if _, err := fake.Tasks.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{EvsEvacuateTaskName, EvsNightlyTaskName, localEvsLeaseSweepTaskName, localEpochRecoveryTaskName, EvsReconcileTaskName,
		EvsDropTaskName, gkmservice.GkmReconcilerSweepTaskName} {
		if fake.Tasks.RunCount(name) == 0 {
			t.Errorf("%s did not run", name)
		}
	}
	if fake.Tasks.RunCount(EvsSweepTaskName) != 0 {
		t.Error("the turn-on pass ran in a store whose purge observes")
	}
	if len(faults.Unfired()) != 1 {
		t.Fatal("the local host read a hosted drive-budget key")
	}
}

// Each open of a held store looks over its repos once for replaced versions a run before it did not reach.
func TestLocalEvsLooksOverItsReposAtItsOpen(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake := sidecartest.NewFakeHost(t.Context(), clock, sidecartest.NewFaultQueue(), nil, nil)
	sidecartest.RegisterEvsTwins(fake.Redis)
	host := fake.ServiceHost()
	host.Gates = sidecar.NewStorageGates(testId("network"), nil)
	var err error
	host.Budget, err = NewLocalWriteOrder(clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := NewLocalEvs(t.Context(), host, nil, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer evs.Close()
	if _, err := fake.Tasks.RunDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fake.Tasks.RunCount(EvsSweepTaskName) == 0 {
		t.Fatal("the turn-on pass did not run")
	}
}

// A held store's engine, given no log of its own, says what went wrong in the host's.
func TestLocalEvsWritesToTheHostsLog(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake := sidecartest.NewFakeHost(t.Context(), clock, sidecartest.NewFaultQueue(), nil, nil)
	sidecartest.RegisterEvsTwins(fake.Redis)
	host := fake.ServiceHost()
	var lines []string
	host.Log = &capturingLogger{lines: &lines}
	var err error
	host.Budget, err = NewLocalWriteOrder(clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := NewLocalEvs(t.Context(), host, nil, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer evs.Close()
	evs.log.Errorf("[evs] a fault")
	if !slices.Equal(lines, []string{"[evs] a fault"}) {
		t.Fatalf("the host's log holds %q", lines)
	}
}

// A held store's gate judges its network's log as every follower does (§16.6): a grant an admin approved, here that of a
// share, is in force there, so its callers get what the grant gives them.
func TestLocalEvsGateHoldsAnApprovedGrant(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	share := sidecartest.NewBridgeShareNet(t, net, nil)
	defer share.Close()
	host := *net.Host()
	var err error
	host.Budget, err = NewLocalWriteOrder(net.Clock(), nil)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := NewLocalEvs(t.Context(), &host, nil, localTestEvsDeps(&host))
	if err != nil {
		t.Fatal(err)
	}
	defer evs.Close()
	networkId := share.X.NetworkId()
	// approved past the newest base, whose rows a gate takes as they are: the store's gate judges this one itself
	grantId := share.ActivateGrant("store approver")
	if err := evs.GateCache().AwaitVersion(t.Context(), networkId, share.X.Admission().Tip().GetVersion()); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := evs.GateCache().State(networkId)
	if snapshot == nil || !slices.ContainsFunc(snapshot.Acl.Rows().GetSpentGrants(), func(grant *protocol.AclSpentGrant) bool {
		return bytes.Equal(grant.GetGrantId(), grantId)
	}) {
		t.Fatal("the store's gate does not hold the grant an admin approved")
	}
}

// The errors a held store's engines log, some of them on goroutines of their own.
type localEvsErrorLog struct {
	sidecar.Logger
	stateLock sync.Mutex
	lines     []string
}

func (self *localEvsErrorLog) Errorf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, fmt.Sprintf(format, args...))
}

// The nightly alarms logged so far.
func (self *localEvsErrorLog) nightlyAlarms() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	alarms := []string{}
	for _, line := range self.lines {
		if strings.Contains(line, "alarm nightly_") {
			alarms = append(alarms, line)
		}
	}
	return alarms
}

// A device sleeps minutes after its store's night began, past the 48 h that a night's sums live. A held store keeps no
// network's count, its cap counting its own files, so it wakes to no alarm for one, holds no sums, and runs its next
// night (HOME-11).
func TestLocalEvsWakesFromALongSleepWithNoCountToLose(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake := sidecartest.NewFakeHost(t.Context(), clock, sidecartest.NewFaultQueue(), nil, nil)
	sidecartest.RegisterEvsTwins(fake.Redis)
	host := fake.ServiceHost()
	errorLog := &localEvsErrorLog{Logger: sidecar.NewNoopLogger()}
	host.Log = errorLog
	var err error
	host.Budget, err = NewLocalWriteOrder(clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := NewLocalEvs(t.Context(), host, nil, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer evs.Close()

	// the start, and a run for each shard of each metadata cluster
	settings := DefaultNightlyPassSettings()
	nightRunCount := 1 + len(host.Blobs.MetadataClusterIds())*len(settings.Shards())
	for night, asleep := range []time.Duration{0, settings.NightlySumsTtl + time.Hour} {
		clock.Advance(asleep)
		if _, err := fake.Tasks.RunDue(t.Context()); err != nil {
			t.Fatal(err)
		}
		if count := fake.Tasks.RunCount(EvsNightlyTaskName); count != (night+1)*nightRunCount {
			t.Errorf("night %d: %d runs of the nightly pass, not %d", night, count, (night+1)*nightRunCount)
		}
		if alarms := errorLog.nightlyAlarms(); len(alarms) != 0 {
			t.Errorf("night %d: the device's log holds %q", night, alarms)
		}
		for key := range fake.Redis.Dump() {
			if strings.HasPrefix(key, "{evsn_") {
				t.Errorf("night %d: the store holds a night's sums at %s", night, key)
			}
		}
	}
	for _, request := range fake.Tasks.AllRequests() {
		if request.Name == EvsNightlyCloseTaskName {
			t.Errorf("a held store asked for %s", request.OnceKey)
		}
	}
}

// A device whose clock no time daemon keeps, or that stepped, still takes pushes: ClockCheck is unsure there, and the
// request view is not (storage_clock.go).
func TestHeldStoreTakesAPushWhileItsDeletionClockIsUnsure(t *testing.T) {
	fixture := newPushFixture(t, nil)
	installFixtureUnsureDeletionClock(t, fixture)
	plan := fixture.plan()
	fixture.create(plan, "a")
	fixture.requireCommitted(fixture.push(plan), 1)
}

// Switches a push fixture to a holder's engine on such a device: its deletions' clock check is unsure from here on, and
// its requests' is not.
func installFixtureUnsureDeletionClock(t *testing.T, fixture *pushFixture) {
	t.Helper()
	host := fixture.host.ServiceHost()
	host.RequestClockCheck = sidecartest.NewFakeClockCheck(sidecartest.DefaultFakeClockCheckSettings())
	before := fixture.engine
	before.Close()
	var err error
	fixture.engine, err = NewEvsEngine(fixture.ctx, host, fixture.settings, before.deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.engine.Close)
	fixture.host.ClockCheck.SetUnknown()
}

// The heads of that device drop the refusals that lapsed as any store's do: beside a full record of them its next refusal
// finds room and is recorded. Kept for good, they would leave every later refusal unrecorded and answered as a fault.
func TestHeldStoreDropsLapsedRefusalsWhileItsDeletionClockIsUnsure(t *testing.T) {
	fixture := newPushFixture(t, nil)
	installFixtureUnsureDeletionClock(t, fixture)
	untilMs := fixture.clock.Now().Add(5 * time.Minute).UnixMilli()
	records := []*sidecar.EvsRefusal{}
	for len(records) < sidecar.EvsHeadMaxRefusalCount {
		record, err := sidecar.NewEvsRefusal(sidecar.NewId(), [32]byte{}, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, untilMs)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	refused, err := sidecar.EncodeEvsRefusals(records)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.heads.Commit(fixture.paidContext(), fixture.cluster, fixture.check.repoId, fixture.check.refId,
		&EvsStoredHead{}, &protocol.EvsHead{Fence: 1, Refused: refused}); err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(11 * time.Minute)
	fixture.check.quota.atLimit(connect.Id(fixture.check.networkId))
	plan := fixture.plan()
	fixture.create(plan, "a")
	requireRefusal(t, fixture.push(plan), http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	if records, err = sidecar.DecodeEvsRefusals(fixture.head().Head.GetRefused()); err != nil || len(records) != 1 || !records[0].RecordsPush(plan.PushId) {
		t.Errorf("%d refusal records stand, want the newest alone: %v", len(records), err)
	}
}

// Its folds write over a removed path's marker once the collection window that covered it has passed. Put off for as long
// as the deletions' clock is unsure, no later version of the ref would ever reach its index.
func TestHeldStoreFoldsOverAMarkerWhileItsDeletionClockIsUnsure(t *testing.T) {
	fixture := newPushFixture(t, nil)
	installFixtureUnsureDeletionClock(t, fixture)
	plan := fixture.plan()
	fixture.create(plan, "a")
	fixture.requireCommitted(fixture.push(plan), 1)
	plan = fixture.plan()
	plan.Changes = append(plan.Changes, fixture.check.change(plan, checkTestPath("a"), 1, 0))
	fixture.requireCommitted(fixture.push(plan), 2)
	fixture.awaitStepEights()
	fixture.foldRef()
	if marker := fixture.entryAt(1, "a").Entry.GetMarker(); marker == nil {
		t.Fatal("the removed path has no marker")
	}
	until := fixture.clock.Now().Add(30 * time.Second)
	fixture.rewriteHeadOf(fixture.check.refId, func(head *protocol.EvsHead) {
		head.Collect = &protocol.EvsCollect{Through: 2, UntilMs: until.UnixMilli()}
	})
	fixture.clock.AdvanceTo(until.Add(fixture.settings.FoldCollectMargin))
	plan = fixture.plan()
	plan.Changes = append(plan.Changes, fixture.check.change(plan, checkTestPath("a"), 0, ExpectedEntryVersion(0, 2, 2)))
	fixture.requireCommitted(fixture.push(plan), 3)
	fixture.awaitStepEights()
	fixture.foldRef()
	if entry := fixture.entryAt(1, "a").Entry; entry.GetMarker() != nil || len(entry.GetVersions()) != 1 {
		t.Errorf("after the window the path created again reads %v", entry)
	}
}

func TestLocalEvsReceiptKeysRotateWithOverlap(t *testing.T) {
	settings := LocalEvsSettings(4 * 1024 * 1024)
	keys := newLocalReceiptKeys(settings)
	rotateAt := time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC)
	before, ok := keys.issuing(rotateAt.Add(-time.Millisecond))
	if !ok {
		t.Fatal("no receipt key before rotation")
	}
	after, ok := keys.issuing(rotateAt)
	if !ok || before.KeyId == after.KeyId || slices.Equal(before.Key, after.Key) {
		t.Fatal("the calendar boundary did not rotate the key")
	}
	expireAt := rotateAt.Add(settings.Receipts.KeyRetainAfterRotation)
	if _, ok := keys.verifying(before.KeyId, expireAt.Add(-time.Millisecond)); !ok {
		t.Fatal("the previous key expired before the overlap ended")
	}
	if _, ok := keys.verifying(before.KeyId, expireAt); ok {
		t.Fatal("the previous key survived the overlap")
	}
}

// Switches a push fixture to the same write order a holder installs on its engine.
func installFixtureLocalWriteOrder(t *testing.T, fixture *pushFixture) *sidecar.ServiceHost {
	t.Helper()
	host := fixture.host.ServiceHost()
	order, err := NewLocalWriteOrder(fixture.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	host.Budget = order
	before := fixture.engine
	before.Close()
	fixture.engine, err = NewEvsEngine(fixture.ctx, host, fixture.settings, before.deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.engine.Close)
	return host
}

func TestLocalPushPagesOutOnItsForegroundGrant(t *testing.T) {
	fixture := newPushFixture(t, nil)
	installFixtureLocalWriteOrder(t, fixture)
	for version := uint64(1); version <= EvsWindowPageOutEntryCount+1; version += 1 {
		plan := fixture.plan()
		fixture.create(plan, fmt.Sprintf("file %d", version))
		fixture.requireCommitted(fixture.push(plan), version)
		fixture.awaitStepEights()
	}
	head := fixture.head()
	if first := EvsHeadWindowFirstVersion(head.Head); first != 64 {
		t.Fatalf("the commit at version %d left the window starting at %d", head.Version(), first)
	}
	if _, err := fixture.cluster.Head(fixture.ctx, LogPageKey(fixture.check.repoId, fixture.check.refId, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestLocalHolderRebuildsItsEpochCopyQueueAfterRestart(t *testing.T) {
	fixture := newPushFixture(t, nil)
	host := installFixtureLocalWriteOrder(t, fixture)
	fixture.committedEpochTwo()
	fixture.awaitStepEights()
	fixture.engine.Close()
	fixture.clock.Advance(DefaultNightlyPassSettings().HeadWindowAge + time.Hour)

	// Force recovery through a cursor the size of an ordinary copy's binary args.
	cursor := headKeyPrefix + "." + strings.Repeat("a", evsEpochCopyArgsByteCount-len(headKeyPrefix)-1)
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, cursor, []byte("not a ref"), nil); err != nil {
		t.Fatal(err)
	}
	tasks := sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	host.Tasks = tasks
	settings := LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	settings.Jobs.EpochRecoveryPageCount = 1
	opened, err := NewLocalEvs(fixture.ctx, host, settings, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if _, err := tasks.RunDue(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if tasks.RunCount(localEpochRecoveryTaskName) < 2 || tasks.RunCount(EvsEpochCopyTaskName) == 0 {
		t.Fatalf("the replacement queue did not reach the standing source: %v", tasks.AllRequests())
	}
	if sources := fixture.head().Head.GetPathEpoch().GetSources(); len(sources) != 0 {
		t.Fatalf("the head kept its sources after restart: %v", sources)
	}
	if fixture.entryAt(2, "epoch 2", "a").Absent() || fixture.entryAt(2, "epoch 2", "late").Absent() {
		t.Fatal("the resumed copy left paths behind")
	}
}

// The walk a held store runs as it opens finds its authorization state not loaded yet. It walks again within a minute,
// not a day on.
func TestLocalEvsWalksItsReposAgainSoonAfterAFailedWalk(t *testing.T) {
	fixture := newPushFixture(t, nil)
	host := installFixtureLocalWriteOrder(t, fixture)
	fixture.engine.Close()
	tasks := sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	host.Tasks = tasks
	settings := LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	opened, err := NewLocalEvs(fixture.ctx, host, settings, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if _, err := tasks.RunDue(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if tasks.RunCount(EvsReconcileTaskName) != 1 {
		t.Fatalf("the walk ran %d times as the store opened", tasks.RunCount(EvsReconcileTaskName))
	}
	for _, request := range tasks.Pending() {
		if request.Name == EvsReconcileTaskName {
			if want := fixture.clock.Now().Add(settings.Jobs.ReconcileRetryInterval); !request.RunAt.Equal(want) {
				t.Fatalf("the next walk comes at %s, not %s", request.RunAt, want)
			}
			return
		}
	}
	t.Fatal("no walk is queued after the first")
}

// A person's app that closes, or is started again, just after a save that replaced something doesn't wait for the readers'
// allowance of a minute: the store's next open sweeps what its purge left
// (TestLocalEvsPassesAgainAfterARestartInsideTheReadersAllowance).
func TestLocalEvsDrainDoesNotWaitForTheReadersAllowance(t *testing.T) {
	fixture := newPushFixture(t, nil)
	host := installFixtureLocalWriteOrder(t, fixture)
	fixture.engine.Close()
	host.Gates = sidecar.NewStorageGates(fixture.check.networkId, nil)
	host.Tasks = sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	opened, err := NewLocalEvs(fixture.ctx, host, LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount), localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	segmentId := sha256.Sum256([]byte("replaced just now"))
	opened.purger.Certain(&PurgeCommit{
		ClusterId: "meta-1", RepoId: fixture.check.repoId, RefId: fixture.check.refId, NetworkId: fixture.check.networkId,
		PushId: testId("the push that replaced it"), Version: 2, PathEpoch: 1,
		List: &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{{
			TokenPath: checkTestPath("x").Components(), ReplacedVersion: 1, SegmentIds: [][]byte{segmentId[:]},
		}}},
	})
	if queued := opened.purger.QueuedIdCount(); queued != 1 {
		t.Fatalf("%d ids wait for the readers' allowance, not 1", queued)
	}
	// on a clock that nobody moves
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		opened.Drain()
	}()
	select {
	case <-drained:
	case <-time.After(10 * time.Second):
		t.Fatal("the store's close waits for the readers' allowance")
	}
	if stats := opened.purger.Stats(); stats.SweepCount != 1 || stats.DeletedCount != 0 {
		t.Fatalf("what wasn't due yet is not the sweep's: %+v", stats)
	}
}

// What the runs of one job returned, in order.
type localTestTaskErrors struct {
	sidecar.Tasks
	name string
	errs []error
}

func (self *localTestTaskErrors) Register(name string, function sidecar.TaskFunction) {
	self.Tasks.Register(name, func(ctx context.Context, args []byte) error {
		err := function(ctx, args)
		if name == self.name {
			self.errs = append(self.errs, err)
		}
		return err
	})
}

// A store that purges opens before its clock check has measured, as every store does. Its pass over its repos
// waits for the check and runs once it is sure, and no run of it fails.
func TestLocalEvsTurnOnPassWaitsForAnUnsureClock(t *testing.T) {
	fixture := newPushFixture(t, nil)
	host := installFixtureLocalWriteOrder(t, fixture)
	fixture.engine.Close()
	fixture.writeRepo(fixture.fullRepo(protocol.EvsRepoState_EVS_REPO_ACTIVE, sidecar.EvsRepoFormat2))
	host.Gates = sidecar.NewStorageGates(fixture.check.networkId, nil)
	tasks := sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	watched := &localTestTaskErrors{Tasks: tasks, name: EvsSweepTaskName}
	host.Tasks = watched
	fixture.host.ClockCheck.SetUnknown()
	settings := LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	opened, err := NewLocalEvs(fixture.ctx, host, settings, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if _, err := tasks.RunDue(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	// the start, the scan of the one cluster and the repo's pass
	if len(watched.errs) != 3 || errors.Join(watched.errs...) != nil {
		t.Fatalf("the sweep's runs on an unsure clock returned %v", watched.errs)
	}
	waits := func() []*sidecar.TaskRequest {
		return slices.DeleteFunc(tasks.Pending(), func(request *sidecar.TaskRequest) bool { return request.Name != EvsSweepTaskName })
	}
	if waiting := waits(); len(waiting) != 1 || !waiting[0].RunAt.Equal(fixture.clock.Now().Add(settings.Jobs.SweepClockWait)) {
		t.Fatalf("the repo's pass does not wait for the clock: %+v", waiting)
	}
	fixture.host.ClockCheck.SetOffset(0)
	fixture.clock.Advance(settings.Jobs.SweepClockWait)
	if _, err := tasks.RunDue(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if waiting := waits(); len(watched.errs) != 4 || errors.Join(watched.errs...) != nil || len(waiting) != 0 {
		t.Fatalf("the repo's pass on a sure clock returned %v and left %+v", watched.errs, waiting)
	}
}

// A store at home that starts again while a version replaced just now waits for its readers has lost the pass queued for
// it, and its purge's queue. The pass of its next open leaves that version too, and has one queued again.
func TestLocalEvsPassesAgainAfterARestartInsideTheReadersAllowance(t *testing.T) {
	fixture := newEvacuateFixture(t, nil)
	ref := newRecomputeRef(fixture)
	host := installFixtureLocalWriteOrder(t, fixture.pushFixture)
	fixture.engine.Close()
	fixture.writeRepo(fixture.fullRepo(protocol.EvsRepoState_EVS_REPO_ACTIVE, sidecar.EvsRepoFormat2))
	host.Gates = sidecar.NewStorageGates(fixture.check.networkId, nil)
	settings := LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	x := checkTestPath("x")
	s1, s2 := fixture.recomputeSegment("s1", 300), fixture.recomputeSegment("s2", 300)
	ref.push(func(plan *sidecar.EvsPushPlan) []*sidecar.EvsPlannedChange {
		return []*sidecar.EvsPlannedChange{{TokenPath: x, EntryVersion: recomputeTestEntry(t, plan, 1, true, nil, 0, recomputeTestKind5(s1))}}
	}, nil)
	version := ref.push(func(plan *sidecar.EvsPushPlan) []*sidecar.EvsPlannedChange {
		return []*sidecar.EvsPlannedChange{{TokenPath: x, BaseEntryVersion: 1, EntryVersion: recomputeTestEntry(t, plan, 2, true, &ref.pushIds[0], 1, recomputeTestKind5(s2))}}
	}, &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{{TokenPath: x.Components(), ReplacedVersion: 1, SegmentIds: [][]byte{s1}}}})
	readableUntil := collectedFrom(ref.places[version-1], settings.Engine.ReadCollectedAfter)
	var tasks *sidecartest.FakeTasks
	var opened *LocalEvs
	for range 2 {
		if opened != nil {
			opened.Close()
		}
		// a holder's queue is in memory, so each open has a new one
		tasks = sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
		host.Tasks = tasks
		var err error
		if opened, err = NewLocalEvs(fixture.ctx, host, settings, localTestEvsDeps(host)); err != nil {
			t.Fatal(err)
		}
		defer opened.Close()
		fixture.clock.Advance(time.Second)
		if _, err := tasks.RunDue(fixture.ctx); err != nil {
			t.Fatal(err)
		}
		waiting := slices.DeleteFunc(tasks.Pending(), func(request *sidecar.TaskRequest) bool { return request.Name != EvsSweepTaskName })
		if !fixture.recomputeStored(s1) || len(waiting) != 1 || !waiting[0].RunAt.Equal(readableUntil) {
			t.Fatalf("the pass at the open: the version just replaced stored %t, and %+v waits, not one pass at %s", fixture.recomputeStored(s1), waiting, readableUntil)
		}
	}
	fixture.clock.Advance(readableUntil.Sub(fixture.clock.Now()))
	if _, err := tasks.RunDue(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if fixture.recomputeStored(s1) || !fixture.recomputeStored(s2) {
		t.Fatalf("after the readers' allowance: the replaced version stored %t, the newest %t", fixture.recomputeStored(s1), fixture.recomputeStored(s2))
	}
}

func TestLocalDropCheckpointKeepsUsageInsideTheHolder(t *testing.T) {
	fixture := newDropDeleteFixture(t)
	world := fixture.world
	host := world.host.ServiceHost()
	holder, err := NewLocalEvs(world.ctx, host, nil, localTestEvsDeps(host))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	fixture.deleter, err = NewDropDelete(holder.host, &DropDeleteDeps{
		Format2: fixture.format2, Settings: dropTestSettings(), EvsSettings: world.settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	id := fixture.putSegment("ripe segment", 100)
	world.clock.Advance(30 * time.Hour)
	fixture.horizon = world.clock.Now()
	fixture.run(id)
	if fixture.stored(id) || len(fixture.checkpoints) != 1 || fixture.checkpoints[0].FreedByteCount != 100 {
		t.Fatalf("the delete did not checkpoint its freed bytes: %+v", fixture.checkpoints)
	}
	if len(world.host.Quota.Batches()) != 0 {
		t.Fatal("the local checkpoint reported usage to the injected host")
	}
}

func TestLocalClientReuploadsWhenTheHolderLosesItsReceiptKeys(t *testing.T) {
	world := newDropIndexClientWorld(t)
	source := world.engine
	settings := LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	settings.Engine = source.settings

	host := world.host.ServiceHost()
	order, err := NewLocalWriteOrder(world.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	host.Budget = order
	open := func() (*LocalEvs, error) {
		// Each boot gets an empty queue and a new keyring over the same blobs.
		host.Tasks = sidecartest.NewFakeTasks(world.clock, sidecartest.NewFaultQueue(), nil)
		holder, err := NewLocalEvs(world.ctx, host, settings, localTestEvsDeps(host))
		if err == nil {
			// Use the composed client fixture's ACL projection for its existing repo.
			holder.deps.AuthState = source.deps.AuthState
			holder.deps.GateViews = source.deps.GateViews
		}
		return holder, err
	}
	before, err := open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(before.Close)
	source.Close()
	beforeKeys := before.deps.Uploads.Keys

	var uploads atomic.Int64
	var restartLock sync.Mutex
	var after *LocalEvs
	var restartErr error
	var responsesLock sync.Mutex
	var statuses []int
	var refusals []protocol.EvsRefusalCode
	source.handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut && strings.Contains(request.URL.Path, "/segments/") {
			uploads.Add(1)
		}
		isPush := request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push")
		restartLock.Lock()
		if isPush && after == nil && restartErr == nil {
			before.Close()
			after, restartErr = open()
			if after != nil {
				t.Cleanup(after.Close)
			}
		}
		current, err := after, restartErr
		restartLock.Unlock()
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		if current == nil {
			current = before
		}
		current.Handler().ServeHTTP(writer, request)
		if isPush {
			recorder := writer.(*httptest.ResponseRecorder)
			responsesLock.Lock()
			statuses = append(statuses, recorder.Code)
			if recorder.Code != http.StatusOK {
				refusals = append(refusals, refusalOf(t, recorder).GetCode())
			}
			responsesLock.Unlock()
			for {
				started, finished, changed := current.StepEights()
				if started == finished {
					break
				}
				select {
				case <-changed:
				case <-request.Context().Done():
					return
				}
			}
		}
	})
	content := make([]byte, 2*sidecar.EvsInlineMaxByteCount)
	if _, err := rand.NewChaCha8([32]byte{1}).Read(content); err != nil {
		t.Fatal(err)
	}
	const path = "upload.bin"
	_, err = world.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{
		Writes: []*sidecar.EvsPathWrite{{Path: path, Content: bytes.NewReader(content)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(statuses, []int{http.StatusConflict, http.StatusOK}) ||
		!slices.Equal(refusals, []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE}) || uploads.Load() < 2 {
		t.Fatalf("%d uploads, push statuses %v and refusals %v", uploads.Load(), statuses, refusals)
	}
	if got, info := world.read(path); !bytes.Equal(got, content) || info.Version != 1 {
		t.Fatalf("the retried upload did not adopt the original content at version 1: %v", info)
	}

	now := world.clock.Now()
	signer := testId("receipt signer")
	segment := sha256.Sum256([]byte("segment"))
	current, err := IssueUploadReceipt(after.deps.Uploads.Keys, world.repoId, segment, 4096, now, signer, false, now)
	if err != nil {
		t.Fatal(err)
	}
	current.Mac[0] ^= 1
	if err := CheckUploadReceipt(after.deps.Uploads.Keys, current, world.repoId, signer, now); !errors.Is(err, ErrUploadReceiptInvalid) {
		t.Fatalf("a tampered receipt under the current key returned %v", err)
	}
	prior, err := IssueUploadReceipt(beforeKeys, world.repoId, segment, 4096, now, signer, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckUploadReceipt(source.deps.Uploads.Keys, prior, world.repoId, signer, now); !errors.Is(err, ErrUploadReceiptInvalid) {
		t.Fatalf("the hosted keyring returned %v for the local receipt", err)
	}
}

// A device's own store takes writes from its first moment and after a turn of the clock, though its jobs delete nothing
// until that is over (DESIGN.md 11.13.1, QD-1550).
func TestAHeldStoreTakesPushesWhileItsJobsMayNotDelete(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.host.ClockCheck.SetUnknown()
	refused := fixture.plan()
	fixture.create(refused, "refused")
	requireRefusal(t, fixture.push(refused), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)

	host := fixture.host.ServiceHost()
	host.RequestClockCheck = sidecartest.NewFakeClockCheck(nil)
	held, err := NewEvsEngine(fixture.ctx, host, fixture.settings, fixture.engine.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fixture.engine = held
	for i, label := range []string{"a", "b"} {
		plan := fixture.plan()
		fixture.create(plan, label)
		fixture.requireCommitted(fixture.push(plan), uint64(i+1))
	}
	if held.host.ClockCheck.Sure() {
		t.Fatal("the deleting jobs' clock is sure")
	}
}
