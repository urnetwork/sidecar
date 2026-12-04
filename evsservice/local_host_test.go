package evsservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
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
	evs, err := NewLocalEvs(ctx, host, nil, LocalEvsDeps{
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return gkmservice.ShredGroup(ctx, host, cluster, repoId, final, nil)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer evs.Close()
	gkm, err := gkmservice.NewLocalGkm(ctx, host, nil, gkmservice.LocalGkmDeps{NetworkId: testId("network"), Gate: evs.GateCache()})
	if err != nil {
		t.Fatal(err)
	}
	defer gkm.Close()
	want := []string{
		EvsEvacuateTaskName, EvsNightlyTaskName, EvsNightlyCloseTaskName, EvsCollectTaskName, localEvsLeaseSweepTaskName,
		EvsEpochCopyTaskName, EvsShredTaskName, EvsReconcileTaskName, EvsErasureFinishTaskName, EvsDropTaskName, EvsSweepTaskName,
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
	for _, name := range []string{EvsEvacuateTaskName, EvsNightlyTaskName, localEvsLeaseSweepTaskName, EvsReconcileTaskName, EvsDropTaskName, EvsSweepTaskName, gkmservice.GkmReconcilerSweepTaskName} {
		if fake.Tasks.RunCount(name) == 0 {
			t.Errorf("%s did not run", name)
		}
	}
	if len(faults.Unfired()) != 1 {
		t.Fatal("the local host read a hosted drive-budget key")
	}
}

func TestLocalEvsReceiptKeysRotateWithOverlap(t *testing.T) {
	settings := LocalEvsSettings(4 * 1024 * 1024)
	keys := &ReceiptKeys{
		settings: settings.Receipts,
		local:    &localReceiptKeys{months: settings.ReceiptRotationMonths, overlap: settings.Receipts.KeyRetainAfterRotation},
	}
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
