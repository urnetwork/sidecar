package evsservice

import (
	"bytes"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A full hosted cluster stays full for a newly started EVS process even after its last allowance expires.
// Admin information is really unavailable to the replacement budget worker. A fresh reading of free room,
// not the worker or EVS process restart, lifts the refusal.
func TestHostedEvsCapacitySurvivesExpiredAllowance(t *testing.T) {
	fixture := newPushFixture(t, nil)
	ctx, clock := fixture.ctx, fixture.clock
	host := fixture.host.ServiceHost()
	settings := DefaultBudgetLoopSettings()
	clusterId := fixture.cluster.ClusterId()
	counters := newTestDriveCounters("0-0-0")
	newLoop := func() *BudgetLoop {
		t.Helper()
		loop, err := NewBudgetLoop(host, clusterId, counters, nil, settings)
		if err != nil {
			t.Fatal(err)
		}
		return loop
	}
	startProcess := func() *writeBudgetAccount {
		t.Helper()
		budget, err := newWriteBudgetClient(ctx, host, []string{clusterId}, settings.Budget)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(budget.Close)
		// Use the same cluster-limit constructor as evshost. The test drives poll intervals and
		// leaves unrelated P1 reservations on the existing fake budget.
		processHost := *host
		processHost.Budget = budget
		limit, err := NewClusterLimitOfHost(&processHost, nil)
		if err != nil {
			t.Fatal(err)
		}
		fixture.engine.deps.Uploads.ClusterLimit = limit
		account := budget.clusterIdAccounts[clusterId]
		account.tick(ctx)
		return account
	}
	writer := fixture.token(fixture.check.signerId)
	reader := fixture.token(fixture.check.otherId, "r")
	usage := fixture.engine.deps.Uploads.Usage
	networkId := connect.Id(fixture.check.networkId)
	requireStored := func(version uint64) {
		t.Helper()
		fixture.awaitStepEights()
		if err := usage.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		head := fixture.head()
		window, err := EvsHeadWindow(head.Head)
		if err != nil || head.Version() != version || uint64(len(window)) != version {
			t.Fatalf("head at version %d with %d entries, want %d: %v", head.Version(), len(window), version, err)
		}
		var committedBytes int64
		for _, entry := range window {
			committedBytes += int64(entry.Place.GetLength())
		}
		if stored := fixture.host.Quota.StoredDelta(networkId); stored != committedBytes {
			t.Fatalf("storage usage %d, but committed record bytes total %d", stored, committedBytes)
		}
	}
	requireFull := func() {
		t.Helper()
		blocked := fixture.plan()
		fixture.create(blocked, "waiting")
		body := fixture.body(blocked)
		recorder := fixture.post(writer, body)
		requireRefusal(t, recorder, http.StatusInsufficientStorage, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL)
		if got := recorder.Header().Get("Retry-After"); got != "600" || refusalOf(t, recorder).GetRetryAfterMs() != 600_000 {
			t.Fatalf("capacity refusal did not carry a 600 s retry: %q, %v", got, refusalOf(t, recorder))
		}
		retry := fixture.post(writer, body)
		requireRefusal(t, retry, http.StatusInsufficientStorage, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL)
		if !refusalOf(t, retry).GetRecorded() {
			t.Fatal("the same attempt did not find its recorded refusal")
		}
		requireStored(1)
	}

	// With neither allowance nor saved state, a new process still admits writes.
	warm := startProcess()
	initial := fixture.plan()
	fixture.create(initial, "keep")
	fixture.create(initial, "remove")
	acknowledged := fixture.body(initial)
	fixture.requireCommitted(fixture.post(writer, acknowledged), 1)
	requireStored(1)

	first, replacement := newLoop(), newLoop()
	counters.reading = DriveCounterReading{UsageKnown: true, RawUsageByteCount: 80, RawCapacityByteCount: 100}
	if full := first.Step(ctx); full == nil || !full.AtLimit {
		t.Fatalf("the first worker did not publish full at exactly 80%% raw usage: %v", full)
	}
	if competing := replacement.Step(ctx); competing != nil || replacement.Holding() {
		t.Fatalf("a replacement stole the first worker's live lease: %v", competing)
	}
	warm.tick(ctx)
	requireFull()

	// The previous worker never renews. With all counter reads failing, the replacement takes its
	// lease without refreshing the allowance. A new process has to recover the saved capacity state.
	clock.Advance(max(settings.LeaseTtl, settings.Budget.AllowanceTtl) + settings.Budget.Interval)
	counters.err = errors.New("admin drive counters unavailable")
	if published := replacement.Step(ctx); published != nil || !replacement.Holding() {
		t.Fatalf("a replacement did not take the lease without counters: %v", published)
	}
	if old, err := readWriteBudgetAllowance(ctx, host.Redis, clusterId); old != nil || err != nil {
		t.Fatalf("the old allowance did not expire: %v, %v", old, err)
	}
	cold := startProcess()
	requireFull()

	path := checkTestPath("keep")
	read := fixture.readPath(reader, 0, true, path)
	if read.head.GetVersion() != 1 || len(read.paths) != 1 {
		t.Fatalf("the full cluster changed the acknowledged head: %v", read.head)
	}
	statement := requireVersionProven(t, read, read.paths[0], path)
	if !bytes.Equal(statement.Bytes, acknowledged.GetStatement()) {
		t.Fatal("the acknowledged signed statement changed at capacity")
	}
	remove := fixture.plan()
	remove.Changes = []*sidecar.EvsPlannedChange{fixture.check.change(remove, checkTestPath("remove"), 1, 0)}
	fixture.requireCommitted(fixture.push(remove), 2)
	requireStored(2)
	removed := fixture.readPath(reader, 0, true, checkTestPath("remove"))
	if len(removed.paths) != 1 || removed.paths[0].GetRemoval().GetRemovalVersion() != 2 {
		t.Fatalf("a full cluster did not expose the acknowledged removal: %v", removed.paths)
	}

	clock.Advance(settings.Budget.Interval)
	counters.err = nil
	counters.reading.RawUsageByteCount = 79
	if clear := replacement.Step(ctx); clear == nil || clear.AtLimit {
		t.Fatalf("the replacement did not publish measured free capacity: %v", clear)
	}
	cold.tick(ctx)
	saved := fixture.plan()
	fixture.create(saved, "waiting")
	fixture.requireCommitted(fixture.push(saved), 3)
	requireStored(3)
}

// A pre-upgrade checkpoint has no capacity field. A matching legacy allowance can still supply
// the result at a graceful handoff; a different or expired epoch is not evidence about that checkpoint.
func TestBudgetLoopCapacityMigratesLegacyCheckpoint(t *testing.T) {
	for _, test := range []struct {
		name       string
		changeSeq  bool
		changeTime bool
		expire     bool
		wantFull   bool
	}{
		{name: "same epoch", wantFull: true},
		{name: "other sequence", changeSeq: true},
		{name: "other publication time", changeTime: true},
		{name: "allowance expired", expire: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newBudgetLoopFixture(t)
			first := fixture.newLoop()
			fixture.counters.reading = DriveCounterReading{UsageKnown: true, UsedInodeCount: 70, FreeInodeCount: 30}
			full := first.Step(fixture.ctx)
			if full == nil || !full.AtLimit {
				t.Fatalf("the first worker did not publish full at 70%% inodes: %v", full)
			}
			legacy := fixture.savedState()
			legacy.AtLimit = nil
			if err := SaveGovernorState(fixture.ctx, fixture.host.Redis, fixture.settings.Budget, "meta-1", legacy); err != nil {
				t.Fatal(err)
			}
			if test.changeSeq || test.changeTime {
				other := *full
				if test.changeSeq {
					other.Seq++
				}
				if test.changeTime {
					other.TimeMs++
				}
				if err := PublishWriteBudgetAllowance(fixture.ctx, fixture.host.Redis, fixture.settings.Budget, &other); err != nil {
					t.Fatal(err)
				}
			}
			if err := releaseBudgetLease(fixture.ctx, fixture.host.Redis, "meta-1", first.holderId); err != nil {
				t.Fatal(err)
			}
			fixture.counters.reading = DriveCounterReading{}
			if test.expire {
				fixture.clock.Advance(fixture.settings.Budget.AllowanceTtl)
			}
			replacement := fixture.newLoop()
			allowance := fixture.step(replacement)
			saved := fixture.savedState()
			if allowance == nil || allowance.AtLimit != test.wantFull || saved.AtLimit == nil || *saved.AtLimit != test.wantFull {
				t.Fatalf("legacy takeover published %v and saved %v, want capacity flag %t", allowance, saved.AtLimit, test.wantFull)
			}
		})
	}
}

func TestBudgetLoopCapacityReacquisitionUsesTheLatestCheckpoint(t *testing.T) {
	fixture := newBudgetLoopFixture(t)
	first, replacement := fixture.newLoop(), fixture.newLoop()
	fixture.counters.reading = DriveCounterReading{UsageKnown: true, RawUsageByteCount: 80, RawCapacityByteCount: 100}
	if full := first.Step(fixture.ctx); full == nil || !full.AtLimit {
		t.Fatalf("first publication was not full: %v", full)
	}
	if err := releaseBudgetLease(fixture.ctx, fixture.host.Redis, "meta-1", first.holderId); err != nil {
		t.Fatal(err)
	}
	fixture.counters.reading.RawUsageByteCount = 79
	if clear := fixture.step(replacement); clear == nil || clear.AtLimit {
		t.Fatalf("replacement did not publish free capacity: %v", clear)
	}
	if err := releaseBudgetLease(fixture.ctx, fixture.host.Redis, "meta-1", replacement.holderId); err != nil {
		t.Fatal(err)
	}
	fixture.counters.reading = DriveCounterReading{}
	if clear := fixture.step(first); clear == nil || clear.AtLimit {
		t.Fatalf("reacquiring worker kept stale full capacity instead of the latest checkpoint: %v", clear)
	}
}
