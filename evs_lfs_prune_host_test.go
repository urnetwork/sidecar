//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The daily run of the git-lfs prune: once a UTC day at the device's own time in it, across a restart, a run cut short
// and a missed day; each refusal removing nothing, tried again and told in the status; what the newest state and the
// device's clock let it do; and the status's lines.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A host over a mounted repo, driven a round at a time, with what its device answers.
type evsTestPruneHost struct {
	*evsTestMountPrune
	host    *EvsLfsPruneHost
	plan    *EvsLfsPruneHostPlan
	refusal error
	// Asked at a refusal, before it answers.
	asked func()
	log   *evsTestPruneLog
}

// The lines a host logged.
type evsTestPruneLog struct {
	Logger
	lines []string
}

// Keeps the line.
func (self *evsTestPruneLog) Infof(format string, args ...any) {
	self.lines = append(self.lines, fmt.Sprintf(format, args...))
}

// Keeps the line as an ordinary one.
func (self *evsTestPruneLog) Warningf(format string, args ...any) {
	self.Infof(format, args...)
}

// A host's prune over a mount, its log kept.
func newEvsTestPruneHost(t *testing.T) *evsTestPruneHost {
	t.Helper()
	test := &evsTestPruneHost{evsTestMountPrune: newEvsTestMountPrune(t), log: &evsTestPruneLog{}}
	test.plan = &EvsLfsPruneHostPlan{SidecarId: evsTestId("prune device"), Writes: func(Id) bool { return true }}
	test.repo.client.stateLock.Lock()
	test.repo.client.localTier = test.receiver.mounts
	test.repo.client.stateLock.Unlock()
	test.restart(t.Context())
	return test
}

// A new host over the same state, as a restarted daemon has it.
func (self *evsTestPruneHost) restart(ctx context.Context) {
	self.t.Helper()
	host, err := NewEvsLfsPruneHost(ctx, &EvsLfsPruneHostArgs{
		Client: func() (*EvsClient, error) { return self.repo.client, nil },
		Plan:   func() *EvsLfsPruneHostPlan { return self.plan },
		Refuse: func(Id) error {
			if self.asked != nil {
				self.asked()
			}
			return self.refusal
		},
		Clock: self.clock(), Log: self.log,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.host = host
	self.t.Cleanup(host.Close)
}

// Moves the clock to at, which is not before now.
func (self *evsTestPruneHost) advanceTo(at time.Time) {
	self.t.Helper()
	by := at.Sub(self.clock().Now())
	if by < 0 {
		self.t.Fatalf("the clock is past %s", at)
	}
	self.clock().advance(by)
}

// The repo's status, nil for none.
func (self *evsTestPruneHost) status() *EvsLfsPruneStatus {
	self.t.Helper()
	statuses := self.host.Status()
	if len(statuses) == 0 {
		return nil
	}
	return statuses[0]
}

// A repo is pruned once a UTC day, at 12:00 UTC plus its offset, or at 00:00 plus it on an indexer: not before, not
// again the same day, neither by a later round nor after a restart, and again the next day; a run cut short before its
// record runs anew; and a device off at its hour each day runs at its next round once a whole day was missed.
func TestEvsLfsPruneHostRunsOnceADay(t *testing.T) {
	const day = 24 * time.Hour
	test := newEvsTestPruneHost(t)
	repoId := test.repo.repoId
	test.commit(test.clock().Now(), "main", map[string]*string{"main.txt": evsTestText("main")})
	test.push("HEAD:refs/heads/main")
	_, first := test.put("the first unneeded object")
	offset := evsLfsPruneOffset(test.plan.SidecarId, repoId, 12*time.Hour)
	if offset < 0 || 12*time.Hour <= offset || offset%time.Second != 0 {
		t.Fatalf("the offset %s", offset)
	}
	midnight := test.clock().Now().Truncate(day).Add(31 * day)
	slot := midnight.Add(12*time.Hour + offset)
	test.advanceTo(midnight.Add(time.Second))
	waits := func() bool {
		status := test.status()
		return status != nil && status.RanAt.IsZero() && status.RefusedAt.IsZero() && status.NextAt.Equal(slot) && test.present(first)
	}
	if next := test.host.round(); !waits() || !next.Equal(test.clock().Now().Add(time.Minute)) {
		t.Fatalf("a round before the hour ran, or is not followed by another in a minute: %+v, %s", test.status(), next)
	}
	test.advanceTo(slot.Add(-time.Second))
	if next := test.host.round(); !waits() || !next.Equal(slot) {
		t.Fatalf("a second before the hour: %+v, next %s, want %s", test.status(), next, slot)
	}
	test.advanceTo(slot)
	test.host.round()
	status := test.status()
	if status == nil || !status.RanAt.Equal(slot) || status.RemovedCount != 1 || status.ObjectCount != 1 || status.RemovedByteCount <= 0 ||
		!status.RefusedAt.IsZero() || !status.NextAt.Equal(slot.Add(day)) || test.present(first) {
		t.Fatalf("the day's run: %+v", status)
	}
	if last := test.log.lines[len(test.log.lines)-1]; !strings.Contains(last, "removed 1 of 1 objects") || !strings.Contains(last, repoId.String()) {
		t.Fatalf("the log's line %q", last)
	}

	// the same day: neither a round nor a restarted daemon runs it again, and the restart still tells what it did
	asks := 0
	test.asked = func() { asks += 1 }
	test.clock().advance(time.Hour / 2)
	test.host.round()
	test.restart(t.Context())
	test.host.round()
	if again := test.status(); asks != 0 || again == nil || !again.RanAt.Equal(slot) || again.RemovedCount != 1 || !again.NextAt.Equal(slot.Add(day)) {
		t.Fatalf("a restart the same day: %d refusals asked, %+v", asks, again)
	}

	// the next day's run cut short by the daemon's end leaves no record, so the next start runs it
	test.advanceTo(slot.Add(day))
	cut, end := context.WithCancel(t.Context())
	test.restart(cut)
	test.asked = end
	test.host.round()
	if again := test.status(); again == nil || !again.RanAt.Equal(slot) || !again.RefusedAt.IsZero() {
		t.Fatalf("a run cut short: %+v", again)
	}
	test.asked = nil
	test.restart(t.Context())
	test.host.round()
	if again := test.status(); again == nil || !again.RanAt.Equal(slot.Add(day)) || again.ObjectCount != 0 {
		t.Fatalf("the run after one cut short: %+v", again)
	}

	// off at its hour from here on: up at 01:00 UTC alone, it waits the first day and then runs, a whole day missed
	up := midnight.Add(2*day + time.Hour)
	test.advanceTo(up)
	test.host.round()
	if again := test.status(); !again.RanAt.Equal(slot.Add(day)) {
		t.Fatalf("the morning after a run: %+v", again)
	}
	test.advanceTo(up.Add(day))
	test.restart(t.Context())
	test.host.round()
	if again := test.status(); !again.RanAt.Equal(up.Add(day)) || !again.NextAt.Equal(midnight.Add(4*day+12*time.Hour+offset)) {
		t.Fatalf("a day missed: %+v", again)
	}

	// an indexer's hours begin at 00:00 UTC
	test.plan = &EvsLfsPruneHostPlan{SidecarId: test.plan.SidecarId, Indexer: true, Writes: test.plan.Writes}
	test.advanceTo(midnight.Add(4*day + offset))
	test.host.round()
	if again := test.status(); !again.RanAt.Equal(midnight.Add(4*day + offset)) {
		t.Fatalf("an indexer's run: %+v", again)
	}
}

// A record begun while the device's clock was far ahead holds no run back once the clock is right: the repo is due in
// today's hours, as one never pruned. One of tomorrow, a clock set back a little over midnight, stands. A wait after a
// refusal that was begun on such a clock ends with it.
func TestEvsLfsPruneHostPassesOverADayAhead(t *testing.T) {
	const day = 24 * time.Hour
	test := newEvsTestPruneHost(t)
	repoId := test.repo.repoId
	today := test.host.dayOf(test.clock().Now())
	start := time.UnixMilli(today * day.Milliseconds()).Add(12*time.Hour + evsLfsPruneOffset(test.plan.SidecarId, repoId, 12*time.Hour))
	for _, c := range []struct {
		endedDay int64
		want     time.Time
	}{
		{endedDay: today - 1, want: start},
		{endedDay: today, want: start.Add(day)},
		{endedDay: today + 1, want: start.Add(2 * day)},
		{endedDay: today + 2, want: start},
		{endedDay: today + 365, want: start},
	} {
		if at := test.host.dueAt(test.plan, repoId, &evsLfsPrunedRepo{record: &evsLfsPruneRecord{Day: c.endedDay}}); !at.Equal(c.want) {
			t.Errorf("a record of day %+d is due at %s, want %s", c.endedDay-today, at, c.want)
		}
	}
	// a refusal's wait, begun on a clock that has been set right since, and one begun on the right clock
	test.clock().advance(start.Sub(test.clock().Now()))
	for retryIn, want := range map[time.Duration]time.Time{365 * day: start, 4 * time.Hour: start.Add(4 * time.Hour), 6 * time.Minute: start.Add(6 * time.Minute)} {
		pruned := &evsLfsPrunedRepo{record: &evsLfsPruneRecord{Day: today - 1}, retryAt: start.Add(retryIn)}
		if at := test.host.dueAt(test.plan, repoId, pruned); !at.Equal(want) {
			t.Errorf("a refusal to be tried again in %s is due at %s, want %s", retryIn, at, want)
		}
	}
}

// Nothing is removed while the storage format is unknown or not 2, or the device gives a reason of its own: the reason
// stands in the status and the log, the day stays open, and it is tried again after a wait that doubles to its bound.
// A repo with no git-lfs store, and one this device may not write, show nothing.
func TestEvsLfsPruneHostRefusals(t *testing.T) {
	const day = 24 * time.Hour
	test := newEvsTestPruneHost(t)
	test.host.round()
	test.clock().advance(day)
	test.commit(test.clock().Now(), "main", map[string]*string{"main.txt": evsTestText("main")})
	test.push("HEAD:refs/heads/main")
	test.host.round()
	if status := test.status(); status != nil {
		t.Fatalf("a repo with no git-lfs store: %+v", status)
	}
	_, unneeded := test.put("an unneeded object")
	test.clock().advance(31 * day)
	client := test.repo.client
	gate := func(admitted bool, known bool) {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.format2Source = func() (bool, bool) { return admitted, known }
	}
	wait := time.Minute
	refused := func(want error) {
		t.Helper()
		at := test.clock().Now()
		test.host.round()
		status := test.status()
		if status == nil || !status.RefusedAt.Equal(at) || !strings.Contains(status.Reason, want.Error()) || status.RefusedRemovedCount != 0 ||
			!status.RanAt.IsZero() || !status.NextAt.Equal(at.Add(wait)) || !test.present(unneeded) {
			t.Fatalf("refused for %q: %+v", want, status)
		}
		if last := test.log.lines[len(test.log.lines)-1]; !strings.Contains(last, want.Error()) {
			t.Fatalf("the log's line %q", last)
		}
		test.clock().advance(wait)
		wait = min(2*wait, 4*time.Hour)
	}
	gate(false, false)
	refused(ErrEvsFormat2GateUnknown)
	gate(false, true)
	refused(ErrEvsLfsPruneFormat)
	gate(true, true)
	for _, refusal := range []error{ErrEvsLfsPruneClock, ErrEvsLfsPruneLocked, ErrEvsLfsPruneNoWriter, ErrEvsLfsPruneClock, ErrEvsLfsPruneClock, ErrEvsLfsPruneClock} {
		test.refusal = refusal
		refused(refusal)
	}
	if wait != 4*time.Hour {
		t.Fatalf("the wait grew to %s", wait)
	}
	writes := test.plan.Writes
	test.plan.Writes = func(Id) bool { return false }
	test.host.round()
	if status := test.status(); status != nil {
		t.Fatalf("a device that may not write the repo: %+v", status)
	}
	test.plan.Writes, test.refusal = writes, nil
	test.host.round()
	if status := test.status(); status == nil || status.RemovedCount != 1 || !status.RefusedAt.IsZero() || status.Reason != "" || test.present(unneeded) {
		t.Fatalf("with nothing in the way: %+v", status)
	}
	for _, line := range test.log.lines {
		if strings.Contains(line, "main.txt") || strings.Contains(line, test.dir) {
			t.Errorf("a path in the log: %q", line)
		}
	}
}

// A repo that keeps git-lfs objects and has no mount here is named, since nothing on this device ever prunes it: not
// while it is mounted, not while it keeps none, and once it keeps some no later than PlanInterval after.
func TestEvsLfsPruneHostNamesUnmountedRepos(t *testing.T) {
	test := newEvsTestPruneHost(t)
	client, repoId := test.repo.client, test.receiver.mount.RepoId
	test.plan.RepoIds = []Id{repoId}
	named := func(what string, want ...Id) {
		t.Helper()
		if got := test.host.Unmounted(t.Context()); !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
	unmounted, err := NewEvsMounts(client, t.TempDir(), test.receiver.mount.git)
	if err != nil {
		t.Fatal(err)
	}
	mount := func(mounts *EvsMounts) {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.localTier = mounts
	}
	mount(unmounted)
	named("it keeps none")
	test.put("an object")
	named("right after its first object")
	test.clock().advance(test.host.settings.PlanInterval)
	named("a minute later", repoId)
	mount(test.receiver.mounts)
	named("mounted")
	mount(unmounted)
	test.plan.RepoIds = nil
	named("this device may not write it")
	test.plan = nil
	named("no state stands")
}

// A host is refused without a part it needs, or with settings that would never run or never rest.
func TestEvsLfsPruneHostSettings(t *testing.T) {
	test := newEvsTestPruneHost(t)
	for i, change := range []func(args *EvsLfsPruneHostArgs){
		func(args *EvsLfsPruneHostArgs) { args.Refuse = nil },
		func(args *EvsLfsPruneHostArgs) { args.Plan = nil },
		func(args *EvsLfsPruneHostArgs) { args.Settings.PlanInterval = 0 },
		func(args *EvsLfsPruneHostArgs) { args.Settings.LookMaxWait = 0 },
		func(args *EvsLfsPruneHostArgs) { args.Settings.StartSpan = 0 },
		func(args *EvsLfsPruneHostArgs) { args.Settings.DeviceStart = args.Settings.Period },
		func(args *EvsLfsPruneHostArgs) { args.Settings.RetryMaxWait = args.Settings.RetryMinWait - 1 },
	} {
		args := *test.host.args
		args.Settings = DefaultEvsLfsPruneHostSettings()
		change(&args)
		if _, err := NewEvsLfsPruneHost(t.Context(), &args); !errors.Is(err, errInvalidSettings) {
			t.Errorf("change %d: %v", i, err)
		}
	}
}

// A clock is right for a prune only where api's newest answer says so, at its receipt and now, each within the bound: a
// clock never compared, one set wrong before or since, and one a sleep moved each refuse.
func TestEvsLfsPruneClock(t *testing.T) {
	const bound = 5 * time.Minute
	received := time.Date(2026, time.December, 1, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		what       string
		date       time.Time
		receivedAt time.Time
		now        time.Time
		elapsed    time.Duration
		right      bool
	}{
		{what: "no answer yet", now: received},
		{what: "right", date: received.Add(-time.Second), receivedAt: received, now: received.Add(time.Hour), elapsed: time.Hour, right: true},
		{what: "at the bound", date: received.Add(-bound), receivedAt: received, now: received.Add(time.Hour), elapsed: time.Hour, right: true},
		{what: "ahead", date: received.Add(-bound - time.Second), receivedAt: received, now: received},
		{what: "behind", date: received.Add(bound + time.Second), receivedAt: received, now: received},
		{what: "set ahead since", date: received, receivedAt: received, now: received.Add(31 * 24 * time.Hour), elapsed: time.Hour},
		{what: "set right since a wrong answer", date: received.Add(-time.Hour), receivedAt: received, now: received, elapsed: time.Hour},
		{what: "asleep since", date: received, receivedAt: received, now: received.Add(8 * time.Hour), elapsed: time.Minute},
	} {
		err := evsLfsPruneClock(c.date, c.receivedAt, c.now, c.elapsed, bound)
		if (err == nil) != c.right || err != nil && !errors.Is(err, ErrEvsLfsPruneClock) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

// Who prunes, by the newest state: a device that may write the repo, which a locked repo refuses, and a reader or a
// deleted repo not at all.
func TestEvsLfsPruneStateRefuses(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := testConfigId("a repo with large files")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err := evsLfsPruneStateRefuses(net.log.State(), net.owner.sidecarId, repoId); err != nil {
		t.Fatalf("the owner's device: %v", err)
	}
	if repoIds := evsLfsPruneRepoIds(net.log.State(), net.owner.sidecarId); !slices.Equal(repoIds, []Id{repoId}) {
		t.Errorf("the owner's device prunes %v, want the general repo alone", repoIds)
	}
	if repoIds := evsLfsPruneRepoIds(net.log.State(), testConfigId("a stranger")); len(repoIds) != 0 {
		t.Errorf("a stranger prunes %v", repoIds)
	}
	for what, c := range map[string]struct{ sidecarId, repoId Id }{
		"a device the state never admitted": {sidecarId: testConfigId("a stranger"), repoId: repoId},
		"a repo the state does not hold":    {sidecarId: net.owner.sidecarId, repoId: testConfigId("no repo")},
	} {
		if err := evsLfsPruneStateRefuses(net.log.State(), c.sidecarId, c.repoId); !errors.Is(err, ErrEvsLfsPruneNoWriter) {
			t.Errorf("%s: %v", what, err)
		}
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_VERSIONING, &protocol.RepoVersioning{Header: net.header(), RepoId: repoId.Bytes(), Lock: protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED})
	if err := evsLfsPruneStateRefuses(net.log.State(), net.owner.sidecarId, repoId); !errors.Is(err, ErrEvsLfsPruneLocked) {
		t.Fatalf("a locked repo: %v", err)
	}
}

// The status's lines: a run's counts and bytes with the next one's time, a refusal beside the run before it, and a
// repo not run yet.
func TestEvsLfsPruneStatusLines(t *testing.T) {
	repoId := evsTestId("a repo")
	ran := time.Date(2026, time.December, 1, 13, 5, 0, 0, time.UTC)
	head := "git-lfs prune: repo " + repoId.String() + ": "
	for _, c := range []struct {
		status *EvsLfsPruneStatus
		want   []string
	}{
		{
			status: &EvsLfsPruneStatus{RepoId: repoId, NextAt: ran},
			want:   []string{head + "not run yet; next 2026-12-01 13:05 UTC"},
		},
		{
			status: &EvsLfsPruneStatus{RepoId: repoId, RanAt: ran, Window: 30 * 24 * time.Hour, ObjectCount: 10, RequiredCount: 5, YoungCount: 2,
				RemovedCount: 3, RemovedByteCount: 12_400_000, NextAt: ran.Add(24 * time.Hour)},
			want: []string{head + "2026-12-01 13:05 UTC: removed 3 of 10 objects (12.4 MB), 5 needed, 2 newer than 30 days; next 2026-12-02 13:05 UTC"},
		},
		{
			status: &EvsLfsPruneStatus{RepoId: repoId, RanAt: ran, Window: 7 * 24 * time.Hour, ObjectCount: 1, RequiredCount: 1,
				RefusedAt: ran.Add(24 * time.Hour), Reason: "a reason", NextAt: ran.Add(24*time.Hour + 5*time.Minute)},
			want: []string{
				head + "2026-12-01 13:05 UTC: removed 0 of 1 objects (0 bytes), 1 needed, 0 newer than 7 days",
				head + "refused 2026-12-02 13:05 UTC, nothing removed: a reason; next 2026-12-02 13:10 UTC",
			},
		},
		{
			status: &EvsLfsPruneStatus{RepoId: repoId, RefusedAt: ran, Reason: "a reason", RefusedRemovedCount: 256},
			want:   []string{head + "refused 2026-12-01 13:05 UTC, stopped after removing 256: a reason"},
		},
	} {
		if got := evsLfsPruneStatusLines(c.status); !slices.Equal(got, c.want) {
			t.Errorf("the lines %q, want %q", got, c.want)
		}
	}
}
