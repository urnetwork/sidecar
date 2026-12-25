package evsservice

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A process's budget on one metadata cluster beside the loop that steps its governor, both on one fake
// clock and one fake Redis. The process's goroutines are not started: interval drives both sides in
// turn, so every test knows what each side has seen.
type budgetFixture struct {
	t   *testing.T
	ctx context.Context
	// one signal each time an admission starts to wait
	waits    chan struct{}
	waitSeen int
	settings *WriteBudgetSettings
	clock    *sidecartest.FakeClock
	host     *sidecartest.FakeHost
	client   *WriteBudgetClient
	account  *writeBudgetAccount
	governor *Governor
}

func newBudgetFixture(t *testing.T) *budgetFixture {
	ctx := t.Context()
	settings := governorTestSettings()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(ctx, clock, nil, nil, nil)
	client, err := newWriteBudgetClient(ctx, host.ServiceHost(), []string{"meta-1"}, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	waits := make(chan struct{}, 1024)
	client.waitHook = func() {
		waits <- struct{}{}
	}
	return &budgetFixture{
		t:        t,
		ctx:      ctx,
		waits:    waits,
		settings: settings,
		clock:    clock,
		host:     host,
		client:   client,
		account:  client.clusterIdAccounts["meta-1"],
		governor: NewGovernor("meta-1", settings, &GovernorState{
			Seq:             1,
			TimeMs:          clock.Now().UnixMilli(),
			BucketByteCount: 720000,
			Calibration:     1,
		}),
	}
}

// The loop's half of an interval: the governor steps on what the reports say and what the drives
// measured, and publishes.
func (self *budgetFixture) publish(measuredByteCount int64) *WriteBudgetAllowance {
	self.t.Helper()
	reports, err := ReadWriteBudgetReports(self.ctx, self.host.Redis, "meta-1")
	if err != nil {
		self.t.Fatal(err)
	}
	allowance := self.governor.Step(self.clock.Now(), measuredByteCount, reports)
	if err := PublishWriteBudgetAllowance(self.ctx, self.host.Redis, self.settings, allowance); err != nil {
		self.t.Fatal(err)
	}
	if err := SaveGovernorState(self.ctx, self.host.Redis, self.settings, "meta-1", self.governor.State()); err != nil {
		self.t.Fatal(err)
	}
	return allowance
}

// One interval: the clock moves, the loop publishes, and the process takes its shares and reports.
func (self *budgetFixture) interval(measuredByteCount int64) *WriteBudgetAllowance {
	self.clock.Advance(self.settings.Interval)
	allowance := self.publish(measuredByteCount)
	self.account.tick(self.ctx)
	return allowance
}

// Runs intervals until the process holds a P1 share of at least byteCount.
func (self *budgetFixture) warm(byteCount int64) {
	self.t.Helper()
	// the first tick reports, so the next allowance carries this process's share
	self.account.tick(self.ctx)
	for range 10 {
		self.interval(0)
		if byteCount <= self.left().P1ByteCount {
			return
		}
	}
	self.t.Fatalf("no P1 share of %d", byteCount)
}

// What the account holds for the rest of this interval.
func (self *budgetFixture) left() *WriteBudgetShare {
	self.account.stateLock.Lock()
	defer self.account.stateLock.Unlock()
	return &WriteBudgetShare{
		P1ByteCount:        self.account.p1Left,
		UnfundedByteCount:  self.account.unfundedLeft + self.account.uncoveredLeft,
		UncoveredByteCount: self.account.uncoveredLeft,
		FundedByteCount:    self.account.fundedLeft,
	}
}

// Sets the pools as a share would, starting an interval, for tests of what spends them.
func (self *budgetFixture) setPools(share *WriteBudgetShare) {
	self.account.stateLock.Lock()
	defer self.account.stateLock.Unlock()
	self.account.epoch += 1
	self.account.p1Left, self.account.p1Kept = share.P1ByteCount, 0
	self.account.uncoveredLeft = share.UncoveredByteCount
	self.account.unfundedLeft = share.UnfundedByteCount - share.UncoveredByteCount
	self.account.fundedLeft = share.FundedByteCount
	self.account.p1.startIntervalWithLock(share.P1ByteCount)
	self.account.dispatchP1WithLock()
	self.account.dispatchP2WithLock()
}

// Asks for a P1 admission and returns once it has been decided or has started to wait, and which. The clock stands
// still meanwhile, so no shed decides it between the two.
func (self *budgetFixture) admitSettled(ctx context.Context, networkId connect.Id, cost sidecar.WriteCost) (*pendingAdmission, bool) {
	self.t.Helper()
	pending := self.admitAsync(ctx, networkId, cost)
	select {
	case <-pending.done:
		return pending, false
	case <-self.waits:
		self.waitSeen += 1
		return pending, true
	case <-self.ctx.Done():
		self.t.Fatal(self.ctx.Err())
		return nil, false
	}
}

// Sets each network's store_weight and reads it into the client's cache.
func (self *budgetFixture) setWeights(networkIdWeights map[connect.Id]int64) {
	self.t.Helper()
	for networkId, weight := range networkIdWeights {
		self.host.Quota.SetLimits(networkId, &sidecar.QuotaLimits{Tier: "test", Limits: map[string]int64{"store_weight": weight}})
		self.client.weights.weight(networkId, self.clock.Now())
	}
	self.client.weights.refresh(self.ctx, self.clock)
}

// The process's report as the next tick would write it.
func (self *budgetFixture) report() *WriteBudgetReport {
	self.account.stateLock.Lock()
	defer self.account.stateLock.Unlock()
	return self.account.reportWithLock(self.clock.Now())
}

// A write-budget admission running on its own goroutine.
type pendingAdmission struct {
	done  chan struct{}
	grant sidecar.WriteGrant
	err   error
}

func (self *budgetFixture) admitAsync(ctx context.Context, networkId connect.Id, cost sidecar.WriteCost) *pendingAdmission {
	pending := &pendingAdmission{done: make(chan struct{})}
	go func() {
		defer close(pending.done)
		pending.grant, pending.err = self.client.AdmitP1(ctx, "meta-1", networkId, cost)
	}()
	return pending
}

// Returns once total admissions, counted from the fixture's start, have started to wait.
func (self *budgetFixture) awaitWaits(total int) {
	self.t.Helper()
	for self.waitSeen < total {
		select {
		case <-self.waits:
			self.waitSeen += 1
		case <-self.ctx.Done():
			self.t.Fatal(self.ctx.Err())
		}
	}
}

func (self *pendingAdmission) wait(t *testing.T) {
	t.Helper()
	select {
	case <-self.done:
	case <-t.Context().Done():
		t.Fatal("an admission never decided")
	}
}

func (self *pendingAdmission) decided() bool {
	select {
	case <-self.done:
		return true
	default:
		return false
	}
}

// FI-14 (c): P0 issues at once whatever the budget holds, a bucket at zero, no allowance ever and a
// queue full included, counted by kind and carried by its ctx.
func TestWriteBudgetIssueP0NeverWaitsOrRefuses(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	blocked := fixture.admitAsync(t.Context(), connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 100})
	fixture.awaitWaits(1)
	for range 100 {
		ctx := fixture.client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindRemove, 1000)
		if class, ok := sidecar.WriteClassOf(ctx); !ok || class != sidecar.WriteClassP0 {
			t.Fatalf("class %v %v", class, ok)
		}
	}
	// a kind outside the vocabulary still drains the bucket, and a cluster with no account still issues
	fixture.client.IssueP0(t.Context(), "meta-1", "not-a-kind", 7)
	if _, ok := sidecar.WriteClassOf(fixture.client.IssueP0(t.Context(), "meta-9", sidecar.WriteP0KindLog, 5)); !ok {
		t.Error("P0 on another cluster carried no class")
	}
	report := fixture.report()
	if report.P0ByteCounts[sidecar.WriteP0KindRemove] != 100000 || report.P0ByteCounts[sidecar.WriteP0KindLifecycle] != 7 {
		t.Errorf("P0 %v", report.P0ByteCounts)
	}
	if blocked.decided() {
		t.Error("the P1 waiter moved")
	}
}

// §22.5's hot-path gate: admission, P0, P2 and a grant's close make no Redis op; only the interval's
// tick reads and writes.
func TestWriteBudgetInlinePathMakesNoRedisOp(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.warm(1000)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000000, UnfundedByteCount: 1000000, FundedByteCount: 1000000})
	fixture.host.Redis.ResetOpCounts()
	networkId := connect.NewId()
	for range 100 {
		fixture.client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindLog, 100)
		grant, err := fixture.client.AdmitP1(t.Context(), "meta-1", networkId, sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
		if err != nil {
			t.Fatal(err)
		}
		grant.Close()
		grant, err = fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankFold, ByteCount: 50, Funded: true})
		if err != nil {
			t.Fatal(err)
		}
		grant.Close()
		grant, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankGc, ByteCount: 50})
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		grant.Close()
		fixture.client.DeclareP2Backlog("meta-1", "folds", sidecar.WriteP2RankFold, true, 500)
		fixture.client.CopyOpsPerSecond("meta-1")
	}
	if counts := fixture.host.Redis.OpCounts(); len(counts) != 0 {
		t.Errorf("Redis ops on the inline path: %v", counts)
	}
	fixture.account.tick(t.Context())
	if counts := fixture.host.Redis.OpCounts(); len(counts) == 0 {
		t.Error("the tick made no Redis op")
	}
}

// P1 is admitted within its share, and what does not fit waits for the next.
func TestWriteBudgetAdmitsP1WithinItsShare(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.warm(1000)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	networkId := connect.NewId()
	for range 10 {
		if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", networkId, sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37}); err != nil {
			t.Fatal(err)
		}
	}
	eleventh := fixture.admitAsync(t.Context(), networkId, sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
	fixture.awaitWaits(1)
	if eleventh.decided() {
		t.Fatal("the eleventh push passed its share")
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	eleventh.wait(t)
	if eleventh.err != nil {
		t.Error(eleventh.err)
	}
}

// A write priced above a whole interval's share is admitted once the intervals it waited through have granted its price
// together, and spends them: no more than one share is left after it. A smaller write that waits for the next share keeps
// nothing, an interval without a share ends what was kept, B bounds it, and it lapses with the write.
func TestWriteBudgetAdmitsAWriteAboveAWholeShare(t *testing.T) {
	fixture := newBudgetFixture(t)
	interval := func(p1ByteCount int64) {
		t.Helper()
		fixture.account.stateLock.Lock()
		defer fixture.account.stateLock.Unlock()
		fixture.account.startP1IntervalWithLock(p1ByteCount)
		fixture.account.dispatchP1WithLock()
	}
	left := func(want int64) {
		t.Helper()
		if got := fixture.left().P1ByteCount; got != want {
			t.Fatalf("P1 left %d, want %d", got, want)
		}
	}
	wait := func(ctx context.Context, byteCount int64) *pendingAdmission {
		t.Helper()
		pending, waiting := fixture.admitSettled(ctx, connect.Id{1}, sidecar.WriteCost{ImmediateByteCount: byteCount})
		if !waiting {
			t.Fatalf("a write of %d did not wait: %v", byteCount, pending.err)
		}
		return pending
	}
	interval(1000)
	large := wait(t.Context(), 2500)
	left(1000)
	interval(1000)
	left(2000)
	if large.decided() {
		t.Fatal("a write was admitted before its price was granted")
	}
	interval(1000)
	large.wait(t)
	if large.err != nil {
		t.Fatal(large.err)
	}
	left(500)

	// one that fits the next share waits for it alone
	small := wait(t.Context(), 600)
	interval(1000)
	small.wait(t)
	if small.err != nil {
		t.Fatal(small.err)
	}
	left(400)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	interval(1000)
	large = wait(ctx, 2500)
	interval(1000)
	left(2000)
	// the drives have nothing to give, so nothing is kept
	interval(0)
	left(0)
	interval(1000)
	left(1000)
	interval(1000)
	left(2000)
	cancel()
	large.wait(t)
	if !errors.Is(large.err, context.Canceled) {
		t.Fatalf("the write that left: %v", large.err)
	}
	interval(1000)
	left(1000)

	// what B held at the last allowance, in priced bytes
	fixture.account.stateLock.Lock()
	fixture.account.allowance = &WriteBudgetAllowance{BucketByteCount: 3000, Calibration: 2}
	fixture.account.stateLock.Unlock()
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	large = wait(ctx, 2500)
	interval(1000)
	left(1500)
	cancel()
	large.wait(t)
}

// A write above a whole share that waits next in fair order holds back no other network's write that the interval's own
// share covers: that one is admitted at once, so the shed finds no lighter network waiting behind it and it keeps what
// earlier intervals left it. A write that would leave it nothing of the interval waits, and the shed answers then.
func TestWriteBudgetServesOthersBesideAWriteAboveAWholeShare(t *testing.T) {
	fixture := newBudgetFixture(t)
	interval := func(p1ByteCount int64) {
		t.Helper()
		fixture.account.stateLock.Lock()
		defer fixture.account.stateLock.Unlock()
		fixture.account.startP1IntervalWithLock(p1ByteCount)
		fixture.account.dispatchP1WithLock()
	}
	large, other := connect.Id{1}, connect.Id{2}
	fixture.setWeights(map[connect.Id]int64{large: 1, other: 1})
	admitted := func(byteCount int64, left int64) {
		t.Helper()
		pending, waiting := fixture.admitSettled(t.Context(), other, sidecar.WriteCost{ImmediateByteCount: byteCount})
		if waiting || pending.err != nil {
			t.Fatalf("another network's write of %d: waiting %t, %v", byteCount, waiting, pending.err)
		}
		if got := fixture.left().P1ByteCount; got != left {
			t.Fatalf("P1 left %d, want %d", got, left)
		}
	}
	wait := func(networkId connect.Id, byteCount int64) *pendingAdmission {
		t.Helper()
		pending, waiting := fixture.admitSettled(t.Context(), networkId, sidecar.WriteCost{ImmediateByteCount: byteCount})
		if !waiting {
			t.Fatalf("a write of %d did not wait: %v", byteCount, pending.err)
		}
		return pending
	}
	interval(1000)
	saved := wait(large, 3000)
	// 600 of each interval go to the other network, first in fair order while its tag is below 3000
	for i := range int64(4) {
		admitted(600, 400*(i+1))
		interval(1000)
	}
	// its fifth is behind the large write, which lacks 400
	admitted(600, 2000)
	fixture.clock.Advance(fixture.settings.ShedDelay)
	if saved.decided() {
		t.Fatalf("the large write was decided before its price was granted: %v", saved.err)
	}
	interval(1000)
	saved.wait(t)
	if saved.err != nil {
		t.Fatal(saved.err)
	}

	// one that takes the whole interval's share leaves the large write nothing, so it is not served beside it
	interval(1000)
	saved = wait(large, 1500)
	admitted(1000, 0)
	interval(1000)
	whole := wait(other, 1000)
	fixture.clock.Advance(fixture.settings.ShedDelay)
	saved.wait(t)
	refusal := &sidecar.WriteRefusal{}
	if !errors.As(saved.err, &refusal) {
		t.Fatalf("the heaviest network past the delay: %v", saved.err)
	}
	whole.wait(t)
	if whole.err != nil {
		t.Fatal(whole.err)
	}
}

// Admission pays the deferred part into the credit the report carries, the immediate part is in flight
// until its grant closes, and a grant's ctx carries P1.
func TestWriteBudgetMovesTheDeferredPartToCredit(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	grant, err := fixture.client.AdmitP1(t.Context(), "meta-1", connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
	if err != nil {
		t.Fatal(err)
	}
	if class, _ := sidecar.WriteClassOf(grant.Context()); class != sidecar.WriteClassP1 {
		t.Errorf("class %v", class)
	}
	report := fixture.report()
	if report.P1ByteCount != 63 || report.CreditByteCount != 37 || report.InFlightByteCount != 63 {
		t.Errorf("report %+v", report)
	}
	grant.Close()
	grant.Close()
	if report := fixture.report(); report.InFlightByteCount != 0 {
		t.Errorf("in flight %d after close", report.InFlightByteCount)
	}
	if left := fixture.left(); left.P1ByteCount != 900 {
		t.Errorf("P1 left %d", left.P1ByteCount)
	}
}

// FI-14 (d) and §11.13's shed row: past 100 ms of queueing delay the heaviest network by queued priced
// bytes per weight is refused, 429 with retry_after_ms, while a lighter one waits on to be served; a
// network alone is never refused for waiting.
func TestWriteBudgetShedsTheHeaviestNetworkFirst(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	heavy := connect.NewId()
	light := connect.NewId()
	cost := sidecar.WriteCost{ImmediateByteCount: 100}
	heavies := []*pendingAdmission{}
	for range 3 {
		heavies = append(heavies, fixture.admitAsync(t.Context(), heavy, cost))
	}
	fixture.awaitWaits(3)
	// alone past the delay: nothing lighter to make room for, so it waits
	fixture.clock.Advance(fixture.settings.ShedDelay)
	for _, pending := range heavies {
		if pending.decided() {
			t.Fatal("a network alone was refused")
		}
	}
	lighter := fixture.admitAsync(t.Context(), light, cost)
	for _, pending := range heavies {
		pending.wait(t)
		refusal := &sidecar.WriteRefusal{}
		if !errors.As(pending.err, &refusal) || refusal.RetryAfterMs() != 5000 || refusal.ClusterId != "meta-1" {
			t.Errorf("heavy: %v", pending.err)
		}
	}
	if lighter.decided() {
		t.Fatal("the lighter network was refused or admitted without a share")
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 100})
	lighter.wait(t)
	if lighter.err != nil {
		t.Errorf("light: %v", lighter.err)
	}
}

// The shed rule's refusals reach §19.8's shed metric by cluster, with no network label, at the next export,
// each counted once (EVSB-M3-01's shedding warn).
func TestWriteBudgetShedRefusalsAreCountedByCluster(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	heavy := connect.NewId()
	light := connect.NewId()
	cost := sidecar.WriteCost{ImmediateByteCount: 100}
	heavies := []*pendingAdmission{}
	for range 2 {
		heavies = append(heavies, fixture.admitAsync(t.Context(), heavy, cost))
	}
	fixture.awaitWaits(2)
	fixture.clock.Advance(fixture.settings.ShedDelay)
	lighter := fixture.admitAsync(t.Context(), light, cost)
	for _, pending := range heavies {
		pending.wait(t)
	}
	if lighter.decided() {
		t.Fatal("the lighter network was decided")
	}
	if value := fixture.host.Metrics.Value(writeBudgetShedMetricName, "meta-1"); value != 0 {
		t.Fatalf("%v shed before an export", value)
	}
	fixture.account.export(&WriteBudgetReport{})
	fixture.account.export(&WriteBudgetReport{})
	if value := fixture.host.Metrics.Value(writeBudgetShedMetricName, "meta-1"); value != 2 {
		t.Errorf("%v shed, want 2", value)
	}
}

// The shed rule weighs by store_weight: a Team network queueing four times a Community network's bytes
// is the lighter, so the Community network is refused.
func TestWriteBudgetShedsByQueuedBytesPerWeight(t *testing.T) {
	fixture := newBudgetFixture(t)
	team := connect.NewId()
	community := connect.NewId()
	fixture.host.Quota.SetLimits(team, &sidecar.QuotaLimits{Tier: "team", Limits: map[string]int64{"store_weight": 16}})
	fixture.host.Quota.SetLimits(community, &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{"store_weight": 1}})
	fixture.client.weights.weight(team, fixture.clock.Now())
	fixture.client.weights.weight(community, fixture.clock.Now())
	fixture.client.weights.refresh(t.Context(), fixture.clock)
	fixture.setPools(&WriteBudgetShare{})
	teams := []*pendingAdmission{}
	for range 4 {
		teams = append(teams, fixture.admitAsync(t.Context(), team, sidecar.WriteCost{ImmediateByteCount: 100}))
	}
	fixture.awaitWaits(4)
	communityAdmission := fixture.admitAsync(t.Context(), community, sidecar.WriteCost{ImmediateByteCount: 100})
	fixture.awaitWaits(5)
	fixture.clock.Advance(fixture.settings.ShedDelay)
	communityAdmission.wait(t)
	if refusal := (&sidecar.WriteRefusal{}); !errors.As(communityAdmission.err, &refusal) {
		t.Errorf("community: %v", communityAdmission.err)
	}
	for _, pending := range teams {
		if pending.decided() {
			t.Error("a team push was decided")
		}
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 400})
	for _, pending := range teams {
		pending.wait(t)
		if pending.err != nil {
			t.Error(pending.err)
		}
	}
}

// FI-14 (d) with §11.13's queue and shed rows (owner decision 617): three Community networks that asked in the last
// interval have their weighted shares held, so a Pro network's flood takes only its own share at once and waits for
// the rest; each Community push, asked behind the flood, is admitted at once, within the interval; past the shed delay
// the flood's waiters are refused, 429 with retry_after_ms, while the lighter networks are served, and no light push is
// refused.
func TestWriteBudgetSeveralLightNetworksBehindAFloodKeepEveryPush(t *testing.T) {
	fixture := newBudgetFixture(t)
	pro := connect.NewId()
	lights := []connect.Id{connect.NewId(), connect.NewId(), connect.NewId()}
	networkIdWeights := map[connect.Id]int64{pro: 4}
	for _, light := range lights {
		networkIdWeights[light] = 1
	}
	fixture.setWeights(networkIdWeights)
	cost := sidecar.WriteCost{ImmediateByteCount: 60, DeferredByteCount: 40}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	for _, light := range lights {
		grant, err := fixture.client.AdmitP1(t.Context(), "meta-1", light, cost)
		if err != nil {
			t.Fatal(err)
		}
		grant.Close()
	}
	for round := range 3 {
		fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
		// the Pro network's share is 1,000 x 4/7: six pushes at once, the sixth past it, and the rest wait
		floods := []*pendingAdmission{}
		atOnce := 0
		for range 30 {
			pending, waiting := fixture.admitSettled(t.Context(), pro, cost)
			if !waiting {
				atOnce += 1
			}
			floods = append(floods, pending)
		}
		if atOnce != 6 {
			t.Fatalf("round %d: the flood took %d pushes at once, want 6", round, atOnce)
		}
		for _, light := range lights {
			pending, waiting := fixture.admitSettled(t.Context(), light, cost)
			if waiting || pending.err != nil {
				t.Fatalf("round %d: a light push behind the flood waited %v or ended %v", round, waiting, pending.err)
			}
			pending.grant.Close()
		}
		fixture.clock.Advance(fixture.settings.ShedDelay)
		for i, pending := range floods {
			pending.wait(t)
			refusal := &sidecar.WriteRefusal{}
			switch {
			case i < atOnce && pending.err == nil:
				pending.grant.Close()
			case atOnce <= i && errors.As(pending.err, &refusal) && refusal.RetryAfterMs() == 5000:
			default:
				t.Fatalf("round %d: flood push %d ended %v", round, i, pending.err)
			}
		}
	}
	fixture.account.export(&WriteBudgetReport{})
	if value := fixture.host.Metrics.Value(writeBudgetShedMetricName, "meta-1"); value != 3*24 {
		t.Errorf("%v shed, want the flood's 72", value)
	}
}

// The question's schedule (owner decision 617): two Community networks new to the share window ask behind a flood
// that took the whole share before they came. Past the shed delay the flood is refused, and both equal light pushes
// are kept, where the shed before refused one of them by id, and both are admitted at the next share.
func TestWriteBudgetShedKeepsEqualLightNetworksBehindAFlood(t *testing.T) {
	fixture := newBudgetFixture(t)
	pro := connect.NewId()
	lights := []connect.Id{connect.NewId(), connect.NewId()}
	fixture.setWeights(map[connect.Id]int64{pro: 4, lights[0]: 1, lights[1]: 1})
	cost := sidecar.WriteCost{ImmediateByteCount: 100}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	floods := []*pendingAdmission{}
	for range 20 {
		pending, waiting := fixture.admitSettled(t.Context(), pro, cost)
		if waiting {
			floods = append(floods, pending)
		}
	}
	if len(floods) != 10 {
		t.Fatalf("%d flood pushes wait, want 10 past the whole share", len(floods))
	}
	behind := []*pendingAdmission{}
	for _, light := range lights {
		pending, waiting := fixture.admitSettled(t.Context(), light, cost)
		if !waiting {
			t.Fatal("a light push was decided from a spent share")
		}
		behind = append(behind, pending)
	}
	fixture.clock.Advance(fixture.settings.ShedDelay)
	for _, pending := range floods {
		pending.wait(t)
		if refusal := (&sidecar.WriteRefusal{}); !errors.As(pending.err, &refusal) {
			t.Fatalf("a flood push ended %v", pending.err)
		}
	}
	// a later ask runs the shed again, and the equal light loads stay kept
	if _, waiting := fixture.admitSettled(t.Context(), pro, cost); !waiting {
		t.Fatal("the flood's next push was decided")
	}
	for _, pending := range behind {
		if pending.decided() {
			t.Fatalf("a light push was decided at the shed: %v", pending.err)
		}
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	for _, pending := range behind {
		pending.wait(t)
		if pending.err != nil {
			t.Errorf("a light push at the next share: %v", pending.err)
		}
	}
}

// A uniform overload still sheds: four networks past their equal shares, each with one push waiting, none lighter
// served. Past the shed delay three are refused by id, the larger first, and the last waits for the next share.
func TestWriteBudgetUniformOverloadStillSheds(t *testing.T) {
	fixture := newBudgetFixture(t)
	networkIds := []connect.Id{connect.NewId(), connect.NewId(), connect.NewId(), connect.NewId()}
	cost := sidecar.WriteCost{ImmediateByteCount: 100}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 400})
	for _, networkId := range networkIds {
		if _, waiting := fixture.admitSettled(t.Context(), networkId, cost); waiting {
			t.Fatal("a network's first push waited")
		}
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 400})
	waiters := map[connect.Id]*pendingAdmission{}
	for _, networkId := range networkIds {
		if _, waiting := fixture.admitSettled(t.Context(), networkId, cost); waiting {
			t.Fatal("a network's first push of the interval waited")
		}
		pending, waiting := fixture.admitSettled(t.Context(), networkId, cost)
		if !waiting {
			t.Fatal("a network past its share was admitted")
		}
		waiters[networkId] = pending
	}
	fixture.clock.Advance(fixture.settings.ShedDelay)
	smallest := networkIds[0]
	for _, networkId := range networkIds[1:] {
		if networkId.LessThan(smallest) {
			smallest = networkId
		}
	}
	for networkId, pending := range waiters {
		if networkId == smallest {
			continue
		}
		pending.wait(t)
		if refusal := (&sidecar.WriteRefusal{}); !errors.As(pending.err, &refusal) {
			t.Errorf("a uniform overload's push ended %v", pending.err)
		}
	}
	if waiters[smallest].decided() {
		t.Fatalf("the last network waiting was decided: %v", waiters[smallest].err)
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 400})
	waiters[smallest].wait(t)
	if err := waiters[smallest].err; err != nil {
		t.Errorf("the last network at the next share: %v", err)
	}
}

// A network past its weighted share of the interval's P1 queues though nothing else waits and the share covers it,
// so the share held for a quieter network is there when its push comes, and is admitted at once; the waiting push
// is served at the next interval.
func TestWriteBudgetANetworkPastItsShareQueuesWhileNothingWaits(t *testing.T) {
	fixture := newBudgetFixture(t)
	busy := connect.NewId()
	quiet := connect.NewId()
	cost := sidecar.WriteCost{ImmediateByteCount: 100}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", quiet, cost); err != nil {
		t.Fatal(err)
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	for range 5 {
		if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", busy, cost); err != nil {
			t.Fatal(err)
		}
	}
	pending, waiting := fixture.admitSettled(t.Context(), busy, cost)
	if !waiting {
		t.Fatal("a network past its share was admitted at once")
	}
	if left := fixture.left(); left.P1ByteCount != 500 {
		t.Fatalf("P1 left %d", left.P1ByteCount)
	}
	if _, waiting := fixture.admitSettled(t.Context(), quiet, cost); waiting {
		t.Fatal("the quiet network's push waited")
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	pending.wait(t)
	if pending.err != nil {
		t.Errorf("the waiting push at the next share: %v", pending.err)
	}
}

// A waiter whose ctx ends leaves the queue, nothing spent.
func TestWriteBudgetAdmissionLeavesWithItsContext(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	ctx, cancel := context.WithCancel(t.Context())
	pending := fixture.admitAsync(ctx, connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 100})
	fixture.awaitWaits(1)
	cancel()
	pending.wait(t)
	if !errors.Is(pending.err, context.Canceled) {
		t.Errorf("err %v", pending.err)
	}
	if report := fixture.report(); report.P1QueuedByteCount != 0 || report.P1ByteCount != 0 {
		t.Errorf("report %+v", report)
	}
}

// P2 rereads repo/ when issued, not when queued: Recheck runs once the work's turn and bytes come, and a
// refusing recheck gives its bytes back to the next.
func TestWriteBudgetRechecksP2AtIssue(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	rechecked := make(chan string, 4)
	errSkipped := errors.New("the repo was deleted")
	type result struct {
		grant sidecar.WriteGrant
		err   error
	}
	acquire := func(name string, err error) chan result {
		results := make(chan result, 1)
		go func() {
			grant, acquireErr := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{
				Rank:      sidecar.WriteP2RankFold,
				Due:       fixture.clock.Now(),
				ByteCount: 100,
				Funded:    true,
				Recheck: func(ctx context.Context) error {
					rechecked <- name
					return err
				},
			})
			results <- result{grant: grant, err: acquireErr}
		}()
		return results
	}
	skipped := acquire("skipped", errSkipped)
	fixture.awaitWaits(1)
	kept := acquire("kept", nil)
	fixture.awaitWaits(2)
	select {
	case name := <-rechecked:
		t.Fatalf("%s rechecked while queued", name)
	default:
	}
	// one work's bytes: the first rechecks and refuses, and its bytes go to the second
	fixture.setPools(&WriteBudgetShare{FundedByteCount: 100})
	if skippedResult := <-skipped; !errors.Is(skippedResult.err, errSkipped) {
		t.Errorf("skipped: %v", skippedResult.err)
	}
	keptResult := <-kept
	if keptResult.err != nil {
		t.Fatal(keptResult.err)
	}
	if first, second := <-rechecked, <-rechecked; first != "skipped" || second != "kept" {
		t.Errorf("rechecked %s then %s", first, second)
	}
	if class, _ := sidecar.WriteClassOf(keptResult.grant.Context()); class != sidecar.WriteClassP2 {
		t.Errorf("class %v", class)
	}
	if report := fixture.report(); report.FundedByteCount != 100 || report.InFlightByteCount != 100 {
		t.Errorf("report %+v", report)
	}
}

// §11.13's order row: evacuation before folds whatever came first, and within a rank the older first.
func TestWriteBudgetServesP2ByRank(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	order := make(chan string, 3)
	acquire := func(name string, rank sidecar.WriteP2Rank, due time.Time) {
		go func() {
			grant, err := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: rank, Due: due, ByteCount: 100, Funded: true})
			if err == nil {
				grant.Close()
			}
			order <- name
		}()
	}
	now := fixture.clock.Now()
	acquire("fold", sidecar.WriteP2RankFold, now.Add(-time.Hour))
	fixture.awaitWaits(1)
	acquire("newer evacuation", sidecar.WriteP2RankEvacuation, now)
	fixture.awaitWaits(2)
	acquire("older evacuation", sidecar.WriteP2RankEvacuation, now.Add(-time.Minute))
	fixture.awaitWaits(3)
	for _, want := range []string{"older evacuation", "newer evacuation", "fold"} {
		fixture.setPools(&WriteBudgetShare{FundedByteCount: 100})
		if got := <-order; got != want {
			t.Errorf("served %s, want %s", got, want)
		}
	}
}

// TryAcquireP2 never waits: no share, or work of its rank or before waiting, and it says no at once.
func TestWriteBudgetTryAcquireP2NeverWaits(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	pageOut := &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankPageOutFold, ByteCount: 100, Funded: true}
	if _, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", pageOut); ok || err != nil {
		t.Fatalf("no share: %v %v", ok, err)
	}
	fixture.setPools(&WriteBudgetShare{FundedByteCount: 1000})
	go fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankEvacuation, ByteCount: 5000, Funded: true})
	fixture.awaitWaits(1)
	if _, ok, _ := fixture.client.TryAcquireP2(t.Context(), "meta-1", pageOut); ok {
		t.Error("passed an evacuation waiting ahead")
	}
	// unfunded work waits in its own account, and holds back no funded work
	fixture.setPools(&WriteBudgetShare{FundedByteCount: 6000})
	rechecked := false
	pageOut.Recheck = func(ctx context.Context) error {
		rechecked = true
		return nil
	}
	grant, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", pageOut)
	if !ok || err != nil || !rechecked {
		t.Fatalf("with a share: %v %v, rechecked %v", ok, err, rechecked)
	}
	grant.Close()
}

// Funded work spends A2, then the uncovered part of A_U, never the rest of A_U, and the report says
// which: what came from A_U is unfunded issue, not credit spent.
func TestWriteBudgetPaysUncoveredFundedWorkFromAU(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{FundedByteCount: 100, UnfundedByteCount: 500, UncoveredByteCount: 200})
	for range 3 {
		grant, err := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankEvacuation, ByteCount: 100, Funded: true})
		if err != nil {
			t.Fatal(err)
		}
		grant.Close()
	}
	if _, ok, _ := fixture.client.TryAcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankEvacuation, ByteCount: 100, Funded: true}); ok {
		t.Error("funded work spent past A2 and the uncovered part")
	}
	report := fixture.report()
	if report.FundedByteCount != 100 || report.UnfundedByteCount != 200 {
		t.Errorf("report %+v", report)
	}
	if left := fixture.left(); left.UnfundedByteCount != 300 || left.UncoveredByteCount != 0 {
		t.Errorf("left %+v", left)
	}
}

// An ordinary retention table write can receive its exact allowance across
// the funded and uncovered shares. A refused recheck restores both shares.
func TestWriteBudgetFundsDropAcrossShares(t *testing.T) {
	fixture := newBudgetFixture(t)
	const funded, uncovered, unfunded = 10231, 20489, 4096
	work := &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankDrop, ByteCount: funded + uncovered + 1, Funded: true}
	fixture.setPools(&WriteBudgetShare{FundedByteCount: math.MinInt64})
	if _, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", work); ok || err != nil {
		t.Fatalf("an invalid allowance funded the drop: %t, %v", ok, err)
	}
	share := &WriteBudgetShare{FundedByteCount: funded, UncoveredByteCount: uncovered, UnfundedByteCount: uncovered + unfunded}
	fixture.setPools(share)
	if _, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", work); ok || err != nil {
		t.Fatalf("a funded work spent the unfunded share: %t, %v", ok, err)
	}
	work.ByteCount--
	refused := errors.New("the drop was cancelled")
	work.Recheck = func(context.Context) error { return refused }
	if _, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", work); ok || !errors.Is(err, refused) {
		t.Fatalf("the funded drop's recheck returned %t, %v", ok, err)
	}
	if left := fixture.left(); *left != *share {
		t.Fatalf("the refusal left %+v, want %+v", left, share)
	}
	if report := fixture.report(); report.FundedByteCount != 0 || report.UnfundedByteCount != 0 || report.InFlightByteCount != 0 {
		t.Fatalf("the recheck refusal charged the budget: %+v", report)
	}
	work.Recheck = nil
	grant, ok, err := fixture.client.TryAcquireP2(t.Context(), "meta-1", work)
	if !ok || err != nil {
		t.Fatalf("reserve the ordinary drop across both shares: %t, %v", ok, err)
	}
	if report := fixture.report(); report.FundedByteCount != funded || report.UnfundedByteCount != uncovered || report.InFlightByteCount != work.ByteCount {
		t.Fatalf("the split reservation was charged incorrectly: %+v", report)
	}
	grant.Close()
	if left := fixture.left(); left.FundedByteCount != 0 || left.UncoveredByteCount != 0 || left.UnfundedByteCount != unfunded {
		t.Fatalf("after the split reservation, the budget holds %+v", left)
	}
}

// A recheck can run into a new interval while the next work waits. Refusing the
// first work can't add either share of its expired reservation to the new one.
func TestWriteBudgetSplitReservationLapsesAtNextInterval(t *testing.T) {
	fixture := newBudgetFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	acquire := func(work *sidecar.WriteP2Work) *pendingAdmission {
		pending := &pendingAdmission{done: make(chan struct{})}
		go func() {
			defer close(pending.done)
			pending.grant, pending.err = fixture.client.AcquireP2(ctx, "meta-1", work)
		}()
		return pending
	}
	started := make(chan struct{})
	finish := make(chan struct{})
	refused := errors.New("the drop was cancelled")
	first := acquire(&sidecar.WriteP2Work{
		Rank: sidecar.WriteP2RankDrop, ByteCount: 100, Funded: true,
		Recheck: func(ctx context.Context) error {
			close(started)
			select {
			case <-finish:
				return refused
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	fixture.awaitWaits(1)
	second := acquire(&sidecar.WriteP2Work{Rank: sidecar.WriteP2RankDrop, ByteCount: 100, Funded: true})
	fixture.awaitWaits(2)
	fixture.setPools(&WriteBudgetShare{FundedByteCount: 40, UnfundedByteCount: 60, UncoveredByteCount: 60})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatalf("the first drop did not reserve its split share: %v", ctx.Err())
	}
	nextShare := &WriteBudgetShare{FundedByteCount: 10, UnfundedByteCount: 20, UncoveredByteCount: 20}
	fixture.setPools(nextShare)
	close(finish)
	first.wait(t)
	if !errors.Is(first.err, refused) {
		t.Fatalf("the first drop's recheck returned %v", first.err)
	}
	if left := fixture.left(); *left != *nextShare || second.decided() {
		t.Fatalf("the expired refund left %+v and decided the second drop: %t", left, second.decided())
	}
	fixture.setPools(&WriteBudgetShare{FundedByteCount: 30, UnfundedByteCount: 70, UncoveredByteCount: 70})
	second.wait(t)
	if second.err != nil || second.grant == nil {
		t.Fatalf("the waiting drop was not admitted with its new share: %v", second.err)
	}
	second.grant.Close()
	if report := fixture.report(); report.FundedByteCount != 30 || report.UnfundedByteCount != 70 || report.InFlightByteCount != 0 {
		t.Fatalf("the two drops were charged incorrectly: %+v", report)
	}
}

// §11.13's fallback row on the fake clock: the last shares for up to 60 s without a fresh allowance,
// then P1 and unfunded P2 at half, and funded P2 at most at the last minute's rate.
func TestWriteBudgetFallsBackWithoutAFreshAllowance(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.warm(1000)
	if left := fixture.left(); left.P1ByteCount != 1000 {
		t.Fatalf("share %+v", left)
	}
	// the loop stops publishing: its last allowance expires in 15 s, and each interval goes on with
	// the last shares
	for range 11 {
		fixture.clock.Advance(fixture.settings.Interval)
		fixture.account.tick(t.Context())
		if left := fixture.left(); left.P1ByteCount != 1000 {
			t.Fatalf("within 60 s: %+v", left)
		}
	}
	fixture.clock.Advance(fixture.settings.Interval)
	fixture.account.tick(t.Context())
	if left := fixture.left(); left.P1ByteCount != 500 || left.FundedByteCount != 0 {
		t.Errorf("past 60 s: %+v", left)
	}
	// a fresh allowance ends it
	fixture.interval(0)
	if left := fixture.left(); left.P1ByteCount != 1000 {
		t.Errorf("fresh again: %+v", left)
	}
}

// A process that never had an allowance runs within the refill over twice the process count, unless
// the loop's saved state shows B at zero, when it runs no P1 or unfunded P2. P0 runs throughout.
func TestWriteBudgetWithNoAllowanceEverRunsWithinTheRefill(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.account.tick(t.Context())
	// no state and no other report: one process, 1,000 over 2, A_U's part at most 40%
	if left := fixture.left(); left.P1ByteCount != 300 || left.UnfundedByteCount != 200 || left.FundedByteCount != 0 {
		t.Errorf("no state: %+v", left)
	}
	if err := SaveGovernorState(t.Context(), fixture.host.Redis, fixture.settings, "meta-1", &GovernorState{Seq: 9, BucketByteCount: 0, Calibration: 1}); err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(fixture.settings.Interval)
	fixture.account.tick(t.Context())
	if left := fixture.left(); left.P1ByteCount != 0 || left.UnfundedByteCount != 0 {
		t.Errorf("B at zero: %+v", left)
	}
	if _, ok := sidecar.WriteClassOf(fixture.client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindShred, 10)); !ok {
		t.Error("P0 waited")
	}
}

// The report names no network or repo, and lives in {nvb_<set>} for 15 s.
func TestWriteBudgetReportNamesNoNetwork(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	networkId := connect.NewId()
	if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", networkId, sidecar.WriteCost{ImmediateByteCount: 100}); err != nil {
		t.Fatal(err)
	}
	fixture.account.tick(t.Context())
	fieldValues, err := fixture.host.Redis.HashGetAll(t.Context(), writeBudgetKey("meta-1"))
	if err != nil || len(fieldValues) != 1 {
		t.Fatalf("reports %v, %v", fieldValues, err)
	}
	for field, value := range fieldValues {
		if field != writeBudgetReportFieldPrefix+fixture.client.ProcessId() {
			t.Errorf("field %q", field)
		}
		if bytes.Contains(value, []byte(networkId.String())) || strings.Contains(field, networkId.String()) {
			t.Error("the report names the network")
		}
	}
	fixture.clock.Advance(fixture.settings.ReportTtl + time.Second)
	if fieldValues, _ := fixture.host.Redis.HashGetAll(t.Context(), writeBudgetKey("meta-1")); len(fieldValues) != 0 {
		t.Errorf("a report outlived its ttl: %v", fieldValues)
	}
}

// The issued metric carries each class's bytes, P0's by kind, with no network label.
func TestWriteBudgetExportsIssuedBytes(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000, UnfundedByteCount: 1000, FundedByteCount: 1000})
	fixture.client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindRotation, 300)
	if grant, err := fixture.client.AdmitP1(t.Context(), "meta-1", connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37}); err == nil {
		grant.Close()
	}
	if grant, err := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankGc, ByteCount: 20}); err == nil {
		grant.Close()
	}
	if grant, err := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankFold, ByteCount: 30, Funded: true}); err == nil {
		grant.Close()
	}
	fixture.account.tick(t.Context())
	metrics := fixture.host.Metrics
	for _, c := range []struct {
		class string
		kind  string
		want  float64
	}{
		{class: "p0", kind: "rotation", want: 300},
		{class: "p1", kind: "", want: 63},
		{class: "p2_unfunded", kind: "", want: 20},
		{class: "p2_funded", kind: "", want: 30},
	} {
		if got := metrics.Value(writeBudgetIssuedMetricName, "meta-1", c.class, c.kind); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.class, c.kind, got, c.want)
		}
	}
	// a second tick adds only what is new
	fixture.account.tick(t.Context())
	if got := metrics.Value(writeBudgetIssuedMetricName, "meta-1", "p0", "rotation"); got != 300 {
		t.Errorf("p0 after a second tick: %v", got)
	}
	if violations := metrics.Violations(); len(violations) != 0 {
		t.Errorf("metric violations %v", violations)
	}
}

// The copy rate is the cluster's over the processes copying, this one counted.
func TestWriteBudgetCopyRateIsShared(t *testing.T) {
	fixture := newBudgetFixture(t)
	if rate := fixture.client.CopyOpsPerSecond("meta-1"); rate != 250 {
		t.Errorf("no allowance: %d", rate)
	}
	fixture.warm(1)
	fixture.account.stateLock.Lock()
	fixture.account.allowance = &WriteBudgetAllowance{ClusterId: "meta-1", CopyOpsPerSecond: 1000, CopyProcessCount: 3}
	fixture.account.stateLock.Unlock()
	if rate := fixture.client.CopyOpsPerSecond("meta-1"); rate != 250 {
		t.Errorf("one of four: %d", rate)
	}
	fixture.client.DeclareP2Backlog("meta-1", "copies", sidecar.WriteP2RankCopy, false, 1000)
	if rate := fixture.client.CopyOpsPerSecond("meta-1"); rate != 333 {
		t.Errorf("one of three: %d", rate)
	}
}

// A declared backlog reaches the report, the larger of it and what waits, and so the wallet's clamp.
func TestWriteBudgetReportsDeclaredBacklog(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	fixture.client.DeclareP2Backlog("meta-1", "evacuation", sidecar.WriteP2RankEvacuation, true, 5000)
	fixture.client.DeclareP2Backlog("meta-1", "gc", sidecar.WriteP2RankGc, false, 700)
	go fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankEvacuation, ByteCount: 300, Funded: true})
	fixture.awaitWaits(1)
	report := fixture.report()
	if report.FundedDemandByteCounts[sidecar.WriteP2RankEvacuation] != 300 || report.FundedBacklogByteCounts[sidecar.WriteP2RankEvacuation] != 5000 {
		t.Errorf("funded %v %v", report.FundedDemandByteCounts, report.FundedBacklogByteCounts)
	}
	if report.UnfundedBacklogByteCounts[sidecar.WriteP2RankGc] != 700 {
		t.Errorf("unfunded %v", report.UnfundedBacklogByteCounts)
	}
}

// Close refuses what waits, and nothing is admitted after.
func TestWriteBudgetCloseEndsTheWaits(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{})
	pending := fixture.admitAsync(t.Context(), connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 100})
	fixture.awaitWaits(1)
	p2 := make(chan error, 1)
	go func() {
		_, err := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankGc, ByteCount: 100})
		p2 <- err
	}()
	fixture.awaitWaits(2)
	fixture.client.Close()
	pending.wait(t)
	if !errors.Is(pending.err, ErrWriteBudgetClosed) {
		t.Errorf("P1: %v", pending.err)
	}
	if err := <-p2; !errors.Is(err, ErrWriteBudgetClosed) {
		t.Errorf("P2: %v", err)
	}
	if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 1}); !errors.Is(err, ErrWriteBudgetClosed) {
		t.Errorf("after close: %v", err)
	}
}

// Returns once a timer is pending on clock at exactly at: how a test knows a goroutine has reached the wait it
// arms that timer for, with no sleep. Fails at once when returned closes first, the call that should arm the
// timer having ended without it; returned may be nil.
func awaitBudgetTimerAt(t *testing.T, clock *sidecartest.FakeClock, at time.Time, returned <-chan struct{}) {
	t.Helper()
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-returned:
			t.Fatalf("returned with no timer at %s", at)
		case <-t.Context().Done():
			t.Fatalf("no timer at %s", at)
		}
	}
}

// The end-to-end case's run (e2e-evs-concurrency, run 7: 66 commits, 0 B reported): a process that spends and
// closes within its first interval, before its next report, still reports what it spent, though its host's ctx
// ended first, and the governor's next step counts it. Without Close's report the only one is the first, all
// zeros, and the step counts nothing.
func TestWriteBudgetCloseReportsWhatTheIntervalSpent(t *testing.T) {
	settings := governorTestSettings()
	// weights reread once an hour, so the interval's timer is the only one at its time
	settings.WeightRefreshInterval = time.Hour
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	start := clock.Now()
	governor := NewGovernor("meta-1", settings, &GovernorState{
		Seq:             1,
		TimeMs:          start.Add(-settings.Interval).UnixMilli(),
		BucketByteCount: 720000,
		Calibration:     1,
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, err := NewWriteBudget(ctx, host.ServiceHost(), nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	// the first tick is done once the goroutine waits for the next
	awaitBudgetTimerAt(t, clock, start.Add(settings.Interval), nil)
	reports, err := ReadWriteBudgetReports(t.Context(), host.Redis, "meta-1")
	if err != nil || len(reports) != 1 {
		t.Fatalf("the first reports %v, %v", reports, err)
	}
	governor.Step(clock.Now(), 0, reports)

	// within the first interval's shares: P1 300 and A_U 200, the refill over twice one process
	client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindRemove, 1000)
	networkId := connect.NewId()
	for range 2 {
		grant, err := client.AdmitP1(t.Context(), "meta-1", networkId, sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
		if err != nil {
			t.Fatal(err)
		}
		grant.Close()
	}
	grant, ok, err := client.TryAcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankGc, ByteCount: 50})
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	grant.Close()
	// the host's ctx ends, as taskworker's does before it closes the budget, all within the interval
	cancel()
	client.Close()

	reports, err = ReadWriteBudgetReports(t.Context(), host.Redis, "meta-1")
	if err != nil || len(reports) != 1 || reports[0].ProcessId != client.ProcessId() {
		t.Fatalf("the reports after the close %v, %v", reports, err)
	}
	report := reports[0]
	if report.P0ByteCounts[sidecar.WriteP0KindRemove] != 1000 || report.P1ByteCount != 126 || report.CreditByteCount != 74 || report.UnfundedByteCount != 50 || report.InFlightByteCount != 0 || report.TimeMs != start.UnixMilli() {
		t.Errorf("the last report %+v", report)
	}
	clock.Advance(settings.Interval)
	// measured as priced, so k stays 1
	allowance := governor.Step(clock.Now(), 1176, reports)
	if allowance.P1IssuedByteCount != 200 || allowance.UnfundedIssuedByteCount != 50 || allowance.P0MeasuredByteCount != 1000 {
		t.Errorf("the step after the close counted P1 %d, unfunded P2 %d and P0 %d", allowance.P1IssuedByteCount, allowance.UnfundedIssuedByteCount, allowance.P0MeasuredByteCount)
	}
}

// A close just after a report counts nothing twice: the last report carries the totals since the start, as every
// report does, so the governor's step after the close counts only what was spent since the report it saw, a step
// reading the last report again counts nothing, the issued metric gains each byte once, and a second Close writes
// nothing. The push Close refused waits in no report's queue.
func TestWriteBudgetCloseAfterAReportCountsNothingTwice(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000, UnfundedByteCount: 1000, FundedByteCount: 1000})
	networkId := connect.NewId()
	fixture.client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindRotation, 300)
	grant, err := fixture.client.AdmitP1(t.Context(), "meta-1", networkId, sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
	if err != nil {
		t.Fatal(err)
	}
	grant.Close()
	for _, work := range []*sidecar.WriteP2Work{
		{Rank: sidecar.WriteP2RankGc, ByteCount: 20},
		{Rank: sidecar.WriteP2RankFold, ByteCount: 30, Funded: true},
	} {
		grant, err := fixture.client.AcquireP2(t.Context(), "meta-1", work)
		if err != nil {
			t.Fatal(err)
		}
		grant.Close()
	}
	// the interval's report, which the next step counts: measured as priced, so k stays 1
	fixture.account.tick(t.Context())
	fixture.clock.Advance(fixture.settings.Interval)
	if allowance := fixture.publish(413); allowance.P1IssuedByteCount != 100 || allowance.UnfundedIssuedByteCount != 20 || allowance.FundedIssuedByteCount != 30 || allowance.P0MeasuredByteCount != 300 {
		t.Fatalf("the step after the report counted P1 %d, P2 %d unfunded and %d funded, P0 %d", allowance.P1IssuedByteCount, allowance.UnfundedIssuedByteCount, allowance.FundedIssuedByteCount, allowance.P0MeasuredByteCount)
	}

	// spent after the report, within the tick's share of 300
	grant, err = fixture.client.AdmitP1(t.Context(), "meta-1", networkId, sidecar.WriteCost{ImmediateByteCount: 20, DeferredByteCount: 10})
	if err != nil {
		t.Fatal(err)
	}
	grant.Close()
	fixture.client.IssueP0(t.Context(), "meta-1", sidecar.WriteP0KindRemove, 50)
	waiting, isWaiting := fixture.admitSettled(t.Context(), networkId, sidecar.WriteCost{ImmediateByteCount: 1000})
	if !isWaiting {
		t.Fatalf("a push past the share was decided: %v", waiting.err)
	}
	fixture.client.Close()
	waiting.wait(t)
	if !errors.Is(waiting.err, ErrWriteBudgetClosed) {
		t.Errorf("the waiting push: %v", waiting.err)
	}
	reports, err := ReadWriteBudgetReports(t.Context(), fixture.host.Redis, "meta-1")
	if err != nil || len(reports) != 1 {
		t.Fatalf("the reports after the close %v, %v", reports, err)
	}
	report := reports[0]
	if report.P0ByteCounts[sidecar.WriteP0KindRotation] != 300 || report.P0ByteCounts[sidecar.WriteP0KindRemove] != 50 || report.P1ByteCount != 83 || report.CreditByteCount != 47 || report.UnfundedByteCount != 20 || report.FundedByteCount != 30 || report.P1QueuedByteCount != 0 || report.InFlightByteCount != 0 {
		t.Errorf("the last report %+v", report)
	}
	fixture.host.Redis.ResetOpCounts()
	fixture.client.Close()
	if counts := fixture.host.Redis.OpCounts(); len(counts) != 0 {
		t.Errorf("a second Close made Redis ops: %v", counts)
	}

	fixture.clock.Advance(fixture.settings.Interval)
	if allowance := fixture.publish(0); allowance.P1IssuedByteCount != 30 || allowance.UnfundedIssuedByteCount != 0 || allowance.FundedIssuedByteCount != 0 || allowance.P0MeasuredByteCount != 50 || allowance.P1QueuedByteCount != 0 {
		t.Errorf("the step after the close counted P1 %d, P2 %d unfunded and %d funded, P0 %d, queued %d", allowance.P1IssuedByteCount, allowance.UnfundedIssuedByteCount, allowance.FundedIssuedByteCount, allowance.P0MeasuredByteCount, allowance.P1QueuedByteCount)
	}
	// the last report again, within its ttl
	fixture.clock.Advance(fixture.settings.Interval)
	if allowance := fixture.publish(0); allowance.P1IssuedByteCount != 0 || allowance.UnfundedIssuedByteCount != 0 || allowance.FundedIssuedByteCount != 0 || allowance.P0MeasuredByteCount != 0 {
		t.Errorf("a step reading the last report again counted P1 %d, P2 %d unfunded and %d funded, P0 %d", allowance.P1IssuedByteCount, allowance.UnfundedIssuedByteCount, allowance.FundedIssuedByteCount, allowance.P0MeasuredByteCount)
	}
	metrics := fixture.host.Metrics
	for _, c := range []struct {
		class string
		kind  string
		want  float64
	}{
		{class: "p0", kind: string(sidecar.WriteP0KindRotation), want: 300},
		{class: "p0", kind: string(sidecar.WriteP0KindRemove), want: 50},
		{class: "p1", kind: "", want: 83},
		{class: "p2_unfunded", kind: "", want: 20},
		{class: "p2_funded", kind: "", want: 30},
	} {
		if got := metrics.Value(writeBudgetIssuedMetricName, "meta-1", c.class, c.kind); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.class, c.kind, got, c.want)
		}
	}
}

// Close's report is bounded: with Redis taking its write and never answering, Close returns once
// CloseReportTimeout passes on the host's clock, having written nothing, and the issued metric still gains what
// the process spent.
func TestWriteBudgetCloseReportIsBounded(t *testing.T) {
	fixture := newBudgetFixture(t)
	// shorter than the fake's own request timeout, so the bound that ends the write is Close's
	if sidecartest.DefaultFakeRedisSettings().RequestTimeout <= fixture.settings.CloseReportTimeout {
		t.Fatalf("a close bound of %s", fixture.settings.CloseReportTimeout)
	}
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	grant, err := fixture.client.AdmitP1(t.Context(), "meta-1", connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
	if err != nil {
		t.Fatal(err)
	}
	grant.Close()
	fired, err := fixture.host.Redis.Faults().Add(&sidecartest.FaultPlan{
		Op:         sidecartest.FaultOpRedis,
		KeyPrefix:  writeBudgetKey("meta-1"),
		Result:     sidecartest.Delay,
		Delay:      sidecartest.DelayNeverLands,
		WritesOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		fixture.client.Close()
	}()
	// the write parks before Close can return, which it cannot until the clock moves
	select {
	case <-fired:
	case <-closed:
		t.Fatal("Close returned without writing a report")
	case <-t.Context().Done():
		t.Fatal("Close wrote no report")
	}
	select {
	case <-closed:
		t.Fatal("Close returned while its report went unanswered")
	default:
	}
	fixture.clock.Advance(fixture.settings.CloseReportTimeout)
	select {
	case <-closed:
	case <-t.Context().Done():
		t.Fatal("Close outlived its bound")
	}
	if fieldValues, err := fixture.host.Redis.HashGetAll(t.Context(), writeBudgetKey("meta-1")); err != nil || len(fieldValues) != 0 {
		t.Errorf("Redis holds %v, %v", fieldValues, err)
	}
	if got := fixture.host.Metrics.Value(writeBudgetIssuedMetricName, "meta-1", "p1", ""); got != 63 {
		t.Errorf("p1 issued %v, want 63", got)
	}
}

// The fake Redis with its next allowance read held once armed, as a call that outlives its ctx is: the read says
// it has begun, and goes on only once released.
type budgetHeldReadRedis struct {
	sidecar.Redis
	armed       atomic.Bool
	entered     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
}

// The first allowance read once armed waits for release whatever its ctx, then answers as the fake does, as
// every other read does at once.
func (self *budgetHeldReadRedis) HashGet(ctx context.Context, key string, field string) ([]byte, bool, error) {
	if field == writeBudgetAllowanceField && self.armed.CompareAndSwap(true, false) {
		close(self.entered)
		<-self.release
	}
	return self.Redis.HashGet(ctx, key, field)
}

// Lets the held read go. Safe more than once.
func (self *budgetHeldReadRedis) releaseRead() {
	self.releaseOnce.Do(func() {
		close(self.release)
	})
}

// A process's budget with its goroutines, its interval's tick held in its allowance read, as one stuck in Redis is,
// and Close running beside it, its bound on the clock.
type budgetHeldTickFixture struct {
	t        *testing.T
	settings *WriteBudgetSettings
	clock    *sidecartest.FakeClock
	host     *sidecartest.FakeHost
	redis    *budgetHeldReadRedis
	client   *WriteBudgetClient
	// closed as Close returns
	closed chan struct{}
}

// The budget's first tick done and a P1 admission within its first share, then the next tick held and Close
// waiting, neither the tick nor the bound let go.
func newBudgetHeldTickFixture(t *testing.T) *budgetHeldTickFixture {
	settings := governorTestSettings()
	settings.WeightRefreshInterval = time.Hour
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	redis := &budgetHeldReadRedis{Redis: host.Redis, entered: make(chan struct{}), release: make(chan struct{})}
	serviceHost := host.ServiceHost()
	serviceHost.Redis = redis
	start := clock.Now()
	client, err := NewWriteBudget(t.Context(), serviceHost, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	// first at cleanup: a test that stopped early lets the tick go, so neither Close waits on it
	t.Cleanup(redis.releaseRead)
	awaitBudgetTimerAt(t, clock, start.Add(settings.Interval), nil)
	grant, err := client.AdmitP1(t.Context(), "meta-1", connect.NewId(), sidecar.WriteCost{ImmediateByteCount: 63, DeferredByteCount: 37})
	if err != nil {
		t.Fatal(err)
	}
	grant.Close()
	redis.armed.Store(true)
	clock.Advance(settings.Interval)
	select {
	case <-redis.entered:
	case <-t.Context().Done():
		t.Fatal("the interval's tick read no allowance")
	}
	fixture := &budgetHeldTickFixture{
		t:        t,
		settings: settings,
		clock:    clock,
		host:     host,
		redis:    redis,
		client:   client,
		closed:   make(chan struct{}),
	}
	go func() {
		defer close(fixture.closed)
		client.Close()
	}()
	// Close has armed its bound, so it waits for the tick or the bound from here; it cannot return before it arms it
	awaitBudgetTimerAt(t, clock, clock.Now().Add(settings.CloseReportTimeout), fixture.closed)
	select {
	case <-fixture.closed:
		t.Fatal("Close returned beside a tick still running")
	default:
	}
	if p1ByteCount := fixture.reportedP1ByteCount(); p1ByteCount != 0 {
		t.Fatalf("Close reported %d B while the tick ran", p1ByteCount)
	}
	return fixture
}

// The P1 the process's report in Redis holds.
func (self *budgetHeldTickFixture) reportedP1ByteCount() int64 {
	self.t.Helper()
	reports, err := ReadWriteBudgetReports(self.t.Context(), self.host.Redis, "meta-1")
	if err != nil || len(reports) != 1 || reports[0].ProcessId != self.client.ProcessId() {
		self.t.Fatalf("reports %v, %v", reports, err)
	}
	return reports[0].P1ByteCount
}

// Returns once ch closes.
func (self *budgetHeldTickFixture) await(ch chan struct{}, what string) {
	self.t.Helper()
	select {
	case <-ch:
	case <-self.t.Context().Done():
		self.t.Fatalf("%s never ended", what)
	}
}

// Close writes its report only once the goroutine that ticks has returned, so no interval's report, computed
// before the close, lands after the last: while the tick runs Close writes nothing, and once it ends Close's report
// holds what the process spent.
func TestWriteBudgetCloseReportsOnceTheTickHasEnded(t *testing.T) {
	fixture := newBudgetHeldTickFixture(t)
	fixture.redis.releaseRead()
	fixture.await(fixture.closed, "Close")
	fixture.await(fixture.client.accountsDone, "the ticking goroutine")
	if p1ByteCount := fixture.reportedP1ByteCount(); p1ByteCount != 63 {
		t.Errorf("the last report holds P1 %d, want 63", p1ByteCount)
	}
}

// A tick that outlives Close's bound leaves Close writing nothing: Close returns at its bound, and the tick, let go
// after it, finds the account closed and writes nothing either. The process's last interval is lost, as a killed
// process's is, and nothing stale lands after a last report.
func TestWriteBudgetCloseWritesNothingPastItsBoundBesideATick(t *testing.T) {
	fixture := newBudgetHeldTickFixture(t)
	fixture.clock.Advance(fixture.settings.CloseReportTimeout)
	fixture.await(fixture.closed, "Close")
	if p1ByteCount := fixture.reportedP1ByteCount(); p1ByteCount != 0 {
		t.Errorf("Close past its bound reported P1 %d", p1ByteCount)
	}
	fixture.redis.releaseRead()
	fixture.await(fixture.client.accountsDone, "the ticking goroutine")
	if p1ByteCount := fixture.reportedP1ByteCount(); p1ByteCount != 0 {
		t.Errorf("the tick past the close reported P1 %d", p1ByteCount)
	}
}

// What the interface refuses: a cost below zero, no network, a cluster with no account, an invalid
// rank.
func TestWriteBudgetRefusesBadCalls(t *testing.T) {
	fixture := newBudgetFixture(t)
	fixture.setPools(&WriteBudgetShare{P1ByteCount: 1000})
	if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", connect.NewId(), sidecar.WriteCost{ImmediateByteCount: -1}); !errors.Is(err, sidecar.ErrWriteCost) {
		t.Errorf("negative: %v", err)
	}
	if _, err := fixture.client.AdmitP1(t.Context(), "meta-1", connect.Id{}, sidecar.WriteCost{}); !errors.Is(err, ErrWriteBudgetNetwork) {
		t.Errorf("no network: %v", err)
	}
	if _, err := fixture.client.AdmitP1(t.Context(), "seg-1", connect.NewId(), sidecar.WriteCost{}); !errors.Is(err, ErrWriteBudgetCluster) {
		t.Errorf("segment cluster: %v", err)
	}
	if _, err := fixture.client.AcquireP2(t.Context(), "meta-1", &sidecar.WriteP2Work{Rank: 99}); !errors.Is(err, sidecar.ErrWriteCost) {
		t.Errorf("rank: %v", err)
	}
}

// The process's own goroutine ticks at once and then every interval on the host's clock.
func TestWriteBudgetRunsOnTheHostsClock(t *testing.T) {
	ctx := t.Context()
	settings := governorTestSettings()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(ctx, clock, nil, nil, nil)
	client, err := NewWriteBudget(ctx, host.ServiceHost(), nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	// both goroutines parked on the clock: the first tick is done
	if err := clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	reports, err := ReadWriteBudgetReports(ctx, host.Redis, "meta-1")
	if err != nil || len(reports) != 1 || reports[0].ProcessId != client.ProcessId() {
		t.Fatalf("reports %v, %v", reports, err)
	}
	if violations := host.Redis.Violations(); len(violations) != 0 {
		t.Errorf("Redis violations %v", violations)
	}
}

// Every write on a metadata cluster needs a class a budget gave its ctx; the segment cluster and reads
// do not.
func TestBudgetedBlobsRefusesAnUnbudgetedWrite(t *testing.T) {
	fixture := newBudgetFixture(t)
	blobs := NewBudgetedBlobs(fixture.host.Blobs)
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := cluster.PutIfNoneMatch(ctx, "place/r/_", []byte("x"), nil); !errors.Is(err, ErrWriteUnbudgeted) || !errors.Is(err, sidecar.ErrBlobPutOptions) {
		t.Errorf("unclassed put: %v", err)
	}
	if err := cluster.Delete(ctx, "place/r/_"); !errors.Is(err, ErrWriteUnbudgeted) {
		t.Errorf("unclassed delete: %v", err)
	}
	if _, err := cluster.Head(ctx, "place/r/_"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Errorf("the refused put wrote: %v", err)
	}
	p0 := fixture.client.IssueP0(ctx, "meta-1", sidecar.WriteP0KindLifecycle, 9216)
	if _, err := cluster.PutIfNoneMatch(p0, "place/r/_", []byte("x"), nil); err != nil {
		t.Errorf("P0 put: %v", err)
	}
	segment, err := blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	sum := [32]byte{}
	if _, err := segment.PutStream(ctx, "seg/r/x", bytes.NewReader(nil), 0, sum[:]); errors.Is(err, ErrWriteUnbudgeted) {
		t.Error("the segment cluster asked for a budget")
	}
	if ids := blobs.MetadataClusterIds(); len(ids) != 1 || ids[0] != "meta-1" {
		t.Errorf("ids %v", ids)
	}
}
