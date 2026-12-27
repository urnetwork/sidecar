package evsservice

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A gate on a fake Quota whose reads the test drives.
type quotaGateFixture struct {
	t     *testing.T
	ctx   context.Context
	clock *sidecartest.FakeClock
	host  *sidecartest.FakeHost
	gate  *QuotaGate
}

func newQuotaGateFixture(t *testing.T) *quotaGateFixture {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(governorTestStart())
	host := sidecartest.NewFakeHost(ctx, clock, nil, nil, nil)
	gate, err := newQuotaGate(ctx, host.ServiceHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.Close)
	return &quotaGateFixture{t: t, ctx: ctx, clock: clock, host: host, gate: gate}
}

// The network over its storage limit, exactly at it, as api's list says, read by the gate.
func (self *quotaGateFixture) atLimit(networkId connect.Id) *sidecar.QuotaRefusal {
	refusal := &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 1000, Used: 1000, Upgrade: true}
	self.host.Quota.SetStorageRefusal(networkId, refusal)
	self.gate.refresh(self.ctx)
	return refusal
}

// The network spent, read by the gate.
func (self *quotaGateFixture) spent(networkId connect.Id) *sidecar.QuotaRefusal {
	refusal := &sidecar.QuotaRefusal{LimitKey: "transfer", Limit: 0, Used: 0, Upgrade: true}
	self.host.Quota.SetSpentRefusal(networkId, refusal)
	self.gate.refresh(self.ctx)
	return refusal
}

// Every push kind of FS-47's gate clauses, with whether it passes at the limit and while spent.
func quotaGateKinds(networkId connect.Id) []struct {
	name   string
	push   *QuotaPush
	passes bool
} {
	flag := func(flags ...protocol.EvsPushFlag) uint32 {
		var all uint32
		for _, f := range flags {
			all |= uint32(f)
		}
		return all
	}
	return []struct {
		name   string
		push   *QuotaPush
		passes bool
	}{
		{name: "a 1-byte ordinary push", push: &QuotaPush{NetworkId: networkId, InlineRecordCount: 1}, passes: false},
		{name: "an ordinary push with a segment", push: &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}, passes: false},
		{name: "a push adding no payload", push: &QuotaPush{NetworkId: networkId}, passes: true},
		{name: "DELETE", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_DELETE)}, passes: true},
		{name: "CONSUME", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_CONSUME)}, passes: true},
		{name: "ERASE", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_ERASE)}, passes: true},
		{name: "BASE", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_BASE)}, passes: true},
		{name: "PATH_EPOCH", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH)}, passes: true},
		{name: "a maintenance push naming a new segment", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_BASE), NewSegmentCount: 1}, passes: false},
		{name: "a CUT and its staged record", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_CUT), InlineRecordCount: 1}, passes: true},
		{name: "a CLOSURE with its payload", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_CLOSURE), NewSegmentCount: 2, InlineRecordCount: 1}, passes: true},
		{name: "a DROP uploading nothing", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_DROP), InlineRecordCount: 1}, passes: true},
		{name: "a DROP needing an upload", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_DROP), NewSegmentCount: 1}, passes: true},
		{name: "a DROP uploading more than it replaces", push: &QuotaPush{NetworkId: networkId, Flags: flag(protocol.EvsPushFlag_EVS_PUSH_DROP), NewSegmentCount: 1, DropGrows: true}, passes: false},
		{name: "a repo's deletion or restore", push: &QuotaPush{NetworkId: networkId, Lifecycle: true}, passes: true},
		{name: "a config push", push: &QuotaPush{NetworkId: networkId, Authorization: true, InlineRecordCount: 3}, passes: true},
	}
}

// Under the limit and not spent, every kind passes; another network's state is not this one's.
func TestQuotaGateAcceptsEverythingUnderTheLimit(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	fixture.atLimit(connect.NewId())
	for _, kind := range quotaGateKinds(networkId) {
		if refusal := fixture.gate.CheckPush(kind.push); refusal != nil {
			t.Errorf("%s refused under the limit: %+v", kind.name, refusal)
		}
	}
	if refusal := fixture.gate.CheckUpload(networkId, false, false); refusal != nil {
		t.Errorf("an upload refused under the limit: %+v", refusal)
	}
}

func TestQuotaGateOverLimitEveryCheck(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	settings := DefaultQuotaGateSettings()
	settings.OverLimitEveryCheck = true
	gate, err := newQuotaGate(fixture.ctx, fixture.host.ServiceHost(), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	networkId := connect.Id(testId("network"))
	gate.refresh(fixture.ctx)
	push := &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}
	if refusal := gate.CheckPush(push); refusal != nil {
		t.Fatalf("refused below the cap: %+v", refusal)
	}
	want := &sidecar.QuotaRefusal{LimitKey: "store_cap", Used: 100, Limit: 100}
	fixture.host.Quota.SetStorageRefusal(networkId, want)
	for _, refusal := range []*sidecar.QuotaRefusal{gate.CheckPush(push), gate.CheckUpload(networkId, false, false)} {
		if refusal == nil || *refusal != *want {
			t.Fatalf("a changed cap returned %+v, want %+v", refusal, want)
		}
	}
	fixture.host.Quota.SetStorageRefusal(networkId, nil)
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpHost, KeyPrefix: "quota.OverLimit", Result: sidecartest.FailBeforeApply,
	}); err != nil {
		t.Fatal(err)
	}
	if refusal := gate.CheckUpload(networkId, false, false); refusal == nil || *refusal != *want {
		t.Fatalf("a failed read discarded the last refusal: %+v", refusal)
	}
	if refusal := gate.CheckPush(push); refusal != nil {
		t.Fatalf("refused after lifting the cap: %+v", refusal)
	}
	fixture.host.Quota.SetSpentRefusal(networkId, &sidecar.QuotaRefusal{LimitKey: "transfer"})
	if _, refusal := gate.CheckRead(networkId, connect.Id(testId("another network"))); refusal == nil || refusal.LimitKey != "transfer" {
		t.Fatalf("a spent network's cross-network read got %+v", refusal)
	}
	fixture.host.Quota.SetSpentRefusal(networkId, nil)
	if gate.Spent(networkId) {
		t.Fatal("the network stayed spent after its balance changed")
	}
}

// FS-47's gate clauses at the exact storage limit and while spent: maintenance, config and re-seed pass, and
// new payload is refused with the list's own refusal.
func TestQuotaGateRefusesNewPayloadAtTheLimitAndSpent(t *testing.T) {
	for _, state := range []string{"at the limit", "spent"} {
		fixture := newQuotaGateFixture(t)
		networkId := connect.NewId()
		var want *sidecar.QuotaRefusal
		if state == "spent" {
			want = fixture.spent(networkId)
		} else {
			want = fixture.atLimit(networkId)
		}
		for _, kind := range quotaGateKinds(networkId) {
			refusal := fixture.gate.CheckPush(kind.push)
			switch {
			case kind.passes && refusal != nil:
				t.Errorf("%s: %s refused", state, kind.name)
			case !kind.passes && refusal == nil:
				t.Errorf("%s: %s passed", state, kind.name)
			case !kind.passes && *refusal != *want:
				t.Errorf("%s: %s refused with %+v, want %+v", state, kind.name, refusal, want)
			}
		}
		if refusal := fixture.gate.CheckUpload(networkId, false, false); refusal == nil || *refusal != *want {
			t.Errorf("%s: a plain segment upload got %+v", state, refusal)
		}
		if refusal := fixture.gate.CheckUpload(networkId, true, false); refusal != nil {
			t.Errorf("%s: a re-seed upload refused", state)
		}
	}
}

// The list is reread every interval: a network over its limit is refused at the next read, and one back under
// passes at the next; a read that fails keeps the last list.
func TestQuotaGateFollowsTheListOnItsInterval(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(governorTestStart())
	faults := sidecartest.NewFaultQueue()
	host := sidecartest.NewFakeHost(ctx, clock, faults, nil, nil)
	gate, err := NewQuotaGate(ctx, host.ServiceHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.Close)
	networkId := connect.NewId()
	interval := DefaultQuotaGateSettings().OverLimitInterval
	// each read ends by arming the next interval's timer, which says the read is done
	awaitRead := func() {
		t.Helper()
		next := clock.Now().Add(interval)
		for {
			pending, added := clock.WatchTimers()
			if slices.ContainsFunc(pending, func(at time.Time) bool { return at.Equal(next) }) {
				return
			}
			select {
			case <-added:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	awaitRead()
	upload := &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}
	if gate.CheckPush(upload) != nil {
		t.Fatal("refused before the list said so")
	}
	host.Quota.SetStorageRefusal(networkId, &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 1, Used: 1})
	if gate.CheckPush(upload) != nil {
		t.Fatal("refused before the gate read the list")
	}
	clock.Advance(interval)
	awaitRead()
	if gate.CheckPush(upload) == nil {
		t.Fatal("admitted an interval after the list named the network")
	}
	// api unreachable: the last list stands
	if _, err := faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpHost, KeyPrefix: "quota.OverLimit", Result: sidecartest.FailBeforeApply, Repeat: -1}); err != nil {
		t.Fatal(err)
	}
	host.Quota.SetStorageRefusal(networkId, nil)
	clock.Advance(interval)
	awaitRead()
	if gate.CheckPush(upload) == nil {
		t.Fatal("a failed read dropped the last list")
	}
}

// FS-47's closure clauses: at the limit a closure upload over 1,088 KiB is refused as any upload is; within it,
// an eraser's own 60 a minute and its daily allowance answer 429 with retry_after_ms, the allowance's at the next
// 00:00 UTC; no eraser spends another's; below the limit nothing is counted.
func TestQuotaGateChargesClosureUploadsAtTheLimit(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	eraser := connect.NewId()
	other := connect.NewId()
	fixture.host.Quota.SetLimits(networkId, &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{
		"evs_closure_uploads_per_s":   4,
		"evs_closure_uploads_per_min": 60,
		// a day's allowance set below the floor reads the floor
		"evs_closure_bytes_per_day": 1,
		"evs_closure_bytes_floor":   4 * 1024 * 1024,
	}})
	charge := func(sidecarId connect.Id, byteCount int64) *sidecar.QuotaRefusal {
		t.Helper()
		refusal, err := fixture.gate.ChargeClosure(fixture.ctx, networkId, sidecarId, byteCount, connect.NewId())
		if err != nil {
			t.Fatal(err)
		}
		return refusal
	}
	// below the limit: ordinary payload, nothing counted
	for range 10 {
		if refusal := charge(eraser, 1088*1024); refusal != nil {
			t.Fatalf("below the limit: %+v", refusal)
		}
	}
	limit := fixture.atLimit(networkId)
	if refusal := charge(eraser, 1088*1024+1); refusal == nil || *refusal != *limit {
		t.Fatalf("an oversized closure upload got %+v", refusal)
	}
	// the floor of 4 MiB holds 3 full re-keys and change; the 4th full one passes the day's allowance
	for i := range 3 {
		if refusal := charge(eraser, 1088*1024); refusal != nil {
			t.Fatalf("closure upload %d refused: %+v", i, refusal)
		}
		fixture.clock.Advance(time.Second)
	}
	refusal := charge(eraser, 1088*1024)
	if refusal == nil || refusal.LimitKey != "evs_closure_bytes_per_day" {
		t.Fatalf("past the allowance: %+v", refusal)
	}
	now := fixture.clock.Now().UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	if wait := time.Duration(refusal.RetryAfterMs) * time.Millisecond; wait < midnight.Sub(now)-time.Second || midnight.Sub(now) < wait {
		t.Fatalf("retry after %s, want the next 00:00 UTC, %s away", wait, midnight.Sub(now))
	}
	// another eraser's allowance is its own
	if refusal := charge(other, 1088*1024); refusal != nil {
		t.Fatalf("the other eraser was refused: %+v", refusal)
	}
	// a CLOSURE push's inline records spend the same allowance
	inline, err := fixture.gate.ChargeClosureRecords(fixture.ctx, networkId, eraser, 1024*1024, connect.NewId())
	if err != nil || inline == nil {
		t.Fatalf("records past the allowance: %+v %v", inline, err)
	}
}

// A drop's own uploads at the limit, in a grace and while spent: they count on the network's day, 1 GiB as the plans set
// it, whoever of its devices sends them; the next one past it is refused with when it goes on, the next 00:00 UTC, and
// passes then. A retry of one upload counts once, and below the limit nothing is counted. What the upload was let in
// for is a DROP push alone: an ordinary push that names it is refused as any is.
func TestQuotaGateChargesADropsUploadsAtTheLimit(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	for _, state := range []string{"at the limit", "in a grace", "spent"} {
		fixture := newQuotaGateFixture(t)
		networkId := connect.NewId()
		fixture.host.Quota.SetLimits(networkId, &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{"evs_drop_upload_bytes_per_day": gib}})
		charge := func(byteCount int64, debitId connect.Id) *sidecar.QuotaRefusal {
			t.Helper()
			refusal, err := fixture.gate.ChargeDropUpload(fixture.ctx, networkId, byteCount, debitId)
			if err != nil {
				t.Fatal(err)
			}
			return refusal
		}
		if refusal := charge(2*gib, connect.NewId()); refusal != nil {
			t.Fatalf("below the limit: %+v", refusal)
		}
		var limit *sidecar.QuotaRefusal
		switch state {
		case "spent":
			limit = fixture.spent(networkId)
		case "in a grace":
			limit = fixture.inGrace(networkId, sidecar.QuotaGraceKindChosen, nil)
		default:
			limit = fixture.atLimit(networkId)
		}
		retried := connect.NewId()
		for range 3 {
			if refusal := charge(gib-1, retried); refusal != nil {
				t.Fatalf("%s: within the allowance: %+v", state, refusal)
			}
		}
		if refusal := charge(1, connect.NewId()); refusal != nil {
			t.Fatalf("%s: the allowance's last byte: %+v", state, refusal)
		}
		now := fixture.clock.Now()
		dayEnd := sidecar.QuotaRateWindowUtcDay.End(sidecar.QuotaRateWindowUtcDay.Index(now))
		want := sidecar.QuotaRefusal{LimitKey: "evs_drop_upload_bytes_per_day", Limit: gib, Used: gib, RetryAfterMs: sidecar.QuotaRetryAfterMs(now, dayEnd)}
		if refusal := charge(1, connect.NewId()); refusal == nil || *refusal != want {
			t.Fatalf("%s: past the allowance: %+v, want %+v", state, refusal, want)
		}
		if refusal := charge(-1, connect.NewId()); refusal == nil || *refusal != *limit {
			t.Fatalf("%s: no size: %+v", state, refusal)
		}

		uploaded := &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}
		if refusal := fixture.gate.CheckPush(uploaded); refusal == nil || *refusal != *limit {
			t.Fatalf("%s: an ordinary push naming a drop's upload: %+v", state, refusal)
		}
		uploaded.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_DROP)
		if refusal := fixture.gate.CheckPush(uploaded); refusal != nil {
			t.Fatalf("%s: the drop itself: %+v", state, refusal)
		}
		if refusal := fixture.gate.CheckUpload(networkId, false, false); refusal == nil {
			t.Fatalf("%s: an upload with no mark passed", state)
		}

		fixture.clock.AdvanceTo(dayEnd)
		if refusal := charge(gib, connect.NewId()); refusal != nil {
			t.Fatalf("%s: the next day: %+v", state, refusal)
		}
	}
}

// Without a row in the plans' limits a full network's drops still upload one whole segment a day, never none.
func TestQuotaGateADropsUploadsHaveALeastAllowance(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	fixture.host.Quota.SetLimits(networkId, &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{}})
	fixture.atLimit(networkId)
	if refusal, err := fixture.gate.ChargeDropUpload(fixture.ctx, networkId, evsSegmentMaxByteCount, connect.NewId()); err != nil || refusal != nil {
		t.Fatalf("one whole segment: %+v, %v", refusal, err)
	}
	if refusal, err := fixture.gate.ChargeDropUpload(fixture.ctx, networkId, 1, connect.NewId()); err != nil || refusal == nil {
		t.Fatalf("a byte more: %+v, %v", refusal, err)
	}
}

// An eraser's own 60 uploads a minute, at the limit: the 61st within the minute is refused 429.
func TestQuotaGateHoldsAnErasersSixtyAMinute(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	eraser := connect.NewId()
	fixture.host.Quota.SetLimits(networkId, &sidecar.QuotaLimits{Tier: "team", Limits: map[string]int64{
		"evs_closure_uploads_per_s":   100,
		"evs_closure_uploads_per_min": 60,
		"evs_closure_bytes_per_day":   1024 * 1024 * 1024,
		"evs_closure_bytes_floor":     4 * 1024 * 1024,
	}})
	fixture.atLimit(networkId)
	start := fixture.clock.Now()
	refusedAt := -1
	for i := range 61 {
		refusal, err := fixture.gate.ChargeClosure(fixture.ctx, networkId, eraser, 1024, connect.NewId())
		if err != nil {
			t.Fatal(err)
		}
		if refusal != nil {
			refusedAt = i
			if refusal.RetryAfterMs == 0 {
				t.Fatalf("a rate refusal with no retry_after_ms: %+v", refusal)
			}
			break
		}
		fixture.clock.Advance(500 * time.Millisecond)
	}
	if refusedAt != 60 || time.Minute <= fixture.clock.Now().Sub(start) {
		t.Fatalf("refused at upload %d", refusedAt)
	}
}

// The network in a downgrade's grace of kind, its payload refusal and its mail refusal as api's list gives them,
// read by the gate.
func (self *quotaGateFixture) inGrace(networkId connect.Id, kind string, mailRefusal *sidecar.QuotaRefusal) *sidecar.QuotaRefusal {
	refusal := &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 0, Used: 4096, Upgrade: true}
	self.host.Quota.SetGrace(networkId, &sidecar.QuotaGrace{
		Kind:        kind,
		EndTime:     self.clock.Now().Add(90 * 24 * time.Hour),
		Refusal:     refusal,
		MailRefusal: mailRefusal,
	})
	self.gate.refresh(self.ctx)
	return refusal
}

// A mail deposit's push: a DEPOSIT ref in a mail repo adding a segment and a record.
func quotaGateMailDeposit(networkId connect.Id) *QuotaPush {
	return &QuotaPush{NetworkId: networkId, NewSegmentCount: 1, InlineRecordCount: 1, MailDeposit: true}
}

// FS-136's evs clause, §20.7's downgrade row: in either grace the hosted store is read-only whatever
// enforce_sidecar_limits says. Payload-adding pushes and uploads are refused with the grace's refusal, as at the limit,
// and every kind the limit passes still passes; ingest's pushes, the outbox and sent copies, no deposits, are refused.
func TestQuotaGateGraceRefusesPayloadWhateverTheSwitch(t *testing.T) {
	for _, kind := range []string{sidecar.QuotaGraceKindLapse, sidecar.QuotaGraceKindChosen, ""} {
		for _, enforced := range []bool{false, true} {
			fixture := newQuotaGateFixture(t)
			fixture.host.Quota.SetEnforced(enforced)
			networkId := connect.NewId()
			refusal := fixture.inGrace(networkId, kind, nil)
			for _, c := range quotaGateKinds(networkId) {
				got := fixture.gate.CheckPush(c.push)
				if c.passes && got != nil {
					t.Errorf("%q enforced %t: %s refused: %+v", kind, enforced, c.name, got)
				}
				if !c.passes && (got == nil || *got != *refusal) {
					t.Errorf("%q enforced %t: %s got %+v, want %+v", kind, enforced, c.name, got, refusal)
				}
			}
			// an ingest push into the mailbox's file-mode ref, an outbox write, a sent copy: no deposit
			ingest := &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}
			if got := fixture.gate.CheckPush(ingest); got == nil || *got != *refusal {
				t.Errorf("%q enforced %t: a non-deposit push into a mail repo got %+v", kind, enforced, got)
			}
			if got := fixture.gate.CheckUpload(networkId, false, false); got == nil || *got != *refusal {
				t.Errorf("%q enforced %t: an upload got %+v", kind, enforced, got)
			}
			if !fixture.gate.Over(networkId) {
				t.Errorf("%q enforced %t: a grace is not over", kind, enforced)
			}
			// a read by a network in a grace is no spent read: its own and another's pass
			if _, readRefusal := fixture.gate.CheckRead(networkId, connect.NewId()); readRefusal != nil {
				t.Errorf("%q enforced %t: a read refused: %+v", kind, enforced, readRefusal)
			}
		}
	}
	// a grace whose row carries no refusal still refuses payload (fails closed)
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	fixture.host.Quota.SetGrace(networkId, &sidecar.QuotaGrace{Kind: sidecar.QuotaGraceKindChosen})
	fixture.gate.refresh(fixture.ctx)
	if got := fixture.gate.CheckPush(&QuotaPush{NetworkId: networkId, NewSegmentCount: 1}); got == nil || !got.Upgrade {
		t.Errorf("a grace with no refusal: %+v", got)
	}
}

// The order storage, grace, spent: a network over its own limit answers the storage refusal, one in a grace the
// grace's before its spent one.
func TestQuotaGateGraceRefusalOrder(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	push := &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}
	spent := fixture.spent(networkId)
	grace := fixture.inGrace(networkId, sidecar.QuotaGraceKindLapse, nil)
	if got := fixture.gate.CheckPush(push); got == nil || *got != *grace || *got == *spent {
		t.Fatalf("grace before spent: %+v", got)
	}
	limit := fixture.atLimit(networkId)
	if got := fixture.gate.CheckPush(push); got == nil || *got != *limit {
		t.Fatalf("storage before grace: %+v", got)
	}
}

// D-MAIL-20, D-MAIL-21: a lapse's grace, its kind lapse or not yet known, takes a mail deposit's push and its segment
// upload while MailRefusal is nil, whatever the storage and spent lists say; a vault's or record's deposit is no mail.
func TestQuotaGateGraceLapseMailDepositWithinRoom(t *testing.T) {
	for _, kind := range []string{sidecar.QuotaGraceKindLapse, ""} {
		fixture := newQuotaGateFixture(t)
		networkId := connect.NewId()
		fixture.spent(networkId)
		refusal := fixture.inGrace(networkId, kind, nil)
		if got := fixture.gate.CheckPush(quotaGateMailDeposit(networkId)); got != nil {
			t.Errorf("%q: a mail deposit within the room refused: %+v", kind, got)
		}
		if got := fixture.gate.CheckUpload(networkId, false, true); got != nil {
			t.Errorf("%q: a mail repo's upload within the room refused: %+v", kind, got)
		}
		notMail := quotaGateMailDeposit(networkId)
		notMail.MailDeposit = false
		if got := fixture.gate.CheckPush(notMail); got == nil || *got != *refusal {
			t.Errorf("%q: a vault deposit got %+v", kind, got)
		}
	}
	for _, c := range []struct {
		kind  protocol.RepoKind
		inbox protocol.RepoInbox
		mail  bool
	}{
		{protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoInbox_REPO_INBOX_NONE, true},
		{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_GROUP, true},
		{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_ADMIN, true},
		{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_NONE, false},
		{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_TEAM, false},
		{protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoInbox_REPO_INBOX_GROUP, false},
		{protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoInbox_REPO_INBOX_ADMIN, false},
	} {
		if got := QuotaMailDeposit(uint32(protocol.EvsRefKind_EVS_REF_DEPOSIT), c.kind, c.inbox); got != c.mail {
			t.Errorf("a deposit into %s inbox %s: mail %t", c.kind, c.inbox, got)
		}
		if QuotaMailDeposit(uint32(protocol.EvsRefKind_EVS_REF_OWNED), c.kind, c.inbox) {
			t.Errorf("an owned ref in %s is a deposit", c.kind)
		}
	}
}

// Past the paid limit a lapse refuses a mail deposit with MailRefusal, which no retry-after carries, so the sender's
// retries wait; once the room returns the deposit passes.
func TestQuotaGateGraceLapseMailPastRoomWaits(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	paid := &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 1 << 40, Used: 1 << 40, Upgrade: true}
	fixture.inGrace(networkId, sidecar.QuotaGraceKindLapse, paid)
	if got := fixture.gate.CheckPush(quotaGateMailDeposit(networkId)); got == nil || *got != *paid || got.RetryAfterMs != 0 {
		t.Fatalf("past the paid limit: %+v", got)
	}
	if got := fixture.gate.CheckUpload(networkId, false, true); got == nil || *got != *paid {
		t.Fatalf("an upload past the paid limit: %+v", got)
	}
	fixture.inGrace(networkId, sidecar.QuotaGraceKindLapse, nil)
	if got := fixture.gate.CheckPush(quotaGateMailDeposit(networkId)); got != nil {
		t.Fatalf("the room back: %+v", got)
	}
}

// A chosen downgrade's grace refuses mail deposits with its Refusal, its MailRefusal what it may be.
func TestQuotaGateGraceChosenRefusesMail(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	refusal := fixture.inGrace(networkId, sidecar.QuotaGraceKindChosen, nil)
	if got := fixture.gate.CheckPush(quotaGateMailDeposit(networkId)); got == nil || *got != *refusal {
		t.Fatalf("a chosen downgrade's mail deposit got %+v", got)
	}
	if got := fixture.gate.CheckUpload(networkId, false, true); got == nil || *got != *refusal {
		t.Fatalf("a chosen downgrade's mail upload got %+v", got)
	}
	// a deposit that adds no payload, a CONSUME of it, passes
	consume := &QuotaPush{NetworkId: networkId, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME), MailDeposit: true}
	if got := fixture.gate.CheckPush(consume); got != nil {
		t.Fatalf("a CONSUME in a chosen grace: %+v", got)
	}
}

// An erasure's CLOSURE in a grace is charged as at the limit: an oversized upload refused with the grace's refusal,
// the rest counted on the eraser's allowance, and its records on the same allowance.
func TestQuotaGateGraceClosureAsAtTheLimit(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	eraser := connect.NewId()
	fixture.host.Quota.SetLimits(networkId, &sidecar.QuotaLimits{Tier: "community", Limits: map[string]int64{
		"evs_closure_uploads_per_s":   4,
		"evs_closure_uploads_per_min": 60,
		"evs_closure_bytes_per_day":   1,
		"evs_closure_bytes_floor":     2 * 1024 * 1024,
	}})
	refusal := fixture.inGrace(networkId, sidecar.QuotaGraceKindChosen, nil)
	charge := func(byteCount int64) *sidecar.QuotaRefusal {
		t.Helper()
		got, err := fixture.gate.ChargeClosure(fixture.ctx, networkId, eraser, byteCount, connect.NewId())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := charge(sidecar.QuotaClosureUploadMaxByteCount + 1); got == nil || *got != *refusal {
		t.Fatalf("an oversized closure upload got %+v", got)
	}
	if got := charge(1024 * 1024); got != nil {
		t.Fatalf("a closure upload within the allowance: %+v", got)
	}
	fixture.clock.Advance(time.Second)
	if got := charge(1024*1024 + 1); got == nil || got.LimitKey != "evs_closure_bytes_per_day" {
		t.Fatalf("past the allowance: %+v", got)
	}
	records, err := fixture.gate.ChargeClosureRecords(fixture.ctx, networkId, eraser, 1024*1024+1, connect.NewId())
	if err != nil || records == nil {
		t.Fatalf("records past the allowance: %+v %v", records, err)
	}
	// the CLOSURE push itself passes
	closure := &QuotaPush{NetworkId: networkId, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE), NewSegmentCount: 1, InlineRecordCount: 1}
	if got := fixture.gate.CheckPush(closure); got != nil {
		t.Fatalf("a CLOSURE push refused: %+v", got)
	}
}

// A re-seed upload, and the migration's re-seed and lifecycle pushes, pass in either grace.
func TestQuotaGateGraceReseedUploadPasses(t *testing.T) {
	for _, kind := range []string{sidecar.QuotaGraceKindLapse, sidecar.QuotaGraceKindChosen} {
		fixture := newQuotaGateFixture(t)
		networkId := connect.NewId()
		fixture.inGrace(networkId, kind, &sidecar.QuotaRefusal{LimitKey: "storage", Upgrade: true})
		for _, mailRepo := range []bool{false, true} {
			if got := fixture.gate.CheckUpload(networkId, true, mailRepo); got != nil {
				t.Errorf("%s: a re-seed upload refused: %+v", kind, got)
			}
		}
		if got := fixture.gate.CheckPush(&QuotaPush{NetworkId: networkId, Lifecycle: true, NewSegmentCount: 3}); got != nil {
			t.Errorf("%s: a re-seed push refused: %+v", kind, got)
		}
	}
}

// A GkmAuthView that answers one repo row; its other methods are never called here.
type quotaGateRepoView struct {
	sidecar.GkmAuthView
	repoId sidecar.Id
	row    *protocol.AclRepo
}

func (self *quotaGateRepoView) Repo(repoId sidecar.Id) *protocol.AclRepo {
	if repoId != self.repoId {
		return nil
	}
	return self.row
}

// 5c's classification (D-MAIL-21): a push is a mail deposit only to a DEPOSIT ref in a repo the state projects as a
// MAILBOX or a general repo with a GROUP or ADMIN inbox; so in a lapse's grace only such a push passes, and one into
// any other repo, or with no state, is refused as payload.
func TestCheckStorageLimitMailDepositOnlyIntoMailRepos(t *testing.T) {
	quota := newQuotaGateFixture(t)
	networkId := testId("grace network")
	repoId := testId("grace repo")
	refusal := quota.inGrace(connect.Id(networkId), sidecar.QuotaGraceKindLapse, nil)
	viewOf := func(refKind protocol.EvsRefKind, row *protocol.AclRepo) *PushView {
		view := &PushView{
			RepoId:    repoId,
			Statement: &sidecar.EvsStatement{Push: &protocol.EvsPush{RefKind: uint32(refKind)}},
			Payload: &sidecar.EvsCheckedPayload{NewObjects: []*sidecar.EvsNewObject{
				{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT},
			}},
			Repo:      &protocol.EvsRepoObject{Kind: row.GetKind()},
			NetworkId: networkId,
			Quota:     quota.gate,
		}
		if row != nil {
			view.Auth = &quotaGateRepoView{repoId: repoId, row: row}
		}
		return view
	}
	for _, c := range []struct {
		name    string
		refKind protocol.EvsRefKind
		row     *protocol.AclRepo
		passes  bool
	}{
		{"a deposit into a mailbox", protocol.EvsRefKind_EVS_REF_DEPOSIT, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_MAILBOX}, true},
		{"a deposit into a group inbox", protocol.EvsRefKind_EVS_REF_DEPOSIT, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP}, true},
		{"a deposit into an admin inbox", protocol.EvsRefKind_EVS_REF_DEPOSIT, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN}, true},
		{"a deposit into a general repo with no inbox", protocol.EvsRefKind_EVS_REF_DEPOSIT, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_GENERAL}, false},
		{"a vault deposit", protocol.EvsRefKind_EVS_REF_DEPOSIT, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_VAULT}, false},
		{"a record deposit", protocol.EvsRefKind_EVS_REF_DEPOSIT, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_RECORD}, false},
		{"an ingest push into the mailbox's own ref", protocol.EvsRefKind_EVS_REF_OWNED, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_MAILBOX}, false},
		{"an outbox write", protocol.EvsRefKind_EVS_REF_SHARED, &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_MAILBOX}, false},
		{"a deposit with no state", protocol.EvsRefKind_EVS_REF_DEPOSIT, nil, false},
	} {
		got := checkStorageLimit(viewOf(c.refKind, c.row))
		if c.passes && got != nil {
			t.Errorf("%s refused: %v", c.name, got)
		}
		if !c.passes && (got == nil || got.Reason != EvsCheckReasonQuota || got.Quota == nil || *got.Quota != *refusal) {
			t.Errorf("%s got %v", c.name, got)
		}
	}
}

// A network that nothing pays for (server's getQuotaStorageWithoutPlan) adds nothing to any kind of repo but its log and
// its mail settings: no file, no record and no mail, a deposit from outside included. Deleting goes on in every kind.
func TestCheckStorageLimitWithoutAPlanByRepoKind(t *testing.T) {
	quota := newQuotaGateFixture(t)
	networkId, repoId := testId("unpaid network"), testId("unpaid repo")
	refusal := &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 4096, Used: 4096, Upgrade: true}
	quota.host.Quota.SetStorageRefusal(connect.Id(networkId), refusal)
	quota.gate.refresh(quota.ctx)
	viewOf := func(kind protocol.RepoKind, refKind protocol.EvsRefKind, flags protocol.EvsPushFlag, objects ...*sidecar.EvsNewObject) *PushView {
		return &PushView{
			RepoId:    repoId,
			Statement: &sidecar.EvsStatement{Push: &protocol.EvsPush{RefKind: uint32(refKind), Flags: uint32(flags)}},
			Payload:   &sidecar.EvsCheckedPayload{NewObjects: objects},
			Repo:      &protocol.EvsRepoObject{Kind: kind},
			NetworkId: networkId,
			Quota:     quota.gate,
			Auth:      &quotaGateRepoView{repoId: repoId, row: &protocol.AclRepo{Kind: kind}},
		}
	}
	segment := &sidecar.EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT}
	for value, name := range protocol.RepoKind_name {
		kind := protocol.RepoKind(value)
		if kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED {
			continue
		}
		settings := kind == protocol.RepoKind_REPO_KIND_CONFIG || kind == protocol.RepoKind_REPO_KIND_MAILCFG
		for _, refKind := range []protocol.EvsRefKind{protocol.EvsRefKind_EVS_REF_SHARED, protocol.EvsRefKind_EVS_REF_OWNED, protocol.EvsRefKind_EVS_REF_DEPOSIT} {
			got := checkStorageLimit(viewOf(kind, refKind, 0, segment))
			if settings && got != nil {
				t.Errorf("%s, %s: refused: %v", name, refKind, got)
			}
			if !settings && (got == nil || got.Code != protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT || got.Quota == nil || *got.Quota != *refusal) {
				t.Errorf("%s, %s: new payload got %v", name, refKind, got)
			}
			for _, flag := range []protocol.EvsPushFlag{
				protocol.EvsPushFlag_EVS_PUSH_DELETE, protocol.EvsPushFlag_EVS_PUSH_ERASE, protocol.EvsPushFlag_EVS_PUSH_CONSUME, protocol.EvsPushFlag_EVS_PUSH_DROP,
			} {
				if got := checkStorageLimit(viewOf(kind, refKind, flag)); got != nil {
					t.Errorf("%s, %s: %s refused: %v", name, refKind, flag, got)
				}
			}
		}
		if got := quota.gate.CheckUpload(connect.Id(networkId), false, QuotaMailRepo(kind, protocol.RepoInbox_REPO_INBOX_NONE)); got == nil {
			t.Errorf("%s: an upload was taken", name)
		}
	}
}
