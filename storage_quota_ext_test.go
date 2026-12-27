//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageQuota (D-QUOTA-16, D-QUOTA-15; §20.7's local stores row): every rate key the grammar knows passes uncounted
// or counts as D-QUOTA-16 says, the kept ones only while api's limits are known and enforced, and every limit an engine
// reads is none until then; the cap's refusal is the over-limit list, never spent; no usage batch leaves; no lease is
// drawn; and api_quota.go's two limit keys.

package sidecar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// api's last answer, as storage-daemon-core keeps it.
type storageTestLimits struct {
	limits *sidecar.QuotaLimits
}

func (self *storageTestLimits) StorageLimits() (*sidecar.QuotaLimits, bool) {
	return self.limits, self.limits != nil
}

// The cap's refusal, as storage-caps counts it.
type storageTestCap struct {
	refusal *sidecar.QuotaRefusal
}

func (self *storageTestCap) CapRefusal() *sidecar.QuotaRefusal {
	return self.refusal
}

// Every limit at 1, the closure floor and the erasure rates too, and the switch on: what refuses at once if counted.
func storageTestTightLimits(enforced bool) *sidecar.QuotaLimits {
	return &sidecar.QuotaLimits{
		Tier: "free",
		Limits: map[string]int64{
			"evs_drops_per_day":              1,
			"evs_drop_previews_per_day":      1,
			"evs_closure_uploads_per_s":      1,
			"evs_closure_uploads_per_min":    1,
			"evs_closure_bytes_per_day":      1,
			"evs_closure_bytes_floor":        1,
			"evs_erasure_pushes_per_min":     1,
			"evs_read_receipts_per_repo_day": 2,
			"storage":                        0,
			"store_weight":                   0,
		},
		Enforced: enforced,
	}
}

func TestStorageQuotaPassesTheKeysThatRationSharedDrives(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: storageTestTightLimits(true)}, nil, nil)
	sidecarId := connect.Id(sidecar.NewId())
	repoId := connect.Id(sidecar.NewId())
	// the drop rates, the closure allowance, floor and pacing, and the erasure-push class: far past every limit,
	// each passes and counts nothing, one call or many keys at once
	unmetered := []map[string]int64{
		{sidecar.QuotaRateKeyDrop: 1},
		{sidecar.QuotaRateKeyDropPreview(repoId): 1},
		{sidecar.QuotaRateKeyClosureUpload(sidecarId): 1},
		{sidecar.QuotaRateKeyClosureBytes(sidecarId): 64 * 1024 * 1024},
		{sidecar.QuotaRateKeyErasurePush: 1},
		{sidecar.QuotaRateKeyDrop: 1, sidecar.QuotaRateKeyClosureBytes(sidecarId): 1, sidecar.QuotaRateKeyClosureUpload(sidecarId): 1},
	}
	for round := 0; round < 100; round += 1 {
		for _, keyAmounts := range unmetered {
			refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), keyAmounts, connect.Id(sidecar.NewId()))
			if err != nil || refusal != nil {
				t.Fatalf("round %d, %v: %v, %v", round, keyAmounts, refusal, err)
			}
		}
	}
}

// A drop's own uploads past the cap or within the disk's reserve spend this disk's room, so the holder's own day bounds
// them, whatever api answered: nothing yet, limits not enforced, or a smaller or larger row of the hosted store's.
func TestStorageQuotaBoundsADropsUploadsByItsOwnDay(t *testing.T) {
	const mib = int64(1024 * 1024)
	hosted := storageTestTightLimits(true)
	hosted.Limits["evs_drop_upload_bytes_per_day"] = 1024 * mib
	for name, limits := range map[string]*sidecar.QuotaLimits{
		"no answer yet": nil, "not enforced": storageTestTightLimits(false), "no row": storageTestTightLimits(true), "the hosted store's row": hosted,
	} {
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		networkId := sidecar.NewId()
		quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: limits}, nil, nil)
		count := func(byteCount int64) *sidecar.QuotaRefusal {
			t.Helper()
			refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{sidecar.QuotaRateKeyDropUploadBytes: byteCount}, connect.Id(sidecar.NewId()))
			if err != nil {
				t.Fatal(err)
			}
			return refusal
		}
		if refusal := count(256 * mib); refusal != nil {
			t.Fatalf("%s: the day's bytes: %+v", name, refusal)
		}
		dayEnd := sidecar.QuotaRateWindowUtcDay.End(sidecar.QuotaRateWindowUtcDay.Index(clock.Now()))
		want := sidecar.QuotaRefusal{LimitKey: "evs_drop_upload_bytes_per_day", Limit: 256 * mib, Used: 256 * mib, RetryAfterMs: sidecar.QuotaRetryAfterMs(clock.Now(), dayEnd)}
		if refusal := count(1); refusal == nil || *refusal != want {
			t.Fatalf("%s: a byte more: %+v, want %+v", name, refusal, want)
		}
		clock.AdvanceTo(dayEnd)
		if refusal := count(1); refusal != nil {
			t.Fatalf("%s: the next day: %+v", name, refusal)
		}
	}
}

func TestStorageQuotaCountsReadReceiptsWhileEnforced(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: storageTestTightLimits(true)}, nil, nil)
	repoId := connect.Id(sidecar.NewId())
	otherRepoId := connect.Id(sidecar.NewId())
	count := func(repoId connect.Id, debitId connect.Id) *sidecar.QuotaRefusal {
		t.Helper()
		refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{sidecar.QuotaRateKeyReadReceipt(repoId): 1}, debitId)
		if err != nil {
			t.Fatal(err)
		}
		return refusal
	}
	first := connect.Id(sidecar.NewId())
	if refusal := count(repoId, first); refusal != nil {
		t.Fatalf("the first receipt: %+v", refusal)
	}
	// a debit id that passed passes again and counts nothing
	if refusal := count(repoId, first); refusal != nil {
		t.Fatalf("the first receipt again: %+v", refusal)
	}
	if refusal := count(repoId, connect.Id(sidecar.NewId())); refusal != nil {
		t.Fatalf("the second receipt: %+v", refusal)
	}
	refused := connect.Id(sidecar.NewId())
	refusal := count(repoId, refused)
	dayEnd := sidecar.QuotaRateWindowUtcDay.End(sidecar.QuotaRateWindowUtcDay.Index(clock.Now()))
	want := sidecar.QuotaRefusal{LimitKey: "evs_read_receipts_per_repo_day", Limit: 2, Used: 2, RetryAfterMs: sidecar.QuotaRetryAfterMs(clock.Now(), dayEnd)}
	if refusal == nil || *refusal != want {
		t.Fatalf("the third receipt: %+v, want %+v", refusal, want)
	}
	// another repo counts apart
	if refusal := count(otherRepoId, connect.Id(sidecar.NewId())); refusal != nil {
		t.Fatalf("another repo's receipt: %+v", refusal)
	}
	// the refused debit id recorded nothing, so the next day judges it afresh and passes it
	clock.AdvanceTo(dayEnd)
	if refusal := count(repoId, refused); refusal != nil {
		t.Fatalf("the refused receipt the next day: %+v", refusal)
	}
}

func TestStorageQuotaCountsNoDarkRuleWhileNotEnforced(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	limits := &storageTestLimits{limits: storageTestTightLimits(false)}
	quota := sidecar.NewStorageQuota(networkId, clock, limits, nil, nil)
	repoId := connect.Id(sidecar.NewId())
	key := map[string]int64{sidecar.QuotaRateKeyReadReceipt(repoId): 1}
	for i := 0; i < 10; i += 1 {
		if refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), key, connect.Id(sidecar.NewId())); err != nil || refusal != nil {
			t.Fatalf("receipt %d with the switch off: %v, %v", i, refusal, err)
		}
	}
	// nothing was counted while dark: the switch on, the limit's two pass before the third refuses
	limits.limits = storageTestTightLimits(true)
	for i := 0; i < 2; i += 1 {
		if refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), key, connect.Id(sidecar.NewId())); err != nil || refusal != nil {
			t.Fatalf("receipt %d with the switch on: %v, %v", i, refusal, err)
		}
	}
	if refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), key, connect.Id(sidecar.NewId())); err != nil || refusal == nil {
		t.Fatalf("the third receipt with the switch on: %v, %v", refusal, err)
	}
}

func TestStorageQuotaEnforcesNothingBeforeApiAnswers(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	limits := &storageTestLimits{}
	quota := sidecar.NewStorageQuota(networkId, clock, limits, nil, nil)
	// every limit evs reads by name is none, with a source that has no answer and with none
	for _, quota := range []*sidecar.StorageQuota{quota, sidecar.NewStorageQuota(networkId, clock, nil, nil, nil)} {
		answer, err := quota.Limits(context.Background(), connect.Id(networkId))
		if err != nil || answer.Enforced {
			t.Fatalf("limits before api answers: %+v, %v", answer, err)
		}
		for _, limitKey := range []string{"evs_subscribers_per_repo", "config_admissions", "evs_repos_per_client"} {
			if limit, ok := answer.Limits[limitKey]; !ok || limit != -1 {
				t.Fatalf("%s before api answers: %d, %v", limitKey, limit, ok)
			}
		}
	}
	key := map[string]int64{sidecar.QuotaRateKeyReadReceipt(connect.Id(sidecar.NewId())): 1}
	for i := 0; i < 10; i += 1 {
		if refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), key, connect.Id(sidecar.NewId())); err != nil || refusal != nil {
			t.Fatalf("receipt %d before api answers: %v, %v", i, refusal, err)
		}
	}
	// api answered, the switch off: its tier, and every limit none, 0 among them (§20.5)
	limits.limits = storageTestTightLimits(false)
	dark, err := quota.Limits(context.Background(), connect.Id(networkId))
	if err != nil || dark.Tier != "free" || dark.Enforced || len(dark.Limits) != len(limits.limits.Limits)+3 {
		t.Fatalf("limits with the switch off: %+v, %v", dark, err)
	}
	for limitKey, limit := range dark.Limits {
		if limit != -1 {
			t.Fatalf("%s with the switch off: %d", limitKey, limit)
		}
	}
	// the switch on: api's answer, a key it leaves out reading 0
	limits.limits = storageTestTightLimits(true)
	answer, err := quota.Limits(context.Background(), connect.Id(networkId))
	if err != nil || answer.Tier != "free" || !answer.Enforced || answer.Limits["evs_read_receipts_per_repo_day"] != 2 || answer.Limits["evs_repos_per_client"] != 0 {
		t.Fatalf("limits once api answered: %+v, %v", answer, err)
	}
	// a copy: the caller's change reaches no one else's answer
	answer.Limits["evs_read_receipts_per_repo_day"] = 100
	if again, _ := quota.Limits(context.Background(), connect.Id(networkId)); again.Limits["evs_read_receipts_per_repo_day"] != 2 {
		t.Fatal("Limits answered the source's own map")
	}
}

func TestStorageQuotaOverLimitIsTheCapAlone(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	// a nil source is never over
	overLimit, err := sidecar.NewStorageQuota(networkId, clock, nil, nil, nil).OverLimit(context.Background())
	if err != nil || len(overLimit.StorageNetworkIdRefusals) != 0 || len(overLimit.SpentNetworkIdRefusals) != 0 {
		t.Fatalf("no cap: %+v, %v", overLimit, err)
	}
	caps := &storageTestCap{}
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: storageTestTightLimits(true)}, caps, nil)
	if overLimit, err := quota.OverLimit(context.Background()); err != nil || len(overLimit.StorageNetworkIdRefusals) != 0 {
		t.Fatalf("under the cap: %+v, %v", overLimit, err)
	}
	for _, refusal := range []sidecar.QuotaRefusal{
		{LimitKey: sidecar.QuotaLimitKeyStoreCap, Limit: 1024, Used: 1025},
		// the reserve's, whatever the source says of an upgrade or a wait: none lifts it (QD-1534)
		{LimitKey: sidecar.QuotaLimitKeyStoreDisk, Limit: 1024 * 1024 * 1024, Used: 900 * 1024 * 1024, Upgrade: true, RetryAfterMs: 1000},
	} {
		caps.refusal = &refusal
		overLimit, err := quota.OverLimit(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got := overLimit.StorageNetworkIdRefusals[connect.Id(networkId)]
		want := refusal
		want.Upgrade = false
		want.RetryAfterMs = 0
		if len(overLimit.StorageNetworkIdRefusals) != 1 || got == nil || *got != want {
			t.Fatalf("at the cap: %+v, want %+v", overLimit.StorageNetworkIdRefusals, want)
		}
		if len(overLimit.SpentNetworkIdRefusals) != 0 {
			t.Fatalf("a held store spent: %+v", overLimit.SpentNetworkIdRefusals)
		}
	}
	caps.refusal = nil
	if overLimit, err := quota.OverLimit(context.Background()); err != nil || len(overLimit.StorageNetworkIdRefusals) != 0 {
		t.Fatalf("under the cap again: %+v, %v", overLimit, err)
	}
}

func TestStorageQuotaSendsNoUsageAndLeasesNothing(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: storageTestTightLimits(true)}, nil, nil)
	batch := &sidecar.UsageBatch{
		BatchId:     connect.Id(sidecar.NewId()),
		Producer:    sidecar.QuotaProducerEvs,
		WindowStart: clock.Now().Add(-time.Minute),
		Events:      []*sidecar.UsageEvent{{NetworkId: connect.Id(networkId), Meter: sidecar.QuotaMeterEvs, TransferByteCount: 1024, StoredByteDelta: 1024}},
	}
	if err := quota.ReportUsage(context.Background(), batch); err != nil {
		t.Fatalf("a batch: %v", err)
	}
	lease, refusal, err := quota.Lease(context.Background(), connect.Id(networkId), sidecar.QuotaMeterTls)
	if lease != nil || refusal != nil || !errors.Is(err, sidecar.ErrStorageQuotaLease) {
		t.Fatalf("a lease: %v, %v, %v", lease, refusal, err)
	}
}

func TestStorageQuotaRefusesTheCallersBugs(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: storageTestTightLimits(true)}, nil, nil)
	sidecarId := connect.Id(sidecar.NewId())
	receipt := map[string]int64{sidecar.QuotaRateKeyReadReceipt(connect.Id(sidecar.NewId())): 1}
	for _, call := range []struct {
		networkId  connect.Id
		keyAmounts map[string]int64
		debitId    connect.Id
	}{
		{networkId: connect.Id(sidecar.NewId()), keyAmounts: receipt, debitId: connect.Id(sidecar.NewId())},
		{networkId: connect.Id{}, keyAmounts: receipt, debitId: connect.Id(sidecar.NewId())},
		{networkId: connect.Id(networkId), keyAmounts: receipt, debitId: connect.Id{}},
		{networkId: connect.Id(networkId), keyAmounts: map[string]int64{"storage": 1}, debitId: connect.Id(sidecar.NewId())},
		{networkId: connect.Id(networkId), keyAmounts: map[string]int64{sidecar.QuotaRateKeyDrop: -1}, debitId: connect.Id(sidecar.NewId())},
		{networkId: connect.Id(networkId), keyAmounts: map[string]int64{sidecar.QuotaRateKeyClosureUpload(sidecarId): 2}, debitId: connect.Id(sidecar.NewId())},
		{networkId: connect.Id(networkId), keyAmounts: map[string]int64{sidecar.QuotaRateKeyClosureUpload(sidecarId): 1, sidecar.QuotaRateKeyClosureUpload(connect.Id(sidecar.NewId())): 1}, debitId: connect.Id(sidecar.NewId())},
	} {
		if refusal, err := quota.CountRate(context.Background(), call.networkId, call.keyAmounts, call.debitId); err == nil {
			t.Fatalf("%+v: %v and no error", call, refusal)
		}
	}
	if _, err := quota.Limits(context.Background(), connect.Id(sidecar.NewId())); err == nil {
		t.Fatal("another network's limits")
	}
}

func TestStorageQuotaBoundsItsCounters(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	settings := sidecar.DefaultStorageQuotaSettings()
	settings.RateCounterMaxCount = 2
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: storageTestTightLimits(true)}, nil, settings)
	count := func() error {
		_, err := quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{sidecar.QuotaRateKeyReadReceipt(connect.Id(sidecar.NewId())): 1}, connect.Id(sidecar.NewId()))
		return err
	}
	for i := 0; i < 2; i += 1 {
		if err := count(); err != nil {
			t.Fatal(err)
		}
	}
	if err := count(); err == nil {
		t.Fatal("a third repo's counter in one day")
	}
	// the next day the turned windows' counters go first
	clock.Advance(24 * time.Hour)
	if err := count(); err != nil {
		t.Fatalf("a counter the next day: %v", err)
	}
}

// The debit ids kept are bounded by count and by life: past either the one counted longest ago counts again, and the
// ones after it still pass uncounted.
func TestStorageQuotaBoundsItsDebitIds(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	networkId := sidecar.NewId()
	limits := storageTestTightLimits(true)
	limits.Limits["evs_read_receipts_per_repo_day"] = 1000
	settings := sidecar.DefaultStorageQuotaSettings()
	settings.DebitIdMaxCount = 3
	settings.DebitIdLifetime = time.Hour
	quota := sidecar.NewStorageQuota(networkId, clock, &storageTestLimits{limits: limits}, nil, settings)
	repoId := connect.Id(sidecar.NewId())
	// what the repo's counter holds, read from the refusal one past the limit gives
	used := func() int64 {
		t.Helper()
		refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{sidecar.QuotaRateKeyReadReceipt(repoId): 1001}, connect.Id(sidecar.NewId()))
		if err != nil || refusal == nil {
			t.Fatalf("a count past the limit: %v, %v", refusal, err)
		}
		return refusal.Used
	}
	count := func(debitId connect.Id, want int64) {
		t.Helper()
		refusal, err := quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{sidecar.QuotaRateKeyReadReceipt(repoId): 1}, debitId)
		if err != nil || refusal != nil {
			t.Fatalf("%v, %v", refusal, err)
		}
		if got := used(); got != want {
			t.Fatalf("%d counted, want %d", got, want)
		}
	}
	debitIds := []connect.Id{}
	for range 4 {
		debitIds = append(debitIds, connect.Id(sidecar.NewId()))
	}
	for i, debitId := range debitIds[:3] {
		count(debitId, int64(i+1))
		clock.Advance(time.Minute)
	}
	// all three are kept
	for _, debitId := range debitIds[:3] {
		count(debitId, 3)
	}
	// a fourth forgets the first alone
	count(debitIds[3], 4)
	count(debitIds[1], 4)
	count(debitIds[2], 4)
	count(debitIds[3], 4)
	// which counts again, and forgets the second in turn
	count(debitIds[0], 5)
	count(debitIds[2], 5)
	count(debitIds[1], 6)
	// past their life none is kept, one counted again among them kept for its new life alone
	clock.Advance(time.Hour)
	count(debitIds[1], 7)
	clock.Advance(time.Hour - time.Millisecond)
	count(debitIds[1], 7)
	clock.Advance(time.Millisecond)
	count(debitIds[1], 8)
}

// api_quota.go's keys, on every leg (QD-1534).
func TestStorageQuotaLimitKeys(t *testing.T) {
	if sidecar.QuotaLimitKeyStoreCap != "store_cap" || sidecar.QuotaLimitKeyStoreDisk != "store_disk" {
		t.Fatalf("%q, %q", sidecar.QuotaLimitKeyStoreCap, sidecar.QuotaLimitKeyStoreDisk)
	}
}
