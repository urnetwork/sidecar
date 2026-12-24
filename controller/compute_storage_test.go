package controller

// The hosted store's hourly charge as far as the sidecar repo sees it (DESIGN-SECOND-PASS.md §48.11, D-TIER-25,
// Q-TIER-23; tier-storage-charge): a storage hour's key is the network's and the hour's, its amount the GB-month price
// ÷ 730 rounded up, it counts to the network's own line alone, and one run charges the hour that ended last for every
// network the sample names, page by page, once. The write and its booking on PostgreSQL and Redis run in
// server/computet3/compute_storage_t3_test.go.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One network's hour has one key and one start, which another hour, another network or an egress hour of the same id
// never shares.
func TestComputeOpKeyForStorageHourIsTheNetworksHour(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId := testOpKeyId(0x30)
	at := time.Date(2026, 12, 16, 13, 5, 0, 0, time.UTC)
	key, start, err := ComputeOpKeyForStorageHour(settings, networkId, at)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC); !start.Equal(want) {
		t.Errorf("start %v, want %v", start, want)
	}
	if key[6]>>4 != 5 {
		t.Errorf("a storage hour's key is a version-5 UUID: %s", key)
	}
	again, againStart, err := ComputeOpKeyForStorageHour(settings, networkId, at.Add(54*time.Minute))
	if err != nil || again != key || !againStart.Equal(start) {
		t.Errorf("one hour keys once: %s %v, want %s %v (%v)", again, againStart, key, start, err)
	}
	next, _, err := ComputeOpKeyForStorageHour(settings, networkId, at.Add(time.Hour))
	if err != nil || next == key {
		t.Errorf("the next hour keys apart: %s (%v)", next, err)
	}
	other, _, err := ComputeOpKeyForStorageHour(settings, testOpKeyId(0x31), at)
	if err != nil || other == key {
		t.Errorf("another network's hour keys apart: %s (%v)", other, err)
	}
	egress, _, err := ComputeOpKeyForEgressHour(settings, networkId, 0, at)
	if err != nil || egress == key {
		t.Errorf("an egress hour of the same id keys apart: %s (%v)", egress, err)
	}
	if _, _, err := ComputeOpKeyForStorageHour(settings, networkId, time.Unix(-1, 0)); !errors.Is(err, ErrComputeOpKeyArgs) {
		t.Errorf("a time before the epoch: %v", err)
	}
}

// An hour of storage is the GB-month price ÷ 730 hours, a GB being 10^9 bytes, rounded up to the nano-USD:
// 100 GB comes to 0.05 × 100 ÷ 730 credits, 120 GB to 0.05 × 120 ÷ 730, and a byte to one nano-USD.
func TestComputeStorageHourChargesTheGbMonthPriceOver730(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	for _, test := range []struct {
		byteCount int64
		want      int64
	}{
		{0, 0},
		{1, 1},
		{1_000_000_000, 68_494},
		{100_000_000_000, 6_849_316},
		{120_000_000_000, 8_219_179},
		{730_000_000_000, 50_000_000},
	} {
		if amount := ComputeStorageHourNanoUsd(settings, test.byteCount); amount != test.want {
			t.Errorf("%d bytes: %d nano-USD, want %d", test.byteCount, amount, test.want)
		}
	}
	// a month of hours is the GB-month price: 730 hours of 1 GB within the hours' rounding
	if month := 730 * ComputeStorageHourNanoUsd(settings, 1_000_000_000); month < 50_000_000 || 50_000_000+730 < month {
		t.Errorf("a GB's month of hours: %d nano-USD", month)
	}
}

// A storage hour counts to the network's own line: its subject is the network, and it names no sidecar, member,
// agent, enclave, catalog id or provider, so no budget line is drawn and the spend view's breakdown by member is the
// network's own row.
func TestComputeStorageWriteCountsToTheNetworksOwnLine(t *testing.T) {
	networkId := testOpKeyId(0x30)
	start := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	write := func() *ComputeSettledWrite {
		return &ComputeSettledWrite{
			NetworkId: networkId, OpKey: testOpKeyId(0x40), Kind: model.ComputeChargeKindStorage, SubjectRef: networkId,
			StartTime: start,
			Outcome: &ComputeOutcome{
				Units: model.ComputeUnits{StoredBytes: 100_000_000_000}, AmountNanoUsd: 6_849_316,
				EndTime: start.Add(time.Hour), SettleTime: start.Add(time.Hour),
			},
		}
	}
	if err := computeWriteCheck(write()); err != nil {
		t.Errorf("the network's own hour: %v", err)
	}
	memberId := testOpKeyId(0x50)
	enclaveId := testOpKeyId(0x60)
	catalogId := "cpu-1"
	for name, change := range map[string]func(*ComputeSettledWrite){
		"a sidecar":       func(write *ComputeSettledWrite) { write.SidecarId = testOpKeyId(0x20) },
		"a member":        func(write *ComputeSettledWrite) { write.MemberId = &memberId },
		"an agent":        func(write *ComputeSettledWrite) { write.AgentId = &memberId },
		"an enclave":      func(write *ComputeSettledWrite) { write.EnclaveId = &enclaveId },
		"a catalog id":    func(write *ComputeSettledWrite) { write.CatalogId = &catalogId },
		"a provider":      func(write *ComputeSettledWrite) { write.Provider = 1 },
		"another subject": func(write *ComputeSettledWrite) { write.SubjectRef = testOpKeyId(0x70) },
		"an absorbed part": func(write *ComputeSettledWrite) {
			write.Outcome.AbsorbedNanoUsd = 1
		},
	} {
		refused := write()
		change(refused)
		if err := computeWriteCheck(refused); !errors.Is(err, ErrComputeLedgerArgs) {
			t.Errorf("a storage hour naming %s: %v", name, err)
		}
	}
}

// A sample over fixed pages, which records the cursors it was asked from.
type testStorageSampler struct {
	samples []*ComputeStorageSample
	afters  []*operator.Id
	err     error
}

func (self *testStorageSampler) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*ComputeStorageSample, error) {
	self.afters = append(self.afters, after)
	if self.err != nil {
		return nil, self.err
	}
	page := []*ComputeStorageSample{}
	for _, sample := range self.samples {
		if after != nil && sample.NetworkId.Cmp(*after) <= 0 {
			continue
		}
		if len(page) == limit {
			break
		}
		page = append(page, sample)
	}
	return page, nil
}

// One run charges the hour that ended last for every network the sample names, a page at a time from where the last
// page ended, each network once; a network whose write fails is reported and the rest are still charged.
func TestComputeStorageChargeRunChargesTheLastHourOnce(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	settings.StorageSamplePageSize = 2
	sampler := &testStorageSampler{}
	for i := range 5 {
		sampler.samples = append(sampler.samples, &ComputeStorageSample{NetworkId: testOpKeyId(byte(0x30 + i)), StoredByteCount: int64(i+1) * 10_000_000_000})
	}
	now := time.Date(2026, 12, 16, 14, 20, 0, 0, time.UTC)
	hour := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	failing := testOpKeyId(0x32)
	requests := []*ComputeStorageHourRequest{}
	write := func(request *ComputeStorageHourRequest) (*ComputeWriteAnswer, error) {
		requests = append(requests, request)
		if request.NetworkId == failing {
			return nil, errors.New("a store that did not answer")
		}
		amount := ComputeStorageHourNanoUsd(settings, request.StoredByteCount)
		return &ComputeWriteAnswer{Written: true, StartTime: request.At, Outcome: &ComputeOutcome{AmountNanoUsd: amount}}, nil
	}
	result, err := computeStorageChargeRun(context.Background(), settings, sampler, now, testNoneSuspended, write)
	if err == nil {
		t.Error("a failed network's write is reported")
	}
	if result == nil || !result.HourStart.Equal(hour) || result.SampledCount != 5 || result.WrittenCount != 4 {
		t.Fatalf("result %+v", result)
	}
	if len(requests) != 5 {
		t.Fatalf("%d writes, want 5", len(requests))
	}
	want := int64(0)
	for i, request := range requests {
		if request.NetworkId != sampler.samples[i].NetworkId || request.StoredByteCount != sampler.samples[i].StoredByteCount || !request.At.Equal(hour) {
			t.Errorf("write %d: %+v", i, request)
		}
		if request.NetworkId != failing {
			want += ComputeStorageHourNanoUsd(settings, request.StoredByteCount)
		}
	}
	if result.AmountNanoUsd != want {
		t.Errorf("amount %d, want %d", result.AmountNanoUsd, want)
	}
	// pages of 2 from the start, then after the second and fourth networks, and the short third page ends the run
	if len(sampler.afters) != 3 || sampler.afters[0] != nil || *sampler.afters[1] != testOpKeyId(0x31) || *sampler.afters[2] != testOpKeyId(0x33) {
		t.Errorf("the sample was asked from %v", sampler.afters)
	}
}

// Reads no network as suspended.
func testNoneSuspended([]operator.Id) ([]*model.ComputeStorageSuspended, error) {
	return nil, nil
}

// A suspended network is charged for the 720 hours its reserve pays and for none that ends later, whether or not a hosted
// store can be brought home; the sample still counts it whole, so no run releases its reserve, and once out of suspension
// its hour is charged again. A page whose suspensions can't be read is not charged.
func TestComputeStorageChargeRunCarriesALongSuspension(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	settings.StorageSamplePageSize = 2
	active, suspendedId, last := testOpKeyId(0x30), testOpKeyId(0x31), testOpKeyId(0x32)
	samples := []*ComputeStorageSample{}
	for _, networkId := range []operator.Id{active, suspendedId, last} {
		samples = append(samples, &ComputeStorageSample{NetworkId: networkId, StoredByteCount: 10_000_000_000})
	}
	var suspendedAt time.Time
	read := func(networkIds []operator.Id) ([]*model.ComputeStorageSuspended, error) {
		if suspendedAt.IsZero() || !slices.Contains(networkIds, suspendedId) {
			return nil, nil
		}
		return []*model.ComputeStorageSuspended{{NetworkId: suspendedId, StateTime: suspendedAt}}, nil
	}
	charged := map[operator.Id]int{}
	write := func(request *ComputeStorageHourRequest) (*ComputeWriteAnswer, error) {
		charged[request.NetworkId] += 1
		return &ComputeWriteAnswer{Written: true, StartTime: request.At, Outcome: &ComputeOutcome{AmountNanoUsd: 1}}, nil
	}
	run := func(now time.Time) *ComputeStorageChargeResult {
		t.Helper()
		recorder := &computeStorageSampleRecorder{sampler: &testStorageReserveSampler{samples: samples}, sampled: map[operator.Id]bool{}}
		result, err := computeStorageChargeRun(context.Background(), settings, recorder, now, read, write)
		if err != nil || result.SampledCount != 3 || !recorder.readEverything() || !recorder.sampled[suspendedId] {
			t.Fatalf("at %v: %+v, %v, sampled %v", now, result, err, recorder.sampled)
		}
		return result
	}
	hour := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	const hours = 800
	for _, moveHomeTime := range []time.Time{{}, hour.Add(-time.Hour), hour.Add(400 * time.Hour)} {
		settings.StorageMoveHomeTime = moveHomeTime
		// on the hour and within it, the days are 720 whole hours
		for _, suspendedAt = range []time.Time{hour, hour.Add(20 * time.Minute)} {
			clear(charged)
			carried := 0
			for i := range hours {
				carried += run(hour.Add(time.Duration(i+1)*time.Hour + 5*time.Minute)).CarriedCount
			}
			if charged[suspendedId] != 720 || carried != hours-720 || charged[active] != hours || charged[last] != hours {
				t.Errorf("suspended at %v, move home %v: charged %v, carried %d", suspendedAt, moveHomeTime, charged, carried)
			}
		}
	}

	suspendedAt = time.Time{}
	clear(charged)
	if result := run(hour.Add((hours + 1) * time.Hour)); result.CarriedCount != 0 || charged[suspendedId] != 1 {
		t.Errorf("out of suspension: %+v, charged %v", result, charged)
	}

	clear(charged)
	failed := errors.New("the accounts' read failed")
	result, err := computeStorageChargeRun(context.Background(), settings, &testStorageReserveSampler{samples: samples}, hour.Add(time.Hour),
		func([]operator.Id) ([]*model.ComputeStorageSuspended, error) { return nil, failed }, write)
	if !errors.Is(err, failed) || len(charged) != 0 || result.WrittenCount != 0 {
		t.Errorf("a failed read: %+v, %v, charged %v", result, err, charged)
	}
}

// A sample that answers out of network order, or fails, stops the run with its error, so no network is charged twice
// in a run; a run with no sampler, or with no hour or page in its settings, charges nothing.
func TestComputeStorageChargeRunStopsOnABadSample(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	now := time.Date(2026, 12, 16, 14, 20, 0, 0, time.UTC)
	writes := 0
	write := func(request *ComputeStorageHourRequest) (*ComputeWriteAnswer, error) {
		writes += 1
		return &ComputeWriteAnswer{}, nil
	}
	unordered := &testStorageSampler{}
	unordered.samples = []*ComputeStorageSample{
		{NetworkId: testOpKeyId(0x31), StoredByteCount: 1},
		{NetworkId: testOpKeyId(0x30), StoredByteCount: 1},
	}
	if _, err := computeStorageChargeRun(context.Background(), settings, &unorderedSampler{unordered}, now, testNoneSuspended, write); err == nil || writes != 1 {
		t.Errorf("an unordered sample: %d writes, %v", writes, err)
	}
	failed := errors.New("the sample did not answer")
	if _, err := computeStorageChargeRun(context.Background(), settings, &testStorageSampler{err: failed}, now, testNoneSuspended, write); !errors.Is(err, failed) {
		t.Errorf("a failed sample: %v", err)
	}
	if _, err := ComputeStorageCharge(nil, context.Background(), settings, nil); !errors.Is(err, ErrComputeStorageSamplerMissing) {
		t.Errorf("no sampler: %v", err)
	}
	unset := model.DefaultComputeLedgerSettings()
	unset.StorageSamplePageSize = 0
	if _, err := computeStorageChargeRun(context.Background(), unset, &testStorageSampler{}, now, testNoneSuspended, write); !errors.Is(err, ErrComputeLedgerArgs) {
		t.Errorf("no page size: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := computeStorageChargeRun(canceled, settings, &testStorageSampler{}, now, testNoneSuspended, write); !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled run: %v", err)
	}
}

// A sample that answers its samples as given, whatever the cursor.
type unorderedSampler struct {
	sampler *testStorageSampler
}

func (self *unorderedSampler) StorageSample(ctx context.Context, after *operator.Id, limit int) ([]*ComputeStorageSample, error) {
	if after != nil {
		return nil, nil
	}
	return slices.Clone(self.sampler.samples), nil
}
