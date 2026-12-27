// The hosted store's hourly count, scripted and recorded (TIER-19, TIER-23 to TIER-29).

package computetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/sidecartest"
)

func testStoredCountPages(count controller.ComputeStorageSampler, limit int) ([]*controller.ComputeStorageSample, error) {
	samples := []*controller.ComputeStorageSample{}
	var after *operator.Id
	for {
		page, err := count.StorageSample(context.Background(), after, limit)
		if err != nil {
			return samples, err
		}
		samples = append(samples, page...)
		if len(page) < limit {
			return samples, nil
		}
		after = &page[len(page)-1].NetworkId
	}
}

// Three networks page in order, one whose bytes went leaves the sample, each hour's answer stays in the log, and a
// recorder over it logs the same.
func TestFakeStoredCountPagesAndRecordsEachHour(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	count := NewFakeStoredCount(clock)
	if _, err := testStoredCountPages(count, 2); !errors.Is(err, ErrFakeStoredCountUnscripted) {
		t.Fatalf("an unscripted count: %v", err)
	}
	networks := []operator.Id{{1}, {2}, {3}}
	for i, networkId := range networks {
		connect.AssertEqual(t, count.SetStoredBytes(networkId, int64(i+1)*1_000), nil)
	}
	recorder := RecordStoredCount(count, clock)
	samples, err := testStoredCountPages(recorder, 2)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, len(samples), 3)
	for i, sample := range samples {
		connect.AssertEqual(t, sample.NetworkId, networks[i])
		connect.AssertEqual(t, sample.StoredByteCount, int64(i+1)*1_000)
	}
	clock.Advance(time.Hour)
	connect.AssertEqual(t, count.SetStoredBytes(networks[0], 0), nil)
	connect.AssertEqual(t, count.SetStoredBytes(networks[1], 5_000), nil)
	samples, err = testStoredCountPages(recorder, 2)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, len(samples), 2)
	connect.AssertEqual(t, len(recorder.Samples(networks[0])), 1)
	second := recorder.Samples(networks[1])
	connect.AssertEqual(t, []int64{second[0].StoredByteCount, second[1].StoredByteCount}, []int64{2_000, 5_000})
	connect.AssertEqual(t, second[1].Time.Sub(second[0].Time), time.Hour)
	connect.AssertEqual(t, len(recorder.Samples(operator.Id{})), 5)
	connect.AssertEqual(t, errors.Is(recorder.SetStoredBytes(networks[0], 1), ErrFakeStoredCountArgs), true)
}

// An outage and a reordered page act once each, counted where they acted.
func TestFakeStoredCountActsItsFaults(t *testing.T) {
	count := NewFakeStoredCount(sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	connect.AssertEqual(t, count.SetStoredBytes(operator.Id{1}, 1), nil)
	connect.AssertEqual(t, count.Arm(FakeStoredCountFaultDown, 1), nil)
	connect.AssertEqual(t, count.Arm(FakeStoredCountFaultReordered, 1), nil)
	if _, err := testStoredCountPages(count, 10); !errors.Is(err, ErrFakeStoredCountDown) {
		t.Fatalf("the outage: %v", err)
	}
	// one network has no order to break
	_, err := testStoredCountPages(count, 10)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, count.Acted(FakeStoredCountFaultReordered), 0)
	connect.AssertEqual(t, count.SetStoredBytes(operator.Id{2}, 1), nil)
	samples, err := testStoredCountPages(count, 10)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, samples[0].NetworkId, operator.Id{2})
	connect.AssertEqual(t, count.Acted(FakeStoredCountFaultReordered), 1)
	connect.AssertEqual(t, count.Acted(FakeStoredCountFaultDown), 1)
	connect.AssertEqual(t, count.PageCount(), 3)
	connect.AssertEqual(t, errors.Is(count.Arm("slow", 1), ErrFakeStoredCountArgs), true)
}
