// The hourly wallet watchdog has no authority to clear a stop or initiate a top-up.
package computeservice

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// One mint, one cap and one spend. Only these three signatures consume platform nonces.
func testChainWatch(host *testChainControl, pages *[]string) *ComputeChainWatch {
	return &ComputeChainWatch{
		wallets: [][32]byte{{1}, {3}}, attempts: 3,
		read: func(context.Context, [][32]byte) (int64, []uint32, error) { return 112, []uint32{2, 1}, nil },
		recorded: func(ctx context.Context, wallet [32]byte, head int64) (int64, error) {
			if head != 112 {
				return 0, errors.New("counted at a different head")
			}
			if wallet[0] == 1 {
				return 2, nil
			}
			return 1, nil
		},
		stop: host, page: func(kind string) { *pages = append(*pages, kind) },
	}
}

// An additional payment, by either key, is enough to stop the platform.
func TestWatchUnexplainedCountStops(t *testing.T) {
	for _, counts := range [][]uint32{{3, 1}, {2, 2}} {
		host := &testChainControl{}
		pages := []string{}
		watch := testChainWatch(host, &pages)
		watch.read = func(context.Context, [][32]byte) (int64, []uint32, error) { return 112, counts, nil }
		if err := watch.Run(t.Context()); err != nil || host.state.Revision != 1 || !slices.Equal(pages, []string{ComputeAlarmChainStopped}) {
			t.Fatalf("counts %v decision %+v pages %v err %v", counts, host.state, pages, err)
		}
	}
}

// All finalized signatures accounted for. No page or stop.
func TestWatchOwnTopupDoesNotStop(t *testing.T) {
	host := &testChainControl{}
	pages := []string{}
	if err := testChainWatch(host, &pages).Run(t.Context()); err != nil || host.state.Revision != 0 || len(pages) != 0 {
		t.Fatalf("decision %+v pages %v err %v", host.state, pages, err)
	}
}

// An unreachable node or an incomplete count list is an observation failure, never proof of a payment.
func TestWatchUnreadablePagesOnly(t *testing.T) {
	host := &testChainControl{}
	pages := []string{}
	watch := testChainWatch(host, &pages)
	attempts := 0
	watch.read = func(context.Context, [][32]byte) (int64, []uint32, error) {
		attempts++
		if attempts == 1 {
			return 0, nil, errors.New("unreadable")
		}
		return 112, []uint32{3}, nil
	}
	if err := watch.Run(t.Context()); err == nil || attempts != watch.attempts || host.state.Revision != 0 || !slices.Equal(pages, []string{ComputeAlarmChainUnreadable}) {
		t.Fatalf("attempts %d decision %+v pages %v err %v", attempts, host.state, pages, err)
	}
}

// Recovery of the chain cannot clear an existing operator incident.
func TestWatchNeverClears(t *testing.T) {
	host := &testChainControl{}
	if _, err := host.Set(t.Context(), "oncall", "unknown spend"); err != nil {
		t.Fatal(err)
	}
	pages := []string{}
	if err := testChainWatch(host, &pages).Run(t.Context()); err != nil || host.state.Revision != 1 || host.state.RecordedBy != "oncall" || !slices.Equal(pages, []string{ComputeAlarmChainStopped}) {
		t.Fatalf("decision %+v pages %v err %v", host.state, pages, err)
	}
}
