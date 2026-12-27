// Credit that nothing could spend lasts longer, without a store: what is known of a network's services, and the days a
// time counts for. The runs on PostgreSQL are the server's (computet3/compute_credit_closed_t3_test.go).

package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// No is each service's own word, or that no broker answers at all; one yes is a yes whatever else can't be read; and
// everything else isn't known, which sells nothing and counts as nothing.
func TestComputeSpendableNowKeepsNoFromUnknown(t *testing.T) {
	env, ctx, networkId := newTestLedgerEnv(), context.Background(), operator.Id{1}
	unread := errors.New("unread")
	nowhere := fmt.Errorf("asked: %w", ErrComputeSpendableNowhere)
	yes := map[operator.Id]bool{networkId: true}
	for _, test := range []struct {
		label    string
		services map[string]*testSpendableService
		want     ComputeSpendable
	}{
		{label: "no service in this program", want: ComputeSpendableUnknown},
		{label: "each says no", services: map[string]*testSpendableService{"inference": {}, "enclaves": {}, "web_search": {}}, want: ComputeSpendableNo},
		{label: "web search alone", services: map[string]*testSpendableService{"inference": {}, "enclaves": {}, "web_search": {networkIds: yes}}, want: ComputeSpendableYes},
		{label: "one can't be read", services: map[string]*testSpendableService{"inference": {}, "enclaves": {err: unread}}, want: ComputeSpendableUnknown},
		{label: "one can't be read, another is open", services: map[string]*testSpendableService{"enclaves": {err: unread}, "inference": {networkIds: yes}}, want: ComputeSpendableYes},
		{label: "no broker answers", services: map[string]*testSpendableService{"inference": {err: nowhere}, "enclaves": {err: nowhere}}, want: ComputeSpendableNo},
		{label: "no broker for one, another unread", services: map[string]*testSpendableService{"inference": {err: nowhere}, "enclaves": {err: unread}}, want: ComputeSpendableUnknown},
	} {
		t.Run(test.label, func(t *testing.T) {
			testComputeSalesRegistry(t)
			for name, service := range test.services {
				RegisterComputeSpendableService(name, service)
			}
			if got := ComputeSpendableNow(env, ctx, networkId); got != test.want {
				t.Errorf("%d, want %d", got, test.want)
			}
			if open := ComputeSalesOpen(env, ctx, networkId); open != (test.want == ComputeSpendableYes) {
				t.Errorf("sales open %t", open)
			}
			if got := ComputeSpendableNow(env, ctx, operator.Id{}); got != ComputeSpendableUnknown {
				t.Errorf("no network: %d", got)
			}
		})
	}
}

// A time counts from a day, by whole days rounded up, for the credit there was: not for what had ended before it began,
// and for what was added while it went on only from then.
func TestComputeCreditClosedDays(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	day := 24 * time.Hour
	start := time.Date(2026, time.December, 27, 10, 0, 0, 0, time.UTC)
	added := start.AddDate(0, -3, 0)
	expire := settings.CreditExpireTimeAfter(added)
	addedWithin := settings.CreditExpireTimeAfter(start.Add(2 * day))
	at := func(offset time.Duration) *time.Time {
		at := start.Add(offset)
		return &at
	}
	for _, test := range []struct {
		label  string
		closed time.Duration
		expire *time.Time
		want   int
	}{
		{label: "an hour", closed: time.Hour, expire: &expire},
		{label: "a second less than a day", closed: day - time.Second, expire: &expire},
		{label: "a day", closed: day, expire: &expire, want: 1},
		{label: "a day and a second", closed: day + time.Second, expire: &expire, want: 2},
		{label: "three days", closed: 3 * day, expire: &expire, want: 3},
		{label: "no credit was ever added", closed: 3 * day},
		{label: "the credit had ended", closed: 3 * day, expire: at(0)},
		{label: "the credit's end came within it", closed: 3 * day, expire: at(time.Hour), want: 3},
		{label: "credit added after two days of five", closed: 5 * day, expire: &addedWithin, want: 3},
		{label: "credit added in its last hours", closed: 2*day + time.Hour, expire: &addedWithin},
	} {
		if got := computeCreditClosedDays(settings, start, start.Add(test.closed), test.expire); got != test.want {
			t.Errorf("%s: %d days, want %d", test.label, got, test.want)
		}
	}

	// a page shows the end with the days so far, and no more of them than unseen time counts
	closed := &model.ComputeCreditClosed{StartTime: start, SeenTime: start.Add(2 * day)}
	for _, test := range []struct {
		label string
		now   time.Duration
		days  int
	}{
		{label: "within the first day", now: 5 * time.Hour}, {label: "two days on", now: 2 * day, days: 2},
		{label: "not seen for a day", now: 3 * day, days: 3}, {label: "not seen for a month", now: 32 * day, days: 5},
	} {
		if got := computeCreditClosedExpire(settings, closed, expire, start.Add(test.now)); !got.Equal(expire.AddDate(0, 0, test.days)) {
			t.Errorf("%s: the page says %v", test.label, got)
		}
	}
	closed.EndTime = at(2 * day)
	if got := computeCreditClosedExpire(settings, closed, expire, start.Add(3*day)); !got.Equal(expire) {
		t.Errorf("one that ended counts twice: %v", got)
	}
	if !computeCreditClosedHolds(&model.ComputeCreditClosed{StartTime: start}, start.Add(time.Hour)) ||
		computeCreditClosedHolds(&model.ComputeCreditClosed{StartTime: start}, start) || computeCreditClosedHolds(closed, expire) || computeCreditClosedHolds(nil, expire) {
		t.Error("credit waits for the wrong time")
	}
}
