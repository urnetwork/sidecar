package controller

// Credit expiry as the sidecar repo sees it (DESIGN-SECOND-PASS.md §48.7, D-TIER-39, CO-140; tier-credit-expiry): the
// notice owed by the time left, its key, the lapse's split of lots around the reserves, and the run off until the
// terms' time is set. The run on real PostgreSQL, the date's moves, the reserves kept, the notices and the balance
// route, runs in server/computet3/compute_credit_expiry_t3_test.go.

import (
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// The notice owed is the smallest offset the time left falls within: 30 days out to 7 days, then 7 days; none past
// 30 days, at the date or after it, and no offset that is not positive.
func TestComputeCreditNoticeOffsetTakesTheSmallestThatHolds(t *testing.T) {
	day := 24 * time.Hour
	offsets := model.DefaultComputeLedgerSettings().CreditExpiryNoticeOffsets
	for _, c := range []struct {
		left   time.Duration
		want   time.Duration
		wantOk bool
	}{
		{left: 31 * day},
		{left: 30*day + time.Second},
		{left: 30 * day, want: 30 * day, wantOk: true},
		{left: 8 * day, want: 30 * day, wantOk: true},
		{left: 7*day + time.Second, want: 30 * day, wantOk: true},
		{left: 7 * day, want: 7 * day, wantOk: true},
		{left: time.Second, want: 7 * day, wantOk: true},
		{left: 0},
		{left: -day},
	} {
		got, ok := computeCreditNoticeOffset(offsets, c.left)
		if ok != c.wantOk || got != c.want {
			t.Errorf("%v left: %v %t, want %v %t", c.left, got, ok, c.want, c.wantOk)
		}
	}
	// the offsets' order does not matter, and one not positive is never owed
	if got, ok := computeCreditNoticeOffset([]time.Duration{7 * day, 0, -day, 30 * day}, 2*day); !ok || got != 7*day {
		t.Errorf("unordered offsets: %v %t", got, ok)
	}
}

// A notice's key names the network, the date's UTC day and the offset, so a daily run owes it once and a date a new
// credit moved, or the other offset, owes its own; it holds ids and numbers alone.
func TestComputeCreditNoticeKeyIsOncePerDateAndOffset(t *testing.T) {
	networkId := operator.Id{0x01, 0x93, 0x5f}
	expire := time.Date(2027, time.December, 16, 13, 30, 0, 0, time.UTC)
	day := 24 * time.Hour
	key := computeCreditNoticeKey(networkId, expire, 30*day)
	if key != "credit_expiring/"+networkId.String()+"/2027-12-16/720h" {
		t.Errorf("the key %q", key)
	}
	if computeCreditNoticeKey(networkId, expire.Add(time.Hour), 30*day) != key {
		t.Error("an hour's change of the same day's date owes the notice again")
	}
	for _, other := range []string{
		computeCreditNoticeKey(networkId, expire.AddDate(0, 0, 1), 30*day),
		computeCreditNoticeKey(networkId, expire, 7*day),
		computeCreditNoticeKey(operator.Id{0x02}, expire, 30*day),
	} {
		if other == key {
			t.Errorf("%q owes nothing new", other)
		}
	}
	// a zone other than UTC names the date by its UTC day
	if computeCreditNoticeKey(networkId, expire.In(time.FixedZone("JST", 9*3600)), 30*day) != key {
		t.Error("the key follows the zone")
	}
	if strings.ContainsAny(key, " \n") {
		t.Errorf("the key holds words: %q", key)
	}
}

// The lapse keeps the reserves' credit in the lots listed first, the order their charges draw, lapses every other
// remainder, and lapses promotions whole: what is left of the lots after it is the reserves' credit exactly, or all
// of the non-promotional credit where the reserves hold more.
func TestComputeCreditLapseKeepsTheReservesCredit(t *testing.T) {
	usd := func(dollars int64) int64 {
		return dollars * model.ComputeCreditNanoUsd
	}
	grant := &model.ComputeLot{LotId: operator.Id{0x01}, Kind: model.ComputeLotKindSubscription, RemainingNanoUsd: usd(4)}
	purchase := &model.ComputeLot{LotId: operator.Id{0x02}, Kind: model.ComputeLotKindPurchase, RemainingNanoUsd: usd(10)}
	block := &model.ComputeLot{LotId: operator.Id{0x03}, Kind: model.ComputeLotKindPaygoBlock, RemainingNanoUsd: usd(5)}
	promotion := &model.ComputeLot{LotId: operator.Id{0x04}, Kind: model.ComputeLotKindPromotion, RemainingNanoUsd: usd(3)}
	lots := []*model.ComputeLot{grant, purchase, block, promotion}
	lapsedOf := func(changes []*model.ComputeLotChange) map[operator.Id]int64 {
		lapsed := map[operator.Id]int64{}
		for _, change := range changes {
			if change.RemainingDelta != -change.LapsedAddNanoUsd || change.LapsedAddNanoUsd <= 0 {
				t.Errorf("a change that is no lapse: %+v", change)
			}
			lapsed[change.LotId] += change.LapsedAddNanoUsd
		}
		return lapsed
	}
	for _, c := range []struct {
		label    string
		reserved int64
		want     map[operator.Id]int64
	}{
		{"no reserve", 0, map[operator.Id]int64{grant.LotId: usd(4), purchase.LotId: usd(10), block.LotId: usd(5), promotion.LotId: usd(3)}},
		// an enclave's month of $4.32 and storage's 4.93 credits, kept in the grant and then the purchase
		{"a month and storage", 4_320_000_000 + 4_930_000_000, map[operator.Id]int64{purchase.LotId: usd(14) - 4_320_000_000 - 4_930_000_000, block.LotId: usd(5), promotion.LotId: usd(3)}},
		{"reserves past the paid lots", usd(25), map[operator.Id]int64{promotion.LotId: usd(3)}},
		{"a negative reserve reads as none", -usd(1), map[operator.Id]int64{grant.LotId: usd(4), purchase.LotId: usd(10), block.LotId: usd(5), promotion.LotId: usd(3)}},
	} {
		changes, lapsed := computeCreditLapseChanges(lots, c.reserved, 0)
		got := lapsedOf(changes)
		total := int64(0)
		for lotId, want := range c.want {
			total += want
			if got[lotId] != want {
				t.Errorf("%s: lot %x lapsed %d, want %d", c.label, lotId[0], got[lotId], want)
			}
		}
		if len(got) != len(c.want) || lapsed != total {
			t.Errorf("%s: lapsed %d in %d lots, want %d in %d", c.label, lapsed, len(got), total, len(c.want))
		}
	}
	if changes, lapsed := computeCreditLapseChanges([]*model.ComputeLot{}, 0, 0); len(changes) != 0 || lapsed != 0 {
		t.Error("no lots lapse something")
	}
	// the settled balance is $5 short of the lots: past a reserve of $2 the grant's last $2 and $3 of the purchase pay
	// that, and only the rest lapses, a promotion whole
	changes, lapsed := computeCreditLapseChanges(lots, usd(2), usd(5))
	want := []model.ComputeLotChange{
		{LotId: grant.LotId, RemainingDelta: -usd(2)},
		{LotId: purchase.LotId, RemainingDelta: -usd(10), LapsedAddNanoUsd: usd(7)},
		{LotId: block.LotId, RemainingDelta: -usd(5), LapsedAddNanoUsd: usd(5)},
		{LotId: promotion.LotId, RemainingDelta: -usd(3), LapsedAddNanoUsd: usd(3)},
	}
	if lapsed != usd(15) || !slices.EqualFunc(changes, want, func(change *model.ComputeLotChange, want model.ComputeLotChange) bool { return *change == want }) {
		t.Errorf("with an overrun %d lapsed by %+v, want %+v", lapsed, changes, want)
	}
}

// What a network owes and no draw could pay, since its charges are past their retention, was taken off its balance all
// year: the lots pay it before they lapse, past what the reserves hold, so that only the free balance lapses and the
// debt is not owed once more after it. No promotion pays it.
func TestComputeCreditLapsePaysAnOverrunNoDrawPaid(t *testing.T) {
	grant := &model.ComputeLot{LotId: operator.Id{0x01}, Kind: model.ComputeLotKindSubscription, RemainingNanoUsd: 5_000}
	purchase := &model.ComputeLot{LotId: operator.Id{0x02}, Kind: model.ComputeLotKindPurchase, RemainingNanoUsd: 10_000}
	promotion := &model.ComputeLot{LotId: operator.Id{0x03}, Kind: model.ComputeLotKindPromotion, RemainingNanoUsd: 3_000}
	lots := []*model.ComputeLot{grant, purchase, promotion}
	type change struct {
		lotId  operator.Id
		delta  int64
		lapsed int64
	}
	for _, c := range []struct {
		label    string
		reserved int64
		overrun  int64
		want     []change
		paid     int64
	}{
		{"a small debt", 0, 1_317, []change{{grant.LotId, -5_000, 3_683}, {purchase.LotId, -10_000, 10_000}, {promotion.LotId, -3_000, 3_000}}, 1_317},
		{"a debt beside reserves", 4_000, 2_000, []change{{grant.LotId, -1_000, 0}, {purchase.LotId, -10_000, 9_000}, {promotion.LotId, -3_000, 3_000}}, 2_000},
		{"a debt past the paid lots", 0, 20_000, []change{{grant.LotId, -5_000, 0}, {purchase.LotId, -10_000, 0}, {promotion.LotId, -3_000, 3_000}}, 15_000},
		{"a balance past its lots owes nothing", 15_000, -1, []change{{promotion.LotId, -3_000, 3_000}}, 0},
	} {
		changes, lapsed := computeCreditLapseChanges(lots, c.reserved, c.overrun)
		got, total, paid := []change{}, int64(0), int64(0)
		for _, made := range changes {
			got = append(got, change{made.LotId, made.RemainingDelta, made.LapsedAddNanoUsd})
			total += made.LapsedAddNanoUsd
			paid += -made.RemainingDelta - made.LapsedAddNanoUsd
		}
		if !slices.Equal(got, c.want) || lapsed != total || paid != c.paid {
			t.Errorf("%s: %+v, %d lapsed and %d paid, want %+v and %d paid", c.label, got, lapsed, paid, c.want, c.paid)
		}
	}
}

// Until the settings carry the terms' effective time the run is off: it answers so before it reads a clock or a
// database.
func TestComputeExpireCreditsIsOffWithoutTheTerms(t *testing.T) {
	result, err := ComputeExpireCredits(nil, t.Context(), model.DefaultComputeLedgerSettings())
	if err != nil || result == nil || !result.Off || result.NoticeCount != 0 || result.NetworkCount != 0 {
		t.Errorf("the run without terms: %+v %v", result, err)
	}
}
