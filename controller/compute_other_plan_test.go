// Other plans (compute_other_plan.go; DESIGN-COMPUTE §48.6), over rows alone: which subscription is the network's plan,
// the days its other plans hold that it is owed, counted once however often a notice comes, what a store's answer to a
// move does, when work is tried again, and what a person is told. The same over a real ledger is server's
// computet3/compute_other_plan_t3_test.go.

package controller

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The rows of a network whose plan is of market and ref, paid from start to end.
func testPlanRows(market model.ComputeMarket, ref string, enabled bool, start time.Time, end time.Time) *computePlanRows {
	networkId := sidecar.NewId()
	credits := int64(25)
	monthly := &model.ComputeAutoRenew{NetworkId: networkId, Mode: model.ComputeAutoRenewModeMonthly, Enabled: enabled, Market: market, MonthlyCredits: &credits}
	if market == model.ComputeMarketStripe {
		monthly.StripeSubscriptionId = &ref
	} else {
		monthly.StoreRef = &ref
	}
	return &computePlanRows{
		monthly: monthly,
		tier: &model.ComputeTier{
			NetworkId: networkId, Tier: model.ComputeTierLevelMini, Market: market, MarketRef: ref, PeriodStart: start, PeriodEnd: end,
			State: model.ComputeTierStateActive, UpdateTime: start,
		},
	}
}

func testOtherPlan(market model.ComputeMarket, ref string, start time.Time, end time.Time, renews bool) *model.ComputeOtherPlan {
	return &model.ComputeOtherPlan{
		NetworkId: sidecar.NewId(), Market: market, MarketRef: ref, Tier: model.ComputeTierLevelMini,
		PeriodStart: start, PeriodEnd: end, Renews: renews, Stop: computeOtherPlanStopOf(market),
	}
}

// A store subscription's report is the plan's own where the monthly row names it or the one it replaced, another
// plan's where one names it, and the plan where it is the newest or the only one; one whose period began before the
// plan's, or that names none, stands beside it; and one that bills no more and holds no paid day is nothing.
func TestComputeStoreReportKeepsTheNewestPlan(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end, now := start.AddDate(0, 1, 0), start.AddDate(0, 0, 10)
	apple, play, stripe := model.ComputeMarketAppStore, model.ComputeMarketGooglePlay, model.ComputeMarketStripe
	rows := func(market model.ComputeMarket, ref string, enabled bool, others ...*model.ComputeOtherPlan) *computePlanRows {
		made := testPlanRows(market, ref, enabled, start, end)
		made.others = others
		return made
	}
	report := func(market model.ComputeMarket, ref string, replaces string, renews bool) *ComputeStoreSubscriptionReport {
		return &ComputeStoreSubscriptionReport{Market: market, StoreRef: ref, ReplacesStoreRef: replaces, NextTier: sidecar.ComputeTierPro, Renews: renews}
	}
	paid := func(periodStart time.Time, state model.ComputeTierState) *ComputeTierChange {
		return &ComputeTierChange{Tier: sidecar.ComputeTierPro, PeriodStart: periodStart, PeriodEnd: periodStart.AddDate(0, 1, 0), State: state}
	}
	active, ending, ended := model.ComputeTierStateActive, model.ComputeTierStateEnding, model.ComputeTierStateEnded
	for name, c := range map[string]struct {
		rows   *computePlanRows
		period *ComputeTierChange
		report *ComputeStoreSubscriptionReport
		want   computeStoreReportPlaceKind
	}{
		"the first plan":                 {&computePlanRows{}, paid(now, active), report(apple, "1000", "", true), computeStoreReportTakes},
		"a first plan turned off":        {&computePlanRows{}, paid(now, ending), report(apple, "1000", "", false), computeStoreReportTakes},
		"a stopped plan never heard of":  {&computePlanRows{}, paid(start.AddDate(0, -2, 0), ended), report(apple, "1000", "", false), computeStoreReportNothing},
		"its own plan":                   {rows(apple, "1000", true), paid(end, active), report(apple, "1000", "", true), computeStoreReportOwn},
		"its own plan turned off":        {rows(apple, "1000", true), paid(start, ending), report(apple, "1000", "", false), computeStoreReportOwn},
		"a Play plan change":             {rows(play, "token-a", true), paid(now, active), report(play, "token-b", "token-a", true), computeStoreReportOwn},
		"Play over the App Store":        {rows(apple, "1000", true), paid(now, active), report(play, "token-a", "", true), computeStoreReportTakes},
		"the App Store over Play":        {rows(play, "token-a", true), paid(now, active), report(apple, "1000", "", true), computeStoreReportTakes},
		"the App Store over Stripe":      {rows(stripe, "sub_a", true), paid(now, active), report(apple, "1000", "", true), computeStoreReportTakes},
		"over one off with days left":    {rows(stripe, "sub_a", false), paid(now, active), report(apple, "1000", "", true), computeStoreReportTakes},
		"an older plan heard of late":    {rows(stripe, "sub_a", true), paid(start.AddDate(0, 0, -5), active), report(play, "token-a", "", true), computeStoreReportOther},
		"a plan that names no period":    {rows(stripe, "sub_a", true), &ComputeTierChange{}, report(play, "token-a", "", true), computeStoreReportOther},
		"another plan again, renewed":    {rows(stripe, "sub_a", true, testOtherPlan(apple, "1000", start, end, true)), paid(end, active), report(apple, "1000", "", true), computeStoreReportOther},
		"another plan bought again":      {rows(stripe, "sub_a", true, testOtherPlan(apple, "1000", start.AddDate(0, -2, 0), start.AddDate(0, -1, 0), false)), paid(now, active), report(apple, "1000", "", true), computeStoreReportTakes},
		"turned back on, not bought":     {rows(stripe, "sub_a", true, testOtherPlan(apple, "1000", start, end, false)), paid(start, active), report(apple, "1000", "", true), computeStoreReportOther},
		"Play's bought again":            {rows(stripe, "sub_a", true, testOtherPlan(play, "token-a", start, end, false)), paid(now, active), report(play, "token-b", "token-a", true), computeStoreReportTakes},
		"another plan's Play change":     {rows(stripe, "sub_a", true, testOtherPlan(play, "token-a", start, end, true)), paid(now, active), report(play, "token-b", "token-a", true), computeStoreReportOther},
		"another plan's late last word":  {rows(stripe, "sub_a", true, testOtherPlan(play, "token-a", start, end, false)), paid(start, ended), report(play, "token-a", "", false), computeStoreReportOther},
		"a stopped plan beside this one": {rows(stripe, "sub_a", true), paid(start.AddDate(0, -2, 0), ended), report(play, "token-z", "", false), computeStoreReportNothing},
	} {
		if got := computeStoreReportPlace(c.rows, c.period, c.report, now); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// The days another plan had left when the new one began move the new one's next bill by exactly as many, once: a notice
// repeated or late owes nothing more, one more paid month of the other plan owes that month, and a move not made yet
// grows by it.
func TestComputeOtherPlanDaysAreOwedOnce(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	start := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	otherStart, otherEnd := start.AddDate(0, 0, -12), start.AddDate(0, 0, 18)
	rows := testPlanRows(model.ComputeMarketStripe, "sub_a", true, start, end)
	other := testOtherPlan(model.ComputeMarketAppStore, "1000", otherStart, otherEnd, true)
	others := []*model.ComputeOtherPlan{other}
	if changed := computePlanOwe(settings, rows.tier, others, start); len(changed) != 1 || other.MoveTo == nil {
		t.Fatalf("nothing owed: %+v", other)
	}
	if want := end.Add(18 * 24 * time.Hour); !other.MoveFrom.Equal(end) || !other.MoveTo.Equal(want) || other.NextTryTime == nil {
		t.Fatalf("moved from %v to %v, want %v to %v", other.MoveFrom, other.MoveTo, end, want)
	}
	// the App Store's renewal is its holder's: only the move is ours
	if other.Stop != model.ComputeOtherPlanStopHolder {
		t.Fatalf("the App Store's renewal is %d", other.Stop)
	}
	// the same notice again, and an older one
	for _, period := range [][2]time.Time{{otherStart, otherEnd}, {otherStart.AddDate(0, -1, 0), otherStart}} {
		computeOtherPlanNotice(other, sidecar.ComputeTierMini, period[0], period[1], true)
		if changed := computePlanOwe(settings, rows.tier, others, start.Add(time.Hour)); len(changed) != 0 {
			t.Fatalf("a repeated notice owed again: %+v", other)
		}
	}
	// it bills once more before its holder ends it: that month is owed as well, on top of the move under way
	renewedEnd := otherEnd.AddDate(0, 1, 0)
	computeOtherPlanNotice(other, sidecar.ComputeTierMini, otherEnd, renewedEnd, true)
	computePlanOwe(settings, rows.tier, others, otherEnd)
	if want := end.Add(renewedEnd.Sub(start)); !other.MoveTo.Equal(want) {
		t.Fatalf("after its renewal the plan moves to %v, want %v", other.MoveTo, want)
	}
	// a plan that was off already, and one that began after the plan did, owe their own days alone
	off := testOtherPlan(model.ComputeMarketGooglePlay, "token-a", start.AddDate(0, 0, 3), start.AddDate(0, 0, 33), false)
	computePlanOwe(settings, rows.tier, []*model.ComputeOtherPlan{off}, start.AddDate(0, 0, 3))
	if off.MoveTo == nil || off.MoveTo.Sub(*off.MoveFrom) != 30*24*time.Hour {
		t.Fatalf("a plan that began later: %+v", off)
	}
	// minutes between two stores' clocks move nothing
	minutes := testOtherPlan(model.ComputeMarketGooglePlay, "token-b", start.AddDate(0, -1, 0), start.Add(40*time.Minute), false)
	if computePlanOwe(settings, rows.tier, []*model.ComputeOtherPlan{minutes}, start); minutes.MoveTo != nil || minutes.NextTryTime != nil {
		t.Fatalf("40 minutes moved a bill: %+v", minutes)
	}
}

// Nothing is owed, stopped or told before the new plan is paid for: its monthly row may stand while the tier is still
// the other plan's.
func TestComputeOtherPlanWaitsForThePayment(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rows := testPlanRows(model.ComputeMarketStripe, "sub_a", true, start, start.AddDate(0, 1, 0))
	rows.others = []*model.ComputeOtherPlan{testOtherPlan(model.ComputeMarketAppStore, "1000", start, start.AddDate(0, 1, 0), true)}
	settings := model.DefaultComputeLedgerSettings()
	if !rows.credited() || computeOtherPlanTold(settings, rows, start) == nil {
		t.Fatal("a paid plan's other plan is not told")
	}
	rows.tier.Market, rows.tier.MarketRef = model.ComputeMarketAppStore, "1000"
	if rows.credited() || computeOtherPlanTold(settings, rows, start) != nil {
		t.Fatal("the other plan is told before the new one is paid for")
	}
	rows.tier = nil
	if rows.credited() || computeOtherPlanTold(settings, rows, start) != nil {
		t.Fatal("the other plan is told with no tier paid for")
	}
}

// The plan a newer one takes the place of keeps its paid days as another plan, its renewal ours to turn off but the App
// Store's; one off with days left is kept too, and one with neither is none.
func TestComputePlanLeftKeepsItsDays(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end, now := start.AddDate(0, 1, 0), start.AddDate(0, 0, 10)
	taking := computePlanRef{market: model.ComputeMarketStripe, marketRef: "sub_new"}
	for _, c := range []struct {
		market  model.ComputeMarket
		enabled bool
		now     time.Time
		stop    model.ComputeOtherPlanStop
		none    bool
	}{
		{market: model.ComputeMarketAppStore, enabled: true, now: now, stop: model.ComputeOtherPlanStopHolder},
		{market: model.ComputeMarketGooglePlay, enabled: true, now: now, stop: model.ComputeOtherPlanStopOwed},
		{market: model.ComputeMarketStripe, enabled: true, now: now, stop: model.ComputeOtherPlanStopOwed},
		{market: model.ComputeMarketGooglePlay, enabled: false, now: now, stop: model.ComputeOtherPlanStopOwed},
		{market: model.ComputeMarketGooglePlay, enabled: false, now: end, none: true},
	} {
		rows := testPlanRows(c.market, "ref", c.enabled, start, end)
		left := computePlanLeft(settings, rows.tier.NetworkId, rows.monthly, rows.tier, taking, c.now)
		if (left == nil) != c.none {
			t.Fatalf("%s enabled %v: left %+v", c.market, c.enabled, left)
		}
		if c.none {
			continue
		}
		if left.Renews != c.enabled || left.Stop != c.stop || !left.PeriodEnd.Equal(end) || left.Tier != model.ComputeTierLevelMini || left.Check() != nil {
			t.Errorf("%s enabled %v: left %+v, %v", c.market, c.enabled, left, left.Check())
		}
	}
	rows := testPlanRows(model.ComputeMarketStripe, "sub_new", true, start, end)
	if left := computePlanLeft(settings, rows.tier.NetworkId, rows.monthly, rows.tier, taking, now); left != nil {
		t.Errorf("the plan left itself: %+v", left)
	}
}

// A store's answer to a move: made, the tier lasts as long and what was added meanwhile is still to move; not made,
// since the plan billed again or changed, every day is owed from the bill that stands now; and an answer for a plan
// that is no longer the network's changes nothing.
func TestComputePlanMoveAnswers(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end, to := start.AddDate(0, 1, 0), start.AddDate(0, 1, 18)
	settings := model.DefaultComputeLedgerSettings()
	fresh := func() (*model.ComputeTier, *model.ComputeOtherPlan, *ComputePlanMove) {
		rows := testPlanRows(model.ComputeMarketStripe, "sub_a", true, start, end)
		other := testOtherPlan(model.ComputeMarketAppStore, "1000", start, start.AddDate(0, 0, 18), true)
		from, moveTo := end, to
		other.MoveFrom, other.MoveTo = &from, &moveTo
		return rows.tier, other, &ComputePlanMove{Market: model.ComputeMarketStripe, MarketRef: "sub_a", From: end, To: to}
	}
	tier, other, move := fresh()
	if !computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: to, Moved: true}) || !tier.PeriodEnd.Equal(to) || other.MoveTo != nil {
		t.Fatalf("a move made: %+v, %+v", tier, other)
	}
	// the same answer again
	if computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: to, Moved: true}) || !tier.PeriodEnd.Equal(to) {
		t.Fatal("a repeated answer moved the tier")
	}
	// five days were added while the store was asked
	tier, other, move = fresh()
	grown := to.AddDate(0, 0, 5)
	other.MoveTo = &grown
	if !computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: to, Moved: true}) || !tier.PeriodEnd.Equal(to) ||
		other.MoveTo == nil || !other.MoveFrom.Equal(to) || !other.MoveTo.Equal(grown) {
		t.Fatalf("a move that grew: %+v, %+v", tier, other)
	}
	// the store moved it by ten of the days: the rest is a new move
	tier, other, move = fresh()
	part := end.AddDate(0, 0, 10)
	if !computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: part, Moved: true}) || !tier.PeriodEnd.Equal(part) ||
		other.MoveTo == nil || !other.MoveFrom.Equal(part) || !other.MoveTo.Equal(to) {
		t.Fatalf("a move made in part: %+v, %+v", tier, other)
	}
	// a store that counts whole seconds: the rest of one is let go
	tier, other, move = fresh()
	short := to.Add(-400 * time.Millisecond)
	if !computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: short, Moved: true}) || !tier.PeriodEnd.Equal(short) || other.MoveTo != nil {
		t.Fatalf("a move short by less than a second: %+v, %+v", tier, other)
	}
	// the plan billed again before the move, and the store was asked by an old bill
	tier, other, move = fresh()
	billed := end.AddDate(0, 1, 0)
	if computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: billed}) || !tier.PeriodEnd.Equal(end) ||
		!other.MoveFrom.Equal(billed) || other.MoveTo.Sub(*other.MoveFrom) != to.Sub(end) {
		t.Fatalf("a move its plan outran: %+v, %+v", tier, other)
	}
	// the other month was refunded while the store moved the bill: the days it moved stay, and none are owed
	tier, other, move = fresh()
	other.Refunded, other.MoveFrom, other.MoveTo = true, nil, nil
	if !computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: to, Moved: true}) || !tier.PeriodEnd.Equal(to) || other.MoveTo != nil {
		t.Fatalf("a refund during the move: %+v, %+v", tier, other)
	}
	tier, other, move = fresh()
	other.Refunded, other.MoveFrom, other.MoveTo = true, nil, nil
	if computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: end}) || !tier.PeriodEnd.Equal(end) {
		t.Fatalf("a refund before the move: %+v, %+v", tier, other)
	}
	// another plan took its place meanwhile
	tier, other, move = fresh()
	tier.MarketRef = "sub_b"
	if computePlanMoved(settings, tier, other, move, &ComputePlanMoveAnswer{NextBillTime: to, Moved: true}) || !tier.PeriodEnd.Equal(end) || other.MoveTo == nil {
		t.Fatalf("an old plan's answer: %+v, %+v", tier, other)
	}
}

// A move not made when its plan is taken over is owed to the new plan, every day of it, whatever the days between the two
// purchases: they were the first plan's. The plan that is left owes its own days beside it.
func TestComputePlanMoveFollowsTheNewestPlan(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	day := func(count int) time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).AddDate(0, 0, count) }
	apple := testOtherPlan(model.ComputeMarketAppStore, "1000", day(0), day(30), false)
	first := testPlanRows(model.ComputeMarketStripe, "sub_a", true, day(10), day(40))
	computePlanOwe(settings, first.tier, []*model.ComputeOtherPlan{apple}, day(10))
	if apple.MoveTo.Sub(*apple.MoveFrom) != 20*24*time.Hour {
		t.Fatalf("the first plan's move: %+v", apple)
	}
	// five days on, its store still silent, a plan from Google Play
	second := testPlanRows(model.ComputeMarketGooglePlay, "token", true, day(15), day(45))
	left := computePlanLeft(settings, second.tier.NetworkId, first.monthly, first.tier, computePlanRefOfRow(second.monthly), day(15))
	others := []*model.ComputeOtherPlan{apple, left}
	computePlanOwe(settings, second.tier, others, day(15))
	owed := time.Duration(0)
	for _, row := range others {
		if !row.MoveFrom.Equal(day(45)) || row.NextTryTime == nil {
			t.Fatalf("a move of the plan that was left: %+v", row)
		}
		owed += row.MoveTo.Sub(*row.MoveFrom)
	}
	// 30 paid days of each plan, 15 of them used
	if total := day(45).Add(owed).Sub(day(15)); total != 75*24*time.Hour {
		t.Fatalf("%s left, want 75 days", total)
	}
	if changed := computePlanOwe(settings, second.tier, others, day(16)); len(changed) != 0 {
		t.Fatalf("the same rows again: %+v", changed)
	}
}

// The refund of a period that was moved past other days is still of that period, and one of an earlier period is not.
func TestComputeOtherPlanSamePeriod(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	row := testOtherPlan(model.ComputeMarketStripe, "sub_a", start, end.AddDate(0, 0, 12), false)
	for _, test := range []struct {
		start time.Time
		end   time.Time
		same  bool
	}{
		{start: start, end: end, same: true},
		{start: start, end: row.PeriodEnd, same: true},
		{start: start.AddDate(0, -1, 0), end: start},
		{start: end.AddDate(0, 0, 12), end: end.AddDate(0, 1, 12)},
	} {
		if same := computeOtherPlanSamePeriod(row, &ComputeTierChange{PeriodStart: test.start, PeriodEnd: test.end}); same != test.same {
			t.Errorf("%s to %s: %t", test.start, test.end, same)
		}
	}
}

// The plan that comes next is one that renews, then the one paid for longest, and one refunded last; one over is none. A
// refunded month owes no day, its late notice brings none back, and one more paid month counts again.
func TestComputePlanNextLeavesRefundedDaysOut(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	of := func(ref string, days int, renews bool, refunded bool) *model.ComputeOtherPlan {
		row := testOtherPlan(model.ComputeMarketGooglePlay, ref, now.AddDate(0, 0, days-30), now.AddDate(0, 0, days), renews)
		row.Refunded = refunded
		return row
	}
	short, long, renews, over := of("short", 3, false, false), of("long", 20, false, false), of("renews", 1, true, false), of("over", -1, false, false)
	refunded, refundedOff := of("refunded", 25, true, true), of("refunded_off", 25, false, true)
	for i, test := range []struct {
		others []*model.ComputeOtherPlan
		next   *model.ComputeOtherPlan
	}{
		{},
		{others: []*model.ComputeOtherPlan{over, refundedOff}},
		{others: []*model.ComputeOtherPlan{short, long, over}, next: long},
		{others: []*model.ComputeOtherPlan{long, renews, short}, next: renews},
		{others: []*model.ComputeOtherPlan{refunded, short}, next: short},
		{others: []*model.ComputeOtherPlan{short, refunded}, next: short},
		{others: []*model.ComputeOtherPlan{refundedOff, refunded}, next: refunded},
	} {
		if next := computePlanNext(test.others, now); next != test.next {
			t.Errorf("case %d: %+v", i, next)
		}
	}
	if owed := computeOtherPlanOwed(refunded, now); owed != 0 {
		t.Fatalf("a refunded month owes %s", owed)
	}
	if computeOtherPlanNotice(refunded, sidecar.ComputeTierMini, refunded.PeriodStart, refunded.PeriodEnd, true); !refunded.Refunded {
		t.Fatal("a late notice of a refunded month brought its days back")
	}
	computeOtherPlanNotice(refunded, sidecar.ComputeTierMini, refunded.PeriodEnd, refunded.PeriodEnd.AddDate(0, 1, 0), true)
	if refunded.Refunded || !computeOtherPlanPaid(refunded, now) {
		t.Fatalf("its next paid month: %+v", refunded)
	}
}

// A store that fails is tried again after a wait that doubles to the settings' longest, alarmed once at the settings'
// count; an answer that leaves work tries again at once, and finished work is tried no more.
func TestComputeOtherPlanTriesAgain(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	other := testOtherPlan(model.ComputeMarketGooglePlay, "token-a", now, now.AddDate(0, 1, 0), true)
	waits := []time.Duration{}
	alarms := 0
	for range 10 {
		if computeOtherPlanTried(settings, other, true, now) {
			alarms += 1
		}
		waits = append(waits, other.NextTryTime.Sub(now))
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60, 60}
	for i, wait := range waits {
		if wait != want[i]*time.Minute {
			t.Fatalf("the waits are %v", waits)
		}
	}
	if alarms != 1 || other.TryCount != 10 {
		t.Fatalf("%d alarms after %d tries", alarms, other.TryCount)
	}
	if computeOtherPlanTried(settings, other, false, now) || !other.NextTryTime.Equal(now) || other.TryCount != 0 {
		t.Fatalf("work left after an answer: %+v", other)
	}
	other.Renews, other.Stop = false, model.ComputeOtherPlanStopDone
	if computeOtherPlanTried(settings, other, false, now) || other.NextTryTime != nil {
		t.Fatalf("finished work is still due: %+v", other)
	}
}

// What a person is told of another plan: it bills again where only its holder can end it or our tries failed, we are
// turning it off, or it is off until its paid end, after which it is told no more.
func TestComputeOtherPlanTold(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	told := func(others ...*model.ComputeOtherPlan) *ComputeOtherPlanState {
		rows := testPlanRows(model.ComputeMarketStripe, "sub_a", true, start, end)
		rows.others = others
		return computeOtherPlanTold(settings, rows, start.AddDate(0, 0, 1))
	}
	apple := testOtherPlan(model.ComputeMarketAppStore, "1000", start, end, true)
	if state := told(apple); state == nil || state.Renewal != ComputeOtherPlanRenewalOn || state.Market != model.ComputeMarketAppStore || !state.PeriodEnd.Equal(end) {
		t.Fatalf("the App Store's: %+v", state)
	}
	play := testOtherPlan(model.ComputeMarketGooglePlay, "token-a", start, end.AddDate(0, 0, 5), true)
	if state := told(play); state.Renewal != ComputeOtherPlanRenewalStopping {
		t.Fatalf("Play's being turned off: %+v", state)
	}
	play.TryCount = settings.OtherPlanAskTryCount
	if state := told(play); state.Renewal != ComputeOtherPlanRenewalOn {
		t.Fatalf("Play's we could not turn off: %+v", state)
	}
	play.Renews, play.Stop = false, model.ComputeOtherPlanStopDone
	if state := told(play); state.Renewal != ComputeOtherPlanRenewalOff {
		t.Fatalf("Play's off: %+v", state)
	}
	if state := told(play, apple); state.Market != model.ComputeMarketAppStore {
		t.Fatalf("the one that bills again comes first: %+v", state)
	}
	if state := told(testOtherPlan(model.ComputeMarketGooglePlay, "token-b", start.AddDate(0, -1, 0), start, false)); state != nil {
		t.Fatalf("a plan that is over: %+v", state)
	}
}

// Without stores the other plans' work waits, and with none due nothing is asked of them.
func TestComputeOtherPlanStoresAreRegisteredOnce(t *testing.T) {
	func() {
		defer func() {
			if recover() == nil {
				t.Error("nil stores were registered")
			}
		}()
		RegisterComputePlanStores(nil)
	}()
	if result, err := ComputeOtherPlanRun(newTestLedgerEnv(), context.Background(), model.DefaultComputeLedgerSettings()); err == nil && result != nil {
		t.Errorf("a run without a ledger: %+v", result)
	}
}
