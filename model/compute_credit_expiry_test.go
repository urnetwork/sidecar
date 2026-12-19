package model

// Credit expiry's settings, kinds and step (DESIGN-SECOND-PASS.md §48.7, D-TIER-39, CO-140; tier-credit-expiry):
// the year's defaults, the date a credit carries the balance to, the terms' floor, the kinds that restart the year,
// and compute_account's new column immediately after compute_paygo.

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The defaults are §48.7's: a year, notices at 30 and 7 days, a daily run, and the rule off until the terms' time is
// set.
func TestComputeCreditExpiryDefaults(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	day := 24 * time.Hour
	if settings.CreditLifetimeMonthCount != 12 || settings.CreditExpiryInterval != day || settings.CreditExpiryBatchCount != 500 {
		t.Errorf("the year %d months, run every %v, %d a page", settings.CreditLifetimeMonthCount, settings.CreditExpiryInterval, settings.CreditExpiryBatchCount)
	}
	if !slices.Equal(settings.CreditExpiryNoticeOffsets, []time.Duration{30 * day, 7 * day}) {
		t.Errorf("the notices at %v", settings.CreditExpiryNoticeOffsets)
	}
	if settings.CreditExpiryTermsTime != nil || settings.CreditExpiryInForce() || settings.CreditExpiryFloor() != nil {
		t.Error("the rule is in force before the owner sets the terms' time")
	}
	stored := time.Date(2027, time.December, 16, 0, 0, 0, 0, time.UTC)
	if settings.CreditExpireTimeOf(&stored) != nil {
		t.Error("a date is shown while the rule is off")
	}
}

// A credit carries its balance a calendar year on, in UTC, a leap day rolling into March.
func TestComputeCreditExpireTimeIsACalendarYearOn(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	for _, c := range []struct {
		added time.Time
		want  time.Time
	}{
		{time.Date(2026, time.December, 16, 13, 30, 0, 0, time.UTC), time.Date(2027, time.December, 16, 13, 30, 0, 0, time.UTC)},
		// a year that spans Feb 29, 2028 is still the same calendar day
		{time.Date(2027, time.March, 1, 0, 0, 0, 0, time.UTC), time.Date(2028, time.March, 1, 0, 0, 0, 0, time.UTC)},
		{time.Date(2028, time.February, 29, 12, 0, 0, 0, time.UTC), time.Date(2029, time.March, 1, 12, 0, 0, 0, time.UTC)},
		// a zone other than UTC names the same instant, answered in UTC
		{time.Date(2026, time.December, 16, 7, 30, 0, 0, time.FixedZone("CST", -6*3600)), time.Date(2027, time.December, 16, 13, 30, 0, 0, time.UTC)},
	} {
		if got := settings.CreditExpireTimeAfter(c.added); !got.Equal(c.want) || got.Location() != time.UTC {
			t.Errorf("added %v: expires %v, want %v", c.added, got, c.want)
		}
	}
	settings.CreditLifetimeMonthCount = 6
	if got := settings.CreditExpireTimeAfter(time.Date(2027, time.January, 31, 0, 0, 0, 0, time.UTC)); !got.Equal(time.Date(2027, time.July, 31, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("six months on: %v", got)
	}
}

// With the terms' time set, the date in force is the later of the stored date and a year past the terms, a stored
// nil (credit added before the column) taking the floor; a zero lifetime keeps the rule off.
func TestComputeCreditExpireTimeOfTakesTheTermsFloor(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	terms := time.Date(2027, time.February, 1, 0, 0, 0, 0, time.UTC)
	settings.CreditExpiryTermsTime = &terms
	floor := time.Date(2028, time.February, 1, 0, 0, 0, 0, time.UTC)
	if !settings.CreditExpiryInForce() || settings.CreditExpiryFloor() == nil || !settings.CreditExpiryFloor().Equal(floor) {
		t.Fatalf("the floor %v", settings.CreditExpiryFloor())
	}
	earlier := time.Date(2027, time.December, 16, 0, 0, 0, 0, time.UTC)
	later := time.Date(2028, time.June, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		label  string
		stored *time.Time
		want   time.Time
	}{
		{"no stored date", nil, floor},
		{"credit sold before the rule", &earlier, floor},
		{"credit added after the terms", &later, later},
		{"exactly the floor", &floor, floor},
	} {
		got := settings.CreditExpireTimeOf(c.stored)
		if got == nil || !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", c.label, got, c.want)
		}
	}
	settings.CreditLifetimeMonthCount = 0
	if settings.CreditExpiryInForce() || settings.CreditExpireTimeOf(&later) != nil {
		t.Error("a zero lifetime puts the rule in force")
	}
}

// Any credit added restarts the year: a purchase, a plan's grant and a pay-as-you-go block; a promotion and an
// adjustment do not.
func TestComputeLotKindsThatRestartTheYear(t *testing.T) {
	for kind, restarts := range map[ComputeLotKind]bool{
		ComputeLotKindPurchase:     true,
		ComputeLotKindSubscription: true,
		ComputeLotKindPaygoBlock:   true,
		ComputeLotKindPromotion:    false,
		ComputeLotKindAdjustment:   false,
	} {
		if kind.RestartsCreditYear() != restarts {
			t.Errorf("%s restarts the year: %t", kind, kind.RestartsCreditYear())
		}
	}
	for kind := ComputeLotKind(0); kind <= ComputeLotKindPaygoBlock+1; kind += 1 {
		if !kind.Valid() && kind.RestartsCreditYear() {
			t.Errorf("an invalid kind %d restarts the year", kind)
		}
	}
}

// Add the account's nullable credit expiry before indexing x402 top-ups.
func TestComputeCreditExpireColumnPrecedesTopupIndex(t *testing.T) {
	steps := ComputeLedgerMigrations()
	for i, step := range steps {
		if step.Id != "compute_account_credit_expire" {
			continue
		}
		if strings.TrimSpace(step.Sql) != "ALTER TABLE compute_account ADD COLUMN credit_expire_time timestamptz" {
			t.Errorf("the credit expiry step is %q", step.Sql)
		}
		if i+1 >= len(steps) || steps[i+1].Id != "compute_op_x402_topup" {
			t.Error("credit expiry must immediately precede the x402 index")
		}
		return
	}
	t.Fatal("missing credit expiry step")
}

// Expiry follows paygo and respects both open and monthly reserves.
func TestComputeCreditExpireColumnFollowsPaygo(t *testing.T) {
	steps := ComputeLedgerMigrations()
	index := -1
	for i, step := range steps {
		if step.Id == "compute_account_credit_expire" {
			index = i
			break
		}
	}
	if index < 1 || steps[index-1].Id != "compute_paygo" {
		t.Fatal("credit expiry must immediately follow paygo")
	}
	if !strings.HasSuffix(strings.TrimSpace(computeAccountColumns), "credit_expire_time") {
		t.Errorf("the account's columns do not end with its date: %q", computeAccountColumns)
	}
	if !strings.Contains(computeCreditReservedSql, "r.end_time IS NULL") || !strings.Contains(computeCreditReservedSql, "OR r.kind = 1") {
		t.Error("expiry must protect open reserves and months still owed a draw")
	}
}

// The nullable date still precedes all four provider steps once the other ledger steps are linked.
func TestComputeCreditExpireColumnIsBalsLastStepBeforeOverruns(t *testing.T) {
	steps := ComputeLedgerMigrations()
	index := -1
	for i, step := range steps {
		if step.Id == "compute_account_credit_expire" {
			index = i
		}
	}
	if index < 1 || steps[index-1].Id != "compute_paygo" {
		t.Fatal("credit expiry must immediately follow the pay as you go table")
	}
	expiry := steps[index]
	if expiry.Id != "compute_account_credit_expire" ||
		strings.TrimSpace(expiry.Sql) != "ALTER TABLE compute_account ADD COLUMN credit_expire_time timestamptz" {
		t.Errorf("unexpected credit expiry step %s: %q", expiry.Id, expiry.Sql)
	}
	if len(steps)-index < 12 || steps[index+8].Id != "compute_charge_declared" {
		t.Fatal("the direct provider steps must follow the x402, storage warning and metered billing steps")
	}
}
