package model

// Entries 23 and 25 of DESIGN-SECOND-PASS.md in the ledger (tier-ledger-schema-1216): §48.17's three tables as printed,
// the identifiers they hold, the units' cache writes (§50.11), the new figures' defaults, the retention reserve's
// target, and each row's shape.

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One column as §48.17 prints it: its name, its type, and whether it is NOT NULL.
type testComputePrintedColumn struct {
	name    string
	sqlType string
	notNull bool
}

// §48.17's tables, column by column in its order, the PRIMARY KEY on a column's line read as NOT NULL.
var testComputePrintedTables = map[string][]testComputePrintedColumn{
	"compute_tier": {
		{"network_id", "uuid", true}, {"tier", "smallint", true}, {"market", "smallint", true},
		{"market_ref", "text", true}, {"period_start", "timestamptz", true}, {"period_end", "timestamptz", true},
		{"state", "smallint", true}, {"update_time", "timestamptz", true},
	},
	"compute_reserve": {
		{"reserve_id", "uuid", true}, {"kind", "smallint", true}, {"enclave_id", "uuid", false},
		{"period_start", "timestamptz", true}, {"network_id", "uuid", true}, {"period_end", "timestamptz", false},
		{"amount_nano_usd", "bigint", true}, {"target_nano_usd", "bigint", false}, {"held_bytes", "bigint", false},
		{"drawn_nano_usd", "bigint", true}, {"returned_nano_usd", "bigint", false}, {"end_time", "timestamptz", false},
		{"source", "smallint", true}, {"renew", "boolean", true},
	},
	"compute_paygo": {
		{"network_id", "uuid", true}, {"stripe_sub", "text", true}, {"threshold_nano_usd", "bigint", true},
		{"bill_at_nano_usd", "bigint", true}, {"cap_nano_usd", "bigint", true}, {"period_start", "timestamptz", true},
		{"period_blocks_nano_usd", "bigint", true}, {"first_paid", "boolean", true}, {"state", "smallint", true},
		{"update_time", "timestamptz", true},
	},
}

// Each of §48.17's tables is its own step with exactly its printed columns, in order, its key and constraints; the
// storage index is a step after compute_reserve; and the rollups' cache_write_tokens are steps of their own, NOT NULL
// with a zero default, after compute_charge's overrun column, with every step of the three after them.
func TestComputeTierLedgerTablesAsPrinted(t *testing.T) {
	steps := ComputeLedgerMigrations()
	index := map[string]int{}
	for i, step := range steps {
		index[step.Id] = i
	}
	order := []string{
		"compute_charge_overrun", "compute_charge_day_cache_write", "compute_charge_total_cache_write", "compute_tier",
		"compute_reserve", "compute_reserve_storage", "compute_paygo",
	}
	for i, id := range order {
		position, ok := index[id]
		if !ok {
			t.Fatalf("MG-C1 has no step %s", id)
		}
		if 0 < i && position != index[order[i-1]]+1 {
			t.Errorf("the step %s does not follow %s", id, order[i-1])
		}
	}
	// Keep the already linked credit, lookup and suspension steps in order before metered billing.
	if index["compute_paygo"]+1 != index["compute_account_credit_expire"] ||
		index["compute_account_credit_expire"]+1 != index["compute_op_x402_topup"] ||
		index["compute_op_x402_topup"]+1 != index["compute_account_storage_warned_lead_days"] ||
		index["compute_account_storage_warned_lead_days"]+1 != index["compute_account_storage_warned_time"] ||
		index["compute_account_storage_warned_time"]+1 != index["compute_paygo_setup"] ||
		index["compute_paygo_setup"]+1 != index["compute_paygo_usage"] ||
		index["compute_paygo_usage"]+1 != index["compute_paygo_usage_period"] ||
		index["compute_paygo_usage_period"]+1 != index["compute_paygo_sub"] ||
		index["compute_paygo_sub"] != len(steps)-1 {
		t.Errorf("expected paygo, credit expiry, x402, storage warnings and metered billing at the end of the ledger")
	}
	linePattern := regexp.MustCompile(`^(\w+) (\w+)( NOT NULL)?$`)
	for table, printed := range testComputePrintedTables {
		sql := steps[index[table]].Sql
		columns := []testComputePrintedColumn{}
		constraints := []string{}
		for _, line := range strings.Split(sql, "\n") {
			line = strings.TrimSuffix(strings.TrimSpace(line), ",")
			switch {
			case line == "" || strings.HasPrefix(line, "CREATE TABLE") || line == ")":
			case strings.HasPrefix(line, "PRIMARY KEY") || strings.HasPrefix(line, "UNIQUE"):
				constraints = append(constraints, line)
			default:
				match := linePattern.FindStringSubmatch(line)
				if match == nil {
					t.Fatalf("%s: the line %q is no column", table, line)
				}
				columns = append(columns, testComputePrintedColumn{match[1], match[2], match[3] != ""})
			}
		}
		if !slices.Equal(columns, printed) {
			t.Errorf("%s's columns are %v, §48.17 prints %v", table, columns, printed)
		}
		want := map[string][]string{
			"compute_tier":    {"PRIMARY KEY (network_id)"},
			"compute_reserve": {"PRIMARY KEY (reserve_id)", "UNIQUE (enclave_id, period_start)"},
			"compute_paygo":   {"PRIMARY KEY (network_id)"},
		}[table]
		if !slices.Equal(constraints, want) {
			t.Errorf("%s's constraints are %v, want %v", table, constraints, want)
		}
	}
	if sql := strings.TrimSpace(steps[index["compute_reserve_storage"]].Sql); sql != "CREATE UNIQUE INDEX compute_reserve_storage ON compute_reserve (network_id) WHERE kind = 2" {
		t.Errorf("the storage index is %q", sql)
	}
	for _, table := range []string{"compute_charge_day", "compute_charge_total"} {
		want := "ALTER TABLE " + table + " ADD COLUMN cache_write_tokens bigint NOT NULL DEFAULT 0"
		if sql := strings.TrimSpace(steps[index[table+"_cache_write"]].Sql); sql != want {
			t.Errorf("%s's cache writes: %q", table, sql)
		}
	}
	// the kinds the SQL names by number are the identifiers': the storage index's kind 2
	if ComputeReserveKindStorageRetention != 2 {
		t.Error("the storage index names kind 2, which is not storage retention")
	}
}

// Entry 23's identifiers keep §48.17's numbers and words, each type's Valid holding exactly its named numbers.
func TestComputeTierLedgerIdentifiers(t *testing.T) {
	type named struct {
		number int16
		word   string
		valid  bool
	}
	check := func(label string, got []named, want map[int16]string) {
		for _, entry := range got {
			wantWord, ok := want[entry.number]
			if ok != entry.valid {
				t.Errorf("%s %d: valid %v", label, entry.number, entry.valid)
			}
			if ok && entry.word != wantWord {
				t.Errorf("%s %d is %s, want %s", label, entry.number, entry.word, wantWord)
			}
		}
	}
	collect := func(numbers []int16, of func(n int16) (string, bool)) []named {
		all := []named{}
		for _, n := range numbers {
			word, valid := of(n)
			all = append(all, named{n, word, valid})
		}
		return all
	}
	span := []int16{0, 1, 2, 3, 4, 5, 6, 7, 8}
	check("charge kind", collect(span, func(n int16) (string, bool) { return ComputeChargeKind(n).String(), ComputeChargeKind(n).Valid() }),
		map[int16]string{1: "inference", 2: "enclave_run", 3: "enclave_disk", 4: "enclave_host_egress", 5: "adjustment", 6: "web_search", 7: "storage", 8: "x402_topup"})
	check("lot kind", collect(span, func(n int16) (string, bool) { return ComputeLotKind(n).String(), ComputeLotKind(n).Valid() }),
		map[int16]string{1: "purchase", 2: "subscription", 3: "promotion", 4: "adjustment", 5: "paygo_block"})
	check("market", collect(span, func(n int16) (string, bool) { return ComputeMarket(n).String(), ComputeMarket(n).Valid() }),
		map[int16]string{1: "stripe", 2: "app_store", 3: "google_play", 4: "manual", 5: "promotion", 6: "crypto", 7: "x402"})
	check("tier", collect(span, func(n int16) (string, bool) { return ComputeTierLevel(n).String(), ComputeTierLevel(n).Valid() }),
		map[int16]string{1: "mini", 2: "pro", 3: "ultra"})
	check("tier state", collect(span, func(n int16) (string, bool) { return ComputeTierState(n).String(), ComputeTierState(n).Valid() }),
		map[int16]string{1: "active", 2: "retry", 3: "ending", 4: "ended"})
	check("reserve kind", collect(span, func(n int16) (string, bool) { return ComputeReserveKind(n).String(), ComputeReserveKind(n).Valid() }),
		map[int16]string{1: "enclave_month", 2: "storage_retention"})
	check("reserve source", collect(span, func(n int16) (string, bool) {
		return ComputeReserveSource(n).String(), ComputeReserveSource(n).Valid()
	}), map[int16]string{1: "person", 2: "tier_renewal", 3: "balance_renewal", 4: "hourly_recompute"})
	check("paygo state", collect(span, func(n int16) (string, bool) { return ComputePaygoState(n).String(), ComputePaygoState(n).Valid() }),
		map[int16]string{1: "on", 2: "suspended", 3: "off"})
	// storage is written at launch, is no enclave's kind
	if !ComputeChargeKindStorage.Written() || ComputeChargeKindStorage.Enclave() {
		t.Error("storage is not a written, non-enclave kind")
	}
	if kinds := ComputeChargeKinds(); kinds[len(kinds)-2] != ComputeChargeKindStorage || kinds[len(kinds)-1] != ComputeChargeKindX402Topup || ComputeChargeKindX402Topup.Written() {
		t.Errorf("the kinds end with %s", kinds[len(kinds)-1])
	}
}

// A charge's units carry cache writes by lifetime in their JSON (§50.11): every write, and the longer lifetime's part,
// never more than every write; a row booked before the fields reads them zero; a rollup keeps the lifetimes summed.
func TestComputeUnitsCarryCacheWrites(t *testing.T) {
	units := ComputeUnits{InputTokens: 100, OutputTokens: 20, CachedTokens: 900, CacheWriteTokens: 300, CacheWriteLongTokens: 50}
	data, err := units.Json()
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]int64{}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["cache_write_tokens"] != 300 || fields["cache_write_long_tokens"] != 50 || len(fields) != 8 {
		t.Errorf("the units' JSON is %s", data)
	}
	if read, err := ParseComputeUnits(data); err != nil || read != units {
		t.Errorf("the units read back as %+v, %v", read, err)
	}
	// a charge booked before the cache writes' fields
	if read, err := ParseComputeUnits([]byte(`{"input_tokens":5,"output_tokens":1,"cached_tokens":0,"seconds":0,"egress_bytes":0,"searches":0}`)); err != nil ||
		read != (ComputeUnits{InputTokens: 5, OutputTokens: 1}) {
		t.Errorf("an older charge's units read as %+v, %v", read, err)
	}
	for label, data := range map[string]string{
		"more long-lived writes than writes": `{"cache_write_tokens":3,"cache_write_long_tokens":4}`,
		"negative writes":                    `{"cache_write_tokens":-1}`,
		"negative long-lived writes":         `{"cache_write_tokens":1,"cache_write_long_tokens":-1}`,
		"a lifetime by name":                 `{"cache_write_5m_tokens":1}`,
	} {
		if _, err := ParseComputeUnits([]byte(data)); err == nil {
			t.Errorf("%s read", label)
		}
	}
	rolled := units.Rolled()
	if rolled.CacheWriteTokens != 300 || rolled.CacheWriteLongTokens != 0 || rolled.InputTokens != 100 || rolled.CachedTokens != 900 {
		t.Errorf("rolled: %+v", rolled)
	}
	if sum := units.Add(units); sum.CacheWriteTokens != 600 || sum.CacheWriteLongTokens != 100 {
		t.Errorf("summed: %+v", sum)
	}
	// a booked charge's rollup add carries every write, and a refund's none
	charge := &ComputeCharge{Kind: ComputeChargeKindInference, Units: units, AmountNanoUsd: 7, StartTime: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)}
	if add := ComputeRollupAddOf(charge); add.Units != rolled || add.Count != 1 {
		t.Errorf("the rollup add is %+v", add)
	}
	refund := *charge
	refund.AmountNanoUsd = -7
	if add := ComputeRollupAddOf(&refund); add.Units != (ComputeUnits{}) || add.RefundedNanoUsd != 7 {
		t.Errorf("the refund's rollup add is %+v", add)
	}
	// a day row whose cache writes differ from its charges' is a difference the job alarms on
	day := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	stored := &ComputeChargeDay{NetworkId: operator.Id{1}, Day: day, Kind: ComputeChargeKindInference, Units: rolled, AmountNanoUsd: 7, Count: 1}
	derived := *stored
	derived.Units.CacheWriteTokens = 299
	if differences := ComputeRollupDayDifferences([]*ComputeChargeDay{&derived}, []*ComputeChargeDay{stored}, nil); len(differences) != 1 {
		t.Errorf("a cache-write difference reads as %d differences", len(differences))
	}
	if differences := ComputeRollupDayDifferences([]*ComputeChargeDay{stored}, []*ComputeChargeDay{stored}, nil); len(differences) != 0 {
		t.Errorf("equal rows read as %d differences", len(differences))
	}
}

// Every figure entry 23 sets is a field with the design's default (QD-702).
func TestComputeTierLedgerSettingsDefaults(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	usd := func(dollars int64) int64 {
		return dollars * 1_000_000_000
	}
	day := 24 * time.Hour
	for _, f := range []struct {
		name string
		got  any
		want any
	}{
		// §48.5: an average month of the mail enclave
		{"TierEnclaveMonthTime", settings.TierEnclaveMonthTime, 730 * time.Hour},
		// §48.7 and §48.8
		{"CreditStepNanoUsd", settings.CreditStepNanoUsd, usd(5)},
		{"CreditMinNanoUsd", settings.CreditMinNanoUsd, usd(5)},
		{"CreditMaxNanoUsd", settings.CreditMaxNanoUsd, usd(500)},
		{"CryptoStepMinCount", settings.CryptoStepMinCount, int64(1)},
		{"CryptoStepMaxCount", settings.CryptoStepMaxCount, int64(20)},
		// §48.9 and Q-TIER-14
		{"PaygoThresholdNanoUsd", settings.PaygoThresholdNanoUsd, usd(5)},
		{"PaygoBlockNanoUsd", settings.PaygoBlockNanoUsd, usd(5)},
		{"PaygoBillAtNanoUsd", settings.PaygoBillAtNanoUsd, usd(50)},
		{"PaygoFirstBillAtMaxNanoUsd", settings.PaygoFirstBillAtMaxNanoUsd, usd(50)},
		{"PaygoCapNanoUsd", settings.PaygoCapNanoUsd, usd(200)},
		// §48.11: 0.05 credits a GB-month, hourly, 30 days reserved of a 730-hour month, the estimate above 1 credit
		{"StorageGbMonthNanoUsd", settings.StorageGbMonthNanoUsd, int64(50_000_000)},
		{"StorageGbByteCount", settings.StorageGbByteCount, int64(1_000_000_000)},
		{"StorageMonthTime", settings.StorageMonthTime, 730 * time.Hour},
		{"StorageChargeInterval", settings.StorageChargeInterval, time.Hour},
		{"StorageRetentionTime", settings.StorageRetentionTime, 720 * time.Hour},
		{"ReserveEstimateAboveNanoUsd", settings.ReserveEstimateAboveNanoUsd, usd(1)},
		// §48.11's "When the balance runs out" (Q-TIER-22): deleted 30 days after suspension
		{name: "StorageSuspendDeleteAfter", got: settings.StorageSuspendDeleteAfter, want: 30 * day},
		// §48.13 and §48.17
		{"MonthReserveTime", settings.MonthReserveTime, 30 * day},
		{"MonthReserveWarning", settings.MonthReserveWarning, 3 * day},
		{"ReserveRetention", settings.ReserveRetention, 400 * day},
	} {
		if f.got != f.want {
			t.Errorf("%s defaults to %v, want %v", f.name, f.got, f.want)
		}
	}
	// §48.11: warnings at 14, 7 and 1 days before the deletion (Q-TIER-22)
	if !slices.Equal(settings.StorageSuspendWarningLeadDays, []int{14, 7, 1}) {
		t.Errorf("the storage deletion's warnings default to %v", settings.StorageSuspendWarningLeadDays)
	}
	// §48.4's order, each tier's price and grant (CO-121, Q-TIER-1, Q-TIER-12)
	want := []ComputeTierPlanSettings{
		{Tier: ComputeTierLevelMini, PriceNanoUsd: 14_990_000_000, ComputeCredits: 5},
		{Tier: ComputeTierLevelPro, PriceNanoUsd: 29_990_000_000, ComputeCredits: 15},
		{Tier: ComputeTierLevelUltra, PriceNanoUsd: 99_990_000_000, ComputeCredits: 70},
	}
	if !slices.Equal(settings.TierPlans, want) {
		t.Errorf("the tiers default to %v", settings.TierPlans)
	}
	if plan := settings.TierPlan(ComputeTierLevelPro); plan == nil || plan.ComputeCredits != 15 {
		t.Errorf("Compute Pro's plan is %v", plan)
	}
	if plan := settings.TierPlan(ComputeTierLevel(4)); plan != nil {
		t.Errorf("a fourth tier has a plan: %v", plan)
	}
	// a caller's change to one instance's plans reaches no other, nor the plan TierPlan answered
	settings.TierPlan(ComputeTierLevelMini).ComputeCredits = 99
	settings.TierPlans[0].ComputeCredits = 98
	if DefaultComputeLedgerSettings().TierPlans[0].ComputeCredits != 5 {
		t.Error("the defaults share the tiers between instances")
	}
	// the crypto invoice tops out at the rail's $100 (§48.8)
	if settings.CryptoStepMaxCount*settings.CreditStepNanoUsd != usd(100) {
		t.Error("crypto's largest invoice is not $100")
	}
}

// The retention reserve's target is held bytes × 0.05 a GB-month × 720 ÷ 730, rounded up to the nano-USD: 4.93
// credits for 100 GB and 49.3 for 1 TB, as §48.11 gives them; nothing for nothing held; the largest int64 past it.
func TestComputeStorageRetentionTarget(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	for _, c := range []struct {
		heldBytes int64
		want      int64
	}{
		// 5 credits a month × 720 ÷ 730 = 4.931506849315...
		{100_000_000_000, 4_931_506_850},
		// 50 credits a month × 720 ÷ 730 = 49.315068493150...
		{1_000_000_000_000, 49_315_068_494},
		// one byte rounds up to a nano-USD
		{1, 1},
		{0, 0},
		{-1, 0},
	} {
		if got := settings.StorageRetentionTargetNanoUsd(c.heldBytes); got != c.want {
			t.Errorf("%d bytes reserve %d nano-USD, want %d", c.heldBytes, got, c.want)
		}
	}
	// the largest store reserves within an int64 at the defaults, and a price past one answers the largest int64
	if got := settings.StorageRetentionTargetNanoUsd(math.MaxInt64); got <= 0 || got == math.MaxInt64 {
		t.Errorf("the largest store reserves %d", got)
	}
	perByte := *settings
	perByte.StorageGbByteCount = 1
	if got := perByte.StorageRetentionTargetNanoUsd(math.MaxInt64); got != math.MaxInt64 {
		t.Errorf("a reserve past an int64 is %d", got)
	}
	// an hour's storage of 100 GB is the GB-month price ÷ 730 a GB: 5 credits ÷ 730
	if got := settings.StorageNanoUsd(100_000_000_000, settings.StorageChargeInterval); got != 6_849_316 {
		t.Errorf("an hour of 100 GB costs %d nano-USD", got)
	}
	// a settings value that is not positive prices nothing
	broken := *settings
	broken.StorageMonthTime = 0
	if got := broken.StorageRetentionTargetNanoUsd(100_000_000_000); got != 0 {
		t.Errorf("no month prices %d", got)
	}
	// a write adding about 20.3 GB raises the reserve by 1 credit, the estimate's bound (Q-TIER-34): 20 GB stays
	// within it and 21 GB passes it
	if settings.ReserveEstimateAboveNanoUsd < settings.StorageRetentionTargetNanoUsd(20_000_000_000) ||
		settings.StorageRetentionTargetNanoUsd(21_000_000_000) <= settings.ReserveEstimateAboveNanoUsd {
		t.Error("the estimate's bound is not between 20 and 21 GB of retention")
	}
}

// Each row's Check holds §48.17's shape for it: a reserve's fields by its kind, a tier's market and period, pay as you
// go's billing threshold before its first paid invoice.
func TestComputeTierLedgerRowsCheck(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	start := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	end := start.Add(settings.MonthReserveTime)
	enclaveId := operator.Id{7}
	target, held := int64(4_931_506_850), int64(100_000_000_000)
	month := func() *ComputeReserve {
		return &ComputeReserve{ReserveId: operator.Id{1}, Kind: ComputeReserveKindEnclaveMonth, EnclaveId: &enclaveId,
			PeriodStart: start, NetworkId: operator.Id{2}, PeriodEnd: &end, AmountNanoUsd: 4_320_000_000,
			Source: ComputeReserveSourcePerson, Renew: true}
	}
	storage := func() *ComputeReserve {
		return &ComputeReserve{ReserveId: operator.Id{3}, Kind: ComputeReserveKindStorageRetention, PeriodStart: start,
			NetworkId: operator.Id{2}, AmountNanoUsd: target, TargetNanoUsd: &target, HeldBytes: &held,
			Source: ComputeReserveSourceHourlyRecompute, Renew: true}
	}
	if err := month().Check(); err != nil {
		t.Errorf("an enclave's month: %v", err)
	}
	if err := storage().Check(); err != nil {
		t.Errorf("storage retention: %v", err)
	}
	negative := int64(-1)
	for label, reserve := range map[string]*ComputeReserve{
		"a month with no enclave":       func() *ComputeReserve { r := month(); r.EnclaveId = nil; return r }(),
		"a month with no end":           func() *ComputeReserve { r := month(); r.PeriodEnd = nil; return r }(),
		"a month ending at its start":   func() *ComputeReserve { r := month(); r.PeriodEnd = &start; return r }(),
		"a month with a storage target": func() *ComputeReserve { r := month(); r.TargetNanoUsd = &target; return r }(),
		"a month from the recompute":    func() *ComputeReserve { r := month(); r.Source = ComputeReserveSourceHourlyRecompute; return r }(),
		"storage naming an enclave":     func() *ComputeReserve { r := storage(); r.EnclaveId = &enclaveId; return r }(),
		"storage with an end":           func() *ComputeReserve { r := storage(); r.PeriodEnd = &end; return r }(),
		"storage with no target":        func() *ComputeReserve { r := storage(); r.TargetNanoUsd = nil; return r }(),
		"storage with no held bytes":    func() *ComputeReserve { r := storage(); r.HeldBytes = nil; return r }(),
		"a negative return":             func() *ComputeReserve { r := storage(); r.ReturnedNanoUsd = &negative; return r }(),
		"a negative draw":               func() *ComputeReserve { r := month(); r.DrawnNanoUsd = -1; return r }(),
		"no kind":                       func() *ComputeReserve { r := storage(); r.Kind = 3; return r }(),
		"no source":                     func() *ComputeReserve { r := month(); r.Source = 0; return r }(),
	} {
		if err := reserve.Check(); err == nil {
			t.Errorf("%s passed", label)
		}
	}

	tier := func() *ComputeTier {
		return &ComputeTier{NetworkId: operator.Id{2}, Tier: ComputeTierLevelMini, Market: ComputeMarketAppStore,
			MarketRef: "2000000123456789", PeriodStart: start, PeriodEnd: start.AddDate(0, 1, 0), State: ComputeTierStateActive}
	}
	if err := tier().Check(); err != nil {
		t.Errorf("a tier: %v", err)
	}
	for label, row := range map[string]*ComputeTier{
		"a fourth tier":         func() *ComputeTier { r := tier(); r.Tier = 4; return r }(),
		"a tier bought by coin": func() *ComputeTier { r := tier(); r.Market = ComputeMarketCrypto; return r }(),
		"no reference":          func() *ComputeTier { r := tier(); r.MarketRef = ""; return r }(),
		"an empty period":       func() *ComputeTier { r := tier(); r.PeriodEnd = r.PeriodStart; return r }(),
		"no state":              func() *ComputeTier { r := tier(); r.State = 5; return r }(),
	} {
		if err := row.Check(); err == nil {
			t.Errorf("%s passed", label)
		}
	}

	paygo := func() *ComputePaygo {
		return &ComputePaygo{NetworkId: operator.Id{2}, StripeSub: "sub_test_paygo", ThresholdNanoUsd: settings.PaygoThresholdNanoUsd,
			BillAtNanoUsd: settings.PaygoBillAtNanoUsd, CapNanoUsd: settings.PaygoCapNanoUsd, PeriodStart: start,
			PeriodBlocksNanoUsd: 35_000_000_000, State: ComputePaygoStateOn}
	}
	if err := paygo().Check(settings); err != nil {
		t.Errorf("pay as you go: %v", err)
	}
	raised := paygo()
	raised.BillAtNanoUsd, raised.FirstPaid = 100_000_000_000, true
	if err := raised.Check(settings); err != nil {
		t.Errorf("a raised billing threshold after the first paid invoice: %v", err)
	}
	for label, row := range map[string]*ComputePaygo{
		"a raised threshold before the first invoice": func() *ComputePaygo { r := paygo(); r.BillAtNanoUsd = 100_000_000_000; return r }(),
		"blocks past the cap":                         func() *ComputePaygo { r := paygo(); r.PeriodBlocksNanoUsd = r.CapNanoUsd + 1; return r }(),
		"no subscription":                             func() *ComputePaygo { r := paygo(); r.StripeSub = ""; return r }(),
		"no threshold":                                func() *ComputePaygo { r := paygo(); r.ThresholdNanoUsd = 0; return r }(),
		"no state":                                    func() *ComputePaygo { r := paygo(); r.State = 0; return r }(),
	} {
		if err := row.Check(settings); err == nil {
			t.Errorf("%s passed", label)
		}
	}
}
