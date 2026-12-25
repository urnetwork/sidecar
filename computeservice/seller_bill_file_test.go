// CACHE-20's bill as an operator files it (DESIGN-COMPUTE.md §50.11, D-CACHE-25): the file read exactly or refused
// whole, and the hourly job that asks for a bill nobody has filed yet without a word, then takes its prices at the next
// run once it is there.
package computeservice

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// Each line's amount is exact to the nano-USD, quoted or not; a month that billed nothing is filed with no lines, and
// an empty file files nobody's.
func TestComputeSellerBillFileReadsExactAmounts(t *testing.T) {
	bills, err := ParseComputeSellerBills([]byte(`
providers:
  chutes:
    "2026-11": []
    2026-12:
      - {model: zai-org/GLM-5.2-TEE, cached_tokens: 4000000, cached_usd: "0.125"}
      - model: Qwen/Qwen3.5-27B-TEE
        cached_tokens: 7
        cached_usd: 0.000000001
      - {model: Qwen/Qwen3.5-27B-TEE, cached_tokens: 0, cached_usd: 0}
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	november := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	chutes := bills[ComputeProviderIdChutes]
	if lines, filed := chutes[november]; len(bills) != 1 || len(chutes) != 2 || !filed || len(lines) != 0 {
		t.Fatalf("the file reads as %v", bills)
	}
	want := []ComputeSellerBillLine{
		{ModelId: "zai-org/GLM-5.2-TEE", CachedTokens: 4_000_000, CachedNanoUsd: 125_000_000},
		{ModelId: "Qwen/Qwen3.5-27B-TEE", CachedTokens: 7, CachedNanoUsd: 1},
		{ModelId: "Qwen/Qwen3.5-27B-TEE"},
	}
	lines := chutes[november.AddDate(0, 1, 0)]
	if len(lines) != len(want) {
		t.Fatalf("December's bill has %d lines", len(lines))
	}
	for index, line := range lines {
		if *line != want[index] {
			t.Errorf("line %d: %+v, want %+v", index+1, *line, want[index])
		}
	}
	if none, err := ParseComputeSellerBills(nil, nil); err != nil || len(none) != 0 {
		t.Errorf("an empty file: %v, %v", none, err)
	}
}

// What is wrong anywhere in the file refuses all of it, and says where.
func TestComputeSellerBillFileRefusesWhole(t *testing.T) {
	good := "providers:\n  chutes:\n    \"2026-12\":\n      - {model: m, cached_tokens: 1, cached_usd: \"0.1\"}\n"
	if _, err := ParseComputeSellerBills([]byte(good), nil); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		old  string
		new  string
		says string
	}{
		"an unknown seller":        {old: "chutes", new: "chuts", says: `"chuts"`},
		"a compute provider":       {old: "chutes", new: string(ComputeProviderIdLium), says: "no inference seller"},
		"a day for a month":        {old: "2026-12", new: "2026-12-01", says: "no month"},
		"a thirteenth month":       {old: "2026-12", new: "2026-13", says: "no month"},
		"a misspelled member":      {old: "cached_usd", new: "cached_cost", says: "cached_cost"},
		"no model":                 {old: "model: m, ", new: "", says: "line 1"},
		"a blank model":            {old: "model: m", new: `model: " "`, says: "line 1"},
		"no count":                 {old: "cached_tokens: 1, ", new: "", says: "line 1"},
		"no amount":                {old: `, cached_usd: "0.1"`, new: "", says: "line 1"},
		"a count below zero":       {old: "cached_tokens: 1", new: "cached_tokens: -1", says: "below zero"},
		"an amount below zero":     {old: `"0.1"`, new: `"-0.1"`, says: "plain decimal"},
		"an amount with a sign":    {old: `"0.1"`, new: `"$0.1"`, says: "plain decimal"},
		"a tenth decimal place":    {old: `"0.1"`, new: `"0.1000000001"`, says: "plain decimal"},
		"an amount past the range": {old: `"0.1"`, new: `"9999999999"`, says: "plain decimal"},
		"a line that is empty":     {old: "{model: m, cached_tokens: 1, cached_usd: \"0.1\"}", new: "", says: "line 1"},
		"a second document":        {old: "providers:", new: "providers: {}\n---\nproviders:", says: "second document"},
	} {
		_, err := ParseComputeSellerBills([]byte(strings.Replace(good, test.old, test.new, 1)), nil)
		if !errors.Is(err, ErrComputeSellerBillFile) || !strings.Contains(err.Error(), test.says) {
			t.Errorf("%s: %v, want it to say %s", name, err, test.says)
		}
	}
	if _, err := ParseComputeSellerBills([]byte(good), &ComputeSellerBillFileSettings{MaxByteCount: len(good) - 1}); !errors.Is(err, ErrComputeSellerBillFile) {
		t.Errorf("a file past the bound: %v", err)
	}
}

// At the job: with nobody's bill filed no run says anything, and each asks again; a section without the due month, and
// a file with a fault, are said with their cause; the bill filed at last moves the price at the next hourly run of the
// same process. Only that run sums the month's charges.
func TestComputeSellerBillFiledIsReadAtTheNextRun(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	file, readErr := "", error(ErrComputeSellerBillUnfiled)
	args := world.job.job.args
	args.CachedPriceCheck = &ComputeCachedPriceCheckArgs{
		Bills:  ComputeSellerBillsFiled(func(context.Context) ([]byte, error) { return []byte(file), readErr }, nil),
		Served: world.served.read,
	}
	job, err := NewComputeProviderPricesJob(args)
	if err != nil {
		t.Fatal(err)
	}
	world.job.job = job
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	qwenId := "Qwen/Qwen3.5-27B-TEE"
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{"chutes-" + world.parts[qwenId]: 2_000_000})
	world.job.run(testPriceListSourceChutesRead(t, world.rows, nil))
	// 2026-02-03 02:04: January has closed
	world.runAfter(31*24*time.Hour+23*time.Hour, nil)
	file, readErr = "providers:\n  engy: {}\n", nil
	world.runAfter(time.Hour, nil)
	if strings.Contains(world.job.log.text(), "chutes's bill") {
		t.Errorf("nobody files Chutes' bills, yet the job says: %s", world.job.log.text())
	}
	if !strings.Contains(world.job.log.text(), "engy's bill for 2026-01 is still to be filed") {
		t.Errorf("a bill still to be filed is not said: %s", world.job.log.text())
	}
	file = "providers:\n  chutes:\n    2026-01: [{model: " + qwenId + ", cached_tokens: 2000000, cached_usd: 0,18}]\n"
	world.runAfter(time.Hour, nil)
	if !strings.Contains(world.job.log.text(), "chutes's bill for 2026-01 did not read") || world.entry(qwenId).GetCachedPriceCheck() != nil {
		t.Errorf("a file with a fault: %s", world.job.log.text())
	}
	if world.served.reads != 0 {
		t.Errorf("%d months were summed with no bill to hold them to", world.served.reads)
	}
	file = strings.Replace(file, "0,18", `"0.18"`, 1)
	version := world.job.store.newest(t).Version
	world.runAfter(time.Hour, nil)
	// $0.18 for two million is $0.09 a million, $0.108 at the network's price
	if entry := world.entry(qwenId); entry.GetCachedInputNanoUsdPerMillion() != 108_000_000 || entry.GetCachedPriceCheck().GetMonthMs() != january.UnixMilli() ||
		world.job.store.newest(t).Version <= version {
		t.Fatalf("the filed bill left the entry at %v", entry)
	}
	world.runAfter(time.Hour, nil)
	if world.served.reads != 1 {
		t.Errorf("the month whose bill was read was summed %d times", world.served.reads)
	}
}

// A month's charges are summed once a bill of it reads, and a bill that does not is reported with its cause.
func TestComputeCachedPriceCheckSumsOnlyForABill(t *testing.T) {
	month := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		err  error
		sums int
	}{{err: ErrComputeNotOffered}, {err: ErrComputeSellerBillUnfiled}, {err: errors.New("not closed")}, {sums: 1}} {
		sums := 0
		check, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{
			Bills: map[ComputeProviderId]ComputeSellerBill{ComputeProviderIdChutes: testSellerBillAnswer{err: test.err}},
			Served: func(context.Context, time.Time, time.Time) ([]*model.ComputeServedCachedTokens, error) {
				sums += 1
				return nil, nil
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, err := check.Check(t.Context(), month, month.AddDate(0, 1, 2), nil, nil)
		if err != nil || sums != test.sums {
			t.Fatalf("%v: %d sums, want %d: %v", test.err, sums, test.sums, err)
		}
		if fault := report.Faults[ComputeProviderIdChutes]; (fault != nil) != (len(report.Unavailable) == 1) || fault != nil && !errors.Is(fault, test.err) {
			t.Errorf("%v is reported as %v", test.err, fault)
		}
	}
}

// A seller whose every month answers err.
type testSellerBillAnswer struct {
	err error
}

// See ComputeSellerBill.
func (self testSellerBillAnswer) CachedBill(context.Context, time.Time) ([]*ComputeSellerBillLine, error) {
	return nil, self.err
}
