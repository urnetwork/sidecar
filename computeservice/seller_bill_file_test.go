// D-CACHE-25's deployment half: compute_seller_bills.yml, a seller's bill as an operator enters it (seller_bill_file.go).
package computeservice

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// Each seller's months and lines, their amounts to the nano-USD; a month of no cached token; and a seller, a month or a
// whole file that is not there, each a bill still to be entered.
func TestComputeSellerBillFileReadsWhatTheOperatorEnters(t *testing.T) {
	file := []byte(`# from the January invoice
chutes:
  2026-01:
    - {model: zai-org/GLM-5.2-TEE, cached_tokens: 3000000, cached_usd: 0.375}
    - {model: zai-org/GLM-5.2-TEE, cached_tokens: 7, cached_usd: "0.000000001"}
    - {model: Qwen/Qwen3.5-27B-TEE, cached_tokens: 1990000, cached_usd: 12}
  "2026-02": []
`)
	bills := NewComputeSellerBillFile(func() ([]byte, error) { return file, nil }, nil)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	lines, err := bills[ComputeProviderIdChutes].CachedBill(t.Context(), january)
	if err != nil || len(lines) != 3 {
		t.Fatalf("January's bill: %v, %v", lines, err)
	}
	for index, want := range []ComputeSellerBillLine{
		{ModelId: "zai-org/GLM-5.2-TEE", CachedTokens: 3_000_000, CachedNanoUsd: 375_000_000},
		{ModelId: "zai-org/GLM-5.2-TEE", CachedTokens: 7, CachedNanoUsd: 1},
		{ModelId: "Qwen/Qwen3.5-27B-TEE", CachedTokens: 1_990_000, CachedNanoUsd: 12_000_000_000},
	} {
		if *lines[index] != want {
			t.Errorf("line %d: %+v, want %+v", index+1, *lines[index], want)
		}
	}
	if lines, err := bills[ComputeProviderIdChutes].CachedBill(t.Context(), january.AddDate(0, 1, 0)); err != nil || lines == nil || len(lines) != 0 {
		t.Errorf("a month that billed no cached token: %v, %v", lines, err)
	}
	if _, err := bills[ComputeProviderIdChutes].CachedBill(t.Context(), january.AddDate(0, 2, 0)); !errors.Is(err, ErrComputeSellerBillAwaited) {
		t.Errorf("a month not entered: %v", err)
	}
	if _, err := bills[ComputeProviderIdEngy].CachedBill(t.Context(), january); !errors.Is(err, ErrComputeSellerBillAwaited) {
		t.Errorf("a seller not entered: %v", err)
	}
	for label, empty := range map[string][]byte{"no file": nil, "an empty file": {}, "only a comment": []byte("# none yet\n")} {
		bill := NewComputeSellerBillFile(func() ([]byte, error) { return empty, nil }, nil)[ComputeProviderIdChutes]
		if _, err := bill.CachedBill(t.Context(), january); !errors.Is(err, ErrComputeSellerBillAwaited) {
			t.Errorf("%s: %v", label, err)
		}
	}
	// only a seller of inference has a bill of cached tokens, and the check takes each
	for provider := range bills {
		if kind, _ := ComputeProviderKindOf(provider); kind != ComputeProviderKindInference {
			t.Errorf("%s has a bill", provider)
		}
	}
	if _, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{Bills: bills, Served: (&testCachedServed{}).read}, nil); err != nil || len(bills) == 0 {
		t.Errorf("the check over %d bills: %v", len(bills), err)
	}
}

// One entry that does not hold refuses the whole file, and so does a file that does not read; neither passes for a
// month nobody entered.
func TestComputeSellerBillFileRefusesAHalfReadBill(t *testing.T) {
	month := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	good := "chutes:\n  2026-01:\n    - {model: a, cached_tokens: 1, cached_usd: 0.1}\n"
	for label, text := range map[string]string{
		"a seller this build does not know": good + "nobody:\n  2026-01: []\n",
		"an enclave seller":                 good + string(ComputeProviderIdCathedral) + ":\n  2026-01: []\n",
		"a month that is a day":             good + "engy:\n  \"2026-01-01\": []\n",
		"a month with nothing under it":     good + "engy:\n  2026-01:\n",
		"a line with no model":              good + "    - {cached_tokens: 1, cached_usd: 0.1}\n",
		"a line with no count":              good + "    - {model: b, cached_usd: 0.1}\n",
		"a negative count":                  good + "    - {model: b, cached_tokens: -1, cached_usd: 0.1}\n",
		"a line with no amount":             good + "    - {model: b, cached_tokens: 1}\n",
		"a negative amount":                 good + "    - {model: b, cached_tokens: 1, cached_usd: -0.1}\n",
		"an amount below a nano-USD":        good + "    - {model: b, cached_tokens: 1, cached_usd: 0.0000000001}\n",
		"an amount in another form":         good + "    - {model: b, cached_tokens: 1, cached_usd: 1e3}\n",
		"a field it does not know":          good + "    - {model: b, cached_tokens: 1, cached_usd: 0.1, output_usd: 1}\n",
		"a month entered twice":             good + "  2026-01: []\n",
		"a second document":                 good + "---\nengy: {}\n",
	} {
		bill := NewComputeSellerBillFile(func() ([]byte, error) { return []byte(text), nil }, nil)[ComputeProviderIdChutes]
		if lines, err := bill.CachedBill(t.Context(), month); !errors.Is(err, ErrComputeSellerBillFile) || errors.Is(err, ErrComputeSellerBillAwaited) {
			t.Errorf("%s: %v, %v", label, lines, err)
		}
	}
	if _, err := ParseComputeSellerBills([]byte(good), &ComputeSellerBillFileSettings{MaxByteCount: len(good) - 1}); !errors.Is(err, ErrComputeSellerBillFile) {
		t.Errorf("a file past its bound: %v", err)
	}
	if _, err := ParseComputeSellerBills([]byte(good), &ComputeSellerBillFileSettings{MaxByteCount: len(good)}); err != nil {
		t.Errorf("a file at its bound: %v", err)
	}
	away := errors.New("the mount is away")
	bill := NewComputeSellerBillFile(func() ([]byte, error) { return nil, away }, nil)[ComputeProviderIdChutes]
	if _, err := bill.CachedBill(t.Context(), month); !errors.Is(err, away) || errors.Is(err, ErrComputeSellerBillAwaited) {
		t.Errorf("a file that cannot be read: %v", err)
	}
}

// At the job: a due month nobody has entered is neither a fault nor a month done with. The run logs nothing of it and
// sums no charge, hour after hour; the first run after the operator enters it confirms the price; a file that does not
// parse is logged with its reason and read again.
func TestComputeSellerBillFileConfirmsOnceItIsEntered(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	const id = "Qwen/Qwen3.5-27B-TEE"
	file := ""
	args := world.job.job.args
	args.CachedPriceCheck = &ComputeCachedPriceCheckArgs{
		Bills: NewComputeSellerBillFile(func() ([]byte, error) { return []byte(file), nil }, nil),
		Served: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeServedCachedTokens, error) {
			return world.served.read(ctx, start, end)
		},
	}
	job, err := NewComputeProviderPricesJob(args)
	if err != nil {
		t.Fatal(err)
	}
	world.job.job = job
	world.job.run(testPriceListSourceChutesRead(t, world.rows, nil))
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{"chutes-" + world.parts[id]: 2_000_000})

	// February 3: January's bill is due, and nobody has entered it
	world.runAfter(33*24*time.Hour, nil)
	world.runAfter(time.Hour, nil)
	if text := world.job.log.text(); world.served.reads != 0 || strings.Contains(text, "bill") {
		t.Fatalf("a bill not entered yet summed the charges %d times and logged %s", world.served.reads, text)
	}
	if entry := world.entry(id); entry.GetCachedPriceCheck() != nil || entry.GetCachedInputNanoUsdPerMillion() != 54_000_000 {
		t.Fatalf("a bill not entered yet moved the price: %v", entry)
	}
	// mistyped
	file = "chutes:\n  2026-01:\n    - {model: " + id + ", cached_tokens: 2000000}\n"
	world.runAfter(time.Hour, nil)
	if text := world.job.log.text(); world.served.reads != 0 || !strings.Contains(text, "did not read") || !strings.Contains(text, "no cached_usd") {
		t.Fatalf("a mistyped bill summed the charges %d times and logged %s", world.served.reads, text)
	}
	file = "chutes:\n  2026-01:\n    - {model: " + id + ", cached_tokens: 2000000, cached_usd: 0.18}\n"
	world.runAfter(time.Hour, nil)
	if entry := world.entry(id); entry.GetCachedPriceCheck().GetMonthMs() != january.UnixMilli() || entry.GetCachedInputNanoUsdPerMillion() != 108_000_000 || world.served.reads != 1 {
		t.Fatalf("the entered bill, the charges summed %d times: %v", world.served.reads, entry)
	}
	// the month is done with
	file = ""
	world.runAfter(time.Hour, nil)
	if entry := world.entry(id); entry.GetCachedPriceCheck() == nil || world.served.reads != 1 {
		t.Fatalf("the hour after, the charges summed %d times: %v", world.served.reads, entry)
	}
}
