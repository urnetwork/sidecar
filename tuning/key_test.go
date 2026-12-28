//go:build !js && !ios && !android

package tuning

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/paired"
)

// The model of a person's own key, at the price they entered, nil for none.
func testKeyEntry(provider string, model string, price *sidecar.ProviderKeyPrice) *sidecar.InferCatalogEntry {
	entry := testEntry(sidecar.InferCatalogKindKey)
	entry.Provider, entry.Model, entry.Remote = provider, model, nil
	entry.Key = &sidecar.InferKeyModel{Name: `your "work" key`, Reader: "llm.acme.example", Price: price}
	return entry
}

// A price in dollars per million tokens: fresh, from the cache, into it, and output.
func testPrice(input float64, read float64, write float64, output float64) *sidecar.ProviderKeyPrice {
	nano := func(dollars float64) int64 { return int64(math.Round(dollars * 1_000_000_000)) }
	return &sidecar.ProviderKeyPrice{InputNanoUsdPerMillion: nano(input), CacheReadNanoUsdPerMillion: nano(read), CacheWriteNanoUsdPerMillion: nano(write), OutputNanoUsdPerMillion: nano(output)}
}

// What one call on entry's key uses, charged at the entered price as the core charges it. salt makes the kinds of tokens
// differ from task to task, so the runs of one tuning tell a price apart.
func testKeyUsage(entry *sidecar.InferCatalogEntry, times uint64, salt uint64) sidecar.InferUsage {
	usage := sidecar.InferUsage{InputTokens: 100_000 * times, CachedTokens: (40_000 + 1000*salt) * times, CacheWriteTokens: 70 * salt * salt * times, OutputTokens: 10_000*times + 100*salt*salt}
	if price := entry.Key.Price; price != nil {
		fresh := usage.InputTokens - usage.CachedTokens - usage.CacheWriteTokens
		usage.ChargeNanoUsd = (fresh*uint64(price.InputNanoUsdPerMillion) + usage.CachedTokens*uint64(price.CacheReadNanoUsdPerMillion) +
			usage.CacheWriteTokens*uint64(price.CacheWriteNanoUsdPerMillion) + usage.OutputTokens*uint64(price.OutputNanoUsdPerMillion)) / 1_000_000
	}
	return usage
}

const testKeyModel = "anthropickey-glm-5.2"

// A limit that no tuning on a key reaches, however many tasks the set has: 288 runs of testKeyUsage cost $112 at $1 and
// $5, and $335 at $3 and $15.
const testAmpleNanoUsd = 1_000_000_000_000

// A person's own key is tuned within money at the price they entered: the estimate, what was spent and the limit are in
// dollars, and today's price is the one that counts. Without a price nothing starts.
func TestTuningOfAnOwnKey(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	world.models.entry = testKeyEntry("anthropickey", "glm-5.2", testPrice(1, .1, 1, 5))
	subject, estimate, err := world.tuner.Estimate(t.Context(), testKeyModel)
	const run = 16_000_000 + 6_400_000 + 30_000_000
	if err != nil || subject.Counting != CountEntered || !subject.Charged() || estimate.LikelyNanoUsd != 288*run || estimate.Limit.NanoUsd != 23_000_000_000 || estimate.PriceUnknown {
		t.Fatalf("%+v, %+v, %v", subject, estimate, err)
	}
	if _, err := world.tuner.Start(t.Context(), testKeyModel, Limit{Runs: 400}); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("a limit in runs: %v", err)
	}
	view, err := world.tuner.Start(t.Context(), testKeyModel, Limit{NanoUsd: 10_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if view = world.stands(view.Id); view.State != StatePaused || view.Pause != PauseLimit || view.Runs < world.tuner.settings.MeasuredRunCount ||
		10_000_000_000 < view.SpentNanoUsd || view.SpentNanoUsd == 0 {
		t.Fatalf("%+v", view)
	}
	charged := uint64(0)
	_, runs, _, err := world.tuner.runList(view.Id)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		charged += run.Usage.ChargeNanoUsd
	}
	if mean := charged / uint64(len(runs)); view.Left.LikelyNanoUsd != mean*uint64(view.Left.LikelyRuns) {
		t.Fatalf("%d runs are left at %d each, and the estimate says %d", view.Left.LikelyRuns, mean, view.Left.LikelyNanoUsd)
	}
	// what the key costs now counts from here on
	world.models.entry.Key.Price = nil
	if _, err := world.tuner.Go(t.Context(), view.Id, nil); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("it went on without a price: %v", err)
	}
	world.models.entry.Key.Price = testPrice(2, .2, 2, 10)
	if _, err := world.tuner.Go(t.Context(), view.Id, &Limit{NanoUsd: 1_000_000_000_000}); err != nil {
		t.Fatal(err)
	}
	if view = world.stands(view.Id); view.State != StateDone || view.Result.Verdict != paired.Better || view.Result.Tuned.Effort != sidecar.InferEffortMedium || view.Subject.Price.Output != 10_000_000_000 {
		t.Fatalf("%+v", view)
	}
	world.models.entry.Key.Price = nil
	if _, estimate, err := world.tuner.Estimate(t.Context(), testKeyModel); err != nil || !estimate.PriceUnknown {
		t.Fatalf("%+v, %v", estimate, err)
	}
	if _, err := world.tuner.Start(t.Context(), testKeyModel, Limit{NanoUsd: 1_000_000_000}); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("a key's model without a price started: %v", err)
	}
	if shown := modelView(world.models.entry); shown.Pays != paysKey || shown.WhyId != WhyPrice {
		t.Fatalf("%+v", shown)
	}
}

// A server of the person's own that they said costs nothing is limited in runs. Once it does cost something, that limit
// holds no money, so the tuning ends rather than spend.
func TestTuningOfAFreeServer(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	world.models.entry = testKeyEntry("workkey", "glm-5.2", testPrice(0, 0, 0, 0))
	const model = "workkey-glm-5.2"
	if shown := modelView(world.models.entry); shown.Why != "" {
		t.Fatalf("%+v", shown)
	}
	subject, estimate, err := world.tuner.Estimate(t.Context(), model)
	if err != nil || subject.Charged() || estimate.LikelyNanoUsd != 0 || estimate.PriceUnknown || estimate.Limit.Runs != 432 {
		t.Fatalf("%+v, %+v, %v", subject, estimate, err)
	}
	view, err := world.tuner.Start(t.Context(), model, Limit{Runs: 40})
	if err != nil {
		t.Fatal(err)
	}
	if view = world.stands(view.Id); view.Pause != PauseLimit || view.SpentNanoUsd != 0 || view.Tries != 40 {
		t.Fatalf("%+v", view)
	}
	world.models.entry.Key.Price = testPrice(1, .1, 1.25, 5)
	if _, err := world.tuner.Go(t.Context(), view.Id, &Limit{Runs: 400}); !errors.Is(err, ErrChanged) {
		t.Fatalf("it went on for money: %v", err)
	}
	// free up to a length of input isn't free
	above := testPrice(0, 0, 0, 0)
	above.Above = &sidecar.ProviderKeyPriceAbove{Tokens: 100_000, InputNanoUsdPerMillion: 1, OutputNanoUsdPerMillion: 1}
	world.models.entry.Key.Price = above
	if subject, _, err := world.tuner.Estimate(t.Context(), model); err != nil || !subject.Charged() {
		t.Fatalf("%+v, %v", subject, err)
	}
}

// The prices a reader of runs works out from their tokens and one amount beside them, by least squares over the four
// kinds of tokens; in billionths of a dollar per token where amount is a charge. Nil where the runs don't tell.
func testWorkOutPrice(runs []*Run, amount func(run *Run) uint64) []float64 {
	const kinds = 4
	sums := [kinds][kinds + 1]float64{}
	for _, run := range runs {
		usage := &run.Usage
		tokens := [kinds]float64{float64(usage.InputTokens - usage.CachedTokens - usage.CacheWriteTokens), float64(usage.CachedTokens), float64(usage.CacheWriteTokens), float64(usage.OutputTokens)}
		for i := range kinds {
			for j := range kinds {
				sums[i][j] += tokens[i] * tokens[j]
			}
			sums[i][kinds] += tokens[i] * float64(amount(run))
		}
	}
	for i := range kinds {
		best := i
		for j := i; j < kinds; j++ {
			if math.Abs(sums[best][i]) < math.Abs(sums[j][i]) {
				best = j
			}
		}
		sums[i], sums[best] = sums[best], sums[i]
		if math.Abs(sums[i][i]) < 1 {
			return nil
		}
		for j := range kinds {
			if j == i {
				continue
			}
			factor := sums[j][i] / sums[i][i]
			for k := i; k <= kinds; k++ {
				sums[j][k] -= factor * sums[i][k]
			}
		}
	}
	prices := []float64{}
	for i := range kinds {
		prices = append(prices, sums[i][kinds]/sums[i][i])
	}
	return prices
}

// TUNE-15. Nobody can work out of a sent file what a person pays for their own key. The attack is the plain one: each
// run has its tokens, so an amount beside them gives the price. On what this computer keeps it finds the price, which
// shows that it works; on the file it finds the weights that are the same for everyone. And the file of the same tuning
// at another price is the same file to the byte, so there is nothing else in it to look for.
func TestClaimGivesNoPriceAway(t *testing.T) {
	files := [][]byte{}
	for _, price := range []*sidecar.ProviderKeyPrice{testPrice(3, .3, 3.75, 15), testPrice(.27, .07, .4, 1.1), testPrice(40, 40, 40, 41), testPrice(0, 0, 0, 0)} {
		world := newTestWorld(t, testMediumIsBetter)
		world.models.entry = testKeyEntry("anthropickey", "glm-5.2", price)
		limit := Limit{NanoUsd: 100_000_000_000_000}
		if *price == (sidecar.ProviderKeyPrice{}) {
			limit = Limit{Runs: 1000}
		}
		view, err := world.tuner.Start(t.Context(), testKeyModel, limit)
		if err != nil {
			t.Fatal(err)
		}
		if view = world.stands(view.Id); view.State != StateDone {
			t.Fatalf("%+v", view)
		}
		file, err := world.tuner.File(t.Context(), view.Id, false)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file.Data)
		is := func(worked []float64) bool {
			if worked == nil {
				return false
			}
			for i, paid := range []int64{price.InputNanoUsdPerMillion, price.CacheReadNanoUsdPerMillion, price.CacheWriteNanoUsdPerMillion, price.OutputNanoUsdPerMillion} {
				if want := float64(paid) / 1_000_000; math.Abs(worked[i]-want) > .02*max(want, 1) {
					return false
				}
			}
			return true
		}
		_, kept, _, err := world.tuner.runList(view.Id)
		if err != nil {
			t.Fatal(err)
		}
		if worked := testWorkOutPrice(kept, func(run *Run) uint64 { return run.Usage.ChargeNanoUsd }); !is(worked) {
			t.Fatalf("the attack finds %v where the charges are there, for %+v", worked, price)
		}
		sent := &Claim{}
		if err := json.Unmarshal(file.Data, sent); err != nil {
			t.Fatal(err)
		}
		if sent.Model.Price != nil || sent.Model.Counting != CountEntered {
			t.Fatalf("%+v", sent.Model)
		}
		if worked := testWorkOutPrice(sent.Runs, func(run *Run) uint64 { return run.Usage.ChargeNanoUsd }); limit.Runs == 0 && is(worked) {
			t.Fatalf("the file's charges give %v", worked)
		}
		weights := testWorkOutPrice(sent.Runs, func(run *Run) uint64 { return run.Cost })
		for i, want := range []float64{1000, 100, 1250, 5000} {
			if weights == nil || math.Abs(weights[i]-want) > 1 {
				t.Fatalf("the file's costs give %v", weights)
			}
		}
		for _, never := range []string{"nano_usd\":" + "1", "spent", "limit", "price"} {
			if bytes.Contains(file.Data, []byte(never)) {
				t.Errorf("the file holds %q", never)
			}
		}
		// a file that does tell is not taken, whoever made it
		for why, change := range map[string]func(run *Run){
			"a charge":     func(run *Run) { run.Usage.ChargeNanoUsd = 1 },
			"another cost": func(run *Run) { run.Cost++ },
		} {
			told := *sent
			told.Runs = append([]*Run{}, sent.Runs...)
			run := *told.Runs[0]
			change(&run)
			told.Cost += run.Cost - told.Runs[0].Cost
			told.Runs[0] = &run
			data, err := encodeClaim(&told)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CheckClaim(t.Context(), data, world.tuner.args.Tasks, world.tuner.settings); !errors.Is(err, ErrClaim) {
				t.Errorf("a file with %s: %v", why, err)
			}
		}
	}
	for _, file := range files[1:] {
		if !bytes.Equal(files[0], file) {
			t.Fatal("two prices make two files")
		}
	}
}

// DESIGN-THIRD-PASS §56.12. An agent hears that a key's model exists and that it can't be used, and never a price, an
// amount, a limit or what stopped the key. The person hears them all.
func TestAnAgentHearsNothingOfAKeysPrice(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	world.models.entry = testKeyEntry("anthropickey", "glm-5.2", testPrice(3, .3, 3.75, 15))
	view, err := world.tuner.Start(t.Context(), testKeyModel, Limit{NanoUsd: 77_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	world.stands(view.Id)
	service := &testService{t: t, target: &sidecar.Sidecar{}, service: NewService(&ServiceArgs{})}
	service.service.tuners[service.target] = world.tuner
	for _, agent := range []bool{false, true} {
		service.underHarness = agent
		status, estimate := &StatusView{}, &EstimateView{}
		if err := errors.Join(service.call(MethodStatus, &Params{}, status, nil), service.call(MethodEstimate, &Params{Model: testKeyModel}, estimate, nil)); err != nil {
			t.Fatal(err)
		}
		shown := status.Tunings[0]
		if shown.Subject.Model != testKeyModel || shown.Pause != PauseLimit || shown.Runs == 0 || estimate.Estimate.LikelyRuns == 0 {
			t.Fatalf("%+v, %+v", shown, estimate.Estimate)
		}
		said, err := json.Marshal([]any{status, estimate})
		if err != nil {
			t.Fatal(err)
		}
		hears := shown.SpentNanoUsd != 0 && shown.Limit.NanoUsd != 0 && shown.Subject.Price != nil && estimate.Subject.Price != nil && estimate.Estimate.LikelyNanoUsd != 0
		if hears == agent || agent && (strings.Contains(string(said), `"price"`) || strings.Contains(string(said), "77000000000") || shown.SpentNanoUsd != 0 || shown.Left.MostNanoUsd != 0 || estimate.Estimate.MostNanoUsd != 0) {
			t.Fatalf("an agent %t reads %s", agent, said)
		}
	}
	// nor why the key's model can't be used now, which an error tells too
	reason := "nobody has said what it costs, so the limit of your work key can't count it"
	world.models.setAbsent(fmt.Errorf("%w: %s", sidecar.ErrInferModelUnavailable, reason))
	for _, agent := range []bool{false, true} {
		service.underHarness = agent
		if err := service.call(MethodEstimate, &Params{Model: testKeyModel}, nil, nil); !errors.Is(err, sidecar.ErrInferModelUnavailable) || strings.Contains(err.Error(), "work key") == agent {
			t.Fatalf("an agent %t hears %v", agent, err)
		}
	}
	world.models.setAbsent(nil)
	// the tuner's own copies keep what an agent isn't told
	if view, err := world.tuner.Show(view.Id); err != nil || view.Subject.Price == nil || view.SpentNanoUsd == 0 {
		t.Fatalf("%+v, %v", view, err)
	}
	stopped := &View{Record: Record{Subject: NewSubject(world.models.entry), Pause: PauseKeyLimit}}
	if told := withoutKeys(&StatusView{Tunings: []*View{stopped}}).(*StatusView).Tunings[0]; told.Pause != PauseRefused || stopped.Pause != PauseKeyLimit {
		t.Fatalf("%+v", told)
	}
	models := withoutKeys([]*ModelView{{Model: "a", Pays: paysKey, WhyId: WhyPrice, Why: "its price isn't known"}, {Model: "b", Pays: paysKey, WhyId: WhyUnavailable, Why: "your work key reached the monthly limit you set"},
		{Model: "c", Pays: paysKey}, {Model: "d", Pays: "balance", WhyId: WhyPrice, Why: "its price isn't known"}}).([]*ModelView)
	if models[0].WhyId != WhyUnavailable || models[0].Why != models[1].Why || strings.Contains(models[1].Why, "limit") || models[2].Why != "" || models[3].WhyId != WhyPrice {
		t.Fatalf("%+v %+v %+v %+v", models[0], models[1], models[2], models[3])
	}
}
