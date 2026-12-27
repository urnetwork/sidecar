package computeservice

// What came of the last pay as you go setup that a person finished (model.ComputePaygoSetupEnded), over the fake Redis.

import (
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Stripe repeats and reorders events, so the setup finished last is the one that is told of, however they come.
func TestComputePaygoSetupRefusedIsTheLastOnes(t *testing.T) {
	start := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(start)
	redis := sidecartest.NewFakeRedis(t.Context(), clock, nil, nil, nil)
	settings := model.DefaultComputeLedgerSettings()
	networkId := operator.Id(sidecar.NewId())
	const none, changed, card = model.ComputePaygoRefusalNone, model.ComputePaygoRefusalChanged, model.ComputePaygoRefusalCard
	check := func(name string, networkId operator.Id, want model.ComputePaygoRefusal) {
		t.Helper()
		if refusal, err := model.ComputePaygoSetupRefused(t.Context(), redis, networkId); err != nil || refusal != want {
			t.Fatalf("%s: %q, %v, want %q", name, refusal, err, want)
		}
	}
	check("nothing finished", networkId, none)
	for _, step := range []struct {
		name    string
		refusal model.ComputePaygoRefusal
		after   time.Duration
		want    model.ComputePaygoRefusal
	}{
		{"the first is used", none, 1 * time.Minute, none},
		{"another one finished after it", changed, 2 * time.Minute, changed},
		{"the first again", none, 1 * time.Minute, changed},
		{"a third without a card", card, 3 * time.Minute, card},
		{"the second again", changed, 2 * time.Minute, card},
		{"a new page is opened", none, 4 * time.Minute, none},
		{"the third again", card, 3 * time.Minute, none},
	} {
		if err := model.ComputePaygoSetupEnded(t.Context(), redis, settings, networkId, step.refusal, start.Add(step.after)); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		check(step.name, networkId, step.want)
	}
	check("another network", operator.Id(sidecar.NewId()), none)

	// it is told for its age alone
	if err := model.ComputePaygoSetupEnded(t.Context(), redis, settings, networkId, changed, start.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	clock.Advance(settings.PaygoSetupEndedMaxAge - time.Second)
	check("just before its age", networkId, changed)
	clock.Advance(2 * time.Second)
	check("past its age", networkId, none)
}
