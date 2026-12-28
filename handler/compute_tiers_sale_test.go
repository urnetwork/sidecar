package handler

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"testing"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// The public plans say what a network that isn't made yet could buy now, credit and the Compute plans apart, beside the
// plans and prices and nothing of a network's: a page without an account shows by it what is not available yet.
func TestComputePublicTiersSayWhatIsOnSale(t *testing.T) {
	public := &ComputePublicTiers{Plans: []*sidecar.ComputePlan{{Plan: "mini", Tier: "mini"}}, PriceList: &model.ComputePriceList{}}
	for _, sale := range []struct{ plans, credit bool }{{}, {credit: true}, {plans: true, credit: true}} {
		asked := []operator.Id{}
		answer := computePublicTiersAnswer(nil, t.Context(), public, func(_ operator.Env, _ context.Context, networkId operator.Id) bool {
			asked = append(asked, networkId)
			return sale.plans
		}, func(_ operator.Env, _ context.Context, networkId operator.Id) bool {
			asked = append(asked, networkId)
			return sale.credit
		})
		read := map[string]json.RawMessage{}
		if err := json.Unmarshal(answer.Body, &read); err != nil || answer.Status != http.StatusOK {
			t.Fatalf("%d %s, %v", answer.Status, answer.Body, err)
		}
		if fields := slices.Sorted(maps.Keys(read)); !slices.Equal(fields, []string{"credit_open", "plans", "price_list", "sales_open"}) {
			t.Errorf("the public answer has %v", fields)
		}
		tiers := &sidecar.ComputeTiers{}
		if err := json.Unmarshal(answer.Body, tiers); err != nil || tiers.SalesOpen != sale.plans || tiers.CreditOpen != sale.credit || len(tiers.Plans) != 1 {
			t.Errorf("%+v: %s, %v", sale, answer.Body, err)
		}
		if !slices.Equal(asked, []operator.Id{controller.ComputeSalesNewNetworkId, controller.ComputeSalesNewNetworkId}) {
			t.Errorf("asked about %v", asked)
		}
	}
}
