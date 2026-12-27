// The compute plans a network has on Stripe, as the ledger's rows name them (DESIGN-COMPUTE §48.6): what the host asks to
// see whether a network paid for two.

package controller

import (
	"context"
	"slices"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// networkId's subscriptions on Stripe: its plan's, its tier's and its other plans', each once, whether they renew or not.
func ComputeStripePlans(env operator.Env, ctx context.Context, networkId operator.Id) ([]string, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var rows *computePlanRows
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		rows, err = computePlanRowsInTx(env, ctx, tx, networkId, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	subscriptionIds := []string{}
	add := func(ref computePlanRef) {
		if ref.market == model.ComputeMarketStripe && ref.marketRef != "" && !slices.Contains(subscriptionIds, ref.marketRef) {
			subscriptionIds = append(subscriptionIds, ref.marketRef)
		}
	}
	add(computePlanRefOfRow(rows.monthly))
	if rows.tier != nil {
		add(computePlanRef{market: rows.tier.Market, marketRef: rows.tier.MarketRef})
	}
	for _, other := range rows.others {
		add(computePlanRef{market: other.Market, marketRef: other.MarketRef})
	}
	return subscriptionIds, nil
}
