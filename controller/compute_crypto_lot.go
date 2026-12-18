// Credit a crypto purchase inside the caller's ledger transaction.
package controller

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/model"
)

// A crypto purchase in the payment rail's existing transaction. The host
// holds the invoice's row lock and verifies its network before this call.
// A pinned reconciliation session cannot acquire a second connection.
// Snapshot the account under its fence and publish it through the version
// guard only after the caller's transaction commits.
func ComputeCreditCryptoInTx(
	env operator.Env,
	ctx context.Context,
	tx operator.DbTx,
	settings *model.ComputeLedgerSettings,
	networkId operator.Id,
	reference string,
	amountNanoUsd int64,
	now time.Time,
) (*ComputeCreditAnswer, func(), error) {
	request := &ComputeCreditRequest{
		NetworkId:     networkId,
		Kind:          model.ComputeLotKindPurchase,
		Market:        model.ComputeMarketCrypto,
		MarketRef:     reference,
		AmountNanoUsd: amountNanoUsd,
	}
	if err := computeCreditCheck(request); err != nil {
		return nil, nil, err
	}
	if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
		return nil, nil, err
	}
	answer, err := computeCreditLotInTx(env, ctx, tx, settings, request, now)
	if err != nil {
		return nil, nil, err
	}
	if !answer.Credited {
		return answer, func() {}, nil
	}
	account, err := model.ComputeAccountProjectionInTx(env, ctx, tx, networkId, now)
	if err != nil {
		return nil, nil, err
	}
	return answer, func() {
		if answer.Flagged {
			computeAlarm(env)(ComputeAlarmPurchaseFlagged)
		}
		_, err := model.ComputeProjectionDrop(env, ctx, settings, &model.ComputeDropRequest{NetworkId: networkId, Account: account})
		answer.Projected = err == nil
	}, nil
}
