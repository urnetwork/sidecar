// Metered purchase blocks (§48.9, QD-1948). A single network fence serializes
// grants, the balance test, the cap and the lot. The provider call follows
// commit. Both a retry and a second worker send the very same usage id.
package controller

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A signed-in payer's setup. Zero amounts keep the current or default values.
type ComputePaygoChange struct {
	NetworkId        operator.Id
	MemberId         operator.Id
	On               bool
	ThresholdNanoUsd int64
	BillAtNanoUsd    int64
	CapNanoUsd       int64
}

// The only Stripe operations the controller uses. A Checkout session is
// setup-only. A meter event always represents one whole block.
type ComputePaygoStripe interface {
	PaygoCheckout(context.Context, *ComputePaygoChange, *model.ComputePaygoBilling) (string, error)
	PaygoMayBill(context.Context, *model.ComputePaygoBilling) (bool, error)
	PaygoMeter(context.Context, *model.ComputePaygoUsage) error
	// Ends a deleted network's own metered subscription, its blocks not yet billed invoiced at once; one already ended is
	// no error. A Team's is ended with its seats, never here.
	PaygoEnd(context.Context, *model.ComputePaygoBilling) error
}

var (
	ErrComputePaygoArgs        = errors.New("compute paygo: invalid limits or setup")
	ErrComputePaygoUnavailable = errors.New("compute paygo: setup unavailable")
	ErrComputePaygoSuspended   = errors.New("compute paygo: unpaid invoice")
	ErrComputePaygoReview      = errors.New("compute paygo: meter receipt needs review")
	// A finished setup that can never be used, by its ComputePaygoRefusal: a
	// delivery that comes again answers it the same.
	ErrComputePaygoChanged = errors.New("compute paygo: the settings or the plan changed after the setup was opened")
	ErrComputePaygoCard    = errors.New("compute paygo: the setup left no card to bill")

	computePaygoStateLock sync.Mutex
	computePaygoStripe    ComputePaygoStripe
)

// Installed by both the API and the task worker.
func RegisterComputePaygoStripe(stripe ComputePaygoStripe) {
	computePaygoStateLock.Lock()
	defer computePaygoStateLock.Unlock()
	if stripe == nil || computePaygoStripe != nil {
		panic("compute paygo: register Stripe once")
	}
	computePaygoStripe = stripe
}

// The process's Stripe adapter, absent before installation.
func ComputeRegisteredPaygoStripe() ComputePaygoStripe {
	computePaygoStateLock.Lock()
	defer computePaygoStateLock.Unlock()
	return computePaygoStripe
}

// Keep the original UTC billing day, clamping it at each month's end. An
// early threshold invoice never moves the cap or the subscription anchor.
func computePaygoMonth(anchor time.Time, now time.Time) time.Time {
	anchor = anchor.UTC()
	now = now.UTC()
	month := time.Date(now.Year(), now.Month(), 1, anchor.Hour(), anchor.Minute(), anchor.Second(), anchor.Nanosecond(), time.UTC)
	for {
		days := month.AddDate(0, 1, -1).Day()
		start := month.AddDate(0, 0, min(days, anchor.Day())-1)
		if !start.After(now) {
			return start
		}
		month = month.AddDate(0, -1, 0)
	}
}

// The state displayed before the first setup, or the latest period's totals.
func computePaygoCurrent(settings *model.ComputeLedgerSettings, networkId operator.Id, row *model.ComputePaygoBilling, now time.Time) *model.ComputePaygo {
	if row == nil {
		return &model.ComputePaygo{NetworkId: networkId, State: model.ComputePaygoStateOff, ThresholdNanoUsd: settings.PaygoThresholdNanoUsd,
			BillAtNanoUsd: settings.PaygoBillAtNanoUsd, CapNanoUsd: settings.PaygoCapNanoUsd}
	}
	state := row.ComputePaygo
	if month := computePaygoMonth(row.Anchor, now); month.After(row.PeriodStart) {
		state.PeriodStart = month
		state.PeriodBlocksNanoUsd = 0
	}
	return &state
}

// Read a complete binding. The handler projects only its public limits.
func ComputePaygoRead(env operator.Env, ctx context.Context, networkId operator.Id) (*model.ComputePaygoBilling, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var row *model.ComputePaygoBilling
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		row, err = model.ComputePaygoGetInTx(ctx, tx, networkId)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return row, err
}

// How many of the network's blocks no invoice has paid for, those of an ended subscription among them.
func ComputePaygoUnpaid(env operator.Env, ctx context.Context, networkId operator.Id) (int64, error) {
	db, err := env.Db()
	if err != nil {
		return 0, err
	}
	var count int64
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		_, count, err = model.ComputePaygoOutstandingInTx(ctx, tx, networkId)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return count, err
}

// The setup that networkId's blocks on stripeSub were billed under before its present one, a personal network's before it
// became a Team or a Team's before that ended: its subscription and customer alone, nil where it recorded no block there.
func ComputePaygoFormer(env operator.Env, ctx context.Context, networkId operator.Id, stripeSub string, team bool) (*model.ComputePaygoBilling, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	customerId := ""
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		customerId, err = model.ComputePaygoUsageCustomerInTx(ctx, tx, networkId, stripeSub)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil || customerId == "" {
		return nil, err
	}
	return &model.ComputePaygoBilling{
		ComputePaygo: model.ComputePaygo{NetworkId: networkId, StripeSub: stripeSub}, CustomerId: customerId, Team: team,
	}, nil
}

// The state and effective limits for the current month.
func ComputePaygoOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*model.ComputePaygo, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	row, err := ComputePaygoRead(env, ctx, networkId)
	if err != nil {
		return nil, err
	}
	state := computePaygoCurrent(settings, networkId, row, clock.Now())
	if redis, err := env.Redis(); err == nil {
		// a note beside the state: with none to read, the state stands by itself
		state.SetupRefused, _ = model.ComputePaygoSetupRefused(ctx, redis, networkId)
	}
	return state, nil
}

// What came of a setup that a person finished at finishTime: refusal, or none where it is used. The
// one finished last is told (model.ComputePaygoSetupEnded). An error has the event delivered again.
func ComputePaygoSetupEnded(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, refusal model.ComputePaygoRefusal, finishTime time.Time) error {
	redis, err := env.Redis()
	if err != nil {
		return err
	}
	return model.ComputePaygoSetupEnded(ctx, redis, settings, networkId, refusal, finishTime)
}

// The person begins anew, or turned it off, so what came of an earlier setup is told no longer. The
// change itself doesn't wait for it: the note ends by its age.
func computePaygoSetupForget(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time) {
	_ = ComputePaygoSetupEnded(env, ctx, settings, networkId, model.ComputePaygoRefusalNone, now)
}

// Validate whole billing blocks before opening a session and again when
// the completed setup arrives. A cap below this period's blocks stops new ones
// until the next period (§48.9: past it no block is added). It erases no usage.
func computePaygoLimits(settings *model.ComputeLedgerSettings, state *model.ComputePaygo, change *ComputePaygoChange) error {
	if change.ThresholdNanoUsd != 0 {
		state.ThresholdNanoUsd = change.ThresholdNanoUsd
	}
	if change.BillAtNanoUsd != 0 {
		state.BillAtNanoUsd = change.BillAtNanoUsd
	}
	if change.CapNanoUsd != 0 {
		state.CapNanoUsd = change.CapNanoUsd
	}
	block := settings.PaygoBlockNanoUsd
	if block <= 0 || state.ThresholdNanoUsd <= 0 || settings.BalanceCapNanoUsd < state.ThresholdNanoUsd ||
		state.BillAtNanoUsd < block || state.BillAtNanoUsd%block != 0 || state.CapNanoUsd < block || state.CapNanoUsd%block != 0 ||
		!state.FirstPaid && state.BillAtNanoUsd > settings.PaygoFirstBillAtMaxNanoUsd {
		return ErrComputePaygoArgs
	}
	return nil
}

// No setup changes the account until Checkout completes. Turning the meter
// off takes effect immediately and preserves all unpaid usage.
func ComputePaygoSet(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, change *ComputePaygoChange, stripe ComputePaygoStripe) (string, error) {
	if change == nil || change.NetworkId == (operator.Id{}) || change.MemberId == (operator.Id{}) {
		return "", ErrComputePaygoArgs
	}
	clock, err := env.Clock()
	if err != nil {
		return "", err
	}
	if !change.On {
		if change.ThresholdNanoUsd != 0 || change.BillAtNanoUsd != 0 || change.CapNanoUsd != 0 {
			return "", ErrComputePaygoArgs
		}
		err := computePaygoUpdate(env, ctx, change.NetworkId, func(tx operator.DbTx, row *model.ComputePaygoBilling) error {
			if row == nil || row.State == model.ComputePaygoStateOff {
				return nil
			}
			row.State = model.ComputePaygoStateOff
			return model.ComputePaygoPutInTx(ctx, tx, settings, row, clock.Now())
		})
		if err == nil {
			computePaygoSetupForget(env, ctx, settings, change.NetworkId, clock.Now())
		}
		return "", err
	}
	if stripe == nil || !ComputeSalesOpen(env, ctx, change.NetworkId) {
		return "", ErrComputePaygoUnavailable
	}
	current, err := ComputePaygoRead(env, ctx, change.NetworkId)
	if err != nil {
		return "", err
	}
	state := computePaygoCurrent(settings, change.NetworkId, current, clock.Now())
	if state.State == model.ComputePaygoStateSuspended || current != nil && current.InvoiceFailed {
		return "", ErrComputePaygoSuspended
	}
	if err := computePaygoLimits(settings, state, change); err != nil {
		return "", err
	}
	setup := *change
	setup.ThresholdNanoUsd, setup.BillAtNanoUsd, setup.CapNanoUsd = state.ThresholdNanoUsd, state.BillAtNanoUsd, state.CapNanoUsd
	computePaygoSetupForget(env, ctx, settings, change.NetworkId, clock.Now())
	return stripe.PaygoCheckout(ctx, &setup, current)
}

// All billing mutations take the same fence as the balance writer.
func computePaygoUpdate(env operator.Env, ctx context.Context, networkId operator.Id, update func(operator.DbTx, *model.ComputePaygoBilling) error) error {
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		row, err := model.ComputePaygoGetInTx(ctx, tx, networkId)
		if err != nil {
			return err
		}
		return update(tx, row)
	}, operator.DbIsolationReadCommitted)
}

// Commit a completed setup once. A replay cannot reactivate a disabled
// meter or reset its month. Older sessions cannot replace a newer binding.
func ComputePaygoActivate(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, setup *model.ComputePaygoBilling, previous string) error {
	if setup == nil || setup.NetworkId == (operator.Id{}) || setup.MemberId == (operator.Id{}) || setup.SetupId == "" ||
		setup.ItemId == "" || setup.StripeSub == "" || setup.CustomerId == "" || setup.Anchor.IsZero() || len(setup.PayerHash) == 0 {
		return ErrComputePaygoArgs
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	now := clock.Now()
	return computePaygoUpdate(env, ctx, setup.NetworkId, func(tx operator.DbTx, current *model.ComputePaygoBilling) error {
		if current != nil && current.SetupId == setup.SetupId {
			return nil
		}
		if current.SetupBinding() != previous {
			return ErrComputePaygoChanged
		}
		failed, err := model.ComputePaygoFailedInTx(ctx, tx, setup.NetworkId)
		if err != nil {
			return err
		}
		if failed {
			return ErrComputePaygoSuspended
		}
		record := *setup
		state := computePaygoCurrent(settings, setup.NetworkId, current, now)
		if err := computePaygoLimits(settings, state, &ComputePaygoChange{ThresholdNanoUsd: setup.ThresholdNanoUsd, BillAtNanoUsd: setup.BillAtNanoUsd, CapNanoUsd: setup.CapNanoUsd}); err != nil {
			return err
		}
		state.StripeSub = setup.StripeSub
		state.State = model.ComputePaygoStateOn
		state.PeriodStart = computePaygoMonth(setup.Anchor, now)
		record.ComputePaygo = *state
		if err := model.ComputePaygoPutInTx(ctx, tx, settings, &record, now); err != nil {
			return err
		}
		return model.ComputePaygoSetupInTx(ctx, tx, &record)
	})
}

// One cycle for a network. Recheck the payer outside the transaction, then
// require the exact same setup inside it. Never send while holding a fence.
func ComputePaygoStep(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, stripe ComputePaygoStripe) (string, error) {
	if stripe == nil {
		return computeAutoRenewResultUnavailable, nil
	}
	clock, err := env.Clock()
	if err != nil {
		return "", err
	}
	now := clock.Now().UTC()
	read, err := ComputePaygoRead(env, ctx, networkId)
	if err != nil || read == nil {
		return computeAutoRenewResultSkipped, err
	}
	mayBill := false
	if read.State == model.ComputePaygoStateOn && ComputeSalesOpen(env, ctx, networkId) {
		mayBill, err = stripe.PaygoMayBill(ctx, read)
		if err != nil {
			return "", err
		}
	}
	var send *model.ComputePaygoUsage
	var credited bool
	outcome := computeAutoRenewResultSkipped
	err = computePaygoUpdate(env, ctx, networkId, func(tx operator.DbTx, row *model.ComputePaygoBilling) error {
		credited = false
		outcome = computeAutoRenewResultSkipped
		var count int64
		send, count, err = model.ComputePaygoOutstandingInTx(ctx, tx, networkId)
		if err != nil || send != nil {
			return err
		}
		if row == nil || row.SetupId != read.SetupId || row.State != model.ComputePaygoStateOn || !mayBill {
			return nil
		}
		if err := row.Check(settings); err != nil {
			return err
		}
		row.ComputePaygo = *computePaygoCurrent(settings, networkId, row, now)
		block := settings.PaygoBlockNanoUsd
		if block <= 0 || count >= row.BillAtNanoUsd/block || row.CapNanoUsd-row.PeriodBlocksNanoUsd < block {
			outcome = computeAutoRenewResultLimited
			return nil
		}
		balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
		if err != nil {
			return err
		}
		if balance.Account != nil && balance.Account.State == model.ComputeAccountStateClosed {
			return nil
		}
		if balance.BalanceNanoUsd >= row.ThresholdNanoUsd {
			outcome = computeAutoRenewResultAbove
			return nil
		}
		suspended, err := model.ComputeChargebackSuspendedInTx(env, ctx, tx, networkId)
		if err != nil || suspended {
			return err
		}
		breaches, err := computeLoadBreachesInTx(env, ctx, tx, settings, &computeLoad{networkId: networkId, payerHash: row.PayerHash, amount: block, purchase: true}, now)
		if err != nil {
			return err
		}
		if len(breaches) > 0 {
			outcome = computeAutoRenewResultLimited
			return nil
		}
		send = &model.ComputePaygoUsage{NetworkId: networkId, StripeSub: row.StripeSub, CustomerId: row.CustomerId, Reference: "paygo_" + sidecar.NewId().String(), Time: now}
		answer, err := computeCreditLotInTx(env, ctx, tx, settings, &ComputeCreditRequest{NetworkId: networkId, Kind: model.ComputeLotKindPaygoBlock,
			Market: model.ComputeMarketStripe, MarketRef: send.Reference, AmountNanoUsd: block, PayerHash: row.PayerHash}, now)
		if err != nil {
			return err
		}
		if !answer.Credited {
			return ErrComputePaygoArgs
		}
		credited = true
		row.PeriodBlocksNanoUsd += block
		if err := model.ComputePaygoPutInTx(ctx, tx, settings, row, now); err != nil {
			return err
		}
		return model.ComputePaygoRecordInTx(ctx, tx, send)
	})
	if err != nil || send == nil {
		return outcome, err
	}
	if credited {
		computeProjectionRefresh(env, ctx, settings, networkId, now, false)
		computeStateReview(env, ctx, settings, networkId)
	}
	if now.Sub(send.Time) >= settings.PaygoMeterRetryWindow {
		return computeAutoRenewResultFailed, ErrComputePaygoReview
	}
	if err := stripe.PaygoMeter(ctx, send); err != nil {
		return computeAutoRenewResultWaiting, err
	}
	err = computePaygoUpdate(env, ctx, networkId, func(tx operator.DbTx, row *model.ComputePaygoBilling) error {
		return model.ComputePaygoSentInTx(ctx, tx, send)
	})
	return computeAutoRenewResultCharged, err
}

// Reconcile only the compute line. An outstanding failure cannot be cleared
// by paying a different invoice. Chargeback reversal is itself idempotent.
// An invoice of a subscription the network used before its present one settles
// the blocks it billed, whatever setup stands now, so none stays unpaid
// against the present one's limit.
func ComputePaygoApplyInvoice(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, invoice *model.ComputePaygoInvoice) error {
	if invoice == nil || invoice.NetworkId == (operator.Id{}) || invoice.ItemId == "" || invoice.StripeSub == "" ||
		invoice.InvoiceId == "" || !invoice.Start.Before(invoice.End) || invoice.Blocks <= 0 || invoice.Paid && invoice.Final {
		return model.ErrComputePaygoInvoice
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	var binding *model.ComputePaygoBinding
	err = computePaygoUpdate(env, ctx, invoice.NetworkId, func(tx operator.DbTx, row *model.ComputePaygoBilling) error {
		if row == nil || row.StripeSub == invoice.StripeSub && row.ItemId != invoice.ItemId {
			return model.ErrComputePaygoInvoice
		}
		team := invoice.Team
		if row.StripeSub == invoice.StripeSub {
			team = row.Team
		}
		var err error
		binding, err = model.ComputePaygoBindInvoiceInTx(ctx, tx, invoice)
		if err != nil {
			return err
		}
		failed, err := model.ComputePaygoFailedInTx(ctx, tx, invoice.NetworkId)
		if err != nil {
			return err
		}
		row.FirstPaid = row.FirstPaid || binding.Paid
		if row.State != model.ComputePaygoStateOff {
			row.State = model.ComputePaygoStateOn
			if failed {
				row.State = model.ComputePaygoStateSuspended
			}
		}
		if err := model.ComputePaygoPutInTx(ctx, tx, settings, row, clock.Now()); err != nil {
			return err
		}
		// Team invoices use Team dunning. A terminal loss has no retry to announce.
		if binding.First && !team && !invoice.Paid && !invoice.Final {
			return computeNoticeInTx(env, ctx, tx, &ComputeNotice{
				NetworkId: row.NetworkId,
				Kind:      ComputeNoticePaygoFailed,
				Key:       "paygo/" + row.NetworkId.String() + "/" + invoice.InvoiceId,
			})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, ref := range slices.Concat(binding.Reverse, binding.Restore) {
		reversed, err := ComputeReverseLot(env, ctx, settings, &ComputeReverseRequest{Market: model.ComputeMarketStripe, MarketRef: ref, Chargeback: true})
		if err != nil {
			return err
		}
		if reversed.Lot == nil || !slices.Contains(binding.Restore, ref) {
			continue
		}
		if err := computePaygoRestore(env, ctx, settings, reversed.Lot); err != nil {
			return err
		}
	}
	return nil
}

// Credits again, once, a block whose invoice was paid after it was written off: its money came, less what went back of
// it before, while its first lot stays reversed. A chargeback's suspension still waits for a person's review.
func computePaygoRestore(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, lot *model.ComputeLot) error {
	paid := lot.AmountNanoUsd
	if lot.RefundedNanoUsd != nil {
		paid -= *lot.RefundedNanoUsd
	}
	if paid <= 0 {
		return nil
	}
	_, err := ComputeCreditLot(env, ctx, settings, &ComputeCreditRequest{
		NetworkId: lot.NetworkId, Kind: lot.Kind, Market: lot.Market,
		MarketRef: model.ComputePaygoRestoredRef(lot.MarketRef), AmountNanoUsd: paid,
	})
	if errors.Is(err, ErrComputeAccountClosed) {
		// a deleted network is credited nothing: the payment waits for a person to give it back
		computeAlarm(env)(ComputeAlarmPurchaseFlagged)
		return nil
	}
	return err
}

// Whether any network was billed for its usage, which a host asks before it asks Stripe whose payment a dispute names.
func ComputePaygoUsed(env operator.Env, ctx context.Context) (bool, error) {
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	used := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		used, err = model.ComputePaygoUsedInTx(ctx, tx)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return used, err
}

// What the reversal of an invoice's payment came to.
type ComputePaygoReversal struct {
	// This call reversed a lot that stood.
	Reversed bool
	// The payment's credit is written whole, so none of it can stand after this. False while the ledger doesn't know the
	// invoice as paid, or hasn't credited again a block written off before: what comes then stands until the reversal is
	// asked once more.
	Settled bool
}

// The money that paid invoiceId was taken back, by a bank's chargeback or a refund made outside the ledger: each block it
// billed networkId is reversed, once, as a card purchase is (§9.11, §9.12), with the credit that stood in for one written
// off before. It runs in the host's transaction, whose ledger of refunds and disputes says whether to ask it at all. Run
// finish only after a successful commit, outside the transaction.
func ComputePaygoReverseInvoiceInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, invoiceId string, chargeback bool, now time.Time) (*ComputePaygoReversal, func(), error) {
	blocks, err := model.ComputePaygoInvoiceBlocksInTx(ctx, tx, networkId, invoiceId)
	if err != nil {
		return nil, nil, err
	}
	reversal := &ComputePaygoReversal{Settled: 0 < len(blocks)}
	finishes := []func(){}
	for _, block := range blocks {
		for _, ref := range []string{block.Reference, model.ComputePaygoRestoredRef(block.Reference)} {
			answer, finish, err := ComputeReverseLotInTx(env, ctx, tx, settings, &ComputeReverseRequest{Market: model.ComputeMarketStripe, MarketRef: ref, Chargeback: chargeback}, now)
			if err != nil {
				return nil, nil, err
			}
			finishes = append(finishes, finish)
			reversal.Reversed = reversal.Reversed || answer.Reversed
			if ref != block.Reference && block.WrittenOff && answer.Lot == nil {
				reversal.Settled = false
			}
		}
		reversal.Settled = reversal.Settled && block.Paid
	}
	return reversal, func() {
		for _, finish := range finishes {
			finish()
		}
	}, nil
}

// Cancellation cannot turn off a replacement subscription. A later invoice
// for the cancelled subscription may still settle usage that it incurred.
func ComputePaygoEnded(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, subscriptionId string) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	return computePaygoUpdate(env, ctx, networkId, func(tx operator.DbTx, row *model.ComputePaygoBilling) error {
		if row == nil || row.StripeSub != subscriptionId {
			return nil
		}
		row.State = model.ComputePaygoStateOff
		return model.ComputePaygoPutInTx(ctx, tx, settings, row, clock.Now())
	})
}
