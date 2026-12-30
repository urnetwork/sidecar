// The billing evidence behind §48.9's row. One current setup binds the
// network to its payer and Stripe meter. A usage row keeps the immutable
// block reference for retries and for reversing only an unpaid invoice.
package model

import (
	"context"
	"errors"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Private provider evidence is never included in the device's answer.
type ComputePaygoBilling struct {
	ComputePaygo
	SetupId       string
	MemberId      operator.Id
	PayerHash     []byte
	CustomerId    string
	ItemId        string
	Anchor        time.Time
	Team          bool
	InvoiceFailed bool
}

// A checkout started before the payer switched off cannot turn the meter
// back on. A fresh checkout opened after that change may do so.
func (self *ComputePaygoBilling) SetupBinding() string {
	if self == nil {
		return ""
	}
	if self.State == ComputePaygoStateOff {
		return "off/" + self.SetupId
	}
	return self.SetupId
}

// One metered event, recorded in the same transaction as its lot.
type ComputePaygoUsage struct {
	NetworkId  operator.Id
	StripeSub  string
	CustomerId string
	Reference  string
	Time       time.Time
}

// A provider invoice cannot be matched to the ledger yet.
var ErrComputePaygoInvoice = errors.New("compute paygo: invoice does not match usage")

// The public row stays as printed. The setup contains a keyed payer hash,
// never a card fingerprint. Clearing a network clears both private tables.
func computePaygoMigrations() []*operator.Migration {
	return []*operator.Migration{
		{Id: "compute_paygo_setup", Sql: `
            CREATE TABLE compute_paygo_setup (
                network_id uuid PRIMARY KEY REFERENCES compute_paygo(network_id) ON DELETE CASCADE,
                setup_id text UNIQUE NOT NULL,
                member_id uuid NOT NULL,
                payer_hash bytea NOT NULL,
                customer_id text NOT NULL,
                item_id text NOT NULL,
                anchor timestamptz NOT NULL,
                team boolean NOT NULL
            )
        `},
		{Id: "compute_paygo_usage", Sql: `
            CREATE TABLE compute_paygo_usage (
                reference text PRIMARY KEY,
                network_id uuid NOT NULL REFERENCES compute_paygo(network_id) ON DELETE CASCADE,
                stripe_sub text NOT NULL,
                customer_id text NOT NULL,
                create_time timestamptz NOT NULL,
                sent boolean NOT NULL DEFAULT false,
                invoice_id text,
                paid boolean NOT NULL DEFAULT false,
                failed boolean NOT NULL DEFAULT false,
                final_failure boolean NOT NULL DEFAULT false
            )
        `},
		{Id: "compute_paygo_usage_period", Sql: `CREATE INDEX compute_paygo_usage_period ON compute_paygo_usage (network_id, stripe_sub, create_time)`},
		{Id: "compute_paygo_sub", Sql: `CREATE UNIQUE INDEX compute_paygo_sub ON compute_paygo (stripe_sub)`},
	}
}

// Read the public row, with its current setup if completed.
func ComputePaygoGetInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputePaygoBilling, error) {
	rows, err := tx.Query(ctx, `
        SELECT p.network_id, p.stripe_sub, p.threshold_nano_usd, p.bill_at_nano_usd,
            p.cap_nano_usd, p.period_start, p.period_blocks_nano_usd, p.first_paid, p.state, p.update_time,
            s.setup_id, s.member_id, s.payer_hash, s.customer_id, s.item_id, s.anchor, s.team,
            EXISTS (SELECT 1 FROM compute_paygo_usage u WHERE u.network_id=p.network_id AND u.failed)
        FROM compute_paygo p JOIN compute_paygo_setup s USING (network_id)
        WHERE p.network_id=$1
    `, networkId)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	row := &ComputePaygoBilling{}
	var state int16
	if err := rows.Scan(&row.NetworkId, &row.StripeSub, &row.ThresholdNanoUsd, &row.BillAtNanoUsd,
		&row.CapNanoUsd, &row.PeriodStart, &row.PeriodBlocksNanoUsd, &row.FirstPaid, &state, &row.UpdateTime,
		&row.SetupId, &row.MemberId, &row.PayerHash, &row.CustomerId, &row.ItemId, &row.Anchor, &row.Team, &row.InvoiceFailed); err != nil {
		return nil, err
	}
	row.State = ComputePaygoState(state)
	row.PeriodStart = row.PeriodStart.UTC()
	row.Anchor = row.Anchor.UTC()
	return row, nil
}

// Writes the current limits and period under the network's ledger fence.
func ComputePaygoPutInTx(ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings, row *ComputePaygoBilling, now time.Time) error {
	if err := row.Check(settings); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
        INSERT INTO compute_paygo (network_id,stripe_sub,threshold_nano_usd,bill_at_nano_usd,cap_nano_usd,
            period_start,period_blocks_nano_usd,first_paid,state,update_time)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        ON CONFLICT (network_id) DO UPDATE SET
            stripe_sub=EXCLUDED.stripe_sub,threshold_nano_usd=EXCLUDED.threshold_nano_usd,
            bill_at_nano_usd=EXCLUDED.bill_at_nano_usd,cap_nano_usd=EXCLUDED.cap_nano_usd,
            period_start=EXCLUDED.period_start,period_blocks_nano_usd=EXCLUDED.period_blocks_nano_usd,
            first_paid=EXCLUDED.first_paid,state=EXCLUDED.state,update_time=EXCLUDED.update_time
    `, row.NetworkId, row.StripeSub, row.ThresholdNanoUsd, row.BillAtNanoUsd, row.CapNanoUsd,
		row.PeriodStart.UTC(), row.PeriodBlocksNanoUsd, row.FirstPaid, int16(row.State), now.UTC())
	return err
}

// Bind a completed setup alongside the public row.
func ComputePaygoSetupInTx(ctx context.Context, tx operator.DbTx, row *ComputePaygoBilling) error {
	_, err := tx.Exec(ctx, `
        INSERT INTO compute_paygo_setup (network_id,setup_id,member_id,payer_hash,customer_id,item_id,anchor,team)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
        ON CONFLICT (network_id) DO UPDATE SET
            setup_id=EXCLUDED.setup_id,member_id=EXCLUDED.member_id,payer_hash=EXCLUDED.payer_hash,
            customer_id=EXCLUDED.customer_id,item_id=EXCLUDED.item_id,anchor=EXCLUDED.anchor,team=EXCLUDED.team
    `, row.NetworkId, row.SetupId, row.MemberId, row.PayerHash, row.CustomerId, row.ItemId, row.Anchor.UTC(), row.Team)
	return err
}

// A worker continues in network order. Even an off network can owe a send.
func ComputePaygoNetworks(ctx context.Context, tx operator.DbTx, after *operator.Id, limit int) ([]operator.Id, error) {
	rows, err := tx.Query(ctx, `
        SELECT network_id FROM compute_paygo p WHERE ($1::uuid IS NULL OR network_id>$1)
            AND (state=$2 OR EXISTS (SELECT 1 FROM compute_paygo_usage u WHERE u.network_id=p.network_id AND NOT u.sent))
        ORDER BY network_id LIMIT $3
    `, after, int16(ComputePaygoStateOn), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []operator.Id
	for rows.Next() {
		var id operator.Id
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Record usage before the worker sends it to Stripe.
func ComputePaygoRecordInTx(ctx context.Context, tx operator.DbTx, item *ComputePaygoUsage) error {
	_, err := tx.Exec(ctx, `
        INSERT INTO compute_paygo_usage (reference,network_id,stripe_sub,customer_id,create_time)
        VALUES ($1,$2,$3,$4,$5)
    `, item.Reference, item.NetworkId, item.StripeSub, item.CustomerId, item.Time.UTC())
	return err
}

// Retry the oldest outstanding send before issuing another block. The sum
// of unbilled and unpaid blocks bounds the network's outstanding credit.
func ComputePaygoOutstandingInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputePaygoUsage, int64, error) {
	rows, err := tx.Query(ctx, `
        SELECT stripe_sub,customer_id,reference,create_time,sent,count(*) OVER ()
        FROM compute_paygo_usage WHERE network_id=$1 AND NOT paid
        ORDER BY sent,create_time,reference LIMIT 1
    `, networkId)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, 0, rows.Err()
	}
	item := &ComputePaygoUsage{NetworkId: networkId}
	var sent bool
	var count int64
	if err := rows.Scan(&item.StripeSub, &item.CustomerId, &item.Reference, &item.Time, &sent, &count); err != nil {
		return nil, 0, err
	}
	if sent {
		return nil, count, nil
	}
	return item, count, nil
}

// A repeated receipt is harmless.
func ComputePaygoSentInTx(ctx context.Context, tx operator.DbTx, item *ComputePaygoUsage) error {
	_, err := tx.Exec(ctx, `UPDATE compute_paygo_usage SET sent=true WHERE reference=$1 AND network_id=$2`, item.Reference, item.NetworkId)
	return err
}

// A single Stripe metered line, scoped to the subscription and its interval.
type ComputePaygoInvoice struct {
	NetworkId operator.Id
	StripeSub string
	ItemId    string
	InvoiceId string
	Start     time.Time
	End       time.Time
	Blocks    int64
	Paid      bool
	Final     bool
	// A Team's subscription, whose own dunning mails its failures.
	Team bool
}

// What an invoice's event did to the usage it bills.
type ComputePaygoBinding struct {
	// The blocks whose invoice failed for good: their lots are reversed.
	Reverse []string
	// The blocks of an invoice paid after it had failed for good, which Stripe lets a payer do: their lots were
	// reversed, and the money that came after is credited again.
	Restore []string
	// The invoice is paid.
	Paid bool
	// The first event that bound this invoice.
	First bool
}

// Where a block's money stands, which decides how its unspent part goes back.
type ComputePaygoBlock struct {
	CustomerId string
	// The invoice that bills the block, "" before one does.
	InvoiceId string
	Paid      bool
}

// The market reference of the lot that credits a block again once its written-off invoice was paid after all.
func ComputePaygoRestoredRef(reference string) string {
	return reference + "_paid"
}

// Whether any network was billed for its usage, without which no charge can have paid for a block. One whose invoice isn't
// known here yet counts: its payment can go back before the invoice's own event comes.
func ComputePaygoUsedInTx(ctx context.Context, tx operator.DbTx) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT EXISTS (SELECT 1 FROM compute_paygo_usage)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	used := false
	if rows.Next() {
		if err := rows.Scan(&used); err != nil {
			return false, err
		}
	}
	return used, rows.Err()
}

// A block that an invoice billed.
type ComputePaygoInvoiceBlock struct {
	Reference string
	// The invoice's payment is known here.
	Paid bool
	// The block was written off, so a payment since credits it again, under ComputePaygoRestoredRef.
	WrittenOff bool
}

// The blocks that invoiceId billed networkId, oldest first.
func ComputePaygoInvoiceBlocksInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, invoiceId string) ([]*ComputePaygoInvoiceBlock, error) {
	rows, err := tx.Query(ctx, `
        SELECT reference, paid, final_failure FROM compute_paygo_usage WHERE network_id=$1 AND invoice_id=$2 ORDER BY create_time, reference
    `, networkId, invoiceId)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blocks := []*ComputePaygoInvoiceBlock{}
	for rows.Next() {
		block := &ComputePaygoInvoiceBlock{}
		if err := rows.Scan(&block.Reference, &block.Paid, &block.WrittenOff); err != nil {
			return nil, err
		}
		blocks = append(blocks, block)
	}
	return blocks, rows.Err()
}

// networkId's block behind a lot's market reference, nil where no usage was recorded for it.
func ComputePaygoBlockInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, marketRef string) (*ComputePaygoBlock, error) {
	rows, err := tx.Query(ctx, `
        SELECT customer_id, coalesce(invoice_id, ''), paid FROM compute_paygo_usage
        WHERE network_id=$1 AND reference IN ($2, $3)
    `, networkId, marketRef, strings.TrimSuffix(marketRef, ComputePaygoRestoredRef("")))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	block := &ComputePaygoBlock{}
	if err := rows.Scan(&block.CustomerId, &block.InvoiceId, &block.Paid); err != nil {
		return nil, err
	}
	return block, rows.Err()
}

// The customer that networkId's usage on a subscription bills, "" where it recorded none there: what tells a
// subscription the network used before its present one from a stranger's.
func ComputePaygoUsageCustomerInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, stripeSub string) (string, error) {
	rows, err := tx.Query(ctx, `
        SELECT customer_id FROM compute_paygo_usage WHERE network_id=$1 AND stripe_sub=$2 ORDER BY create_time LIMIT 1
    `, networkId, stripeSub)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	customerId := ""
	if rows.Next() {
		if err := rows.Scan(&customerId); err != nil {
			return "", err
		}
	}
	return customerId, rows.Err()
}

// Bind the invoice once to its oldest sent usage. Redeliveries always use
// the same set. Paid is terminal, a final failure until the payer pays it
// after all. A final retry returns the same lot references in case a previous
// reversal was interrupted, and a paid one those to credit again.
//
// The first binding is read from the same snapshot that chooses the usage.
// An invoice remains bound even after its billing mail leaves the outbox.
func ComputePaygoBindInvoiceInTx(ctx context.Context, tx operator.DbTx, invoice *ComputePaygoInvoice) (*ComputePaygoBinding, error) {
	rows, err := tx.Query(ctx, `
        WITH matched AS (
            SELECT reference FROM compute_paygo_usage
            WHERE network_id=$1 AND stripe_sub=$2 AND invoice_id=$3
        ), eligible AS (
            SELECT reference FROM compute_paygo_usage
            WHERE network_id=$1 AND stripe_sub=$2 AND invoice_id IS NULL AND sent
                AND create_time >= $4 AND create_time < $5 AND NOT EXISTS (SELECT 1 FROM matched)
            ORDER BY create_time,reference LIMIT $6
        )
        UPDATE compute_paygo_usage SET invoice_id=$3,
            paid=paid OR $7,
            failed=NOT (paid OR $7),
            final_failure=final_failure OR ($8 AND NOT paid)
        WHERE reference IN (SELECT reference FROM matched UNION ALL SELECT reference FROM eligible)
        RETURNING reference,paid,final_failure,NOT EXISTS (SELECT 1 FROM matched)
    `, invoice.NetworkId, invoice.StripeSub, invoice.InvoiceId, invoice.Start.UTC(), invoice.End.UTC(), invoice.Blocks, invoice.Paid, invoice.Final)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	binding := &ComputePaygoBinding{}
	var count int64
	for rows.Next() {
		var reference string
		var final bool
		if err := rows.Scan(&reference, &binding.Paid, &final, &binding.First); err != nil {
			return nil, err
		}
		if final && binding.Paid {
			binding.Restore = append(binding.Restore, reference)
		} else if final {
			binding.Reverse = append(binding.Reverse, reference)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if count != invoice.Blocks {
		return nil, ErrComputePaygoInvoice
	}
	return binding, nil
}

// Any unpaid failed invoice freezes new purchases, even across month ends.
func ComputePaygoFailedInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT EXISTS (SELECT 1 FROM compute_paygo_usage WHERE network_id=$1 AND failed)`, networkId)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	var failed bool
	if err := rows.Scan(&failed); err != nil {
		return false, err
	}
	return failed, nil
}
