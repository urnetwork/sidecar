// The treasury's rows (DESIGN-COMPUTE §10.4, §10.7, §14.4; GAMMA-M12-01): compute_provider_ledger's balance reads and
// reviews, compute_gamma_op's top-up steps, and the read the treasury's forecast makes of the charges, each provider's
// cost by UTC day (§10.4: "P's trailing 7-day mean daily cost", from compute_charge.cost_nano_usd, never the rollups,
// which hold no cost). compute_gamma_schema.go makes the tables and says what each holds; compute_payout.go holds the
// recorded payment. Every function takes the Env first (owner decision 594) and writes one row in one transaction; no
// row names a user, network or device (compute-7).

package model

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	operator "github.com/urnetwork/operator-core"
)

// A treasury row the store does not take.
var ErrComputeTreasuryArgs = errors.New("compute treasury: arguments refused")

// Whether text is words an operator or a job may keep in a treasury row: from 1 to maxByteCount bytes of UTF-8 with
// no control character and no space at either end. Never content: a reference, a name, a reason, a job's summary.
func computeTreasuryTextValid(text string, maxByteCount int) bool {
	if text == "" || maxByteCount < len(text) || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return false
		}
	}
	first, _ := utf8.DecodeRuneInString(text)
	last, _ := utf8.DecodeLastRuneInString(text)
	return !unicode.IsSpace(first) && !unicode.IsSpace(last)
}

// What a ledger entry is, as compute_provider_ledger.kind holds it. Identifiers.
type ComputeProviderLedgerKind int16

const (
	// A read of URnetwork's account at the provider: the balance it answered.
	ComputeProviderLedgerBalance ComputeProviderLedgerKind = 1
	// A review reconciliation opened for one of the provider's UTC days: its gap.
	ComputeProviderLedgerReview ComputeProviderLedgerKind = 2
)

// The kind's word.
func (self ComputeProviderLedgerKind) String() string {
	switch self {
	case ComputeProviderLedgerBalance:
		return "balance"
	case ComputeProviderLedgerReview:
		return "review"
	}
	return fmt.Sprintf("kind%d", int16(self))
}

// One entry of compute_provider_ledger.
type ComputeProviderLedgerEntry struct {
	EntryId operator.Id
	// The provider's fixed code.
	Provider int16
	Kind     ComputeProviderLedgerKind
	// When the balance was read, or the review opened.
	EntryTime time.Time
	// The balance read, or the review's gap, in nano-USD.
	AmountNanoUsd int64
	// A review's UTC day and the job's note on it; nil for a balance read.
	Day  *time.Time
	Note *string
	// A review's close: when an operator closed it, and their reference.
	ReviewedTime    *time.Time
	ReviewReference *string
}

// Checks an entry before it is written: a balance read names no day, note or review; a review names its day and note,
// written open.
func computeProviderLedgerCheck(entry *ComputeProviderLedgerEntry, textMaxByteCount int) error {
	switch {
	case entry.EntryId == (operator.Id{}) || entry.Provider <= 0 || entry.EntryTime.IsZero():
		return fmt.Errorf("%w: an entry names its id, provider and time", ErrComputeTreasuryArgs)
	case entry.ReviewedTime != nil || entry.ReviewReference != nil:
		return fmt.Errorf("%w: an entry is written open", ErrComputeTreasuryArgs)
	}
	switch entry.Kind {
	case ComputeProviderLedgerBalance:
		if entry.Day != nil || entry.Note != nil {
			return fmt.Errorf("%w: a balance read names no day or note", ErrComputeTreasuryArgs)
		}
	case ComputeProviderLedgerReview:
		if entry.Day == nil || entry.Note == nil || !computeTreasuryTextValid(*entry.Note, textMaxByteCount) {
			return fmt.Errorf("%w: a review names its day and a note of at most %d bytes", ErrComputeTreasuryArgs, textMaxByteCount)
		}
	default:
		return fmt.Errorf("%w: no ledger kind %d", ErrComputeTreasuryArgs, int16(entry.Kind))
	}
	return nil
}

// Appends entry: whether this call wrote it. A review of a provider and day already opened keeps the first, as does an
// entry whose id is already written (the balance check's row of an occurrence it observed before, GAMMA-M12-10), and
// this one writes nothing.
func ComputeProviderLedgerAppend(env operator.Env, ctx context.Context, entry *ComputeProviderLedgerEntry, textMaxByteCount int) (bool, error) {
	if err := computeProviderLedgerCheck(entry, textMaxByteCount); err != nil {
		return false, err
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	var dayText *string
	if entry.Day != nil {
		text := ComputeUtcDay(*entry.Day).Format(computeDayLayout)
		dayText = &text
	}
	inserted := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			INSERT INTO compute_provider_ledger (entry_id, provider, kind, entry_time, amount_nano_usd, day, note)
			VALUES ($1, $2, $3, $4, $5, $6::date, $7)
			ON CONFLICT DO NOTHING
		`, entry.EntryId, entry.Provider, int16(entry.Kind), entry.EntryTime.UTC(), entry.AmountNanoUsd, dayText, entry.Note)
		if err != nil {
			return err
		}
		inserted = result.RowsAffected == 1
		return nil
	})
	return inserted, err
}

// Reads one entry's row.
func computeProviderLedgerScan(rows operator.DbRows) (*ComputeProviderLedgerEntry, error) {
	entry := &ComputeProviderLedgerEntry{}
	var kind int16
	if err := rows.Scan(&entry.EntryId, &entry.Provider, &kind, &entry.EntryTime, &entry.AmountNanoUsd, &entry.Day, &entry.Note,
		&entry.ReviewedTime, &entry.ReviewReference); err != nil {
		return nil, err
	}
	entry.Kind = ComputeProviderLedgerKind(kind)
	entry.EntryTime = entry.EntryTime.UTC()
	if entry.Day != nil {
		day := ComputeUtcDay(*entry.Day)
		entry.Day = &day
	}
	if entry.ReviewedTime != nil {
		reviewedTime := entry.ReviewedTime.UTC()
		entry.ReviewedTime = &reviewedTime
	}
	return entry, nil
}

const computeProviderLedgerColumns = `entry_id, provider, kind, entry_time, amount_nano_usd, day, note, reviewed_time, review_reference`

// Each provider's newest balance read, by provider code: the balance as last read (§10.7).
func ComputeProviderLedgerLatestBalances(env operator.Env, ctx context.Context) (map[int16]*ComputeProviderLedgerEntry, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	entries := map[int16]*ComputeProviderLedgerEntry{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		entries = map[int16]*ComputeProviderLedgerEntry{}
		rows, err := conn.Query(ctx, `
			SELECT DISTINCT ON (provider) `+computeProviderLedgerColumns+`
			FROM compute_provider_ledger WHERE kind = $1
			ORDER BY provider, entry_time DESC, entry_id DESC
		`, int16(ComputeProviderLedgerBalance))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			entry, err := computeProviderLedgerScan(rows)
			if err != nil {
				return err
			}
			entries[entry.Provider] = entry
		}
		return rows.Err()
	})
	return entries, err
}

// provider's entries from since on, oldest first, at most limit: the balance deltas reconciliation reads where a
// provider gives no bill (§10.7), and its reviews.
func ComputeProviderLedgerOf(env operator.Env, ctx context.Context, provider int16, since time.Time, limit int) ([]*ComputeProviderLedgerEntry, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a positive limit", ErrComputeTreasuryArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	entries := []*ComputeProviderLedgerEntry{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		entries = []*ComputeProviderLedgerEntry{}
		rows, err := conn.Query(ctx, `
			SELECT `+computeProviderLedgerColumns+`
			FROM compute_provider_ledger WHERE provider = $1 AND entry_time >= $2
			ORDER BY entry_time, entry_id
			LIMIT $3
		`, provider, since.UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			entry, err := computeProviderLedgerScan(rows)
			if err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	return entries, err
}

// Closes provider's review of the UTC day day at now under reference, an operator's act: whether this call closed it.
// A review already closed keeps its first close. A reference that is not words of at most textMaxByteCount bytes
// refuses.
func ComputeProviderReviewClose(env operator.Env, ctx context.Context, provider int16, day time.Time, reference string, textMaxByteCount int, now time.Time) (bool, error) {
	if provider <= 0 || !computeTreasuryTextValid(reference, textMaxByteCount) {
		return false, fmt.Errorf("%w: a close names its provider and a reference of at most %d bytes", ErrComputeTreasuryArgs, textMaxByteCount)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	closed := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			UPDATE compute_provider_ledger SET reviewed_time = $3, review_reference = $4
			WHERE provider = $1 AND kind = $5 AND day = $2::date AND reviewed_time IS NULL
		`, provider, ComputeUtcDay(day).Format(computeDayLayout), now.UTC(), reference, int16(ComputeProviderLedgerReview))
		if err != nil {
			return err
		}
		closed = result.RowsAffected == 1
		return nil
	})
	return closed, err
}

// A step of gamma's top-up, as compute_gamma_op.kind holds it (§10.4). Identifiers.
type ComputeGammaOpKind int16

const (
	// TAO bought for USD at the venue.
	ComputeGammaOpBuy ComputeGammaOpKind = 1
	// The TAO withdrawn from the venue to the mint coldkey, the one address its address book whitelists.
	ComputeGammaOpWithdrawal ComputeGammaOpKind = 2
	// mint_gamma into the provider's deposit.
	ComputeGammaOpMint ComputeGammaOpKind = 3
	// The deposit's daily spend cap.
	ComputeGammaOpCap ComputeGammaOpKind = 4
	// spend_gamma of the deposit at the provider's service.
	ComputeGammaOpSpend ComputeGammaOpKind = 5
)

// The step's word.
func (self ComputeGammaOpKind) String() string {
	switch self {
	case ComputeGammaOpBuy:
		return "buy"
	case ComputeGammaOpWithdrawal:
		return "withdrawal"
	case ComputeGammaOpMint:
		return "mint"
	case ComputeGammaOpCap:
		return "cap"
	case ComputeGammaOpSpend:
		return "spend"
	}
	return fmt.Sprintf("kind%d", int16(self))
}

// Where TAO is bought and withdrawn, as compute_gamma_op.venue holds it. Identifiers.
type ComputeGammaVenue int16

const (
	// Coinbase Prime, the one venue since QD-1636 (Q-GAMMA-1's Kraken dropped).
	ComputeGammaVenuePrime ComputeGammaVenue = 1
)

// One step of gamma's top-up, recorded once it is done: a venue step once the venue reports it, a chain step once its
// extrinsic is in a finalized block.
type ComputeGammaOp struct {
	OpId operator.Id
	// The top-up's payment row, compute_payout's id, which the sitting draws before its first step.
	PaymentId operator.Id
	// The provider topped up, by its fixed code.
	Provider int16
	Kind     ComputeGammaOpKind
	OpTime   time.Time
	// A venue step's venue, and the venue's order or withdrawal id, or the operator's reference for one made by hand.
	Venue    *ComputeGammaVenue
	VenueRef *string
	// TAO in rao: bought, withdrawn, or minted with.
	TaoRao *int64
	// A buy's USD and its price per TAO, in nano-USD.
	AmountNanoUsd *int64
	PriceNanoUsd  *int64
	// A chain step's subnet and deposit hotkey K_P; a spend's service S_P; the mint coldkey, a withdrawal's destination
	// and a mint's and a cap's signer. Each 32 bytes.
	Netuid  *int32
	Hotkey  []byte
	Service []byte
	Coldkey []byte
	// Gamma in units: minted, the cap set, or spent.
	GammaUnits *int64
	// The finalized block that holds the step's extrinsic, and its hash: a chain step's, and a withdrawal's transfer once
	// read.
	BlockNumber   *int64
	ExtrinsicHash []byte
}

// Checks a step before it is written: each kind with its fields and no other's, amounts not negative, keys and hashes of
// 32 bytes.
func computeGammaOpCheck(op *ComputeGammaOp, textMaxByteCount int) error {
	var zero operator.Id
	if op.OpId == zero || op.PaymentId == zero || op.Provider <= 0 || op.OpTime.IsZero() {
		return fmt.Errorf("%w: a step names its id, payment, provider and time", ErrComputeTreasuryArgs)
	}
	for _, amount := range []*int64{op.TaoRao, op.AmountNanoUsd, op.PriceNanoUsd, op.GammaUnits, op.BlockNumber} {
		if amount != nil && *amount < 0 {
			return fmt.Errorf("%w: a negative amount or block", ErrComputeTreasuryArgs)
		}
	}
	for _, key := range [][]byte{op.Hotkey, op.Service, op.Coldkey, op.ExtrinsicHash} {
		if key != nil && len(key) != 32 {
			return fmt.Errorf("%w: a key or hash is 32 bytes", ErrComputeTreasuryArgs)
		}
	}
	if (op.BlockNumber == nil) != (op.ExtrinsicHash == nil) {
		return fmt.Errorf("%w: a block names its extrinsic, and an extrinsic its block", ErrComputeTreasuryArgs)
	}
	venueStep := op.Kind == ComputeGammaOpBuy || op.Kind == ComputeGammaOpWithdrawal
	if venueStep != (op.Venue != nil && op.VenueRef != nil) {
		return fmt.Errorf("%w: a buy or a withdrawal, and only they, name the venue and its reference", ErrComputeTreasuryArgs)
	}
	if venueStep && (*op.Venue != ComputeGammaVenuePrime || !computeTreasuryTextValid(*op.VenueRef, textMaxByteCount)) {
		return fmt.Errorf("%w: a venue step's venue is Prime and its reference words of at most %d bytes", ErrComputeTreasuryArgs, textMaxByteCount)
	}
	chainStep := op.Kind == ComputeGammaOpMint || op.Kind == ComputeGammaOpCap || op.Kind == ComputeGammaOpSpend
	if chainStep != (op.Netuid != nil && op.Hotkey != nil && op.GammaUnits != nil && op.BlockNumber != nil) {
		return fmt.Errorf("%w: a mint, a cap or a spend, and only they, name the subnet, the hotkey, the gamma and the block", ErrComputeTreasuryArgs)
	}
	if op.Netuid != nil && *op.Netuid <= 0 {
		return fmt.Errorf("%w: no subnet %d", ErrComputeTreasuryArgs, *op.Netuid)
	}
	positive := func(amount *int64) bool { return amount != nil && 0 < *amount }
	switch op.Kind {
	case ComputeGammaOpBuy:
		if !positive(op.TaoRao) || !positive(op.AmountNanoUsd) || !positive(op.PriceNanoUsd) || op.Coldkey != nil || op.BlockNumber != nil {
			return fmt.Errorf("%w: a buy names its TAO, USD and price, and no account or block", ErrComputeTreasuryArgs)
		}
	case ComputeGammaOpWithdrawal:
		if !positive(op.TaoRao) || op.Coldkey == nil || op.AmountNanoUsd != nil || op.PriceNanoUsd != nil {
			return fmt.Errorf("%w: a withdrawal names its TAO and the coldkey it reached", ErrComputeTreasuryArgs)
		}
	case ComputeGammaOpMint:
		if !positive(op.TaoRao) || op.Coldkey == nil || op.Service != nil || op.AmountNanoUsd != nil || op.PriceNanoUsd != nil {
			return fmt.Errorf("%w: a mint names its TAO and the coldkey that signed it", ErrComputeTreasuryArgs)
		}
	case ComputeGammaOpCap:
		if op.Coldkey == nil || op.TaoRao != nil || op.Service != nil || op.AmountNanoUsd != nil || op.PriceNanoUsd != nil {
			return fmt.Errorf("%w: a cap names the coldkey that set it", ErrComputeTreasuryArgs)
		}
	case ComputeGammaOpSpend:
		if !positive(op.GammaUnits) || op.Service == nil || op.Coldkey != nil || op.TaoRao != nil || op.AmountNanoUsd != nil || op.PriceNanoUsd != nil {
			return fmt.Errorf("%w: a spend names the service and the gamma it spent", ErrComputeTreasuryArgs)
		}
	default:
		return fmt.Errorf("%w: no step %d", ErrComputeTreasuryArgs, int16(op.Kind))
	}
	return nil
}

// Records op, a step done.
func ComputeGammaOpInsert(env operator.Env, ctx context.Context, op *ComputeGammaOp, textMaxByteCount int) error {
	if err := computeGammaOpCheck(op, textMaxByteCount); err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	var venue *int16
	if op.Venue != nil {
		value := int16(*op.Venue)
		venue = &value
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO compute_gamma_op (op_id, payment_id, provider, kind, op_time, venue, venue_ref, tao_rao, amount_nano_usd,
				price_nano_usd, netuid, hotkey, service, coldkey, gamma_units, block_number, extrinsic_hash)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		`, op.OpId, op.PaymentId, op.Provider, int16(op.Kind), op.OpTime.UTC(), venue, op.VenueRef, op.TaoRao, op.AmountNanoUsd,
			op.PriceNanoUsd, op.Netuid, op.Hotkey, op.Service, op.Coldkey, op.GammaUnits, op.BlockNumber, op.ExtrinsicHash)
		return err
	})
}

// The steps a query selects, in its order.
func computeGammaOpsQuery(env operator.Env, ctx context.Context, sql string, args ...any) ([]*ComputeGammaOp, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	ops := []*ComputeGammaOp{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		ops = []*ComputeGammaOp{}
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			op := &ComputeGammaOp{}
			var kind int16
			var venue *int16
			if err := rows.Scan(&op.OpId, &op.PaymentId, &op.Provider, &kind, &op.OpTime, &venue, &op.VenueRef, &op.TaoRao,
				&op.AmountNanoUsd, &op.PriceNanoUsd, &op.Netuid, &op.Hotkey, &op.Service, &op.Coldkey, &op.GammaUnits,
				&op.BlockNumber, &op.ExtrinsicHash); err != nil {
				return err
			}
			op.Kind = ComputeGammaOpKind(kind)
			op.OpTime = op.OpTime.UTC()
			if venue != nil {
				value := ComputeGammaVenue(*venue)
				op.Venue = &value
			}
			ops = append(ops, op)
		}
		return rows.Err()
	})
	return ops, err
}

const computeGammaOpColumns = `op_id, payment_id, provider, kind, op_time, venue, venue_ref, tao_rao, amount_nano_usd, price_nano_usd,
	netuid, hotkey, service, coldkey, gamma_units, block_number, extrinsic_hash`

// A top-up's steps, by its payment row, in the order they were done.
func ComputeGammaOpsOfPayment(env operator.Env, ctx context.Context, paymentId operator.Id) ([]*ComputeGammaOp, error) {
	return computeGammaOpsQuery(env, ctx, `
		SELECT `+computeGammaOpColumns+`
		FROM compute_gamma_op WHERE payment_id = $1
		ORDER BY op_time, op_id
	`, paymentId)
}

// The steps done from since on, newest first, at most limit: the treasury's status of the last top-ups.
func ComputeGammaOpsSince(env operator.Env, ctx context.Context, since time.Time, limit int) ([]*ComputeGammaOp, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a positive limit", ErrComputeTreasuryArgs)
	}
	return computeGammaOpsQuery(env, ctx, `
		SELECT `+computeGammaOpColumns+`
		FROM compute_gamma_op WHERE op_time >= $1
		ORDER BY op_time DESC, op_id DESC
		LIMIT $2
	`, since.UTC(), limit)
}

// One provider's charges on one UTC day at cost: what URnetwork owes the provider for what it served that day.
type ComputeProviderCostDay struct {
	// The provider's fixed code.
	Provider int16
	// The UTC day, at midnight.
	Day time.Time
	// Every charge's cost_nano_usd that day, a refund's negative cost among them (§9.6).
	CostNanoUsd int64
	// The part of it the enclave kinds hold (§9.6's 2, 3 and 4); the rest is inference's and search's.
	EnclaveCostNanoUsd int64
	// Direct calls billed past their reservations, independent of cost and payments.
	OverrunCount   int64
	OverrunNanoUsd int64
}

// Each provider's cost by UTC day for the charges that started from since's UTC day up to until's, summed from
// compute_charge, never the rollups (§9.17), whose day rows hold no cost; a day a provider has no charge is absent. A
// support credit's charge names no provider and is left out. The read scans the days' partitions once for every
// provider, which the forecast's callers make once a day or an hour.
func ComputeProviderCostDays(env operator.Env, ctx context.Context, since time.Time, until time.Time) ([]*ComputeProviderCostDay, error) {
	start := ComputeUtcDay(since)
	end := ComputeUtcDay(until)
	if !start.Before(end) {
		return []*ComputeProviderCostDay{}, nil
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	costDays := []*ComputeProviderCostDay{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		costDays = []*ComputeProviderCostDay{}
		rows, err := conn.Query(ctx, `
			SELECT provider, (start_time AT TIME ZONE 'UTC')::date AS day,
				sum(cost_nano_usd)::bigint,
				coalesce(sum(cost_nano_usd) FILTER (WHERE kind = ANY($3::smallint[])), 0)::bigint,
				count(*) FILTER (WHERE overrun_nano_usd > 0), sum(overrun_nano_usd)::bigint
			FROM compute_charge
			WHERE start_time >= $1 AND start_time < $2 AND provider <> 0
			GROUP BY provider, day
			ORDER BY provider, day
		`, start, end, []int16{int16(ComputeChargeKindEnclaveRun), int16(ComputeChargeKindEnclaveDisk), int16(ComputeChargeKindEnclaveHostEgress)})
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			costDay := &ComputeProviderCostDay{}
			if err := rows.Scan(&costDay.Provider, &costDay.Day, &costDay.CostNanoUsd, &costDay.EnclaveCostNanoUsd, &costDay.OverrunCount, &costDay.OverrunNanoUsd); err != nil {
				return err
			}
			costDay.Day = ComputeUtcDay(costDay.Day)
			costDays = append(costDays, costDay)
		}
		return rows.Err()
	})
	return costDays, err
}
