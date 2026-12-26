package model

import (
	"context"
	"fmt"
	"math/big"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A provider's recorded dollars paid on a UTC day, from compute_payout.amount_nano_usd grouped by paid_time.
// The reader returns the whole day's total across every payment method, including uncredited payments.
type ComputeProviderPaymentDay struct {
	Provider    int16
	Day         time.Time
	PaidNanoUsd int64
}

// The recorded payments in [start, end), summed in nano-USD by provider and paid day. Both bounds are UTC
// midnights. The result includes every payment method and uncredited payments, ordered by provider and day.
func ComputeRecordedPaymentDays(env operator.Env, ctx context.Context, start time.Time, end time.Time) ([]ComputeProviderPaymentDay, error) {
	if start.IsZero() || !start.Equal(ComputeUtcDay(start)) || !end.Equal(ComputeUtcDay(end)) || !start.Before(end) {
		return nil, fmt.Errorf("%w: a nonempty window of whole UTC days is required", ErrComputePaymentArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	days := []ComputeProviderPaymentDay{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		days = days[:0]
		rows, err := conn.Query(ctx, `
			SELECT provider, (paid_time AT TIME ZONE 'UTC')::date AS day, sum(amount_nano_usd)::bigint
			FROM compute_payout
			WHERE paid_time >= $1 AND paid_time < $2
			GROUP BY provider, day
			ORDER BY provider, day
		`, start.UTC(), end.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			day := ComputeProviderPaymentDay{}
			if err := rows.Scan(&day.Provider, &day.Day, &day.PaidNanoUsd); err != nil {
				return err
			}
			day.Day = ComputeUtcDay(day.Day)
			days = append(days, day)
		}
		return rows.Err()
	}, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	return days, nil
}

// The inputs for estimating a provider's bill from balance deltas. A reader supplies this only when the two balance
// reads cover the requested UTC day and it can account for all provider credits in that interval. Credit is measured
// when it reached the provider's balance, at the amount the provider credited.
type ComputeProviderBalanceDay struct {
	OpeningNanoUsd  int64
	ClosingNanoUsd  int64
	CreditedNanoUsd int64
}

// One stored read of a provider's balance.
type computeProviderBalanceRead struct {
	at             time.Time
	balanceNanoUsd int64
}

// One payment as the provider's balance took it, creditedTime nil for one it hasn't shown yet.
type computeProviderBalanceCredit struct {
	creditedTime    *time.Time
	creditedNanoUsd int64
}

// A provider's balance over the UTC day from compute_provider_ledger's reads and compute_payout's credits: the balance
// at each midnight taken between the reads on either side of it, in proportion to the time. Nil with no error where a
// midnight has no read within maxGap on each side, or a payment made by then isn't credited yet, or the balance rose
// across a midnight by more than the credits say, since the fall of the balance is then no bill.
func ComputeProviderBalanceDayRead(env operator.Env, ctx context.Context, provider int16, day time.Time, maxGap time.Duration) (*ComputeProviderBalanceDay, error) {
	if provider <= 0 || day.IsZero() || !day.Equal(ComputeUtcDay(day)) || maxGap <= 0 {
		return nil, fmt.Errorf("%w: a provider's balance day names the provider, a whole UTC day and a gap", ErrComputeTreasuryArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	start, end := day.UTC(), day.UTC().AddDate(0, 0, 1)
	var reads []computeProviderBalanceRead
	var credits []computeProviderBalanceCredit
	err = db.Db(ctx, func(conn operator.DbConn) error {
		reads, credits = nil, nil
		read := func(sql string, at time.Time) error {
			rows, err := conn.Query(ctx, sql, provider, int16(ComputeProviderLedgerBalance), at)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				row := computeProviderBalanceRead{}
				if err := rows.Scan(&row.at, &row.balanceNanoUsd); err != nil {
					return err
				}
				reads = append(reads, row)
			}
			return rows.Err()
		}
		for _, midnight := range []time.Time{start, end} {
			if err := read(`
				SELECT entry_time, amount_nano_usd FROM compute_provider_ledger
				WHERE provider = $1 AND kind = $2 AND entry_time <= $3
				ORDER BY entry_time DESC, entry_id DESC LIMIT 1
			`, midnight); err != nil {
				return err
			}
			if err := read(`
				SELECT entry_time, amount_nano_usd FROM compute_provider_ledger
				WHERE provider = $1 AND kind = $2 AND entry_time > $3
				ORDER BY entry_time, entry_id LIMIT 1
			`, midnight); err != nil {
				return err
			}
		}
		if len(reads) != 4 {
			return nil
		}
		rows, err := conn.Query(ctx, `
			SELECT credited_time, coalesce(credited_nano_usd, 0) FROM compute_payout
			WHERE provider = $1 AND (credited_time > $2 AND credited_time <= $3 OR credited_time IS NULL AND paid_time <= $3)
		`, provider, reads[0].at, reads[3].at)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			credit := computeProviderBalanceCredit{}
			if err := rows.Scan(&credit.creditedTime, &credit.creditedNanoUsd); err != nil {
				return err
			}
			credits = append(credits, credit)
		}
		return rows.Err()
	}, operator.DbReadOnly)
	if err != nil || len(reads) != 4 {
		return nil, err
	}
	return computeProviderBalanceDayOf([4]computeProviderBalanceRead(reads), credits, start, end, maxGap), nil
}

// ComputeProviderBalanceDayRead's rule over the last read up to the day's start, the first after it, and the same two at
// its end.
func computeProviderBalanceDayOf(reads [4]computeProviderBalanceRead, credits []computeProviderBalanceCredit, start time.Time, end time.Time, maxGap time.Duration) *ComputeProviderBalanceDay {
	credited := func(until time.Time) *big.Int {
		total := new(big.Int)
		for _, credit := range credits {
			if credit.creditedTime != nil && !credit.creditedTime.After(until) {
				total.Add(total, big.NewInt(credit.creditedNanoUsd))
			}
		}
		return total
	}
	for _, credit := range credits {
		if credit.creditedTime == nil {
			return nil
		}
	}
	// what the provider took by a time: the credits up to then less the balance, which only rises
	usedAt := func(before computeProviderBalanceRead, after computeProviderBalanceRead, at time.Time) *big.Int {
		if maxGap < at.Sub(before.at) || maxGap < after.at.Sub(at) || !before.at.Before(after.at) {
			return nil
		}
		used := func(read computeProviderBalanceRead) *big.Int {
			return new(big.Int).Sub(credited(read.at), big.NewInt(read.balanceNanoUsd))
		}
		from, change := used(before), used(after)
		change.Sub(change, from)
		if change.Sign() < 0 {
			return nil
		}
		change.Mul(change, big.NewInt(int64(at.Sub(before.at))))
		change.Quo(change, big.NewInt(int64(after.at.Sub(before.at))))
		return change.Add(change, from)
	}
	usedAtStart, usedAtEnd := usedAt(reads[0], reads[1], start), usedAt(reads[2], reads[3], end)
	if usedAtStart == nil || usedAtEnd == nil {
		return nil
	}
	creditedAtStart, creditedAtEnd := credited(start), credited(end)
	opening := new(big.Int).Sub(creditedAtStart, usedAtStart)
	closing := new(big.Int).Sub(creditedAtEnd, usedAtEnd)
	during := new(big.Int).Sub(creditedAtEnd, creditedAtStart)
	if !opening.IsInt64() || !closing.IsInt64() || !during.IsInt64() {
		return nil
	}
	return &ComputeProviderBalanceDay{OpeningNanoUsd: opening.Int64(), ClosingNanoUsd: closing.Int64(), CreditedNanoUsd: during.Int64()}
}

// Whether day is a UTC midnight whose entire day has passed as of asOf.
func ComputeReconcileDayClosed(day time.Time, asOf time.Time) bool {
	start := ComputeUtcDay(day)
	return !day.IsZero() && !asOf.IsZero() && day.Equal(start) && !asOf.Before(start.AddDate(0, 0, 1))
}

// The newest UTC day a run at timeOfDay past midnight compares at now: the day before's, from that time until the next
// day's, so a run that failed and is tried again hours later still compares the same day.
func ComputeReconcileDayDue(now time.Time, timeOfDay time.Duration) time.Time {
	return ComputeUtcDay(now.Add(-timeOfDay)).AddDate(0, 0, -1)
}
