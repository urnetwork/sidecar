package model

import (
	"context"
	"fmt"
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

// Whether day is a UTC midnight whose entire day has passed as of asOf.
func ComputeReconcileDayClosed(day time.Time, asOf time.Time) bool {
	start := ComputeUtcDay(day)
	return !day.IsZero() && !asOf.IsZero() && day.Equal(start) && !asOf.Before(start.AddDate(0, 0, 1))
}
