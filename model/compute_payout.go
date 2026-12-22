// The recorded payment (DESIGN-COMPUTE §10.4, §10.10, §14.4 as the owner's QD-1636 and QD-1637 amend them; CONTRACTS
// C-49; GAMMA-M12-01): compute_payout, one row a payment URnetwork made to a provider, as the operator who made it
// recorded it. A provider that takes no gamma is a prepaid account an operator tops up by card, TAO or USDC when the
// balance check pages, recording it with `sidecarctl compute payout record` (GAMMA-M12-12); gamma's top-up records
// its whole sitting as one row of method gamma, its steps compute_gamma_op's (GAMMA-M12-07). Reconciliation reads the
// dollars paid here as its third ledger (GAMMA-M12-06). There is no rail, state machine, cap or minimum: a payment is
// recorded once it is made, and marked credited once the provider's balance shows it.
//
// A row names no user, network or device (compute-7): the provider, the method, the dollars, the payment's reference
// (a card receipt, a venue's withdrawal, a transaction public on chain, or the top-up's spend), the operator who made
// it and why, when it was paid and recorded, and the provider's credit. One row a provider, method and reference, so a
// payment recorded twice is kept once.

package model

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// How a payment was made, as compute_payout.method holds it. Identifiers.
type ComputePaymentMethod int16

const (
	// By card, on the provider's own dashboard, which no API drives.
	ComputePaymentMethodCard ComputePaymentMethod = 1
	// In TAO, withdrawn from the venue to the provider's payment address, which the venue's address book whitelists.
	ComputePaymentMethodTao ComputePaymentMethod = 2
	// In USDC, to the address the provider names.
	ComputePaymentMethodUsdc ComputePaymentMethod = 3
	// Gamma's top-up: TAO bought, minted into the provider's deposit and spent whole at its service (§10.4).
	ComputePaymentMethodGamma ComputePaymentMethod = 4
)

// Every method, in its order.
var computePaymentMethods = []ComputePaymentMethod{
	ComputePaymentMethodCard, ComputePaymentMethodTao, ComputePaymentMethodUsdc, ComputePaymentMethodGamma,
}

// The method's word, as the treasury's commands take and print it.
func (self ComputePaymentMethod) String() string {
	switch self {
	case ComputePaymentMethodCard:
		return "card"
	case ComputePaymentMethodTao:
		return "tao"
	case ComputePaymentMethodUsdc:
		return "usdc"
	case ComputePaymentMethodGamma:
		return "gamma"
	}
	return fmt.Sprintf("method%d", int16(self))
}

// Whether the method is one of the four.
func (self ComputePaymentMethod) Valid() bool {
	for _, method := range computePaymentMethods {
		if self == method {
			return true
		}
	}
	return false
}

// The method a word names, false for a word that names none.
func ParseComputePaymentMethod(word string) (ComputePaymentMethod, bool) {
	for _, method := range computePaymentMethods {
		if method.String() == word {
			return method, true
		}
	}
	return 0, false
}

// A payment row change the store does not take.
var ErrComputePaymentArgs = errors.New("compute payment: arguments refused")

// One recorded payment.
type ComputePayment struct {
	PaymentId operator.Id
	// The provider paid, by its fixed code (compute_charge.provider's, §9.4).
	Provider int16
	Method   ComputePaymentMethod
	// The dollars paid, in nano-USD.
	AmountNanoUsd int64
	// The payment's reference: the card's receipt, the venue's withdrawal id, the transaction, or the top-up's spend.
	Reference string
	// The operator who made and recorded it, and why.
	RecordedBy string
	Reason     string
	// When it was paid, and when it was recorded.
	PaidTime   time.Time
	RecordTime time.Time
	// Once the provider's balance shows it: when, and the dollars it credited, which a TAO payment's provider prices
	// at its own TAO price. Nil until then.
	CreditedTime    *time.Time
	CreditedNanoUsd *int64
}

// Whether the provider has credited it.
func (self *ComputePayment) Credited() bool {
	return self.CreditedTime != nil
}

// Checks a payment before it is written.
func computePaymentCheck(payment *ComputePayment, textMaxByteCount int) error {
	switch {
	case payment.PaymentId == (operator.Id{}) || payment.Provider <= 0 || payment.PaidTime.IsZero() || payment.RecordTime.IsZero():
		return fmt.Errorf("%w: a payment names its id, provider and times", ErrComputePaymentArgs)
	case !payment.Method.Valid():
		return fmt.Errorf("%w: no method %d", ErrComputePaymentArgs, int16(payment.Method))
	case payment.AmountNanoUsd <= 0:
		return fmt.Errorf("%w: a payment pays more than nothing", ErrComputePaymentArgs)
	case !ComputeTreasuryTextValid(payment.Reference, textMaxByteCount) || !ComputeTreasuryTextValid(payment.RecordedBy, textMaxByteCount) ||
		!ComputeTreasuryTextValid(payment.Reason, textMaxByteCount):
		return fmt.Errorf("%w: a payment's reference, operator and reason are each words of at most %d bytes", ErrComputePaymentArgs, textMaxByteCount)
	case payment.CreditedTime != nil || payment.CreditedNanoUsd != nil:
		return fmt.Errorf("%w: a payment is recorded uncredited", ErrComputePaymentArgs)
	case payment.RecordTime.Before(payment.PaidTime):
		return fmt.Errorf("%w: a payment is recorded once it is made", ErrComputePaymentArgs)
	}
	return nil
}

// Records payment, uncredited: whether this call wrote it. One standing with the same provider, method and reference
// is the same payment recorded again, and this one writes nothing.
func ComputePaymentInsert(env operator.Env, ctx context.Context, payment *ComputePayment, textMaxByteCount int) (bool, error) {
	if err := computePaymentCheck(payment, textMaxByteCount); err != nil {
		return false, err
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	inserted := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			INSERT INTO compute_payout (payment_id, provider, method, amount_nano_usd, reference, recorded_by, reason, paid_time, record_time)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (provider, method, reference) DO NOTHING
		`, payment.PaymentId, payment.Provider, int16(payment.Method), payment.AmountNanoUsd, payment.Reference, payment.RecordedBy,
			payment.Reason, payment.PaidTime.UTC(), payment.RecordTime.UTC())
		if err != nil {
			return err
		}
		inserted = result.RowsAffected == 1
		return nil
	})
	return inserted, err
}

// Marks paymentId credited at creditedTime for creditedNanoUsd, once the provider's balance shows it: whether this
// call marked it. A payment already credited keeps its first credit; one that does not exist is an error.
func ComputePaymentCredit(env operator.Env, ctx context.Context, paymentId operator.Id, creditedNanoUsd int64, creditedTime time.Time) (bool, error) {
	if paymentId == (operator.Id{}) || creditedNanoUsd < 0 || creditedTime.IsZero() {
		return false, fmt.Errorf("%w: a credit names its payment, its time and dollars not negative", ErrComputePaymentArgs)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	credited := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		credited = false
		result, err := tx.Exec(ctx, `
			UPDATE compute_payout SET credited_time = $2, credited_nano_usd = $3
			WHERE payment_id = $1 AND credited_time IS NULL
		`, paymentId, creditedTime.UTC(), creditedNanoUsd)
		if err != nil {
			return err
		}
		if result.RowsAffected == 1 {
			credited = true
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT 1 FROM compute_payout WHERE payment_id = $1`, paymentId)
		if err != nil {
			return err
		}
		defer rows.Close()
		found := rows.Next()
		if err := rows.Err(); err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: no payment %s", ErrComputePaymentArgs, paymentId)
		}
		return nil
	})
	return credited, err
}

// When the earliest payment to provider by method that no operator has marked credited was paid; the zero time where
// each one is marked. An operator who gave a payment up as lost marks it credited at nothing.
func ComputePaymentUncreditedSince(env operator.Env, ctx context.Context, provider int16, method ComputePaymentMethod) (time.Time, error) {
	if provider <= 0 || !method.Valid() {
		return time.Time{}, fmt.Errorf("%w: a payment's provider and method", ErrComputePaymentArgs)
	}
	db, err := env.Db()
	if err != nil {
		return time.Time{}, err
	}
	since := time.Time{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		since = time.Time{}
		rows, err := conn.Query(ctx, `
			SELECT min(paid_time) FROM compute_payout WHERE provider = $1 AND method = $2 AND credited_time IS NULL
		`, provider, int16(method))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var paidTime *time.Time
			if err := rows.Scan(&paidTime); err != nil {
				return err
			}
			if paidTime != nil {
				since = paidTime.UTC()
			}
		}
		return rows.Err()
	})
	return since, err
}

const computePaymentColumns = `payment_id, provider, method, amount_nano_usd, reference, recorded_by, reason, paid_time, record_time,
	credited_time, credited_nano_usd`

// The payments a query selects, in its order.
func computePaymentsQuery(env operator.Env, ctx context.Context, sql string, args ...any) ([]*ComputePayment, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	payments := []*ComputePayment{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		payments = []*ComputePayment{}
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			payment := &ComputePayment{}
			var method int16
			if err := rows.Scan(&payment.PaymentId, &payment.Provider, &method, &payment.AmountNanoUsd, &payment.Reference,
				&payment.RecordedBy, &payment.Reason, &payment.PaidTime, &payment.RecordTime, &payment.CreditedTime,
				&payment.CreditedNanoUsd); err != nil {
				return err
			}
			payment.Method = ComputePaymentMethod(method)
			payment.PaidTime = payment.PaidTime.UTC()
			payment.RecordTime = payment.RecordTime.UTC()
			if payment.CreditedTime != nil {
				creditedTime := payment.CreditedTime.UTC()
				payment.CreditedTime = &creditedTime
			}
			payments = append(payments, payment)
		}
		return rows.Err()
	})
	return payments, err
}

// One payment, nil where there is none.
func ComputePaymentGet(env operator.Env, ctx context.Context, paymentId operator.Id) (*ComputePayment, error) {
	payments, err := computePaymentsQuery(env, ctx, `
		SELECT `+computePaymentColumns+`
		FROM compute_payout WHERE payment_id = $1
	`, paymentId)
	if err != nil || len(payments) == 0 {
		return nil, err
	}
	return payments[0], nil
}

// The payment recorded for provider by method under reference, nil where there is none: the one row a provider, method
// and reference keep, which `sidecarctl compute payout record` reads back to report a payment recorded again and to
// mark it credited (GAMMA-M12-12).
func ComputePaymentByReference(env operator.Env, ctx context.Context, provider int16, method ComputePaymentMethod, reference string) (*ComputePayment, error) {
	if provider <= 0 || !method.Valid() || reference == "" {
		return nil, fmt.Errorf("%w: a payment's provider, method and reference", ErrComputePaymentArgs)
	}
	payments, err := computePaymentsQuery(env, ctx, `
		SELECT `+computePaymentColumns+`
		FROM compute_payout WHERE provider = $1 AND method = $2 AND reference = $3
	`, provider, int16(method), reference)
	if err != nil || len(payments) == 0 {
		return nil, err
	}
	return payments[0], nil
}

// The payments paid from since on, at most limit: the uncredited first, then the newest, as the treasury's status
// lists them (GAMMA-M12-12).
func ComputePaymentsSince(env operator.Env, ctx context.Context, since time.Time, limit int) ([]*ComputePayment, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a positive limit", ErrComputePaymentArgs)
	}
	return computePaymentsQuery(env, ctx, `
		SELECT `+computePaymentColumns+`
		FROM compute_payout WHERE paid_time >= $1
		ORDER BY (credited_time IS NULL) DESC, paid_time DESC, payment_id DESC
		LIMIT $2
	`, since.UTC(), limit)
}
