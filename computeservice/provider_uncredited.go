// A provider that does not credit a spend (DESIGN-COMPUTE §10.9). Its operator raises it with the provider, and a
// recorded gamma payment still uncredited UncreditedWait after it was paid takes the provider out of the catalog:
// the hourly balance check suspends it, naming the payment in its history, so it takes no new work while the calls
// already running end as they would, and pages while the payment stands. An operator who has the credit, or writes the
// payment off, marks it (sidecarctl compute payout record --credited) and resumes the provider (sidecarctl compute
// provider resume). A provider the configuration no longer pays in gamma keeps its place: Chutes' USDC fallback pays it
// meanwhile (§10.10, K-112).
package computeservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// The page's kind while a gamma payment uncredited past its time keeps a provider out of the catalog.
const ComputeAlarmProviderUncredited = "compute_provider_uncredited"

// Suspends each of accounts that config pays in gamma and that left a payment uncredited for UncreditedWait at now. A
// provider that is out or suspended already stays as it is, with nothing written.
func (self *ComputeProviderBalanceJob) suspendUncredited(ctx context.Context, accounts []ComputeProviderId, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, self.Settings.UncreditedTimeout)
	defer cancel()
	configured := self.Config.Payments()
	paid := map[int16]ComputeProviderId{}
	for _, id := range accounts {
		if code, known := ComputeProviderCodeOf(id); known && configured[id] != nil && configured[id].Method == ComputeProviderPaymentGamma {
			paid[int16(code)] = id
		}
	}
	if len(paid) == 0 {
		return nil
	}
	read := self.Payments
	if read == nil {
		read = func(ctx context.Context, limit int) ([]*model.ComputePayment, error) {
			return model.ComputePaymentsSince(self.Env, ctx, time.Unix(0, 0), limit)
		}
	}
	payments, err := read(ctx, self.Settings.UncreditedReadMaxCount)
	if err != nil {
		return errors.Join(ctx.Err(), errors.New("compute_provider_balance could not read the recorded payments"))
	}
	var failures error
	if count := len(payments); self.Settings.UncreditedReadMaxCount <= count && !payments[count-1].Credited() {
		failures = fmt.Errorf("the read of %d recorded payments holds no credited one, so an uncredited one may lie past it", count)
	}
	oldest := map[ComputeProviderId]*model.ComputePayment{}
	for _, payment := range payments {
		id, ours := paid[payment.Provider]
		if !ours || payment.Method != model.ComputePaymentMethodGamma || payment.Credited() ||
			now.Before(payment.PaidTime.Add(self.Settings.UncreditedWait)) {
			continue
		}
		if oldest[id] == nil || payment.PaidTime.Before(oldest[id].PaidTime) {
			oldest[id] = payment
		}
	}
	suspend := self.Suspend
	if suspend == nil {
		suspend = func(ctx context.Context, id ComputeProviderId, change *ComputeProviderStatusChange) error {
			db, err := self.Env.Db()
			if err != nil {
				return err
			}
			_, err = NewComputeProviderStore(db, nil).Suspend(ctx, id, change, now)
			return err
		}
	}
	for _, id := range slices.Sorted(slices.Values(accounts)) {
		payment := oldest[id]
		if payment == nil {
			continue
		}
		reason := fmt.Sprintf("the gamma payment %s of %s stands uncredited %s after it was paid", payment.PaymentId,
			payment.PaidTime.UTC().Format(time.RFC3339), self.Settings.UncreditedWait)
		if err := suspend(ctx, id, &ComputeProviderStatusChange{By: self.Settings.UncreditedBy, Reason: reason}); err != nil && !errors.Is(err, ErrComputeProviderTransition) {
			failures = errors.Join(failures, fmt.Errorf("compute_provider_balance could not suspend %s for a payment it did not credit", id))
		}
		if self.Alarm != nil {
			self.Alarm(ComputeAlarmProviderUncredited, "%s takes no new work: %s. Raise it with the provider, mark what it credited and resume it", id, reason)
		}
	}
	return failures
}
