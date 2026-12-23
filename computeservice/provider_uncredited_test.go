package computeservice_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

// A gamma payment paid ago before now, credited or not.
func uncreditedPayment(id byte, code computeservice.ComputeProviderCode, now time.Time, ago time.Duration, credited bool) *model.ComputePayment {
	payment := &model.ComputePayment{
		PaymentId: operator.Id{15: id}, Provider: int16(code), Method: model.ComputePaymentMethodGamma, PaidTime: now.Add(-ago),
	}
	if credited {
		payment.CreditedTime = &now
	}
	return payment
}

// A gamma payment uncredited for 48 hours, and nothing else, takes its provider out of the catalog, named by its oldest.
func TestUncreditedPaymentSuspendsItsProvider(t *testing.T) {
	const day = 24 * time.Hour
	engy, chutes := computeservice.ComputeProviderCodeEngy, computeservice.ComputeProviderCodeChutes
	for _, example := range []struct {
		name     string
		payments func(now time.Time) []*model.ComputePayment
		// the payment the suspension names, zero where none is made
		named byte
	}{
		{"no payment", func(time.Time) []*model.ComputePayment { return nil }, 0},
		{"a moment short of 48 hours", func(now time.Time) []*model.ComputePayment {
			return []*model.ComputePayment{uncreditedPayment(1, engy, now, 2*day-time.Second, false)}
		}, 0},
		{"48 hours, the oldest named", func(now time.Time) []*model.ComputePayment {
			return []*model.ComputePayment{uncreditedPayment(1, engy, now, 2*day, false), uncreditedPayment(2, engy, now, 3*day, false)}
		}, 2},
		{"credited", func(now time.Time) []*model.ComputePayment {
			return []*model.ComputePayment{uncreditedPayment(1, engy, now, 9*day, true)}
		}, 0},
		{"a provider not paid in gamma", func(now time.Time) []*model.ComputePayment {
			return []*model.ComputePayment{uncreditedPayment(1, chutes, now, 9*day, false)}
		}, 0},
		{"another way of paying", func(now time.Time) []*model.ComputePayment {
			payment := uncreditedPayment(1, engy, now, 9*day, false)
			payment.Method = model.ComputePaymentMethodTao
			return []*model.ComputePayment{payment}
		}, 0},
	} {
		f := newBalanceJobFixture(t)
		alarms := []string{}
		f.job.Alarm = func(kind string, format string, args ...any) { alarms = append(alarms, kind) }
		f.payments = example.payments(f.clock.Now())
		if err := f.job.Run(t.Context()); err != nil || len(f.observations) != 2 {
			t.Fatalf("%s: %d accounts read, %v", example.name, len(f.observations), err)
		}
		if example.named == 0 {
			if len(f.suspended) != 0 || len(alarms) != 0 {
				t.Errorf("%s suspended %q and raised %q", example.name, f.suspended, alarms)
			}
			continue
		}
		if len(f.suspended) != 3 || f.suspended[0] != string(computeservice.ComputeProviderIdEngy) || f.suspended[1] != "compute_provider_balance" ||
			!strings.Contains(f.suspended[2], operator.Id{15: example.named}.String()) || !slices.Equal(alarms, []string{computeservice.ComputeAlarmProviderUncredited}) {
			t.Errorf("%s suspended %q and raised %q", example.name, f.suspended, alarms)
		}
	}
}

// A provider another process reads is suspended there, and one already out stays as it is; a payments' store that fails
// keeps no account from its read and fails the run.
func TestUncreditedPaymentLeavesTheReadsAlone(t *testing.T) {
	f := newBalanceJobFixture(t)
	f.payments = []*model.ComputePayment{uncreditedPayment(1, computeservice.ComputeProviderCodeEngy, f.clock.Now(), 72*time.Hour, false)}
	f.job.Elsewhere = map[computeservice.ComputeProviderId]bool{computeservice.ComputeProviderIdEngy: true}
	if err := f.job.Run(t.Context()); err != nil || len(f.suspended) != 0 {
		t.Errorf("another process's provider: suspended %q, %v", f.suspended, err)
	}

	f = newBalanceJobFixture(t)
	f.payments = []*model.ComputePayment{uncreditedPayment(1, computeservice.ComputeProviderCodeEngy, f.clock.Now(), 72*time.Hour, false)}
	f.job.Suspend = func(context.Context, computeservice.ComputeProviderId, *computeservice.ComputeProviderStatusChange) error {
		return computeservice.ErrComputeProviderTransition
	}
	raised := 0
	f.job.Alarm = func(string, string, ...any) { raised += 1 }
	if err := f.job.Run(t.Context()); err != nil || raised != 1 {
		t.Errorf("a provider already out raised %d alarms: %v", raised, err)
	}

	for _, limit := range []int{1, 1000} {
		f = newBalanceJobFixture(t)
		settings := computeservice.DefaultComputeProviderBalanceSettings()
		settings.UncreditedReadMaxCount = limit
		f.job.Settings = settings
		f.job.Payments = func(ctx context.Context, asked int) ([]*model.ComputePayment, error) {
			if _, bounded := ctx.Deadline(); !bounded || asked != limit {
				t.Errorf("read %d payments, bounded %t", asked, bounded)
			}
			if limit == 1 {
				return []*model.ComputePayment{uncreditedPayment(1, computeservice.ComputeProviderCodeEngy, f.clock.Now(), time.Hour, false)}, nil
			}
			return nil, errors.New("synthetic private database detail")
		}
		err := f.job.Run(t.Context())
		if err == nil || strings.Contains(err.Error(), "private") || len(f.observations) != 2 {
			t.Errorf("a read of %d payments: %d accounts read, %v", limit, len(f.observations), err)
		}
		if read := slices.ContainsFunc(f.observations, func(one computeservice.ComputeProviderBalanceObservation) bool { return one.Lasts == nil }); read {
			t.Error("an account was reported unreadable for the payments' sake")
		}
	}
}
