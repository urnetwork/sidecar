package computeservice_test

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/computeservice"
)

// A catalog adapter with a scripted account read. All other provider calls remain unoffered.
type balanceCheckProvider struct {
	computeservice.ComputeProviderBase
	payment computeservice.ComputeProviderPayment
	balance int64
	err     error
	reads   int
	cancel  context.CancelFunc
	readCtx context.Context
}

func (self *balanceCheckProvider) Payment() computeservice.ComputeProviderPayment {
	return self.payment
}

func (self *balanceCheckProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	self.reads++
	self.readCtx = ctx
	if self.cancel != nil {
		self.cancel()
	}
	return self.balance, self.err
}

// The same synthetic deployment supplies the adapter's payment and the forecast's method and floor.
func balanceCheckInputs(t *testing.T, id computeservice.ComputeProviderId) (*balanceCheckProvider, *computeservice.ComputeTreasuryForecast) {
	t.Helper()
	config := testGammaConfig(t)
	provider := &balanceCheckProvider{
		ComputeProviderBase: computeservice.ComputeProviderBase{ProviderId: id},
		payment:             *config.Payments()[id],
	}
	forecast := testForecast(id, config.Provider(id).Method, config.Floor(id)/testDollar)
	return provider, forecast
}

// One nano-USD below each page, exactly there and above. A zero balance and an overdraft are both known low.
func TestBalanceCheckPagesUnderFiveDays(t *testing.T) {
	for _, c := range []struct {
		id         computeservice.ComputeProviderId
		pageDays   int64
		targetDays int64
	}{
		{computeservice.ComputeProviderIdChutes, 5, 14},
		{computeservice.ComputeProviderIdEngy, 3, 7},
	} {
		provider, forecast := balanceCheckInputs(t, c.id)
		threshold := c.pageDays * forecast.DailyNanoUsd
		for i, balance := range []int64{-1, 0, threshold - 1, threshold, threshold + 1, math.MaxInt64} {
			provider.balance = balance
			check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, nil)
			if err != nil || check == nil || check.Reading == nil || provider.reads != i+1 {
				t.Fatalf("%s at %d: %+v, %v, %d reads", c.id, balance, check, err, provider.reads)
			}
			if check.Provider != c.id || check.Method != forecast.Method || check.PageUnder != time.Duration(c.pageDays)*24*time.Hour ||
				check.TopUpTo != time.Duration(c.targetDays)*24*time.Hour {
				t.Errorf("%s: %+v", c.id, check)
			}
			wantPage := ""
			if balance < threshold {
				wantPage = "compute-provider-balance-low"
			}
			if check.Reading.BalanceNanoUsd != balance || check.Reading.Low != (balance < threshold) ||
				check.PageClass(false) != wantPage || check.PageClass(true) != wantPage {
				t.Errorf("%s at %d: %+v, page %q", c.id, balance, check.Reading, check.PageClass(false))
			}
		}
	}
}

// The same account with different payment methods uses each method's own configured page and target.
func TestBalanceCheckNamesTheTarget(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	provider.balance = forecast.DailyNanoUsd * 3 / 2
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.GammaPageUnder, settings.GammaTopUpTo = 36*time.Hour, 90*time.Hour
	settings.ManualPageUnder, settings.ManualTopUpTo = 37*time.Hour, 180*time.Hour
	for _, c := range []struct {
		method computeservice.ComputeProviderPaymentMethod
		page   time.Duration
		target time.Duration
		low    bool
	}{
		{computeservice.ComputeProviderPaymentGamma, 36 * time.Hour, 90 * time.Hour, false},
		{computeservice.ComputeProviderPaymentApiKey, 37 * time.Hour, 180 * time.Hour, true},
	} {
		if c.method == computeservice.ComputeProviderPaymentApiKey {
			provider.payment = computeservice.ComputeProviderPayment{Method: c.method}
		}
		forecast.Method = c.method
		check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, settings)
		if err != nil || check == nil || check.Reading == nil || check.Reading.Lasts != 36*time.Hour ||
			check.Reading.Low != c.low || check.Method != c.method || check.PageUnder != c.page || check.TopUpTo != c.target {
			t.Fatalf("%s: %+v, %v", c.method, check, err)
		}
	}
}

// The caller marks its last try. The adapter's partial amount cannot become a balance or mask a failure.
func TestBalanceCheckUnreadablePagesAfterTries(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdChutes)
	for i, c := range []struct {
		amount int64
		err    error
	}{
		{math.MaxInt64, errors.New("synthetic read failure")},
		{0, computeservice.ErrComputeNotOffered},
	} {
		provider.balance, provider.err = c.amount, c.err
		check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, nil)
		if err != nil || check == nil || check.Reading != nil || check.Provider != forecast.Provider ||
			check.Method != forecast.Method || check.TopUpTo != 14*24*time.Hour || check.PageClass(false) != "" ||
			check.PageClass(true) != "compute-provider-balance-low" || provider.reads != i+1 {
			t.Fatalf("unavailable: %+v, %v, %d reads", check, err, provider.reads)
		}
	}
	provider.balance, provider.err = math.MaxInt64, nil
	check, err := computeservice.CheckComputeProviderBalance(t.Context(), provider, forecast, nil)
	if err != nil || check == nil || check.Reading == nil || check.Reading.Low || check.PageClass(true) != "" || provider.reads != 3 {
		t.Fatalf("recovered: %+v, %v, %d reads", check, err, provider.reads)
	}
}

// Neither a canceled caller nor a read overtaken by cancellation produces a page.
func TestBalanceCheckHonorsCancellation(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if check, err := computeservice.CheckComputeProviderBalance(ctx, provider, forecast, nil); check != nil ||
		!errors.Is(err, context.Canceled) || provider.reads != 0 {
		t.Fatalf("canceled: %+v, %v, %d reads", check, err, provider.reads)
	}
	for i, readErr := range []error{nil, computeservice.ErrComputeNotOffered} {
		ctx, cancel := context.WithCancel(t.Context())
		provider.cancel, provider.err = cancel, readErr
		check, err := computeservice.CheckComputeProviderBalance(ctx, provider, forecast, nil)
		cancel()
		if check != nil || !errors.Is(err, context.Canceled) || provider.readCtx != ctx || provider.reads != i+1 {
			t.Fatalf("canceled during read: %+v, %v, %d reads", check, err, provider.reads)
		}
	}
}

// A mismatched identity, ineligible provider, missing method or malformed forecast fails before the account read.
func TestBalanceCheckRefusesInvalidInputs(t *testing.T) {
	provider, forecast := balanceCheckInputs(t, computeservice.ComputeProviderIdEngy)
	refuse := func(adapter computeservice.ComputeProvider, f *computeservice.ComputeTreasuryForecast, settings *computeservice.GammaTreasurySettings) {
		t.Helper()
		check, err := computeservice.CheckComputeProviderBalance(t.Context(), adapter, f, settings)
		if err == nil || check != nil || provider.reads != 0 {
			t.Fatalf("invalid input: %+v, %v, %d reads", check, err, provider.reads)
		}
	}
	refuse(nil, forecast, nil)
	refuse(provider, nil, nil)
	settings := computeservice.DefaultGammaTreasurySettings()
	settings.GammaTopUpTo = settings.GammaPageUnder
	refuse(provider, forecast, settings)
	for _, daily := range []int64{0, -1} {
		f := *forecast
		f.DailyNanoUsd = daily
		refuse(provider, &f, nil)
	}
	for _, method := range []computeservice.ComputeProviderPaymentMethod{
		computeservice.ComputeProviderPaymentNone, 99, computeservice.ComputeProviderPaymentApiKey,
	} {
		f := *forecast
		f.Method = method
		refuse(provider, &f, nil)
	}
	provider.ProviderId = computeservice.ComputeProviderIdSaygm
	refuse(provider, forecast, nil)
	for _, id := range []computeservice.ComputeProviderId{"unknown", computeservice.ComputeProviderIdParallel, computeservice.ComputeProviderIdReference} {
		f := *forecast
		provider.ProviderId, f.Provider = id, id
		refuse(provider, &f, nil)
	}
	provider.ProviderId = forecast.Provider
	provider.payment.ApiKeyHotkey = ""
	refuse(provider, forecast, nil)
}
