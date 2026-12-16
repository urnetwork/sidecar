package model

// The prepaid USDC account's queries (QD-1793) refuse what names no account, unit, request, time or callback before
// any database is asked. Their reads and writes run on the private stack (server/computet3's compute_usdc_t3_test.go).

import (
	"context"
	"errors"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// An Env whose database the queries must never reach.
type testComputeUsdcNoDbEnv struct {
	operator.Env
	t *testing.T
}

// Fails the test: a refusal asked the database.
func (self *testComputeUsdcNoDbEnv) Db() (operator.Db, error) {
	self.t.Helper()
	self.t.Fatal("a refused call asked for the database")
	return nil, errors.New("unreachable")
}

// Each query refuses its incomplete inputs with ErrComputeUsdcInput, asking no database.
func TestComputeUsdcRefusesBeforeTheDatabase(t *testing.T) {
	ctx := context.Background()
	env := &testComputeUsdcNoDbEnv{t: t}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	account := ComputeUsdcAccountRef{Provider: 7, AccountId: "test-account", UnitId: "test-unit"}
	requestId := sidecar.NewId()
	pass := func(ComputeUsdcAccountState) error { return nil }
	accept := func(func(string, string) (operator.Id, error)) bool { return true }
	charge := ComputeUsdcCharge{
		Account: account, RequestId: requestId, BillingScope: "test-scope", ProviderRequestId: "test-bill", Units: 1,
	}
	noProvider := account
	noProvider.Provider = 0
	noAccountId := account
	noAccountId.AccountId = " "
	noUnitId := account
	noUnitId.UnitId = ""
	noProviderCharge := charge
	noProviderCharge.Account = noProvider

	refusals := map[string]func() error{
		"reserve with no env": func() error {
			return ComputeUsdcReserve(nil, ctx, account, requestId, 1, now, pass)
		},
		"reserve with no provider": func() error {
			return ComputeUsdcReserve(env, ctx, noProvider, requestId, 1, now, pass)
		},
		"reserve with a blank account id": func() error {
			return ComputeUsdcReserve(env, ctx, noAccountId, requestId, 1, now, pass)
		},
		"reserve with no unit id": func() error {
			return ComputeUsdcReserve(env, ctx, noUnitId, requestId, 1, now, pass)
		},
		"reserve with no request id": func() error {
			return ComputeUsdcReserve(env, ctx, account, operator.Id{}, 1, now, pass)
		},
		"reserve of no units": func() error {
			return ComputeUsdcReserve(env, ctx, account, requestId, 0, now, pass)
		},
		"reserve with no time": func() error {
			return ComputeUsdcReserve(env, ctx, account, requestId, 1, time.Time{}, pass)
		},
		"reserve with no check": func() error {
			return ComputeUsdcReserve(env, ctx, account, requestId, 1, now, nil)
		},
		"settle with no time": func() error {
			_, _, err := ComputeUsdcSettle(env, ctx, charge, time.Time{}, accept)
			return err
		},
		"settle with no reconcile": func() error {
			_, _, err := ComputeUsdcSettle(env, ctx, charge, now, nil)
			return err
		},
		"settle with no provider": func() error {
			_, _, err := ComputeUsdcSettle(env, ctx, noProviderCharge, now, accept)
			return err
		},
		"release with no request id": func() error {
			return ComputeUsdcRelease(env, ctx, account, operator.Id{}, now)
		},
		"release with no time": func() error {
			return ComputeUsdcRelease(env, ctx, account, requestId, time.Time{})
		},
		"release with no unit id": func() error {
			return ComputeUsdcRelease(env, ctx, noUnitId, requestId, now)
		},
		"a balance below zero": func() error {
			return ComputeUsdcObserveBalance(env, ctx, account, ComputeUsdcBalance{Units: -1, ReadTime: now}, nil)
		},
		"a balance with no read time": func() error {
			return ComputeUsdcObserveBalance(env, ctx, account, ComputeUsdcBalance{Units: 1}, nil)
		},
		"a balance with no account id": func() error {
			return ComputeUsdcObserveBalance(env, ctx, noAccountId, ComputeUsdcBalance{Units: 1, ReadTime: now}, nil)
		},
		"a prune with no env": func() error {
			_, err := ComputeUsdcRequestPrune(nil, ctx, now, 1)
			return err
		},
		"a prune with no cutoff": func() error {
			_, err := ComputeUsdcRequestPrune(env, ctx, time.Time{}, 1)
			return err
		},
		"a prune of no rows": func() error {
			_, err := ComputeUsdcRequestPrune(env, ctx, now, 0)
			return err
		},
	}
	for label, call := range refusals {
		if err := call(); !errors.Is(err, ErrComputeUsdcInput) {
			t.Errorf("%s: %v", label, err)
		}
	}
}
