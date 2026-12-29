//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The front world's network with the device's real ledger.
type testGatewayBudgetNetwork struct {
	*testGatewayFrontNetwork
	ledger *BudgetLedger
}

func (self *testGatewayBudgetNetwork) GatewayBudgetDefaults(ctx context.Context, agentId Id) (*GatewayBudgetCaps, error) {
	return &GatewayBudgetCaps{DayNanoUsd: 5 * testGatewayUsd, MonthNanoUsd: 50 * testGatewayUsd}, nil
}

func (self *testGatewayBudgetNetwork) GatewayBudgets() HarnessRunBudgets {
	return &testGatewayBudgets{ledger: self.ledger}
}

type testGatewayBudgets struct {
	ledger *BudgetLedger
}

func (self *testGatewayBudgets) Ledger() (HarnessRunBudgetLedger, error) {
	return self.ledger, nil
}

func (self *testGatewayBudgets) WorstCase(entry *InferCatalogEntry) (uint64, bool) {
	return computeBudgetWorstCase(entry)
}

// A person gives one program two cents a day. Each of its calls holds what it could cost at most and is counted at what
// it did cost; the call the day has no room for is refused before it is recorded or sent; the next day starts again. A
// call refused unsent costs the budget nothing, and one whose charge never arrived costs what it held.
func TestAGatewayGrantStaysWithinItsOwnBudget(t *testing.T) {
	world := newTestGatewayFrontWorld(t, nil)
	ledger, _, clock := newTestBudgetLedger(t)
	day, prompts := int64(20_000_000), 0
	world.caller.Network = &testGatewayBudgetNetwork{testGatewayFrontNetwork: world.front, ledger: ledger}
	world.caller.Grant.DayNanoUsd = &day
	// each prompt its own, since a request sent again joins the answer it had
	call := func(turn *testGatewayTurn) *httptest.ResponseRecorder {
		t.Helper()
		if turn != nil {
			world.router.script(turn)
		}
		prompts += 1
		return world.serve(gatewayResponsesFront{}, strings.Replace(testGatewayCodexBody(false), "list the files", strings.Repeat("again ", prompts), 1), nil)
	}
	budget := &ComputeBudget{Name: ComputeBudgetNameGrant, SubjectId: world.grant.GrantId, Period: ComputeBudgetPeriodDay,
		CapNanoUsd: uint64(day), DeviceCounts: true}
	left := func(want uint64) {
		t.Helper()
		if room := ledger.Room(budget); room != want {
			t.Fatalf("the grant's day has %d nano-USD left, want %d", room, want)
		}
	}
	answers := func(chargeNanoUsd uint64) *testGatewayTurn {
		return &testGatewayTurn{text: []string{"done"}, usage: &InferUsage{ChargeNanoUsd: chargeNanoUsd}}
	}
	refused := func(comment string) {
		t.Helper()
		sent := len(world.router.inferred())
		begins, _, _ := world.recorder.snapshot()
		answer := call(nil)
		after, _, _ := world.recorder.snapshot()
		if answer.Code != http.StatusTooManyRequests || !strings.Contains(answer.Body.String(), GatewayErrorCodeInsufficientQuota) ||
			len(world.router.inferred()) != sent || len(after) != len(begins) {
			t.Fatalf("%s: answered %d %s, sent %d, recorded %d", comment, answer.Code, answer.Body, len(world.router.inferred())-sent, len(after)-len(begins))
		}
	}

	if answer := call(answers(1_000_000)); answer.Code != http.StatusOK {
		t.Fatalf("the first call answered %d %s", answer.Code, answer.Body)
	}
	left(19_000_000)
	call(&testGatewayTurn{refuse: newInferError(InferErrorInsufficientQuota, "refused before it was sent")})
	left(19_000_000)
	if answer := call(answers(5_000_000)); answer.Code != http.StatusOK {
		t.Fatalf("the second call answered %d %s", answer.Code, answer.Body)
	}
	left(14_000_000)
	refused("a call that could pass the day's budget")
	left(14_000_000)

	clock.at = clock.at.Add(24 * time.Hour)
	left(20_000_000)
	call(&testGatewayTurn{first: newInferError(InferErrorEngineFailed, "the connection was lost")})
	resolution, err := world.router.catalog.Resolve("chutes-kimi-k3-tee-high", "")
	if err != nil {
		t.Fatal(err)
	}
	worstCase, _ := computeBudgetWorstCase(resolution.Entry)
	left(20_000_000 - worstCase)

	// zero is a budget, and the month binds as the day does
	clock.at = clock.at.Add(24 * time.Hour)
	day = 0
	refused("a budget of zero")
	month := int64(1_000_000)
	world.caller.Grant.DayNanoUsd, world.caller.Grant.MonthNanoUsd = nil, &month
	refused("a call that could pass the month's budget")
	// a device that can't count a named budget sends nothing priced under it
	world.caller.Network = world.front
	refused("a named budget with no ledger")
	world.caller.Grant.MonthNanoUsd = nil
	if answer := call(answers(1_000_000)); answer.Code != http.StatusOK {
		t.Fatalf("a grant at its agent's default answered %d %s", answer.Code, answer.Body)
	}
}

// What a program reads as left is its own budget's where that is less than its agent's.
func TestAGatewayGrantsBalanceSaysItsOwnBudget(t *testing.T) {
	ledger, _, _ := newTestBudgetLedger(t)
	network := &testGatewayBudgetNetwork{ledger: ledger}
	day, month := int64(1*testGatewayUsd), int64(60*testGatewayUsd)
	agentDay, agentMonth := 5*testGatewayUsd, 50*testGatewayUsd
	grant := &GatewayGrant{GrantId: NewId(), DayNanoUsd: &day, MonthNanoUsd: &month}
	if err := ledger.Hold(NewId(), grant.budgets(), uint64(testGatewayUsd/4)); err != nil {
		t.Fatal(err)
	}
	left := &ComputeBudgetLeft{
		Day:   &ComputeBudgetPeriodLeft{CapNanoUsd: &agentDay, LeftNanoUsd: &agentDay},
		Month: &ComputeBudgetPeriodLeft{CapNanoUsd: &agentMonth, LeftNanoUsd: &agentMonth},
	}
	if err := gatewayGrantBudgetLeft(network, grant, left); err != nil {
		t.Fatal(err)
	}
	if *left.Day.CapNanoUsd != day || *left.Day.LeftNanoUsd != day*3/4 || *left.Month.CapNanoUsd != agentMonth || *left.Month.LeftNanoUsd != agentMonth {
		text, _ := json.Marshal(left)
		t.Fatalf("the program reads %s", text)
	}
}

// A device that has read no policy can't say an agent's default, so no grant names a budget there.
func TestNoGrantNamesABudgetBeforeAPolicyIsRead(t *testing.T) {
	sidecar, _, _ := newIdentityTestSidecar(t)
	if caps, err := sidecar.GatewayBudgetDefaults(t.Context(), NewId()); !errors.Is(err, ErrComputePolicyUnread) || caps != nil {
		t.Fatalf("an unread policy gives an agent %+v: %v", caps, err)
	}
}
