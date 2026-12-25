// The parts of Chutes' gamma authority (chutes_gamma_authority.go) that need no database: which file it builds on, what
// a contract id says, and the counts it answers a settlement with. Its gate, quote and balance over real rows are
// server/computet3's.
package computeservice

import (
	"context"
	"errors"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
)

// compute_gamma.yml paying Chutes in gamma, with members in its entry.
func testChutesAuthorityConfig(t *testing.T, members ...string) *GammaTreasuryConfig {
	t.Helper()
	config, err := ParseGammaTreasuryConfig([]byte(testChutesGammaConfigText("64", members...)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// The authority and its clock over an env with no database, which no test here asks.
func newTestChutesAuthority(t *testing.T) (*ChutesGammaAuthority, *sidecartest.FakeClock) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	authority, err := NewChutesGammaAuthority(&ChutesGammaAuthorityArgs{
		Env: operator.GlobalEnv(), Config: testChutesAuthorityConfig(t, "usage: stream"), Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return authority, clock
}

// Chutes opens only where the file pays it in gamma and says how usage is told; the installation then takes the file's
// account, unit and one network's share of a day.
func TestChutesGammaInstallationFollowsTheFile(t *testing.T) {
	manual, err := ParseGammaTreasuryConfig([]byte("providers:\n  chutes:\n    method: manual\n    floor_usd: 200\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, config := range []*GammaTreasuryConfig{nil, manual, testChutesAuthorityConfig(t)} {
		if installation, err := NewChutesGammaInstallation(&ChutesGammaAuthorityArgs{Env: operator.GlobalEnv(), Config: config}); err == nil || installation != nil {
			t.Errorf("file %d opened Chutes", i)
		}
	}
	if _, err := NewChutesGammaInstallation(&ChutesGammaAuthorityArgs{Config: testChutesAuthorityConfig(t, "usage: stream")}); err == nil {
		t.Error("no database opened Chutes")
	}
	config := testChutesAuthorityConfig(t, "call_max_usd: 5", "day_max_usd: 500", "network_open_percent: 10", "usage: stream")
	installation, err := NewChutesGammaInstallation(&ChutesGammaAuthorityArgs{Env: operator.GlobalEnv(), Config: config})
	if err != nil {
		t.Fatal(err)
	}
	triple, err := config.Triple(ComputeProviderIdChutes)
	if err != nil {
		t.Fatal(err)
	}
	if account := installation.Account; account.AccountId != triple.ApiKeyHotkey.Ss58() || account.UnitId != ComputeChutesGammaUnit ||
		account.NetworkOpenUnits != 50*1_000_000_000 {
		t.Errorf("the account reads %+v", account)
	}
}

// The three prices a contract id holds read back as written, and nothing that id did not write is one. The price
// without the markup is never below the cost the catalog's price was made from, and never above that price.
func TestChutesGammaContractHoldsItsPrices(t *testing.T) {
	contract := chutesGammaContract{input: 80_000_000, cached: 0, output: 320_000_000}
	if read, err := parseChutesGammaContract(contract.id()); err != nil || *read != contract {
		t.Fatalf("%q reads %+v, %v", contract.id(), read, err)
	}
	for _, id := range []string{"", "prices", "chutes-gamma-1:1:2", "chutes-gamma-1:1:2:3:4", "chutes-gamma-1:1:-2:3",
		"chutes-gamma-1:01:2:3", "chutes-gamma-1:+1:2:3", "chutes-gamma-2:1:2:3", "chutes-gamma-1:1:2:99999999999999999999"} {
		if read, err := parseChutesGammaContract(id); err == nil {
			t.Errorf("%q reads %+v", id, read)
		}
	}
	authority, _ := newTestChutesAuthority(t)
	for _, provider := range []int64{0, 1, 999, 80_000_000, 123_456_789, 3_000_000_001} {
		retail, err := model.ComputeRetailPrice(authority.ledger, model.ComputePriceClassTokens, provider)
		if err != nil {
			t.Fatal(err)
		}
		if cost, err := authority.cost(retail); err != nil || cost < provider || retail < cost {
			t.Errorf("a cost of %d sold at %d reads back as %d, %v", provider, retail, cost, err)
		}
	}
	if _, err := authority.cost(-1); err == nil {
		t.Error("a negative price has a cost")
	}
}

// A settlement gets exactly the counts the relay gave for that one call, at that call's contract, as often as it asks
// within an hour; an unknown call is an error and never one that was not served, and a call's counts are given once.
func TestChutesGammaAuthorityAnswersTheCountsItWasGiven(t *testing.T) {
	ctx := context.Background()
	authority, clock := newTestChutesAuthority(t)
	contract := chutesGammaContract{input: 1_000_000, cached: 500_000, output: 2_000_000}
	lookup := ComputeTeeLookup{OpKey: sidecar.Id{1}, LookupId: "lookup", AccountId: authority.account.accountId, UnitId: ComputeChutesGammaUnit,
		BillingScope: chutesGammaBillingScope, ContractId: contract.id(), ModelId: "chute-test-0001", InstanceId: "first"}
	usage := ComputeUsage{State: ComputeUsageFinished, RequestId: "lookup", ModelId: "chute-test-0001", InputTokens: 100, CachedInputTokens: 20, OutputTokens: 10}

	if bound, err := authority.Bind(ctx, lookup); err != nil || bound != lookup {
		t.Fatalf("bound %+v, %v", bound, err)
	}
	for i, change := range []func(*ComputeTeeLookup){
		func(lookup *ComputeTeeLookup) { lookup.AccountId = "other" },
		func(lookup *ComputeTeeLookup) { lookup.UnitId = "other" },
		func(lookup *ComputeTeeLookup) { lookup.BillingScope = "other" },
	} {
		other := lookup
		change(&other)
		if _, err := authority.Bind(ctx, other); err == nil {
			t.Errorf("change %d: another account's call was bound", i)
		}
		if authority.Served(ctx, other, usage) == nil {
			t.Errorf("change %d: another account's counts were taken", i)
		}
	}
	if bill, err := authority.Lookup(ctx, lookup); err == nil || bill != (ComputeTeeBill{}) {
		t.Fatalf("an unknown call reads %+v, %v", bill, err)
	}
	unfinished := usage
	unfinished.State = ComputeUsageInProgress
	if authority.Served(ctx, lookup, unfinished) == nil {
		t.Error("an unfinished call's counts were taken")
	}

	if err := authority.Served(ctx, lookup, usage); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// 80 fresh at 1, 20 cached at a half, 10 out at 2
		if bill, err := authority.Lookup(ctx, lookup); err != nil || bill != (ComputeTeeBill{Lookup: lookup, Usage: usage, Units: 110}) {
			t.Fatalf("the call reads %+v, %v", bill, err)
		}
	}
	if err := authority.Served(ctx, lookup, usage); err != nil {
		t.Errorf("the same counts again: %v", err)
	}
	more := usage
	more.OutputTokens += 1
	if authority.Served(ctx, lookup, more) == nil {
		t.Error("a call's counts changed")
	}
	other := lookup
	other.OpKey = sidecar.Id{2}
	if _, err := authority.Lookup(ctx, other); err == nil {
		t.Error("one call's counts settled another")
	}

	clock.Advance(authority.settings.CountsMaxAge)
	if err := authority.Served(ctx, other, usage); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.Lookup(ctx, lookup); err == nil {
		t.Error("counts older than an hour are still held")
	}
	if _, err := authority.Usage(ctx, "lookup"); !errors.Is(err, ErrComputeNotOffered) {
		t.Errorf("Chutes offers a read of usage: %v", err)
	}
}

// Only the streamed envelope can say what a call used, so a policy that pins another closes Chutes before any row is
// read, and so does an account whose balance nobody read.
func TestChutesGammaAuthorityNeedsTheStreamedEnvelope(t *testing.T) {
	ctx := context.Background()
	authority, clock := newTestChutesAuthority(t)
	now := clock.Now()
	line := &sidecar.ComputePolicyProvider{Id: string(ComputeProviderIdChutes), Transport: &sidecar.ComputePolicyTeeTransport{Envelope: sidecar.InferChutesEnvelopeId}}
	for i, line := range []*sidecar.ComputePolicyProvider{nil, {Id: string(ComputeProviderIdChutes)}, line} {
		if result, err := authority.CheckTechnical(ctx, line, now); !errors.Is(err, errChutesGammaAuthority) || result != (ComputeTeeEligibility{}) {
			t.Errorf("line %d passes: %+v, %v", i, result, err)
		}
	}
	line.Transport.Envelope = sidecar.InferChutesStreamEnvelopeId
	if result, err := authority.CheckTechnical(ctx, line, now); err == nil || result != (ComputeTeeEligibility{}) {
		t.Errorf("a gate nobody can read passes: %+v", result)
	}
	if result, err := authority.CheckAccount(ctx, now); err == nil || result != (ComputeTeeEligibility{}) {
		t.Errorf("an account nobody can read passes: %+v", result)
	}
	if until := authority.GateUntil(ctx, nil, line); !until.IsZero() {
		t.Errorf("a gate nobody can read passes until %s", until)
	}
	if _, err := authority.GammaReflected(ctx, "other", now.Add(-time.Hour), 1); err == nil {
		t.Error("another account's balance was read")
	}
}
