// The fake gamma chain's tests (INTEGRATION.md 10.8 item 5): computeservice's own top-up runs its four steps over it, a
// signature nobody recorded shows in the wallet counts the watch reads, a week of prices plays as its blocks pass, each
// fault acts and is counted where it acted, and a call the test did not script is refused by name.
package computetest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
)

const testGammaTopup = 500 * int64(computeservice.GammaUnitsPerGamma)

// The payment stop, as the test sets it.
type testGammaStop struct {
	standing bool
}

func (self *testGammaStop) Standing(ctx context.Context) (bool, error) {
	return self.standing, ctx.Err()
}

// A chain with engy paid in gamma, its keys held, its service open and $2,000 wired to the venue.
type testGammaWorld struct {
	clock   *sidecartest.FakeClock
	chain   *FakeGammaChain
	config  *computeservice.GammaTreasuryConfig
	triple  computeservice.GammaProviderTriple
	coldkey computeservice.GammaAccountId
	service *FakeGammaService
	stop    *testGammaStop
	ops     []*model.ComputeGammaOp
}

func newTestGammaWorld(t *testing.T) *testGammaWorld {
	t.Helper()
	return newTestGammaWorldOf(t, nil)
}

// The world with apiKeyHotkey as engy's API key, a synthetic account where it is nil.
func newTestGammaWorldOf(t *testing.T, apiKeyHotkey *computeservice.GammaAccountId) *testGammaWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	chain, err := NewFakeGammaChain(nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	coldkey, service, hotkey := chain.SyntheticAccount("mint coldkey"), chain.SyntheticAccount("engy service"), chain.SyntheticAccount("engy api key")
	if apiKeyHotkey != nil {
		hotkey = *apiKeyHotkey
	}
	config, err := computeservice.ParseGammaTreasuryConfig([]byte(fmt.Sprintf(
		"mint_coldkey: %s\nproviders:\n  engy:\n    method: gamma\n    netuid: 53\n    service_hotkey: %s\n    api_key_hotkey: %s\n    floor_usd: 200\n",
		coldkey.Ss58(), service.Ss58(), hotkey.Ss58())), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Configure(config); err != nil {
		t.Fatal(err)
	}
	if err := chain.Venue().Wire(4 * testGammaTopup); err != nil {
		t.Fatal(err)
	}
	triple, err := config.Triple(computeservice.ComputeProviderIdEngy)
	if err != nil {
		t.Fatal(err)
	}
	return &testGammaWorld{clock: clock, chain: chain, config: config, triple: *triple, coldkey: coldkey,
		service: chain.Service(53, service), stop: &testGammaStop{}}
}

// One top-up of engy by computeservice's own sitting, its steps kept in ops.
func (self *testGammaWorld) topup(ctx context.Context, sitting *FakeGammaSitting) error {
	return computeservice.GammaOperatorTopup(ctx, self.stop, self.config, computeservice.DefaultGammaTreasurySettings(),
		computeservice.ComputeProviderIdEngy, testGammaTopup, sitting.Prepare, func(op *model.ComputeGammaOp) error {
			self.ops = append(self.ops, op)
			return nil
		})
}

// The nonces of the coldkey and the API-key hotkey at the finalized head.
func (self *testGammaWorld) counts(t *testing.T) []uint32 {
	t.Helper()
	_, counts, err := self.chain.WalletCounts(t.Context(), [][32]byte{self.coldkey, self.triple.ApiKeyHotkey})
	connect.AssertEqual(t, err, nil)
	return counts
}

// Buy, withdraw, mint and spend: each step's record is whole, the deposit is left empty, the provider is credited what
// was spent, and the wallets' counts are the recorded extrinsics.
func TestFakeGammaChainRunsAnOperatorsTopup(t *testing.T) {
	world := newTestGammaWorld(t)
	provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Kind: FakeInferenceProviderEngy, Clock: world.clock})
	connect.AssertEqual(t, err, nil)
	defer provider.Close()
	world.service.Mirror(provider)
	paymentId := sidecar.NewId()
	sitting := world.chain.NewSitting(paymentId, nil)
	connect.AssertEqual(t, world.topup(t.Context(), sitting), nil)

	steps := []model.ComputeGammaOpKind{model.ComputeGammaOpBuy, model.ComputeGammaOpWithdrawal, model.ComputeGammaOpMint, model.ComputeGammaOpSpend}
	connect.AssertEqual(t, sitting.Prepared(), steps)
	connect.AssertEqual(t, sitting.Signed(), steps)
	connect.AssertEqual(t, len(world.ops), 4)
	for i, op := range world.ops {
		connect.AssertEqual(t, op.Kind, steps[i])
		connect.AssertEqual(t, op.PaymentId, paymentId)
		connect.AssertEqual(t, op.OpTime, world.clock.Now())
	}
	buy, withdrawal, mint, spend := world.ops[0], world.ops[1], world.ops[2], world.ops[3]
	connect.AssertEqual(t, *buy.AmountNanoUsd, testGammaTopup)
	connect.AssertEqual(t, *buy.TaoRao, *withdrawal.TaoRao)
	connect.AssertEqual(t, withdrawal.Coldkey, world.coldkey[:])
	connect.AssertEqual(t, *mint.TaoRao, *withdrawal.TaoRao-int64(world.chain.Settings().FeeRao))
	connect.AssertEqual(t, *spend.GammaUnits, *mint.GammaUnits)
	connect.AssertEqual(t, spend.Service, world.triple.ServiceHotkey[:])
	// $500 less the venue's 0.15%, the fee and the pool's impact
	if *mint.GammaUnits < testGammaTopup*99/100 || testGammaTopup <= *mint.GammaUnits {
		t.Fatalf("minted %d units of %d", *mint.GammaUnits, testGammaTopup)
	}

	ctx := t.Context()
	head, err := world.chain.FinalizedHead(ctx)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, int64(head.Number), *spend.BlockNumber)
	deposit, err := world.chain.Deposit(ctx, head, 53, world.triple.ApiKeyHotkey)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, deposit.BalanceUnits, uint64(0))
	spent, err := world.chain.Spent(ctx, head, 53, world.triple.ServiceHotkey, world.triple.ApiKeyHotkey)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, int64(spent), *spend.GammaUnits)
	connect.AssertEqual(t, world.service.Balance(world.triple.ApiKeyHotkey), *spend.GammaUnits)
	connect.AssertEqual(t, provider.Balance(world.triple.ApiKeyHotkey.Ss58()), *spend.GammaUnits/1000)
	block, err := world.chain.Block(ctx, uint64(*mint.BlockNumber))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, block.Extrinsics[0].Hash[:], mint.ExtrinsicHash)
	connect.AssertEqual(t, block.Events[0].Kind, computeservice.GammaEventMinted)
	connect.AssertEqual(t, world.counts(t), []uint32{1, 1})
	connect.AssertEqual(t, len(world.chain.Unscripted()), 0)
	connect.AssertEqual(t, [2]int{world.chain.CallCount("Mint"), world.chain.CallCount("Spend")}, [2]int{1, 1})
}

// A stop set once the mint is signed: the mint is recorded, nothing is spent, and the wallets count what was signed.
func TestFakeGammaChainStopsAfterASignatureMade(t *testing.T) {
	world := newTestGammaWorld(t)
	sitting := world.chain.NewSitting(sidecar.NewId(), nil)
	sitting.OnSigned(func(kind model.ComputeGammaOpKind) {
		if kind == model.ComputeGammaOpMint {
			world.stop.standing = true
		}
	})
	err := world.topup(t.Context(), sitting)
	connect.AssertEqual(t, errors.Is(err, computeservice.ErrGammaPaymentPaused), true)
	connect.AssertEqual(t, len(world.ops), 3)
	connect.AssertEqual(t, slices.Contains(sitting.Prepared(), model.ComputeGammaOpSpend), false)
	connect.AssertEqual(t, world.counts(t), []uint32{1, 0})
	connect.AssertEqual(t, len(world.service.Credits()), 0)
}

// Transactions no job sent: each spends its wallet's nonce, and a stolen hotkey finds only what the deposit holds.
func TestFakeGammaChainCountsAStrangeTransfer(t *testing.T) {
	world := newTestGammaWorld(t)
	connect.AssertEqual(t, world.counts(t), []uint32{0, 0})
	world.chain.Endow(world.coldkey, computeservice.GammaRaoPerTao)
	hash, err := world.chain.StrangeTransfer(world.coldkey, world.chain.SyntheticAccount("stranger"), computeservice.GammaRaoPerTao/2)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, world.counts(t), []uint32{0, 0})
	block, extrinsic, err := world.chain.Finalize(t.Context(), hash)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, *extrinsic.Signer, world.coldkey)
	connect.AssertEqual(t, block.Events[0].Kind, computeservice.GammaEventTransfer)
	connect.AssertEqual(t, world.counts(t), []uint32{1, 0})
	_, err = world.chain.StrangeSpend(&computeservice.GammaSpend{Service: world.triple.ServiceHotkey, Netuid: 53, Hotkey: world.triple.ApiKeyHotkey, AmountUnits: computeservice.GammaUnitsPerGamma})
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaRefused), true)
}

// A week on the clock: the recorded prices reach the feed as their blocks pass, the feed stays fresh, and the same seed
// draws the same week.
func TestFakeGammaChainPlaysARecordedWeek(t *testing.T) {
	world := newTestGammaWorld(t)
	recording, err := NewFakeGammaPriceRecording(nil)
	connect.AssertEqual(t, err, nil)
	again, err := NewFakeGammaPriceRecording(nil)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, len(recording.Points), 7*24+1)
	connect.AssertEqual(t, again, recording)
	connect.AssertEqual(t, world.chain.Play(recording), nil)
	connect.AssertEqual(t, world.chain.Venue().Wire(3*testGammaTopup), nil)
	ctx := t.Context()
	seen := map[uint64]bool{}
	for range 7 {
		world.clock.Advance(24 * time.Hour)
		head := world.chain.CatchUp()
		price, err := world.chain.TaoUsdPrice(ctx, head)
		connect.AssertEqual(t, err, nil)
		seen[price.FeedUnitsPerTao] = true
		if world.chain.Settings().FeedIntervalBlocks < price.AgeBlocks(head.Number) || price.FeedUnitsPerTao < price.AcceptedUnitsPerTao {
			t.Fatalf("the feed at %d: %+v", head.Number, price)
		}
		connect.AssertEqual(t, world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)), nil)
	}
	if len(seen) < 5 {
		t.Fatalf("a week fed %d prices", len(seen))
	}
	connect.AssertEqual(t, len(world.ops), 7*4)
	nanoUsd, taoRao := world.chain.Venue().Balances()
	connect.AssertEqual(t, nanoUsd, int64(0))
	connect.AssertEqual(t, taoRao, uint64(0))
	// the last sitting's waits ran past the clock, which the next catch-up takes in
	world.clock.Advance(time.Hour)
	head := world.chain.CatchUp()
	connect.AssertEqual(t, head.Number, world.chain.Settings().StartBlock+7*7200+300-world.chain.Settings().FinalityLagBlocks)
}

// The accepted price falls at once and rises at 2% an hour.
func TestFakeGammaChainAcceptsARiseSlowly(t *testing.T) {
	world := newTestGammaWorld(t)
	dollars := func(count uint64) uint64 { return count * computeservice.GammaUnitsPerGamma }
	accepted := func(blocks uint64) uint64 {
		price, err := world.chain.TaoUsdPrice(t.Context(), world.chain.Advance(blocks))
		connect.AssertEqual(t, err, nil)
		return price.AcceptedUnitsPerTao
	}
	connect.AssertEqual(t, world.chain.SetPrice(dollars(300)), nil)
	connect.AssertEqual(t, accepted(3), dollars(300))
	connect.AssertEqual(t, world.chain.SetPrice(dollars(400)), nil)
	// 300 blocks past the change, less the finality lag's
	connect.AssertEqual(t, accepted(303), dollars(306))
	connect.AssertEqual(t, accepted(100_000), dollars(400))
}

// A feed that stops: a mint past 300 blocks is refused by the top-up's own check and by the chain, each counted.
func TestFakeGammaChainStopsTheFeed(t *testing.T) {
	world := newTestGammaWorld(t)
	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultFeedStopped, 0), nil)
	world.chain.Advance(400)
	err := world.topup(t.Context(), world.chain.NewSitting(sidecar.NewId(), nil))
	if err == nil || len(world.ops) != 0 || len(world.chain.Venue().Orders()) != 0 {
		t.Fatalf("a stale feed bought TAO: %v", err)
	}
	world.chain.Endow(world.coldkey, computeservice.GammaRaoPerTao)
	_, err = world.chain.Mint(t.Context(), &computeservice.GammaMint{Netuid: 53, Hotkey: world.triple.ApiKeyHotkey, TaoRao: computeservice.GammaRaoPerTao / 2})
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaRefused), true)
	if world.chain.Acted(FakeGammaFaultFeedStopped) < 2 {
		t.Fatal("the stopped feed was not counted where it acted")
	}
	world.chain.Disarm(FakeGammaFaultFeedStopped)
	world.chain.Advance(3)
	connect.AssertEqual(t, world.topup(t.Context(), world.chain.NewSitting(sidecar.NewId(), nil)), nil)
	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultFeedStopped, 2) != nil, true)
}

// A thin pool: the mint's impact passes the treasury's 1%, so nothing is bought.
func TestFakeGammaChainMovesAThinPool(t *testing.T) {
	world := newTestGammaWorld(t)
	connect.AssertEqual(t, world.chain.SetPool(53, 50*computeservice.GammaRaoPerTao), nil)
	if err := world.topup(t.Context(), world.chain.NewSitting(sidecar.NewId(), nil)); err == nil || len(world.ops) != 0 {
		t.Fatalf("a mint past the impact bound went on: %v", err)
	}
}

// Each write fault: a lost answer still mines, a dropped extrinsic is in no block, and a failed one spends its nonce
// alone. A sitting stops at each, and each is counted once.
func TestFakeGammaChainCountsEachWriteFault(t *testing.T) {
	for _, fault := range []struct {
		fault    FakeGammaFault
		coldkey  uint32
		deposits bool
	}{
		{fault: FakeGammaFaultAnswerLost, coldkey: 1, deposits: true},
		{fault: FakeGammaFaultDropped, coldkey: 0},
		{fault: FakeGammaFaultFailed, coldkey: 1},
	} {
		world := newTestGammaWorld(t)
		connect.AssertEqual(t, world.chain.Arm(fault.fault, 1), nil)
		sitting := world.chain.NewSitting(sidecar.NewId(), nil)
		if err := world.topup(t.Context(), sitting); err == nil || len(world.ops) != 2 {
			t.Fatalf("%s: %d steps recorded, %v", fault.fault, len(world.ops), err)
		}
		head := world.chain.Advance(3)
		connect.AssertEqual(t, world.chain.Acted(fault.fault), 1)
		connect.AssertEqual(t, world.counts(t), []uint32{fault.coldkey, 0})
		deposit, err := world.chain.Deposit(t.Context(), head, 53, world.triple.ApiKeyHotkey)
		connect.AssertEqual(t, err, nil)
		connect.AssertEqual(t, deposit != nil, fault.deposits)
	}
}

// A node that is down refuses until its count is spent, and a changed runtime refuses every read of its blocks while
// those before it still read.
func TestFakeGammaChainNodeDownAndRuntimeChanged(t *testing.T) {
	world := newTestGammaWorld(t)
	ctx := t.Context()
	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultNodeDown, 2), nil)
	_, err := world.chain.FinalizedHead(ctx)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaNodeDown), true)
	_, _, err = world.chain.WalletCounts(ctx, nil)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaNodeDown), true)
	before, err := world.chain.FinalizedHead(ctx)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, world.chain.Acted(FakeGammaFaultNodeDown), 2)

	world.chain.UpgradeRuntime(494, false)
	head := world.chain.Advance(3)
	_, err = world.chain.Account(ctx, head, world.coldkey)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaRuntimeChanged), true)
	_, _, err = world.chain.WalletCounts(ctx, [][32]byte{world.coldkey})
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaRuntimeChanged), true)
	_, err = world.chain.Account(ctx, before, world.coldkey)
	connect.AssertEqual(t, err, nil)
	if err := world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)); err == nil || len(world.chain.Venue().Orders()) != 0 {
		t.Fatalf("a changed runtime went on: %v", err)
	}
	if world.chain.Acted(FakeGammaFaultRuntimeChanged) < 3 {
		t.Fatal("the changed runtime was not counted where it refused")
	}
	world.chain.UpgradeRuntime(495, true)
	world.chain.Advance(3)
	connect.AssertEqual(t, world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)), nil)
	_, err = world.chain.Block(ctx, head.Number+1_000)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaNoBlock), true)
}

// The venue closed, its answer lost, and a withdrawal it holds until released.
func TestFakeGammaVenueCountsEachFault(t *testing.T) {
	world := newTestGammaWorld(t)
	ctx := t.Context()
	venue := world.chain.Venue()
	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultVenueClosed, 0), nil)
	if err := world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)); err == nil || len(venue.Orders()) != 0 {
		t.Fatalf("a closed venue sold: %v", err)
	}
	connect.AssertEqual(t, world.chain.Acted(FakeGammaFaultVenueClosed), 1)
	world.chain.Disarm(FakeGammaFaultVenueClosed)

	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultVenueAnswerLost, 1), nil)
	_, err := venue.Buy(ctx, testGammaTopup)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaVenueAnswerLost), true)
	connect.AssertEqual(t, len(venue.Orders()), 1)

	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultWithdrawalHeld, 0), nil)
	if err := world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)); err == nil || len(world.ops) != 1 {
		t.Fatalf("a held withdrawal went on: %v", err)
	}
	connect.AssertEqual(t, len(venue.Withdrawals()), 1)
	connect.AssertEqual(t, venue.Release(), 1)
	head := world.chain.Advance(3)
	account, err := world.chain.Account(ctx, head, world.coldkey)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, account.FreeRao, venue.Withdrawals()[0].TaoRao)
	_, err = venue.Withdraw(ctx, 1, world.chain.SyntheticAccount("stranger"))
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaVenueRefused), true)
	connect.AssertEqual(t, venue.Wires(), []int64{4 * testGammaTopup})
}

// The provider's account: a finalized spend credits it once, one it stops crediting stays on chain alone, calls bill
// their day, and a planted mismatch reads in the closed day's bill.
func TestFakeGammaServiceCreditsAndBills(t *testing.T) {
	world := newTestGammaWorld(t)
	ctx := t.Context()
	hotkey := world.triple.ApiKeyHotkey
	connect.AssertEqual(t, world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)), nil)
	credited := world.service.Balance(hotkey)
	connect.AssertEqual(t, world.chain.Arm(FakeGammaFaultUncredited, 1), nil)
	connect.AssertEqual(t, world.topup(ctx, world.chain.NewSitting(sidecar.NewId(), nil)), nil)
	connect.AssertEqual(t, world.service.Balance(hotkey), credited)
	connect.AssertEqual(t, [2]int{len(world.service.Credits()), len(world.service.Missed())}, [2]int{1, 1})
	connect.AssertEqual(t, world.chain.Acted(FakeGammaFaultUncredited), 1)

	day := model.ComputeUtcDay(world.clock.Now())
	connect.AssertEqual(t, world.service.Charge(hotkey, 3_000), nil)
	connect.AssertEqual(t, errors.Is(world.service.Charge(hotkey, credited), ErrFakeGammaBalance), true)
	_, err := world.service.BilledUsage(ctx, day)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaBillOpen), true)
	world.clock.Advance(24 * time.Hour)
	billed, err := world.service.BilledUsage(ctx, day)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, billed, int64(3_000))
	world.service.AdjustBill(day, 700)
	billed, err = world.service.BilledUsage(ctx, day)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, billed, int64(3_700))
	world.service.SetBillFailing(true)
	_, err = world.service.BilledUsage(ctx, day)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaBillFailing), true)
	world.service.SetBillNotOffered(true)
	_, err = world.service.BilledUsage(ctx, day)
	connect.AssertEqual(t, errors.Is(err, computeservice.ErrComputeNotOffered), true)
	connect.AssertEqual(t, len(world.service.BillReads()), 5)
}

// A provider mirrored to its service: what the chain spends pays for the calls the API-key hotkey signs, each finished
// call, streamed or not, is a charge of the service's in the day's bill, and a failed one is none.
func TestFakeGammaServiceMirrorBillsTheProvidersCalls(t *testing.T) {
	signer := NewFakeBtauthSigner(t.Name(), "engy api key")
	hotkey, err := computeservice.ParseGammaAccountId(signer.Hotkey())
	connect.AssertEqual(t, err, nil)
	world := newTestGammaWorldOf(t, &hotkey)
	provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Kind: FakeInferenceProviderEngy, Clock: world.clock, Senders: []*FakeBtauthSigner{signer}})
	connect.AssertEqual(t, err, nil)
	defer provider.Close()
	world.service.Mirror(provider)
	calls := &testProviderWorld{provider: provider, clock: world.clock, signer: signer}
	usage := &FakeInferenceUsage{InputTokens: 100_000, OutputTokens: 5_000}
	provider.Script(&FakeInferenceTurn{Deltas: []string{"one"}, Usage: usage}, &FakeInferenceTurn{Deltas: []string{"two"}, Usage: usage},
		&FakeInferenceTurn{ErrorStatus: http.StatusServiceUnavailable})
	call := func(stream bool) int {
		t.Helper()
		response, _, _ := calls.send(t, &testProviderRequest{body: testProviderBody(t, "fake-model-flash", stream, false)})
		return response.StatusCode
	}

	connect.AssertEqual(t, call(false), http.StatusPaymentRequired)
	connect.AssertEqual(t, len(world.service.Charges()), 0)
	connect.AssertEqual(t, world.topup(t.Context(), world.chain.NewSitting(sidecar.NewId(), nil)), nil)
	credited := world.service.Balance(hotkey)
	connect.AssertEqual(t, []int{call(false), call(true), call(false)}, []int{http.StatusOK, http.StatusOK, http.StatusServiceUnavailable})

	// 100,000 in at $0.06 and 5,000 out at $0.24 a million
	const chargeMicro = int64(7_200)
	charges := world.service.Charges()
	connect.AssertEqual(t, len(charges), 2)
	for _, charge := range charges {
		connect.AssertEqual(t, charge.Hotkey, hotkey)
		connect.AssertEqual(t, charge.NanoUsd, 1_000*chargeMicro)
	}
	connect.AssertEqual(t, provider.Balance(signer.Hotkey()), credited/1_000-2*chargeMicro)
	connect.AssertEqual(t, world.service.Balance(hotkey), credited-2_000*chargeMicro)
	day := model.ComputeUtcDay(world.clock.Now())
	world.clock.Advance(24 * time.Hour)
	billed, err := world.service.BilledUsage(t.Context(), day)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, billed, 2_000*chargeMicro)
}

// An extrinsic mined in the chain's first block, where the finalized head has not moved yet, is waited for until its
// block is finalized.
func TestFakeGammaChainFinalizesItsFirstBlock(t *testing.T) {
	world := newTestGammaWorld(t)
	ctx := t.Context()
	hash, err := world.chain.StrangeTransfer(world.coldkey, world.chain.SyntheticAccount("stranger"), 0)
	connect.AssertEqual(t, err, nil)
	start := world.chain.Settings().StartBlock
	connect.AssertEqual(t, world.chain.Advance(1).Number, start)
	block, extrinsic, err := world.chain.Finalize(ctx, hash)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, extrinsic.Hash, hash)
	connect.AssertEqual(t, block.Ref.Number, start+1)
	head, err := world.chain.FinalizedHead(ctx)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, head.Number, start+1)
}

// The daily cap: a spend past the bucket is refused, a day of blocks refills it, and a cap of 0 pauses the deposit.
func TestFakeGammaChainKeepsTheDailyCap(t *testing.T) {
	world := newTestGammaWorld(t)
	ctx := t.Context()
	world.chain.Endow(world.coldkey, 2*computeservice.GammaRaoPerTao)
	capUnits := 100 * computeservice.GammaUnitsPerGamma
	hash, err := world.chain.Mint(ctx, &computeservice.GammaMint{Netuid: 53, Hotkey: world.triple.ApiKeyHotkey, TaoRao: computeservice.GammaRaoPerTao, DailySpendCapUnits: &capUnits})
	connect.AssertEqual(t, err, nil)
	_, _, err = world.chain.Finalize(ctx, hash)
	connect.AssertEqual(t, err, nil)
	spend := func(gamma uint64) error {
		hash, err := world.chain.Spend(ctx, &computeservice.GammaSpend{Service: world.triple.ServiceHotkey, Netuid: 53, Hotkey: world.triple.ApiKeyHotkey, AmountUnits: gamma * computeservice.GammaUnitsPerGamma})
		if err != nil {
			return err
		}
		_, _, err = world.chain.Finalize(ctx, hash)
		return err
	}
	connect.AssertEqual(t, spend(80), nil)
	connect.AssertEqual(t, errors.Is(spend(80), ErrFakeGammaRefused), true)
	world.chain.Advance(world.chain.Settings().CapRefillBlocks)
	connect.AssertEqual(t, spend(80), nil)
	hash, err = world.chain.SetCap(ctx, 53, world.triple.ApiKeyHotkey, 0)
	connect.AssertEqual(t, err, nil)
	_, _, err = world.chain.Finalize(ctx, hash)
	connect.AssertEqual(t, err, nil)
	world.chain.Advance(world.chain.Settings().CapRefillBlocks)
	connect.AssertEqual(t, errors.Is(spend(1), ErrFakeGammaRefused), true)
	connect.AssertEqual(t, world.counts(t), []uint32{2, 2})
}

// A call nobody scripted: another subnet, a hotkey whose key it does not hold, and a mint with no coldkey, each refused
// by name and kept.
func TestFakeGammaChainRefusesAnUnscriptedCall(t *testing.T) {
	chain, err := NewFakeGammaChain(nil, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	connect.AssertEqual(t, err, nil)
	ctx := t.Context()
	hotkey, service := chain.SyntheticAccount("hotkey"), chain.SyntheticAccount("service")
	_, err = chain.Mint(ctx, &computeservice.GammaMint{Netuid: 1, Hotkey: hotkey, TaoRao: 1})
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaUnscripted), true)
	head, err := chain.FinalizedHead(ctx)
	connect.AssertEqual(t, err, nil)
	_, err = chain.Deposit(ctx, head, 1, hotkey)
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaUnscripted), true)
	_, err = chain.OpenService(1, service)
	connect.AssertEqual(t, err, nil)
	_, err = chain.Spend(ctx, &computeservice.GammaSpend{Service: service, Netuid: 1, Hotkey: hotkey, AmountUnits: 1})
	connect.AssertEqual(t, errors.Is(err, ErrFakeGammaUnscripted), true)
	unscripted := chain.Unscripted()
	connect.AssertEqual(t, []string{unscripted[0].Method, unscripted[1].Method, unscripted[2].Method}, []string{"Mint", "Deposit", "Spend"})
	connect.AssertEqual(t, len(chain.Calls()), 4)
}
