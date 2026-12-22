// The parties around FakeGammaChain (gamma_chain.go) that a top-up meets:
//
//   - FakeGammaVenue, Coinbase Prime as the operator uses it (§10.4, QD-1636, the one venue): USD wired in, TAO bought
//     at the feed's price plus a spread and a fee, and withdrawn on chain to the one address its book lists. Its
//     orders, withdrawals and wires are kept, and its faults are the chain's (FakeGammaFaultVenueClosed,
//     FakeGammaFaultVenueAnswerLost, FakeGammaFaultWithdrawalHeld).
//   - FakeGammaPriceRecording, prices of TAO over time, which Play feeds the chain and the venue as its blocks reach each
//     point. NewFakeGammaPriceRecording draws a synthetic week from a seed; a test gives its own points for a price it
//     needs. No recorded market data is kept here.
//   - FakeGammaSitting, the operator's host for one top-up: Prepare is the computeservice.GammaPrepareStep that
//     computeservice.GammaOperatorTopup asks for each step, which waits, quotes and signs over the chain and the venue,
//     and answers operations model.ComputeGammaOpInsert takes.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
)

var (
	// The venue takes no order now (FakeGammaFaultVenueClosed).
	ErrFakeGammaVenueClosed = errors.New("computetest: the fake venue is closed")
	// The venue did what it was asked and its answer never came (FakeGammaFaultVenueAnswerLost).
	ErrFakeGammaVenueAnswerLost = errors.New("computetest: the fake venue's answer was lost")
	// The venue refuses: too little USD or TAO, or an address its book does not list.
	ErrFakeGammaVenueRefused = errors.New("computetest: the fake venue refused the order")
	// The withdrawal has not reached the chain, so the mint cannot be prepared (FakeGammaFaultWithdrawalHeld).
	ErrFakeGammaWithdrawalHeld = errors.New("computetest: the fake venue has not sent the withdrawal")
)

// A buy the venue filled.
type FakeGammaOrder struct {
	Id   string
	Time time.Time
	// The USD it took, its fee included, the TAO it gave, in rao, and the price a TAO before the fee, in nano-USD.
	AmountNanoUsd int64
	TaoRao        uint64
	PriceNanoUsd  int64
	FeeNanoUsd    int64
}

// A withdrawal the venue took.
type FakeGammaWithdrawal struct {
	Id     string
	Time   time.Time
	To     computeservice.GammaAccountId
	TaoRao uint64
	// The transfer that sent it, zero while the venue holds it.
	Hash computeservice.GammaHash
}

// Coinbase Prime as the operator uses it. See the file header.
type FakeGammaVenue struct {
	chain *FakeGammaChain
	// the venue's own wallet on chain, which withdrawals leave from
	wallet computeservice.GammaAccountId

	stateLock    sync.Mutex
	nanoUsd      int64
	taoRao       uint64
	addresses    []computeservice.GammaAccountId
	priceNanoUsd int64
	wires        []int64
	orders       []*FakeGammaOrder
	withdrawals  []*FakeGammaWithdrawal
}

func newFakeGammaVenue(chain *FakeGammaChain) *FakeGammaVenue {
	return &FakeGammaVenue{chain: chain, wallet: chain.SyntheticAccount("venue wallet")}
}

// Wires nanoUsd into the account.
func (self *FakeGammaVenue) Wire(nanoUsd int64) error {
	if nanoUsd <= 0 {
		return fmt.Errorf("%w: a wire is positive", ErrFakeGammaInvalid)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nanoUsd += nanoUsd
	self.wires = append(self.wires, nanoUsd)
	return nil
}

// Every wire in, in nano-USD, in order.
func (self *FakeGammaVenue) Wires() []int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.wires)
}

// Lists address in the book, which a withdrawal must name.
func (self *FakeGammaVenue) AllowAddress(address computeservice.GammaAccountId) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.addresses, address) {
		self.addresses = append(self.addresses, address)
	}
}

// Sells TAO at nanoUsdPerTao from now on, or at the chain's feed plus the spread again where it is 0.
func (self *FakeGammaVenue) SetPrice(nanoUsdPerTao int64) error {
	if nanoUsdPerTao < 0 {
		return fmt.Errorf("%w: a price is not negative", ErrFakeGammaInvalid)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.priceNanoUsd = nanoUsdPerTao
	return nil
}

// The USD and TAO it holds, in nano-USD and rao.
func (self *FakeGammaVenue) Balances() (nanoUsd int64, taoRao uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.nanoUsd, self.taoRao
}

// Every filled buy, in order, copies.
func (self *FakeGammaVenue) Orders() []*FakeGammaOrder {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	orders := make([]*FakeGammaOrder, len(self.orders))
	for i, order := range self.orders {
		copied := *order
		orders[i] = &copied
	}
	return orders
}

// Every withdrawal taken, in order, copies.
func (self *FakeGammaVenue) Withdrawals() []*FakeGammaWithdrawal {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	withdrawals := make([]*FakeGammaWithdrawal, len(self.withdrawals))
	for i, withdrawal := range self.withdrawals {
		copied := *withdrawal
		withdrawals[i] = &copied
	}
	return withdrawals
}

// The price a TAO sells at now.
func (self *FakeGammaVenue) price() int64 {
	set := func() int64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.priceNanoUsd
	}()
	if 0 < set {
		return set
	}
	feed := self.chain.feedNow()
	return int64(min(fakeGammaMulDiv(feed, 10_000+self.chain.settings.VenueSpreadBasisPoints, 10_000), math.MaxInt64))
}

// Whether the venue refuses a call now, and records the call where it does.
func (self *FakeGammaVenue) refuses(ctx context.Context, call *FakeGammaCall) error {
	self.chain.stateLock.Lock()
	defer self.chain.stateLock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.chain.actWithLock(FakeGammaFaultVenueClosed) {
		return self.chain.recordWithLock(call, ErrFakeGammaVenueClosed)
	}
	return nil
}

func (self *FakeGammaVenue) record(call *FakeGammaCall, err error) error {
	self.chain.stateLock.Lock()
	defer self.chain.stateLock.Unlock()
	if err == nil && self.chain.actWithLock(FakeGammaFaultVenueAnswerLost) {
		err = ErrFakeGammaVenueAnswerLost
	}
	return self.chain.recordWithLock(call, err)
}

// Buys TAO for amountNanoUsd, its fee included.
func (self *FakeGammaVenue) Buy(ctx context.Context, amountNanoUsd int64) (*FakeGammaOrder, error) {
	call := &FakeGammaCall{Method: "venue.buy"}
	if err := self.refuses(ctx, call); err != nil {
		return nil, err
	}
	price := self.price()
	order, err := func() (*FakeGammaOrder, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if amountNanoUsd <= 0 || self.nanoUsd < amountNanoUsd {
			return nil, fmt.Errorf("%w: it holds %d nano-USD of %d", ErrFakeGammaVenueRefused, self.nanoUsd, amountNanoUsd)
		}
		fee := int64(fakeGammaMulDiv(uint64(amountNanoUsd), self.chain.settings.VenueFeeBasisPoints, 10_000))
		taoRao := fakeGammaMulDiv(uint64(amountNanoUsd-fee), computeservice.GammaRaoPerTao, uint64(price))
		if taoRao == 0 || math.MaxInt64 < taoRao {
			return nil, fmt.Errorf("%w: %d nano-USD buys no TAO", ErrFakeGammaVenueRefused, amountNanoUsd)
		}
		order := &FakeGammaOrder{Id: fmt.Sprintf("prime-order-%06d", len(self.orders)+1), Time: self.chain.clock.Now(),
			AmountNanoUsd: amountNanoUsd, TaoRao: taoRao, PriceNanoUsd: price, FeeNanoUsd: fee}
		self.orders = append(self.orders, order)
		self.nanoUsd -= amountNanoUsd
		self.taoRao += taoRao
		copied := *order
		return &copied, nil
	}()
	if order != nil {
		call.Ref = order.Id
	}
	if err := self.record(call, err); err != nil {
		return nil, err
	}
	return order, nil
}

// Withdraws taoRao to an address the book lists: a transfer from the venue's wallet, in the next block.
func (self *FakeGammaVenue) Withdraw(ctx context.Context, taoRao uint64, to computeservice.GammaAccountId) (*FakeGammaWithdrawal, error) {
	call := &FakeGammaCall{Method: "venue.withdraw", Account: to}
	if err := self.refuses(ctx, call); err != nil {
		return nil, err
	}
	withdrawal, err := func() (*FakeGammaWithdrawal, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if taoRao == 0 || self.taoRao < taoRao {
			return nil, fmt.Errorf("%w: it holds %d rao of %d", ErrFakeGammaVenueRefused, self.taoRao, taoRao)
		}
		if !slices.Contains(self.addresses, to) {
			return nil, fmt.Errorf("%w: its address book does not list %s", ErrFakeGammaVenueRefused, to)
		}
		withdrawal := &FakeGammaWithdrawal{Id: fmt.Sprintf("prime-withdrawal-%06d", len(self.withdrawals)+1), Time: self.chain.clock.Now(),
			To: to, TaoRao: taoRao}
		self.withdrawals = append(self.withdrawals, withdrawal)
		self.taoRao -= taoRao
		return withdrawal, nil
	}()
	if err == nil {
		call.Ref = withdrawal.Id
		if !self.chain.act(FakeGammaFaultWithdrawalHeld) {
			self.send(withdrawal)
		}
	}
	if err := self.record(call, err); err != nil {
		return nil, err
	}
	return self.withdrawal(withdrawal.Id), nil
}

// Sends every withdrawal the venue still holds, and holds none it takes from now on.
func (self *FakeGammaVenue) Release() int {
	self.chain.Disarm(FakeGammaFaultWithdrawalHeld)
	held := func() []*FakeGammaWithdrawal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := []*FakeGammaWithdrawal{}
		for _, withdrawal := range self.withdrawals {
			if withdrawal.Hash == (computeservice.GammaHash{}) {
				held = append(held, withdrawal)
			}
		}
		return held
	}()
	for _, withdrawal := range held {
		self.send(withdrawal)
	}
	return len(held)
}

// Puts withdrawal's transfer in the chain's pool, from a wallet that holds just what it sends.
func (self *FakeGammaVenue) send(withdrawal *FakeGammaWithdrawal) {
	self.chain.Endow(self.wallet, withdrawal.TaoRao)
	hash := func() computeservice.GammaHash {
		self.chain.stateLock.Lock()
		defer self.chain.stateLock.Unlock()
		return self.chain.takeWithLock(fakeGammaTransfer(self.wallet, withdrawal.To, withdrawal.TaoRao))
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	withdrawal.Hash = hash
}

// The withdrawal by its id, a copy.
func (self *FakeGammaVenue) withdrawal(id string) *FakeGammaWithdrawal {
	for _, withdrawal := range self.Withdrawals() {
		if withdrawal.Id == id {
			return withdrawal
		}
	}
	return nil
}

// The feed's price at the best block.
func (self *FakeGammaChain) feedNow() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.states[len(self.states)-1].feed.unitsPerTao
}

func (self *FakeGammaChain) act(fault FakeGammaFault) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.actWithLock(fault)
}

// ----- prices -----

// The TAO/USD price from a time after the recording starts.
type FakeGammaPricePoint struct {
	Offset time.Duration
	// In gamma units, nano-USD, a TAO.
	UnitsPerTao uint64
}

// Prices of TAO over time, in the order of their offsets.
type FakeGammaPriceRecording struct {
	Points []*FakeGammaPricePoint
}

// What a synthetic recording is drawn by (QD-702).
type FakeGammaPriceRecordingSettings struct {
	// What the steps are drawn from.
	Seed string
	// The price it starts at, in units a TAO: $400.
	StartUnitsPerTao uint64
	// How long it runs and how far apart its points are: a week by the hour.
	Duration time.Duration
	Interval time.Duration
	// The most a step moves the price, in basis points: 150. A week of hours then ends within a few tens of percent.
	StepMaxBasisPoints uint64
}

// The defaults, the only place one is set.
func DefaultFakeGammaPriceRecordingSettings() *FakeGammaPriceRecordingSettings {
	return &FakeGammaPriceRecordingSettings{
		Seed:               "computetest fake gamma prices",
		StartUnitsPerTao:   400 * computeservice.GammaUnitsPerGamma,
		Duration:           7 * 24 * time.Hour,
		Interval:           time.Hour,
		StepMaxBasisPoints: 150,
	}
}

// A synthetic walk of the price, the same for the same settings. nil takes the defaults.
func NewFakeGammaPriceRecording(settings *FakeGammaPriceRecordingSettings) (*FakeGammaPriceRecording, error) {
	if settings == nil {
		settings = DefaultFakeGammaPriceRecordingSettings()
	}
	if settings.StartUnitsPerTao == 0 || settings.Duration <= 0 || settings.Interval <= 0 || 10_000 <= settings.StepMaxBasisPoints {
		return nil, fmt.Errorf("%w: a recording needs a price, a duration, an interval and a step under 100%%", ErrFakeGammaInvalid)
	}
	stream := newFakeStream(settings.Seed, "gamma prices")
	recording := &FakeGammaPriceRecording{Points: []*FakeGammaPricePoint{}}
	price := settings.StartUnitsPerTao
	span := new(big.Int).SetUint64(2*settings.StepMaxBasisPoints + 1)
	draw := make([]byte, 8)
	for offset := time.Duration(0); offset <= settings.Duration; offset += settings.Interval {
		recording.Points = append(recording.Points, &FakeGammaPricePoint{Offset: offset, UnitsPerTao: price})
		if _, err := stream.Read(draw); err != nil {
			return nil, err
		}
		step := new(big.Int).Mod(new(big.Int).SetBytes(draw), span).Uint64()
		price = max(1, fakeGammaMulDiv(price, 10_000-settings.StepMaxBasisPoints+step, 10_000))
	}
	return recording, nil
}

// Plays recording from the next block on, in place of any recording playing: the feed takes each point's price at the
// first block at or past its offset, and so does the venue where no price is set at it.
func (self *FakeGammaChain) Play(recording *FakeGammaPriceRecording) error {
	if recording == nil || len(recording.Points) == 0 {
		return fmt.Errorf("%w: a recording has a price", ErrFakeGammaInvalid)
	}
	points := make([]*FakeGammaPricePoint, len(recording.Points))
	for i, point := range recording.Points {
		if point == nil || point.UnitsPerTao == 0 || point.Offset < 0 || (0 < i && point.Offset < points[i-1].Offset) {
			return fmt.Errorf("%w: a recording's prices are positive and in order", ErrFakeGammaInvalid)
		}
		copied := *point
		points[i] = &copied
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.recording = &FakeGammaPriceRecording{Points: points}
	self.recordedCount = 0
	self.recordedFrom = self.best + 1
	return nil
}

// The block the next recorded price is due at, 0 for none.
func (self *FakeGammaChain) recordedBlockWithLock() uint64 {
	if self.recording == nil || len(self.recording.Points) <= self.recordedCount {
		return 0
	}
	offset := self.recording.Points[self.recordedCount].Offset
	return self.recordedFrom + uint64((offset+self.settings.BlockInterval-1)/self.settings.BlockInterval)
}

// Feeds the last recorded price due by block.
func (self *FakeGammaChain) playWithLock(block uint64) {
	unitsPerTao := uint64(0)
	for due := self.recordedBlockWithLock(); due != 0 && due <= block; due = self.recordedBlockWithLock() {
		unitsPerTao = self.recording.Points[self.recordedCount].UnitsPerTao
		self.recordedCount += 1
	}
	if 0 < unitsPerTao {
		self.setPriceWithLock(block, unitsPerTao)
	}
}

// ----- the operator's host -----

// What the operator's host runs a sitting by (QD-702).
type FakeGammaSittingSettings struct {
	// How far under the simulation a mint's least gamma is, in basis points: 100.
	SlippageBasisPoints uint64
	// How far over the simulated value the deposit's daily cap is, in basis points: 200, so the spend that empties the
	// deposit fits it.
	CapMarginBasisPoints uint64
}

// The defaults, the only place one is set.
func DefaultFakeGammaSittingSettings() *FakeGammaSittingSettings {
	return &FakeGammaSittingSettings{SlippageBasisPoints: 100, CapMarginBasisPoints: 200}
}

// One top-up's host: it buys at the venue, withdraws to the mint coldkey, mints and spends, adding the blocks each wait
// takes. One sitting serves one GammaOperatorTopup.
type FakeGammaSitting struct {
	chain    *FakeGammaChain
	settings *FakeGammaSittingSettings
	// The payment every step is recorded under.
	paymentId sidecar.Id

	stateLock sync.Mutex
	taoRao    uint64
	mintUnits uint64
	withdrawn *FakeGammaWithdrawal
	prepared  []model.ComputeGammaOpKind
	signed    []model.ComputeGammaOpKind
	onSigned  func(kind model.ComputeGammaOpKind)
}

// A sitting under paymentId, which the operator draws before the first step. nil settings take the defaults.
func (self *FakeGammaChain) NewSitting(paymentId sidecar.Id, settings *FakeGammaSittingSettings) *FakeGammaSitting {
	if settings == nil {
		settings = DefaultFakeGammaSittingSettings()
	}
	return &FakeGammaSitting{chain: self, settings: settings, paymentId: paymentId}
}

// Calls listener once each step's order or extrinsic is accepted and before its wait: where a test sets the chain stop
// against a signature already made.
func (self *FakeGammaSitting) OnSigned(listener func(kind model.ComputeGammaOpKind)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.onSigned = listener
}

// The steps prepared, in order.
func (self *FakeGammaSitting) Prepared() []model.ComputeGammaOpKind {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.prepared)
}

// The steps signed, in order: those the venue or the chain was asked for, answered or not.
func (self *FakeGammaSitting) Signed() []model.ComputeGammaOpKind {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.signed)
}

func (self *FakeGammaSitting) signedStep(kind model.ComputeGammaOpKind) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signed = append(self.signed, kind)
}

func (self *FakeGammaSitting) accepted(kind model.ComputeGammaOpKind) {
	listener := func() func(kind model.ComputeGammaOpKind) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.onSigned
	}()
	if listener != nil {
		listener(kind)
	}
}

// One step ready to sign: a computeservice.GammaPrepareStep.
func (self *FakeGammaSitting) Prepare(ctx context.Context, triple computeservice.GammaProviderTriple, amountNanoUsd int64, kind model.ComputeGammaOpKind) (*computeservice.GammaPreparedStep, error) {
	provider, ok := computeservice.ComputeProviderCodeOf(triple.Provider)
	if !ok {
		return nil, fmt.Errorf("%w: no provider %s", ErrFakeGammaUnscripted, triple.Provider)
	}
	coldkey, err := func() (computeservice.GammaAccountId, error) {
		self.chain.stateLock.Lock()
		defer self.chain.stateLock.Unlock()
		return self.chain.coldkeyWithLock()
	}()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.prepared = append(self.prepared, kind)
	taoRao, mintUnits, withdrawn := self.taoRao, self.mintUnits, self.withdrawn
	self.stateLock.Unlock()

	step := &computeservice.GammaPreparedStep{Triple: triple, Kind: kind}
	op := &model.ComputeGammaOp{PaymentId: self.paymentId, Provider: int16(provider), Kind: kind}
	switch kind {
	case model.ComputeGammaOpBuy:
		// the operator simulates the mint the buy is for before it buys
		quote, _, err := self.quote(ctx, triple.Netuid, self.estimate(amountNanoUsd))
		if err != nil {
			return nil, err
		}
		step.Quote = quote
		step.Sign = func(ctx context.Context) (*model.ComputeGammaOp, error) {
			return self.buy(ctx, amountNanoUsd, op)
		}
	case model.ComputeGammaOpWithdrawal:
		step.MintColdkey = coldkey
		step.Sign = func(ctx context.Context) (*model.ComputeGammaOp, error) {
			return self.withdraw(ctx, taoRao, coldkey, op)
		}
	case model.ComputeGammaOpMint:
		if withdrawn == nil {
			return nil, fmt.Errorf("%w: no withdrawal reached the coldkey", ErrFakeGammaUnscripted)
		}
		mint, quote, err := self.mint(ctx, triple, coldkey, taoRao)
		if err != nil {
			return nil, err
		}
		step.MintColdkey, step.Quote = coldkey, quote
		step.Sign = func(ctx context.Context) (*model.ComputeGammaOp, error) {
			return self.sendMint(ctx, mint, coldkey, op)
		}
	case model.ComputeGammaOpSpend:
		spend := &computeservice.GammaSpend{Service: triple.ServiceHotkey, Netuid: triple.Netuid, Hotkey: triple.ApiKeyHotkey, AmountUnits: mintUnits}
		step.Spend = spend
		step.Sign = func(ctx context.Context) (*model.ComputeGammaOp, error) {
			return self.sendSpend(ctx, spend, op)
		}
	default:
		return nil, fmt.Errorf("%w: a top-up has no %s step", ErrFakeGammaUnscripted, kind)
	}
	return step, nil
}

// The TAO amountNanoUsd buys at the feed, for the quote before the buy.
func (self *FakeGammaSitting) estimate(amountNanoUsd int64) uint64 {
	return fakeGammaMulDiv(uint64(max(0, amountNanoUsd)), computeservice.GammaRaoPerTao, uint64(max(1, self.chain.Venue().price())))
}

// The feed and the simulation of minting taoRao, both at one finalized block.
func (self *FakeGammaSitting) quote(ctx context.Context, netuid uint32, taoRao uint64) (*computeservice.GammaMintQuote, *computeservice.GammaMintSimulation, error) {
	head, err := self.chain.FinalizedHead(ctx)
	if err != nil {
		return nil, nil, err
	}
	price, err := self.chain.TaoUsdPrice(ctx, head)
	if err != nil {
		return nil, nil, err
	}
	simulation, err := self.chain.SimulateMint(ctx, head, netuid, taoRao)
	if err != nil {
		return nil, nil, err
	}
	quote := &computeservice.GammaMintQuote{Head: head.Number, FeedBlock: price.FedAtBlock}
	if 0 < simulation.ValueUnits {
		// rounded up, so an impact past the bound never reads as at it
		lost := simulation.ValueUnits - min(simulation.ValueUnits, simulation.GammaUnits)
		impact := fakeGammaMulDiv(lost, 10_000, simulation.ValueUnits)
		if fakeGammaMulDiv(impact, simulation.ValueUnits, 10_000) < lost {
			impact += 1
		}
		quote.ImpactBasisPoints = int64(impact)
	}
	return quote, simulation, nil
}

func (self *FakeGammaSitting) buy(ctx context.Context, amountNanoUsd int64, op *model.ComputeGammaOp) (*model.ComputeGammaOp, error) {
	self.signedStep(op.Kind)
	order, err := self.chain.Venue().Buy(ctx, amountNanoUsd)
	if err != nil {
		return nil, err
	}
	self.accepted(op.Kind)
	self.stateLock.Lock()
	self.taoRao = order.TaoRao
	self.stateLock.Unlock()
	venue, taoRao := model.ComputeGammaVenuePrime, int64(order.TaoRao)
	op.Venue, op.VenueRef, op.TaoRao, op.AmountNanoUsd, op.PriceNanoUsd = &venue, &order.Id, &taoRao, &order.AmountNanoUsd, &order.PriceNanoUsd
	return self.done(op, nil, nil), nil
}

func (self *FakeGammaSitting) withdraw(ctx context.Context, taoRao uint64, coldkey computeservice.GammaAccountId, op *model.ComputeGammaOp) (*model.ComputeGammaOp, error) {
	self.signedStep(op.Kind)
	withdrawal, err := self.chain.Venue().Withdraw(ctx, taoRao, coldkey)
	if err != nil {
		return nil, err
	}
	self.accepted(op.Kind)
	if withdrawal.Hash == (computeservice.GammaHash{}) {
		return nil, fmt.Errorf("%w: %s", ErrFakeGammaWithdrawalHeld, withdrawal.Id)
	}
	block, extrinsic, err := self.chain.Finalize(ctx, withdrawal.Hash)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.withdrawn = withdrawal
	self.stateLock.Unlock()
	venue, rao := model.ComputeGammaVenuePrime, int64(taoRao)
	op.Venue, op.VenueRef, op.TaoRao, op.Coldkey = &venue, &withdrawal.Id, &rao, slices.Clone(coldkey[:])
	return self.done(op, block, extrinsic), nil
}

// The mint of what the withdrawal brought, less the fee, its minimum and its cap from the chain's own simulation.
func (self *FakeGammaSitting) mint(ctx context.Context, triple computeservice.GammaProviderTriple, coldkey computeservice.GammaAccountId, taoRao uint64) (*computeservice.GammaMint, *computeservice.GammaMintQuote, error) {
	head, err := self.chain.FinalizedHead(ctx)
	if err != nil {
		return nil, nil, err
	}
	account, err := self.chain.Account(ctx, head, coldkey)
	if err != nil {
		return nil, nil, err
	}
	fee := self.chain.settings.FeeRao
	if account.FreeRao <= fee {
		return nil, nil, fmt.Errorf("%w: the coldkey holds %d rao", ErrFakeGammaInvalid, account.FreeRao)
	}
	mintRao := min(taoRao, account.FreeRao-fee)
	quote, simulation, err := self.quote(ctx, triple.Netuid, mintRao)
	if err != nil {
		return nil, nil, err
	}
	capUnits := fakeGammaMulDiv(simulation.ValueUnits, 10_000+self.settings.CapMarginBasisPoints, 10_000)
	return &computeservice.GammaMint{Netuid: triple.Netuid, Hotkey: triple.ApiKeyHotkey, TaoRao: mintRao,
		MinGammaUnits:      fakeGammaMulDiv(simulation.GammaUnits, 10_000-min(10_000, self.settings.SlippageBasisPoints), 10_000),
		DailySpendCapUnits: &capUnits}, quote, nil
}

func (self *FakeGammaSitting) sendMint(ctx context.Context, mint *computeservice.GammaMint, coldkey computeservice.GammaAccountId, op *model.ComputeGammaOp) (*model.ComputeGammaOp, error) {
	self.signedStep(op.Kind)
	hash, err := self.chain.Mint(ctx, mint)
	if err != nil {
		return nil, err
	}
	self.accepted(op.Kind)
	block, extrinsic, err := self.chain.Finalize(ctx, hash)
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(block.Events, func(event *computeservice.GammaEvent) bool {
		return event.Kind == computeservice.GammaEventMinted && event.ExtrinsicIndex == int64(extrinsic.Index)
	})
	if index < 0 {
		return nil, fmt.Errorf("%w: the mint left no event", ErrFakeGammaFailed)
	}
	units := block.Events[index].GammaUnits
	self.stateLock.Lock()
	self.mintUnits = units
	self.stateLock.Unlock()
	taoRao, gammaUnits, netuid := int64(mint.TaoRao), int64(units), int32(mint.Netuid)
	op.TaoRao, op.GammaUnits, op.Netuid = &taoRao, &gammaUnits, &netuid
	op.Hotkey, op.Coldkey = slices.Clone(mint.Hotkey[:]), slices.Clone(coldkey[:])
	return self.done(op, block, extrinsic), nil
}

func (self *FakeGammaSitting) sendSpend(ctx context.Context, spend *computeservice.GammaSpend, op *model.ComputeGammaOp) (*model.ComputeGammaOp, error) {
	self.signedStep(op.Kind)
	hash, err := self.chain.Spend(ctx, spend)
	if err != nil {
		return nil, err
	}
	self.accepted(op.Kind)
	block, extrinsic, err := self.chain.Finalize(ctx, hash)
	if err != nil {
		return nil, err
	}
	gammaUnits, netuid := int64(spend.AmountUnits), int32(spend.Netuid)
	op.GammaUnits, op.Netuid = &gammaUnits, &netuid
	op.Hotkey, op.Service = slices.Clone(spend.Hotkey[:]), slices.Clone(spend.Service[:])
	return self.done(op, block, extrinsic), nil
}

// The step's record: a new id, the clock's time, and the finalized block that holds its extrinsic.
func (self *FakeGammaSitting) done(op *model.ComputeGammaOp, block *computeservice.GammaBlock, extrinsic *computeservice.GammaExtrinsic) *model.ComputeGammaOp {
	op.OpId = sidecar.NewId()
	op.OpTime = self.chain.clock.Now()
	if block != nil {
		number := int64(block.Ref.Number)
		op.BlockNumber, op.ExtrinsicHash = &number, slices.Clone(extrinsic.Hash[:])
	}
	return op
}
