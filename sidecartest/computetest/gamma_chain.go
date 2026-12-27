// FakeGammaChain: Subtensor as URnetwork's treasury reads and writes it (DESIGN-COMPUTE §10.2, §10.4; INTEGRATION.md
// 10.8 item 5; PAY-5, PAY-7, TEEP-11): a computeservice.GammaChain in process, with the parties around it that a top-up
// meets.
//
//	gamma_chain.go    the chain: finalized blocks with their events and extrinsics, deposits with their daily caps,
//	                  GammaSpent, accounts and nonces, the TAO/USD feed, a mint's simulation, and the three writes
//	gamma_venue.go    FakeGammaVenue, Coinbase Prime as the operator uses it; FakeGammaPriceRecording, a week of prices
//	                  the feed and the venue play; and FakeGammaSitting, the operator's host, whose Prepare is a
//	                  computeservice.GammaPrepareStep
//	gamma_service.go  FakeGammaService, a provider's service on its subnet: what finalized spends credited, the calls
//	                  it charged, the bill it exports a UTC day, and the inference fakes whose balance it keeps
//
// How a test uses it. NewFakeGammaChain takes the world's clock. Configure reads the world's compute_gamma.yml, so the
// chain holds the mint coldkey and each provider's K_P, opens each provider's service and lists the coldkey at the
// venue. NewSitting's Prepare goes to computeservice.GammaOperatorTopup, and WalletCounts to
// computeservice.NewComputeChainWatch. A service's BilledUsage is the reconciler's ComputeProviderBilling.
//
// Blocks. Nothing here moves by itself: Advance adds blocks, CatchUp adds those the clock's time asks for, and a
// sitting adds those its waits take. The finalized head trails the best block by FinalityLagBlocks, and every read is of
// finalized state, as the interface has it. A submitted extrinsic enters the next block. A week is 50,400 blocks: an empty
// one is not stored, so CatchUp over a week costs what happened in it.
//
// Rules the chain keeps, as runtime 493 does (server/controller/gamma_chain.go reads the same ones): a write is judged
// before it is taken, so one that would fail is refused with the module's error and never enters a block; a mint takes
// the feed's accepted price, which falls at once and rises at most 2% an hour, refuses a feed older than 300 blocks,
// less than 0.1 gamma, or less than its own minimum; only a deposit's hotkey spends it, within its balance and its
// daily cap's bucket, at a service of its subnet; each signer's nonce counts its extrinsics.
//
// Faults (FakeGammaFault) are armed for a count of acts or until disarmed, and Acted counts each where it acted, so a
// test holds that the fault it armed was met. A call the test did not script, a subnet nobody opened or an account
// whose key the test never gave, fails with ErrFakeGammaUnscripted and is kept in Unscripted.
//
// Not here: the signatures and the codec. The chain never sees an encoded extrinsic, so nothing of server's reader is
// tested against it: server's own tests hold that against recorded metadata. A reorg of finalized blocks cannot
// happen, and one of unfinalized blocks is never seen through the interface, so the fake makes none; an extrinsic
// that a reorg would lose is FakeGammaFaultDropped's.
//
// Every account, hash and id is synthetic and drawn from the seed. Safe for concurrent use.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
)

var (
	// The test scripted nothing for this call: a subnet not opened, an account whose key the fake does not hold.
	ErrFakeGammaUnscripted = errors.New("computetest: the fake gamma chain was not scripted for this call")
	// The node does not answer (FakeGammaFaultNodeDown).
	ErrFakeGammaNodeDown = errors.New("computetest: the fake gamma chain's node does not answer")
	// The node took the write and its answer never came (FakeGammaFaultAnswerLost): the extrinsic is on its way.
	ErrFakeGammaAnswerLost = errors.New("computetest: the fake gamma chain's answer was lost")
	// The runtime's calls, events or storage are not the reviewed ones (UpgradeRuntime).
	ErrFakeGammaRuntimeChanged = errors.New("computetest: the fake gamma chain's runtime is not a reviewed one")
	// A block past the finalized head, or before the first.
	ErrFakeGammaNoBlock = errors.New("computetest: the fake gamma chain has no such finalized block")
	// The chain's validation refused the write, which names the module's error.
	ErrFakeGammaRefused = errors.New("computetest: the fake gamma chain refused the extrinsic")
	// The extrinsic is in no finalized block (FakeGammaFaultDropped).
	ErrFakeGammaNotIncluded = errors.New("computetest: the fake gamma chain included no such extrinsic")
	// The extrinsic is in a block and failed there (FakeGammaFaultFailed): its nonce is spent and nothing else.
	ErrFakeGammaFailed = errors.New("computetest: the fake gamma chain's extrinsic failed in its block")
	// Settings, a fault or an amount the fake cannot run under.
	ErrFakeGammaInvalid = errors.New("computetest: the fake gamma chain cannot do that")
)

// The module errors the chain refuses with, as SubtensorModule names them: identifiers.
const (
	FakeGammaErrorPriceStale     = "GammaPriceStale"
	FakeGammaErrorMintTooSmall   = "GammaMintTooSmall"
	FakeGammaErrorSlippage       = "GammaSlippageTooHigh"
	FakeGammaErrorBalanceTao     = "NotEnoughBalanceToStake"
	FakeGammaErrorNoDeposit      = "GammaDepositNotFound"
	FakeGammaErrorAmount         = "GammaInvalidAmount"
	FakeGammaErrorBalance        = "GammaInsufficientBalance"
	FakeGammaErrorCapTooLow      = "GammaDailySpendCapTooLow"
	FakeGammaErrorCapExceeded    = "GammaDailySpendCapExceeded"
	FakeGammaErrorServiceUnknown = "GammaServiceNotRegistered"
)

// A fault the test arms. Identifiers.
type FakeGammaFault string

const (
	// Every read and write refuses with ErrFakeGammaNodeDown; acts once a call.
	FakeGammaFaultNodeDown FakeGammaFault = "node_down"
	// A write is taken and will be mined, and its answer is ErrFakeGammaAnswerLost; acts once a write.
	FakeGammaFaultAnswerLost FakeGammaFault = "answer_lost"
	// A write is answered with its hash and never mined, its nonce unspent; acts once a write.
	FakeGammaFaultDropped FakeGammaFault = "dropped"
	// A write is mined and fails in its block, its nonce spent; acts once a write.
	FakeGammaFaultFailed FakeGammaFault = "failed"
	// The TAO/USD feed is not renewed while armed; acts once for each price read, simulation or mint that met a feed
	// past its age. A count is refused: a feed stops until it is disarmed.
	FakeGammaFaultFeedStopped FakeGammaFault = "feed_stopped"
	// A finalized spend is not credited at its service; acts once a spend.
	FakeGammaFaultUncredited FakeGammaFault = "uncredited"
	// The venue takes no buy and no withdrawal; acts once a refused call.
	FakeGammaFaultVenueClosed FakeGammaFault = "venue_closed"
	// The venue fills the buy or takes the withdrawal, and its answer is lost; acts once a call.
	FakeGammaFaultVenueAnswerLost FakeGammaFault = "venue_answer_lost"
	// The venue takes a withdrawal and sends nothing until Release; acts once a withdrawal.
	FakeGammaFaultWithdrawalHeld FakeGammaFault = "withdrawal_held"
	// UpgradeRuntime's changed runtime, which is not armed: Acted counts each call it refused.
	FakeGammaFaultRuntimeChanged FakeGammaFault = "runtime_changed"
)

// The faults Arm takes.
var fakeGammaArmedFaults = []FakeGammaFault{
	FakeGammaFaultNodeDown, FakeGammaFaultAnswerLost, FakeGammaFaultDropped, FakeGammaFaultFailed, FakeGammaFaultFeedStopped,
	FakeGammaFaultUncredited, FakeGammaFaultVenueClosed, FakeGammaFaultVenueAnswerLost, FakeGammaFaultWithdrawalHeld,
}

// The fake chain's settings (QD-702): the chain's own limits and what a run starts from.
type FakeGammaChainSettings struct {
	// What hashes, ids and accounts are drawn from.
	Seed string
	// The runtime it starts on, a reviewed one: 493.
	SpecVersion uint32
	// The first block, the finalized head when the chain starts: 1,000.
	StartBlock uint64
	// A block's time: 12 seconds.
	BlockInterval time.Duration
	// How many blocks the finalized head trails the best one: 2.
	FinalityLagBlocks uint64
	// The feed's price when the chain starts, in gamma units, nano-USD, a TAO: $400.
	StartUnitsPerTao uint64
	// How often the feed is renewed, in blocks: 25, five minutes.
	FeedIntervalBlocks uint64
	// The oldest feed a mint takes, in blocks: 300.
	FeedMaxAgeBlocks uint64
	// How fast the accepted price rises toward the feed's, in basis points an hour of what it rose from: 200.
	PriceRiseBasisPointsPerHour uint64
	// The least gamma a mint gives and a spend short of the whole deposit takes, in units: 0.1 gamma.
	MintMinUnits  uint64
	SpendMinUnits uint64
	// How many blocks a daily spend cap takes to refill: 7,200, a day.
	CapRefillBlocks uint64
	// Each subnet's pool, in rao of TAO: a mint of t rao into a pool of p gives p/(p+t) of its value. 1,000,000 TAO, so
	// $5,000 costs about 0.1 basis points.
	PoolTaoRao uint64
	// Alpha rao a rao of TAO buys, for the alpha a mint reports: 20.
	AlphaPerTao uint64
	// A coldkey extrinsic's fee, in rao: 0.0002 TAO. A spend is free, since a hotkey holds no TAO.
	FeeRao uint64

	// The venue's fee on a buy, in basis points: 10.
	VenueFeeBasisPoints uint64
	// How far above the feed the venue sells TAO, in basis points: 5.
	VenueSpreadBasisPoints uint64
}

// The defaults, the only place one is set.
func DefaultFakeGammaChainSettings() *FakeGammaChainSettings {
	return &FakeGammaChainSettings{
		Seed:                        "computetest fake gamma chain",
		SpecVersion:                 493,
		StartBlock:                  1_000,
		BlockInterval:               12 * time.Second,
		FinalityLagBlocks:           2,
		StartUnitsPerTao:            400 * computeservice.GammaUnitsPerGamma,
		FeedIntervalBlocks:          25,
		FeedMaxAgeBlocks:            300,
		PriceRiseBasisPointsPerHour: 200,
		MintMinUnits:                100_000_000,
		SpendMinUnits:               100_000_000,
		CapRefillBlocks:             7_200,
		PoolTaoRao:                  1_000_000 * computeservice.GammaRaoPerTao,
		AlphaPerTao:                 20,
		FeeRao:                      200_000,
		VenueFeeBasisPoints:         10,
		VenueSpreadBasisPoints:      5,
	}
}

// Refuses settings no chain runs under.
func (self *FakeGammaChainSettings) validate() error {
	if self.Seed == "" || self.SpecVersion == 0 || self.StartBlock == 0 || self.BlockInterval <= 0 || self.StartUnitsPerTao == 0 ||
		self.FeedIntervalBlocks == 0 || self.FeedMaxAgeBlocks == 0 || self.CapRefillBlocks == 0 || self.PoolTaoRao == 0 ||
		10_000 <= self.VenueFeeBasisPoints {
		return fmt.Errorf("%w: a seed, a runtime, a first block, an interval, a price, a feed, a refill and a pool are positive", ErrFakeGammaInvalid)
	}
	return nil
}

// One call the fake was asked, in order: a read or write of the chain, or of the venue (Method "venue.buy" and
// "venue.withdraw").
type FakeGammaCall struct {
	Time   time.Time
	Method string
	// The finalized head when it was asked.
	Head uint64
	// What a write named, by kind.
	Mint     *computeservice.GammaMint
	Spend    *computeservice.GammaSpend
	CapUnits *uint64
	// The subnet and account a read named, where it names one.
	Netuid  uint32
	Account computeservice.GammaAccountId
	// A write's extrinsic, zero for none.
	Hash computeservice.GammaHash
	// The venue's order or withdrawal id.
	Ref string
	// What it was refused with; nil for an answer.
	Err error
}

// A deposit's place.
type fakeGammaDepositKey struct {
	netuid uint32
	hotkey computeservice.GammaAccountId
}

// GammaSpent's place.
type fakeGammaSpentKey struct {
	netuid  uint32
	service computeservice.GammaAccountId
	hotkey  computeservice.GammaAccountId
}

// The feed as of a block. fedAt is its last renewal before it stopped; running renews it every FeedIntervalBlocks.
type fakeGammaFeed struct {
	unitsPerTao uint64
	// the accepted price rises from this, set at riseBlock, toward unitsPerTao
	riseFrom  uint64
	riseBlock uint64
	fedAt     uint64
	running   bool
}

// The chain's state from block on, until the next version. Its maps hold values, so a copy shares nothing that changes.
type fakeGammaState struct {
	block       uint64
	specVersion uint32
	reviewed    bool
	feed        fakeGammaFeed
	keyDeposits map[fakeGammaDepositKey]computeservice.GammaDeposit
	keySpent    map[fakeGammaSpentKey]uint64
	accounts    map[computeservice.GammaAccountId]computeservice.GammaAccount
}

func (self *fakeGammaState) copyAt(block uint64) *fakeGammaState {
	copied := *self
	copied.block = block
	copied.keyDeposits = maps.Clone(self.keyDeposits)
	copied.keySpent = maps.Clone(self.keySpent)
	copied.accounts = maps.Clone(self.accounts)
	return &copied
}

// An extrinsic the node took, waiting for a block.
type fakeGammaPending struct {
	hash   computeservice.GammaHash
	signer computeservice.GammaAccountId
	call   string
	feeRao uint64
	fails  bool
	// its effect on the block's state: its events, or the module error it fails with
	apply func(state *fakeGammaState, block uint64) ([]*computeservice.GammaEvent, string)
}

// Where a mined extrinsic is, and why it failed there.
type fakeGammaMined struct {
	block  uint64
	index  int
	failed string
}

// An armed fault: how many acts are left, or every one until it is disarmed.
type fakeGammaArmed struct {
	remaining int
	standing  bool
}

// The chain (see the file header). Safe for concurrent use.
type FakeGammaChain struct {
	settings *FakeGammaChainSettings
	clock    sidecar.Clock
	// the clock when the chain started, at StartBlock
	startTime time.Time
	venue     *FakeGammaVenue

	stateLock sync.Mutex
	best      uint64
	finalized uint64
	states    []*fakeGammaState
	// the blocks something happened in
	numberBlocks map[uint64]*computeservice.GammaBlock
	hashMined    map[computeservice.GammaHash]*fakeGammaMined
	pending      []*fakeGammaPending
	writeCount   uint64
	// each open subnet's pool, in rao, and its services
	netuidPoolRao map[uint32]uint64
	services      []*FakeGammaService
	coldkey       *computeservice.GammaAccountId
	hotkeys       map[computeservice.GammaAccountId]bool
	recording     *FakeGammaPriceRecording
	recordedCount int
	recordedFrom  uint64

	faultArmed map[FakeGammaFault]*fakeGammaArmed
	faultActed map[FakeGammaFault]int
	calls      []*FakeGammaCall
}

var _ computeservice.GammaChain = (*FakeGammaChain)(nil)

// A chain at StartBlock on clock, with nothing in it: no key, subnet, deposit or TAO.
func NewFakeGammaChain(settings *FakeGammaChainSettings, clock sidecar.Clock) (*FakeGammaChain, error) {
	if settings == nil {
		settings = DefaultFakeGammaChainSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	if clock == nil {
		return nil, fmt.Errorf("%w: a chain needs a clock", ErrFakeGammaInvalid)
	}
	chain := &FakeGammaChain{
		settings:  settings,
		clock:     clock,
		startTime: clock.Now(),
		best:      settings.StartBlock,
		finalized: settings.StartBlock,
		states: []*fakeGammaState{{
			block:       settings.StartBlock,
			specVersion: settings.SpecVersion,
			reviewed:    true,
			feed: fakeGammaFeed{unitsPerTao: settings.StartUnitsPerTao, riseFrom: settings.StartUnitsPerTao,
				riseBlock: settings.StartBlock, fedAt: settings.StartBlock, running: true},
			keyDeposits: map[fakeGammaDepositKey]computeservice.GammaDeposit{},
			keySpent:    map[fakeGammaSpentKey]uint64{},
			accounts:    map[computeservice.GammaAccountId]computeservice.GammaAccount{},
		}},
		numberBlocks:  map[uint64]*computeservice.GammaBlock{},
		hashMined:     map[computeservice.GammaHash]*fakeGammaMined{},
		netuidPoolRao: map[uint32]uint64{},
		hotkeys:       map[computeservice.GammaAccountId]bool{},
		faultArmed:    map[FakeGammaFault]*fakeGammaArmed{},
		faultActed:    map[FakeGammaFault]int{},
	}
	chain.venue = newFakeGammaVenue(chain)
	return chain, nil
}

// The settings it runs with.
func (self *FakeGammaChain) Settings() *FakeGammaChainSettings {
	return self.settings
}

// The venue the operator buys TAO at.
func (self *FakeGammaChain) Venue() *FakeGammaVenue {
	return self.venue
}

// A synthetic account of the chain's seed: a coldkey, hotkey or stranger a test names by label.
func (self *FakeGammaChain) SyntheticAccount(label string) computeservice.GammaAccountId {
	return computeservice.GammaAccountId(fakeBytes(self.settings.Seed, "account "+label, 32))
}

// Holds the mint coldkey, as the operator's host does: it signs mints and caps.
func (self *FakeGammaChain) HoldColdkey(coldkey computeservice.GammaAccountId) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.coldkey = &coldkey
}

// Holds hotkey, as a K_P's signer does: it signs its own deposit's spends.
func (self *FakeGammaChain) HoldHotkey(hotkey computeservice.GammaAccountId) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hotkeys[hotkey] = true
}

// Holds the keys config names, opens each gamma provider's service on its subnet, and lists the mint coldkey in the
// venue's address book: the whole of a compute_gamma.yml a world runs with.
func (self *FakeGammaChain) Configure(config *computeservice.GammaTreasuryConfig) error {
	if config == nil {
		return fmt.Errorf("%w: no configuration", ErrFakeGammaInvalid)
	}
	if coldkey, ok := config.MintColdkey(); ok {
		self.HoldColdkey(coldkey)
		self.venue.AllowAddress(coldkey)
	}
	for _, providerId := range config.Providers() {
		triple := config.Provider(providerId).Triple
		if triple == nil {
			continue
		}
		self.HoldHotkey(triple.ApiKeyHotkey)
		if _, err := self.OpenService(triple.Netuid, triple.ServiceHotkey); err != nil {
			return err
		}
	}
	return nil
}

// Opens service on netuid, whose gamma is on from now, or answers the one already open.
func (self *FakeGammaChain) OpenService(netuid uint32, service computeservice.GammaAccountId) (*FakeGammaService, error) {
	if netuid == 0 {
		return nil, fmt.Errorf("%w: subnet 0 has no gamma", ErrFakeGammaInvalid)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if opened := self.serviceWithLock(netuid, service); opened != nil {
		return opened, nil
	}
	if _, ok := self.netuidPoolRao[netuid]; !ok {
		self.netuidPoolRao[netuid] = self.settings.PoolTaoRao
	}
	opened := newFakeGammaService(self, netuid, service)
	self.services = append(self.services, opened)
	return opened, nil
}

// The service open at (netuid, hotkey), nil for none.
func (self *FakeGammaChain) Service(netuid uint32, hotkey computeservice.GammaAccountId) *FakeGammaService {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.serviceWithLock(netuid, hotkey)
}

func (self *FakeGammaChain) serviceWithLock(netuid uint32, hotkey computeservice.GammaAccountId) *FakeGammaService {
	for _, service := range self.services {
		if service.netuid == netuid && service.hotkey == hotkey {
			return service
		}
	}
	return nil
}

// Makes netuid's pool taoRao deep from now on, so a mint moves its price by what it takes of it: a thin pool is how a
// test meets the treasury's impact bound.
func (self *FakeGammaChain) SetPool(netuid uint32, taoRao uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.netuidPoolRao[netuid]; !ok || taoRao == 0 {
		return fmt.Errorf("%w: an open subnet's pool is positive", ErrFakeGammaInvalid)
	}
	self.netuidPoolRao[netuid] = taoRao
	return nil
}

// Gives account taoRao of free TAO in the next block, from nowhere: a balance the test starts with.
func (self *FakeGammaChain) Endow(account computeservice.GammaAccountId, taoRao uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.changeWithLock(self.best + 1)
	entry := state.accounts[account]
	entry.FreeRao += taoRao
	state.accounts[account] = entry
}

// Feeds unitsPerTao from the next block on. The accepted price falls to it at once, or rises to it over hours.
func (self *FakeGammaChain) SetPrice(unitsPerTao uint64) error {
	if unitsPerTao == 0 {
		return fmt.Errorf("%w: a price is positive", ErrFakeGammaInvalid)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.setPriceWithLock(self.best+1, unitsPerTao)
	return nil
}

func (self *FakeGammaChain) setPriceWithLock(block uint64, unitsPerTao uint64) {
	state := self.changeWithLock(block)
	state.feed.riseFrom = self.acceptedAt(&state.feed, block)
	state.feed.riseBlock = block
	state.feed.unitsPerTao = unitsPerTao
	if state.feed.running {
		state.feed.fedAt = block
	}
}

// Moves the chain to specVersion at its next block. reviewed says its Gamma calls, events and storage kept their
// shapes: where they did not, every read of a block from there on and every write refuses, as server's reader does.
func (self *FakeGammaChain) UpgradeRuntime(specVersion uint32, reviewed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.changeWithLock(self.best + 1)
	state.specVersion = specVersion
	state.reviewed = reviewed
}

// Arms fault for its next count acts, or for every one until Disarm where count is 0.
func (self *FakeGammaChain) Arm(fault FakeGammaFault, count int) error {
	if !slices.Contains(fakeGammaArmedFaults, fault) || count < 0 || (fault == FakeGammaFaultFeedStopped && count != 0) {
		return fmt.Errorf("%w: no fault %q for %d acts", ErrFakeGammaInvalid, fault, count)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.faultArmed[fault] = &fakeGammaArmed{remaining: count, standing: count == 0}
	if fault == FakeGammaFaultFeedStopped {
		self.setFeedRunningWithLock(false)
	}
	return nil
}

// Disarms fault, whatever acts it had left. What it did stays done.
func (self *FakeGammaChain) Disarm(fault FakeGammaFault) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.faultArmed, fault)
	if fault == FakeGammaFaultFeedStopped {
		self.setFeedRunningWithLock(true)
	}
}

// How many times fault acted.
func (self *FakeGammaChain) Acted(fault FakeGammaFault) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.faultActed[fault]
}

// Whether fault acts now, counted and spent where it does.
func (self *FakeGammaChain) actWithLock(fault FakeGammaFault) bool {
	armed := self.faultArmed[fault]
	if armed == nil {
		return false
	}
	if !armed.standing {
		armed.remaining -= 1
		if armed.remaining <= 0 {
			delete(self.faultArmed, fault)
		}
	}
	self.faultActed[fault] += 1
	return true
}

func (self *FakeGammaChain) setFeedRunningWithLock(running bool) {
	block := self.best + 1
	state := self.changeWithLock(block)
	if state.feed.running == running {
		return
	}
	if running {
		state.feed.fedAt = block
	} else {
		state.feed.fedAt = self.fedAt(&state.feed, self.best)
	}
	state.feed.running = running
}

// Every call, in order, copies.
func (self *FakeGammaChain) Calls() []*FakeGammaCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := make([]*FakeGammaCall, len(self.calls))
	for i, call := range self.calls {
		copied := *call
		calls[i] = &copied
	}
	return calls
}

// How many times method was asked, refused calls too.
func (self *FakeGammaChain) CallCount(method string) int {
	count := 0
	for _, call := range self.Calls() {
		if call.Method == method {
			count += 1
		}
	}
	return count
}

// The calls the test scripted nothing for, in order: none, in a test that scripted its world.
func (self *FakeGammaChain) Unscripted() []*FakeGammaCall {
	unscripted := []*FakeGammaCall{}
	for _, call := range self.Calls() {
		if errors.Is(call.Err, ErrFakeGammaUnscripted) {
			unscripted = append(unscripted, call)
		}
	}
	return unscripted
}

// Records call as asked now and answered err. The caller holds stateLock.
func (self *FakeGammaChain) recordWithLock(call *FakeGammaCall, err error) error {
	call.Time = self.clock.Now()
	call.Head = self.finalized
	call.Err = err
	self.calls = append(self.calls, call)
	return err
}

// ----- blocks -----

// A block's hash: of its number, so every run's is the same.
func (self *FakeGammaChain) blockHash(number uint64) computeservice.GammaHash {
	return computeservice.GammaHash(blake2b.Sum256([]byte(fmt.Sprintf("%s/block/%d", self.settings.Seed, number))))
}

// The state version block is read from. The caller holds stateLock.
func (self *FakeGammaChain) stateWithLock(block uint64) *fakeGammaState {
	index, found := slices.BinarySearchFunc(self.states, block, func(state *fakeGammaState, target uint64) int {
		switch {
		case state.block < target:
			return -1
		case target < state.block:
			return 1
		}
		return 0
	})
	if !found {
		index -= 1
	}
	return self.states[max(0, index)]
}

// The state from block on, which is the newest version or a new one after it: only the newest block changes.
func (self *FakeGammaChain) changeWithLock(block uint64) *fakeGammaState {
	last := self.states[len(self.states)-1]
	if block <= last.block {
		return last
	}
	state := last.copyAt(block)
	self.states = append(self.states, state)
	return state
}

// Adds count blocks, mining what the node holds into the first and playing the recorded prices the blocks reach, and
// moves the finalized head behind them, where each provider's service credits the spends it reads.
func (self *FakeGammaChain) Advance(count uint64) *computeservice.GammaBlockRef {
	if count == 0 {
		return self.head()
	}
	credits := func() []*fakeGammaCrediting {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		target := self.best + count
		for self.best < target {
			next := target
			if 0 < len(self.pending) {
				next = self.best + 1
			}
			if point := self.recordedBlockWithLock(); point != 0 && point <= next {
				next = max(point, self.best+1)
				self.playWithLock(next)
			}
			if 0 < len(self.pending) && next == self.best+1 {
				self.mineWithLock(next)
			}
			self.best = next
		}
		return self.finalizeWithLock()
	}()
	// a credit's listeners are the test's, so they run with no lock held
	for _, crediting := range credits {
		crediting.service.tell(crediting.credit)
	}
	return self.head()
}

// Adds the blocks the clock's time asks for since the chain started, none where waits already ran past it.
func (self *FakeGammaChain) CatchUp() *computeservice.GammaBlockRef {
	elapsed := self.clock.Now().Sub(self.startTime)
	if elapsed <= 0 {
		return self.head()
	}
	target := self.settings.StartBlock + uint64(elapsed/self.settings.BlockInterval)
	count := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if target <= self.best {
			return 0
		}
		return target - self.best
	}()
	return self.Advance(count)
}

// The finalized head, asked by no one: not a call of the log.
func (self *FakeGammaChain) head() *computeservice.GammaBlockRef {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &computeservice.GammaBlockRef{Number: self.finalized, Hash: self.blockHash(self.finalized)}
}

// Mines every waiting extrinsic into block, in the order the node took them.
func (self *FakeGammaChain) mineWithLock(block uint64) {
	specVersion := self.stateWithLock(block - 1).specVersion
	state := self.changeWithLock(block)
	mined := &computeservice.GammaBlock{
		Ref:         computeservice.GammaBlockRef{Number: block, Hash: self.blockHash(block)},
		SpecVersion: specVersion,
		Events:      []*computeservice.GammaEvent{},
		Extrinsics:  []*computeservice.GammaExtrinsic{},
	}
	for _, pending := range self.pending {
		index := len(mined.Extrinsics)
		signer := pending.signer
		mined.Extrinsics = append(mined.Extrinsics, &computeservice.GammaExtrinsic{Index: index, Hash: pending.hash, Signer: &signer, Call: pending.call})
		account := state.accounts[signer]
		account.Nonce += 1
		account.FreeRao -= min(account.FreeRao, pending.feeRao)
		state.accounts[signer] = account
		entry := &fakeGammaMined{block: block, index: index}
		self.hashMined[pending.hash] = entry
		if pending.fails {
			entry.failed = "other"
			continue
		}
		events, failed := pending.apply(state, block)
		if failed != "" {
			entry.failed = failed
			continue
		}
		for _, event := range events {
			event.Index = len(mined.Events)
			event.ExtrinsicIndex = int64(index)
			mined.Events = append(mined.Events, event)
		}
	}
	self.pending = nil
	self.numberBlocks[block] = mined
}

// A spend a service is about to credit, told to its listeners once the lock is free.
type fakeGammaCrediting struct {
	service *FakeGammaService
	credit  *FakeGammaCredit
}

// Moves the finalized head behind the best block and credits the spends it passed.
func (self *FakeGammaChain) finalizeWithLock() []*fakeGammaCrediting {
	creditings := []*fakeGammaCrediting{}
	if self.best < self.finalized+self.settings.FinalityLagBlocks {
		return creditings
	}
	before := self.finalized
	self.finalized = self.best - self.settings.FinalityLagBlocks
	numbers := []uint64{}
	for number := range self.numberBlocks {
		if before < number && number <= self.finalized {
			numbers = append(numbers, number)
		}
	}
	slices.Sort(numbers)
	for _, number := range numbers {
		block := self.numberBlocks[number]
		for _, event := range block.Events {
			if event.Kind != computeservice.GammaEventSpent {
				continue
			}
			service := self.serviceWithLock(event.Netuid, event.Service)
			if service == nil {
				continue
			}
			credit := &FakeGammaCredit{Hotkey: event.Hotkey, Units: event.GammaUnits, Block: number, Time: self.clock.Now()}
			if 0 <= event.ExtrinsicIndex && int(event.ExtrinsicIndex) < len(block.Extrinsics) {
				credit.Hash = block.Extrinsics[event.ExtrinsicIndex].Hash
			}
			if self.actWithLock(FakeGammaFaultUncredited) {
				service.miss(credit)
				continue
			}
			service.credit(credit)
			creditings = append(creditings, &fakeGammaCrediting{service: service, credit: credit})
		}
	}
	return creditings
}

// Adds blocks until hash's is finalized, as a caller waits for it: where it is, or ErrFakeGammaNotIncluded for one the
// chain lost and ErrFakeGammaFailed for one that failed in its block.
func (self *FakeGammaChain) Finalize(ctx context.Context, hash computeservice.GammaHash) (*computeservice.GammaBlock, *computeservice.GammaExtrinsic, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	mined := self.minedBlock(hash)
	if mined == nil {
		self.Advance(1 + self.settings.FinalityLagBlocks)
		mined = self.minedBlock(hash)
	}
	if mined == nil {
		return nil, nil, fmt.Errorf("%w: %s", ErrFakeGammaNotIncluded, hash.Hex())
	}
	// at the chain's start the finalized head stands until the best block is the lag past it, so one pass can fall short
	for head := self.head(); head.Number < mined.block; head = self.head() {
		self.Advance(mined.block - head.Number)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	block := self.copyBlockWithLock(mined.block)
	extrinsic := block.Extrinsics[mined.index]
	if mined.failed != "" {
		return block, extrinsic, fmt.Errorf("%w: %s", ErrFakeGammaFailed, mined.failed)
	}
	return block, extrinsic, nil
}

func (self *FakeGammaChain) minedBlock(hash computeservice.GammaHash) *fakeGammaMined {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	mined := self.hashMined[hash]
	if mined == nil {
		return nil
	}
	copied := *mined
	return &copied
}

// Signs and sends a transaction that no job of URnetwork's made, as a thief of from's key would: taoRao of its TAO to a
// stranger, or nothing but a remark where taoRao is 0. It is mined in the next block and spends from's nonce, which the
// wallet watch counts. Held here or not, from's key is the thief's.
func (self *FakeGammaChain) StrangeTransfer(from computeservice.GammaAccountId, to computeservice.GammaAccountId, taoRao uint64) (computeservice.GammaHash, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.freeWithLock(from) < taoRao {
		return computeservice.GammaHash{}, fmt.Errorf("%w: %s holds less than %d rao", ErrFakeGammaInvalid, from, taoRao)
	}
	if taoRao == 0 {
		return self.takeWithLock(&fakeGammaPending{signer: from, call: "System.remark",
			apply: func(state *fakeGammaState, block uint64) ([]*computeservice.GammaEvent, string) {
				return nil, ""
			}}), nil
	}
	return self.takeWithLock(fakeGammaTransfer(from, to, taoRao)), nil
}

// Balances.transfer of taoRao, from's nonce spent.
func fakeGammaTransfer(from computeservice.GammaAccountId, to computeservice.GammaAccountId, taoRao uint64) *fakeGammaPending {
	return &fakeGammaPending{signer: from, call: "Balances.transfer_keep_alive",
		apply: func(state *fakeGammaState, block uint64) ([]*computeservice.GammaEvent, string) {
			source := state.accounts[from]
			if source.FreeRao < taoRao {
				return nil, FakeGammaErrorBalanceTao
			}
			source.FreeRao -= taoRao
			state.accounts[from] = source
			target := state.accounts[to]
			target.FreeRao += taoRao
			state.accounts[to] = target
			return []*computeservice.GammaEvent{{Kind: computeservice.GammaEventTransfer, From: from, To: to, TaoRao: taoRao}}, ""
		}}
}

// Free TAO as the next block sees it. What an extrinsic still waiting will take is not counted: the chain judges at the
// head.
func (self *FakeGammaChain) freeWithLock(account computeservice.GammaAccountId) uint64 {
	return self.states[len(self.states)-1].accounts[account].FreeRao
}

// Takes an extrinsic into the pool under a new hash.
func (self *FakeGammaChain) takeWithLock(pending *fakeGammaPending) computeservice.GammaHash {
	self.writeCount += 1
	pending.hash = computeservice.GammaHash(blake2b.Sum256([]byte(fmt.Sprintf("%s/extrinsic/%d", self.settings.Seed, self.writeCount))))
	self.pending = append(self.pending, pending)
	return pending.hash
}

// ----- the feed -----

// The block the feed was last renewed at, as block reads it.
func (self *FakeGammaChain) fedAt(feed *fakeGammaFeed, block uint64) uint64 {
	if !feed.running || block <= feed.fedAt {
		return feed.fedAt
	}
	return block - (block-feed.fedAt)%self.settings.FeedIntervalBlocks
}

// The price a mint takes at block: the feed's, or what it has risen to toward it.
func (self *FakeGammaChain) acceptedAt(feed *fakeGammaFeed, block uint64) uint64 {
	if feed.unitsPerTao <= feed.riseFrom || block < feed.riseBlock {
		return min(feed.unitsPerTao, feed.riseFrom)
	}
	blocksPerHour := max(1, uint64(time.Hour/self.settings.BlockInterval))
	rise := new(big.Int).SetUint64(feed.riseFrom)
	rise.Mul(rise, new(big.Int).SetUint64(self.settings.PriceRiseBasisPointsPerHour))
	rise.Mul(rise, new(big.Int).SetUint64(block-feed.riseBlock))
	rise.Quo(rise, new(big.Int).SetUint64(10_000*blocksPerHour))
	if !rise.IsUint64() || feed.unitsPerTao-feed.riseFrom <= rise.Uint64() {
		return feed.unitsPerTao
	}
	return feed.riseFrom + rise.Uint64()
}

// The feed as block reads it, counted where the stopped feed left it too old.
func (self *FakeGammaChain) priceWithLock(block uint64) *computeservice.GammaTaoUsdPrice {
	feed := &self.stateWithLock(block).feed
	price := &computeservice.GammaTaoUsdPrice{
		AcceptedUnitsPerTao: self.acceptedAt(feed, block),
		FeedUnitsPerTao:     feed.unitsPerTao,
		FedAtBlock:          self.fedAt(feed, block),
	}
	if !feed.running && self.settings.FeedMaxAgeBlocks < price.AgeBlocks(block) {
		self.faultActed[FakeGammaFaultFeedStopped] += 1
	}
	return price
}

// What minting taoRao into netuid gives at block: the subnet's pool gives up p/(p+t) of the TAO's value.
func (self *FakeGammaChain) simulateWithLock(block uint64, netuid uint32, taoRao uint64) *computeservice.GammaMintSimulation {
	price := self.priceWithLock(block)
	value := fakeGammaMulDiv(taoRao, price.AcceptedUnitsPerTao, computeservice.GammaRaoPerTao)
	pool := self.netuidPoolRao[netuid]
	simulation := &computeservice.GammaMintSimulation{ValueUnits: value}
	if taoRao <= math.MaxUint64-pool {
		simulation.GammaUnits = fakeGammaMulDiv(value, pool, pool+taoRao)
		simulation.AlphaRao = fakeGammaMulDiv(fakeGammaMulDiv(taoRao, self.settings.AlphaPerTao, 1), pool, pool+taoRao)
	}
	switch {
	case self.settings.FeedMaxAgeBlocks < price.AgeBlocks(block):
		simulation.Error = FakeGammaErrorPriceStale
	case simulation.GammaUnits < self.settings.MintMinUnits:
		simulation.Error = FakeGammaErrorMintTooSmall
	}
	return simulation
}

// a*b/c, saturated.
func fakeGammaMulDiv(a uint64, b uint64, c uint64) uint64 {
	value := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
	value.Quo(value, new(big.Int).SetUint64(c))
	if !value.IsUint64() {
		return math.MaxUint64
	}
	return value.Uint64()
}

// ----- computeservice.GammaChain's reads -----

// Refuses a read the node does not answer, at a block it cannot, or on a runtime nobody reviewed.
func (self *FakeGammaChain) readableWithLock(ctx context.Context, at *computeservice.GammaBlockRef) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.actWithLock(FakeGammaFaultNodeDown) {
		return ErrFakeGammaNodeDown
	}
	if at == nil {
		return nil
	}
	if at.Number < self.settings.StartBlock || self.finalized < at.Number || at.Hash != self.blockHash(at.Number) {
		return fmt.Errorf("%w: %d", ErrFakeGammaNoBlock, at.Number)
	}
	return self.reviewedWithLock(at.Number)
}

func (self *FakeGammaChain) reviewedWithLock(block uint64) error {
	if state := self.stateWithLock(block); !state.reviewed {
		self.faultActed[FakeGammaFaultRuntimeChanged] += 1
		return fmt.Errorf("%w: spec %d", ErrFakeGammaRuntimeChanged, state.specVersion)
	}
	return nil
}

// The last finalized block.
func (self *FakeGammaChain) FinalizedHead(ctx context.Context) (*computeservice.GammaBlockRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.recordWithLock(&FakeGammaCall{Method: "FinalizedHead"}, self.readableWithLock(ctx, nil)); err != nil {
		return nil, err
	}
	return &computeservice.GammaBlockRef{Number: self.finalized, Hash: self.blockHash(self.finalized)}, nil
}

// A finalized block, its events those the treasury follows.
func (self *FakeGammaChain) Block(ctx context.Context, number uint64) (*computeservice.GammaBlock, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.readableWithLock(ctx, &computeservice.GammaBlockRef{Number: number, Hash: self.blockHash(number)})
	if err := self.recordWithLock(&FakeGammaCall{Method: "Block"}, err); err != nil {
		return nil, err
	}
	return self.copyBlockWithLock(number), nil
}

func (self *FakeGammaChain) copyBlockWithLock(number uint64) *computeservice.GammaBlock {
	copied := &computeservice.GammaBlock{
		Ref: computeservice.GammaBlockRef{Number: number, Hash: self.blockHash(number)},
		// a block runs on the runtime of its parent's state
		SpecVersion: self.stateWithLock(max(self.settings.StartBlock, number-1)).specVersion,
		Events:      []*computeservice.GammaEvent{},
		Extrinsics:  []*computeservice.GammaExtrinsic{},
	}
	if block := self.numberBlocks[number]; block != nil {
		for _, event := range block.Events {
			eventCopy := *event
			copied.Events = append(copied.Events, &eventCopy)
		}
		for _, extrinsic := range block.Extrinsics {
			extrinsicCopy := *extrinsic
			signer := *extrinsic.Signer
			extrinsicCopy.Signer = &signer
			copied.Extrinsics = append(copied.Extrinsics, &extrinsicCopy)
		}
	}
	return copied
}

// The deposit at (netuid, hotkey), nil for none.
func (self *FakeGammaChain) Deposit(ctx context.Context, at *computeservice.GammaBlockRef, netuid uint32, hotkey computeservice.GammaAccountId) (*computeservice.GammaDeposit, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.readAtWithLock(ctx, at)
	if err == nil {
		err = self.openWithLock(netuid)
	}
	if err := self.recordWithLock(&FakeGammaCall{Method: "Deposit", Netuid: netuid, Account: hotkey}, err); err != nil {
		return nil, err
	}
	deposit, ok := self.stateWithLock(at.Number).keyDeposits[fakeGammaDepositKey{netuid: netuid, hotkey: hotkey}]
	if !ok {
		return nil, nil
	}
	return &deposit, nil
}

// A read of a state names its block.
func (self *FakeGammaChain) readAtWithLock(ctx context.Context, at *computeservice.GammaBlockRef) error {
	if at == nil {
		return fmt.Errorf("%w: a read names its finalized block", ErrFakeGammaNoBlock)
	}
	return self.readableWithLock(ctx, at)
}

// A subnet nobody opened is a call the test did not script.
func (self *FakeGammaChain) openWithLock(netuid uint32) error {
	if _, ok := self.netuidPoolRao[netuid]; !ok {
		return fmt.Errorf("%w: subnet %d is not open", ErrFakeGammaUnscripted, netuid)
	}
	return nil
}

// What hotkey has spent at service, in units.
func (self *FakeGammaChain) Spent(ctx context.Context, at *computeservice.GammaBlockRef, netuid uint32, service computeservice.GammaAccountId, hotkey computeservice.GammaAccountId) (uint64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.readAtWithLock(ctx, at)
	if err == nil {
		err = self.openWithLock(netuid)
	}
	if err := self.recordWithLock(&FakeGammaCall{Method: "Spent", Netuid: netuid, Account: hotkey}, err); err != nil {
		return 0, err
	}
	return self.stateWithLock(at.Number).keySpent[fakeGammaSpentKey{netuid: netuid, service: service, hotkey: hotkey}], nil
}

// The TAO/USD feed.
func (self *FakeGammaChain) TaoUsdPrice(ctx context.Context, at *computeservice.GammaBlockRef) (*computeservice.GammaTaoUsdPrice, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.recordWithLock(&FakeGammaCall{Method: "TaoUsdPrice"}, self.readAtWithLock(ctx, at)); err != nil {
		return nil, err
	}
	return self.priceWithLock(at.Number), nil
}

// account's nonce and TAO: zeros for one nobody has used.
func (self *FakeGammaChain) Account(ctx context.Context, at *computeservice.GammaBlockRef, account computeservice.GammaAccountId) (*computeservice.GammaAccount, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.recordWithLock(&FakeGammaCall{Method: "Account", Account: account}, self.readAtWithLock(ctx, at)); err != nil {
		return nil, err
	}
	entry := self.stateWithLock(at.Number).accounts[account]
	return &entry, nil
}

// What minting taoRao into netuid would give at a block.
func (self *FakeGammaChain) SimulateMint(ctx context.Context, at *computeservice.GammaBlockRef, netuid uint32, taoRao uint64) (*computeservice.GammaMintSimulation, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.readAtWithLock(ctx, at)
	if err == nil {
		err = self.openWithLock(netuid)
	}
	if err := self.recordWithLock(&FakeGammaCall{Method: "SimulateMint", Netuid: netuid}, err); err != nil {
		return nil, err
	}
	return self.simulateWithLock(at.Number, netuid, taoRao), nil
}

// Each wallet's finalized transaction count at one head: computeservice.ComputeChainCounts, as server's reader answers
// the hourly wallet watch.
func (self *FakeGammaChain) WalletCounts(ctx context.Context, wallets [][32]byte) (int64, []uint32, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.readableWithLock(ctx, &computeservice.GammaBlockRef{Number: self.finalized, Hash: self.blockHash(self.finalized)})
	if err := self.recordWithLock(&FakeGammaCall{Method: "WalletCounts"}, err); err != nil {
		return 0, nil, err
	}
	state := self.stateWithLock(self.finalized)
	counts := make([]uint32, len(wallets))
	for i, wallet := range wallets {
		counts[i] = state.accounts[wallet].Nonce
	}
	return int64(self.finalized), counts, nil
}

// ----- computeservice.GammaChain's writes -----

// Judges a write at the best block's state and takes it, by the armed faults: its hash, or why not. judge answers the
// module error that refuses it, or an unscripted call's.
func (self *FakeGammaChain) write(ctx context.Context, call *FakeGammaCall, judge func(state *fakeGammaState, block uint64) (*fakeGammaPending, error)) (computeservice.GammaHash, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hash, err := func() (computeservice.GammaHash, error) {
		var none computeservice.GammaHash
		if err := self.readableWithLock(ctx, nil); err != nil {
			return none, err
		}
		if err := self.reviewedWithLock(self.best + 1); err != nil {
			return none, err
		}
		pending, err := judge(self.states[len(self.states)-1], self.best+1)
		if err != nil {
			return none, err
		}
		if self.actWithLock(FakeGammaFaultDropped) {
			self.writeCount += 1
			return computeservice.GammaHash(blake2b.Sum256([]byte(fmt.Sprintf("%s/dropped/%d", self.settings.Seed, self.writeCount)))), nil
		}
		pending.fails = self.actWithLock(FakeGammaFaultFailed)
		hash := self.takeWithLock(pending)
		if self.actWithLock(FakeGammaFaultAnswerLost) {
			call.Hash = hash
			return none, ErrFakeGammaAnswerLost
		}
		return hash, nil
	}()
	if err == nil {
		call.Hash = hash
	}
	return hash, self.recordWithLock(call, err)
}

func fakeGammaRefusal(name string) error {
	return fmt.Errorf("%w: %s", ErrFakeGammaRefused, name)
}

// The mint coldkey, or an unscripted call where the test gave none.
func (self *FakeGammaChain) coldkeyWithLock() (computeservice.GammaAccountId, error) {
	if self.coldkey == nil {
		return computeservice.GammaAccountId{}, fmt.Errorf("%w: it holds no mint coldkey", ErrFakeGammaUnscripted)
	}
	return *self.coldkey, nil
}

// mint_gamma by the mint coldkey.
func (self *FakeGammaChain) Mint(ctx context.Context, mint *computeservice.GammaMint) (computeservice.GammaHash, error) {
	if mint == nil {
		return computeservice.GammaHash{}, fmt.Errorf("%w: no mint", ErrFakeGammaInvalid)
	}
	copied := *mint
	return self.write(ctx, &FakeGammaCall{Method: "Mint", Mint: &copied, Netuid: mint.Netuid, Account: mint.Hotkey}, func(state *fakeGammaState, block uint64) (*fakeGammaPending, error) {
		coldkey, err := self.coldkeyWithLock()
		if err != nil {
			return nil, err
		}
		if err := self.openWithLock(copied.Netuid); err != nil {
			return nil, err
		}
		if free := state.accounts[coldkey].FreeRao; free < self.settings.FeeRao || free-self.settings.FeeRao < copied.TaoRao {
			return nil, fakeGammaRefusal(FakeGammaErrorBalanceTao)
		}
		simulation := self.simulateWithLock(block, copied.Netuid, copied.TaoRao)
		if simulation.Error != "" {
			return nil, fakeGammaRefusal(simulation.Error)
		}
		if simulation.GammaUnits < copied.MinGammaUnits {
			return nil, fakeGammaRefusal(FakeGammaErrorSlippage)
		}
		return &fakeGammaPending{signer: coldkey, call: "SubtensorModule.mint_gamma", feeRao: self.settings.FeeRao,
			apply: func(state *fakeGammaState, block uint64) ([]*computeservice.GammaEvent, string) {
				return self.applyMintWithLock(state, block, coldkey, &copied)
			}}, nil
	})
}

func (self *FakeGammaChain) applyMintWithLock(state *fakeGammaState, block uint64, coldkey computeservice.GammaAccountId, mint *computeservice.GammaMint) ([]*computeservice.GammaEvent, string) {
	account := state.accounts[coldkey]
	simulation := self.simulateWithLock(block, mint.Netuid, mint.TaoRao)
	switch {
	case simulation.Error != "":
		return nil, simulation.Error
	case simulation.GammaUnits < mint.MinGammaUnits:
		return nil, FakeGammaErrorSlippage
	case account.FreeRao < mint.TaoRao:
		return nil, FakeGammaErrorBalanceTao
	}
	account.FreeRao -= mint.TaoRao
	state.accounts[coldkey] = account
	key := fakeGammaDepositKey{netuid: mint.Netuid, hotkey: mint.Hotkey}
	deposit, ok := state.keyDeposits[key]
	if !ok {
		deposit = computeservice.GammaDeposit{Netuid: mint.Netuid, Hotkey: mint.Hotkey, Coldkey: coldkey}
	}
	deposit.BalanceUnits += simulation.GammaUnits
	self.capWithLock(&deposit, block, mint.DailySpendCapUnits)
	state.keyDeposits[key] = deposit
	return []*computeservice.GammaEvent{{Kind: computeservice.GammaEventMinted, Netuid: mint.Netuid, Hotkey: mint.Hotkey, Coldkey: coldkey,
		GammaUnits: simulation.GammaUnits, TaoRao: mint.TaoRao, AlphaRao: simulation.AlphaRao, ValueUnits: simulation.ValueUnits,
		DailySpendCapUnits: mint.DailySpendCapUnits}}, ""
}

// Sets the deposit's daily cap, its bucket full, or removes it where capUnits is nil.
func (self *FakeGammaChain) capWithLock(deposit *computeservice.GammaDeposit, block uint64, capUnits *uint64) {
	deposit.DailySpendCapUnits, deposit.BucketAvailableUnits, deposit.BucketBlock = nil, 0, 0
	if capUnits != nil {
		units := *capUnits
		deposit.DailySpendCapUnits, deposit.BucketAvailableUnits, deposit.BucketBlock = &units, units, block
	}
}

// The deposit's daily spend cap, by the mint coldkey.
func (self *FakeGammaChain) SetCap(ctx context.Context, netuid uint32, hotkey computeservice.GammaAccountId, capUnits uint64) (computeservice.GammaHash, error) {
	return self.write(ctx, &FakeGammaCall{Method: "SetCap", CapUnits: &capUnits, Netuid: netuid, Account: hotkey}, func(state *fakeGammaState, block uint64) (*fakeGammaPending, error) {
		coldkey, err := self.coldkeyWithLock()
		if err != nil {
			return nil, err
		}
		if err := self.openWithLock(netuid); err != nil {
			return nil, err
		}
		key := fakeGammaDepositKey{netuid: netuid, hotkey: hotkey}
		if deposit, ok := state.keyDeposits[key]; !ok || deposit.Coldkey != coldkey {
			return nil, fakeGammaRefusal(FakeGammaErrorNoDeposit)
		}
		return &fakeGammaPending{signer: coldkey, call: "SubtensorModule.set_gamma_daily_spend_cap", feeRao: self.settings.FeeRao,
			apply: func(state *fakeGammaState, block uint64) ([]*computeservice.GammaEvent, string) {
				deposit := state.keyDeposits[key]
				self.capWithLock(&deposit, block, &capUnits)
				state.keyDeposits[key] = deposit
				return nil, ""
			}}, nil
	})
}

// spend_gamma by the deposit's own hotkey.
func (self *FakeGammaChain) Spend(ctx context.Context, spend *computeservice.GammaSpend) (computeservice.GammaHash, error) {
	if spend == nil {
		return computeservice.GammaHash{}, fmt.Errorf("%w: no spend", ErrFakeGammaInvalid)
	}
	copied := *spend
	return self.write(ctx, &FakeGammaCall{Method: "Spend", Spend: &copied, Netuid: spend.Netuid, Account: spend.Hotkey}, func(state *fakeGammaState, block uint64) (*fakeGammaPending, error) {
		if err := self.openWithLock(copied.Netuid); err != nil {
			return nil, err
		}
		if !self.hotkeys[copied.Hotkey] {
			return nil, fmt.Errorf("%w: it holds no hotkey %s", ErrFakeGammaUnscripted, copied.Hotkey)
		}
		if self.serviceWithLock(copied.Netuid, copied.Service) == nil {
			return nil, fakeGammaRefusal(FakeGammaErrorServiceUnknown)
		}
		if name := self.spendErrorWithLock(state, block, &copied); name != "" {
			return nil, fakeGammaRefusal(name)
		}
		return self.spendWithLock(&copied), nil
	})
}

// Spends as a thief of the hotkey's key would: the chain's own rules hold, and no job of URnetwork's asked for it.
func (self *FakeGammaChain) StrangeSpend(spend *computeservice.GammaSpend) (computeservice.GammaHash, error) {
	if spend == nil {
		return computeservice.GammaHash{}, fmt.Errorf("%w: no spend", ErrFakeGammaInvalid)
	}
	copied := *spend
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if name := self.spendErrorWithLock(self.states[len(self.states)-1], self.best+1, &copied); name != "" {
		return computeservice.GammaHash{}, fakeGammaRefusal(name)
	}
	return self.takeWithLock(self.spendWithLock(&copied)), nil
}

func (self *FakeGammaChain) spendWithLock(spend *computeservice.GammaSpend) *fakeGammaPending {
	return &fakeGammaPending{signer: spend.Hotkey, call: "SubtensorModule.spend_gamma",
		apply: func(state *fakeGammaState, block uint64) ([]*computeservice.GammaEvent, string) {
			if name := self.spendErrorWithLock(state, block, spend); name != "" {
				return nil, name
			}
			key := fakeGammaDepositKey{netuid: spend.Netuid, hotkey: spend.Hotkey}
			deposit := state.keyDeposits[key]
			if deposit.DailySpendCapUnits != nil {
				deposit.BucketAvailableUnits = self.allowance(&deposit, block) - spend.AmountUnits
				deposit.BucketBlock = block
			}
			deposit.BalanceUnits -= spend.AmountUnits
			state.keyDeposits[key] = deposit
			state.keySpent[fakeGammaSpentKey{netuid: spend.Netuid, service: spend.Service, hotkey: spend.Hotkey}] += spend.AmountUnits
			return []*computeservice.GammaEvent{{Kind: computeservice.GammaEventSpent, Netuid: spend.Netuid, Hotkey: spend.Hotkey,
				Service: spend.Service, GammaUnits: spend.AmountUnits}}, ""
		}}
}

// What the daily cap allows at block: the bucket, refilled over a day of blocks, never past the cap.
func (self *FakeGammaChain) allowance(deposit *computeservice.GammaDeposit, block uint64) uint64 {
	if deposit.DailySpendCapUnits == nil {
		return math.MaxUint64
	}
	elapsed := uint64(0)
	if deposit.BucketBlock < block {
		elapsed = block - deposit.BucketBlock
	}
	limit := *deposit.DailySpendCapUnits
	refill := fakeGammaMulDiv(limit, elapsed, self.settings.CapRefillBlocks)
	if limit <= deposit.BucketAvailableUnits || limit-deposit.BucketAvailableUnits <= refill {
		return limit
	}
	return deposit.BucketAvailableUnits + refill
}

// Why the chain refuses spend at block, "" where it would pass.
func (self *FakeGammaChain) spendErrorWithLock(state *fakeGammaState, block uint64, spend *computeservice.GammaSpend) string {
	deposit, ok := state.keyDeposits[fakeGammaDepositKey{netuid: spend.Netuid, hotkey: spend.Hotkey}]
	switch {
	case !ok:
		return FakeGammaErrorNoDeposit
	case spend.AmountUnits == 0 || (spend.AmountUnits < self.settings.SpendMinUnits && spend.AmountUnits != deposit.BalanceUnits):
		return FakeGammaErrorAmount
	case deposit.BalanceUnits < spend.AmountUnits:
		return FakeGammaErrorBalance
	case deposit.DailySpendCapUnits != nil && *deposit.DailySpendCapUnits < spend.AmountUnits:
		return FakeGammaErrorCapTooLow
	case self.allowance(&deposit, block) < spend.AmountUnits:
		return FakeGammaErrorCapExceeded
	}
	return ""
}
