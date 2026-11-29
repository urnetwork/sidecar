package searchsigner

// The bridge the external tests (package searchsigner_test, which reach computetest.FakeBase, an import an internal
// test cannot take once computetest imports this package) reach the signer's test world through: nothing here is
// production API.

import (
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The world, its store and its screen, as the external tests name them.
type (
	TestWorld  = testSearchSignerWorld
	TestStore  = memorySearchSignerStore
	TestScreen = testSearchSignerScreen
	TestLog    = testSearchSignerLog
)

// What an external test builds a world with.
type TestWorldOptions struct {
	Settings *SearchSignerSettings
	// The line's asset, network and chain: FakeBase's USDC on its chain.
	Asset   sidecar.WebSearchAddress
	Network string
	ChainId uint64
	Sources []SearchBaseSource
	Clock   *sidecartest.FakeClock
	// Leave the finality cursor unset, for the first pass to start.
	NoCursor bool
	// A second host on this world's database, Redis and keys.
	SharedWith *TestWorld
}

// A world (see world_test.go).
func NewTestWorld(t testing.TB, options *TestWorldOptions) *TestWorld {
	if options == nil {
		options = &TestWorldOptions{}
	}
	return newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{
		settings:   options.Settings,
		asset:      options.Asset,
		network:    options.Network,
		chainId:    options.ChainId,
		sources:    options.Sources,
		clock:      options.Clock,
		noCursor:   options.NoCursor,
		sharedWith: options.SharedWith,
	})
}

// The world's parts.
func (self *testSearchSignerWorld) Signer() *SearchSigner             { return self.signer }
func (self *testSearchSignerWorld) Store() *TestStore                 { return self.store }
func (self *testSearchSignerWorld) Screen() *TestScreen               { return self.screen }
func (self *testSearchSignerWorld) Redis() *sidecartest.FakeRedis     { return self.redis }
func (self *testSearchSignerWorld) Metrics() *sidecartest.FakeMetrics { return self.metrics }
func (self *testSearchSignerWorld) Log() *TestLog                     { return self.log }
func (self *testSearchSignerWorld) Clock() *sidecartest.FakeClock     { return self.clock }
func (self *testSearchSignerWorld) Payer() sidecar.WebSearchAddress   { return self.payer }
func (self *testSearchSignerWorld) PayerKey() *secp256k1.PrivateKey   { return self.payerKey }
func (self *testSearchSignerWorld) Line() *sidecar.WebSearchPolicyLine {
	return self.line
}

// The device's seal (see seal).
func (self *testSearchSignerWorld) Seal(payTo sidecar.WebSearchAddress, nonce []byte, amount uint64) ([]byte, *sidecar.WebSearchAnswerKey) {
	return self.seal(payTo, nonce, amount)
}

// A sign that must sign (see mustSign).
func (self *testSearchSignerWorld) MustSign(ticket []byte, amount uint64, sealed []byte, key *sidecar.WebSearchAnswerKey) *protocol.ComputeSearchAuthorization {
	_, authorization := self.mustSign(ticket, amount, sealed, key)
	return authorization
}

// Whether a log line or metric holds needle (see leaks).
func (self *testSearchSignerWorld) Leaks(needle []byte) bool {
	return self.leaks(needle)
}

// Draws from labels.
func DrawTicket(label string) []byte                    { return testSearchSignerTicket(label) }
func DrawNonce(label string) []byte                     { return testSearchSignerNonce(label) }
func DrawAddress(label string) sidecar.WebSearchAddress { return testSearchSignerAddress(label) }

// A nonce's state as MG-S1 holds it: its outcome and answer by their words, false where none was issued.
func (self *memorySearchSignerStore) NonceState(nonce []byte) (outcome string, answer string, found bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, row := range self.nonces {
		if string(row.nonce) == string(nonce) {
			outcomeWords := map[searchSignerOutcome]string{
				searchSignerOutcomeOpen: "open", searchSignerOutcomeSettled: "settled",
				searchSignerOutcomeLapsed: "lapsed", searchSignerOutcomeOutOfBand: "out_of_band",
			}
			return outcomeWords[row.outcome], row.answer.word(), true
		}
	}
	return "", "", false
}

// How many nonces MG-S1 holds.
func (self *memorySearchSignerStore) NonceCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.nonces)
}

// A day's totals, as SearchSigner.Day answers them.
func (self *memorySearchSignerStore) DayOf(dayS int64) *protocol.SearchSignerDay {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	totals, ok := self.days[searchSignerDayText(searchSignerUnixDay(dayS))]
	if !ok {
		totals = &searchSignerDayTotals{}
	}
	return &protocol.SearchSignerDay{
		DayS: dayS, IssuedCount: totals.issuedCount, IssuedValue: totals.issuedValue,
		SettledCount: totals.settledCount, SettledValue: totals.settledValue,
		AttributedCount: totals.attributedCount, AttributedValue: totals.attributedValue,
		UnattributedCount: totals.unattributedCount, UnattributedValue: totals.unattributedValue,
	}
}

// The finality cursor's block, false where it stands nowhere.
func (self *memorySearchSignerStore) Cursor() (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	cursor, ok := self.cursors[searchSignerCursorFinalized]
	if !ok {
		return 0, false
	}
	return cursor.blockNumber, true
}

// The stop's reason as search_signer_cursor holds it, zero where none.
func (self *memorySearchSignerStore) StopReason() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stop, ok := self.cursors[searchSignerCursorStop]
	if !ok {
		return 0
	}
	return int(stop.reason)
}

// Adds a facilitator's settlement address.
func (self *memorySearchSignerStore) AddFacilitator(address sidecar.WebSearchAddress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.facilitatorTimes[address] = sidecartest.DefaultClockStart()
}

// The stop reasons, as the external tests name them.
const (
	TestStopForeignTransfer = int(searchSignerStopForeignTransfer)
	TestStopUnknownNonce    = int(searchSignerStopUnknownNonce)
)
