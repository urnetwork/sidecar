package searchsigner_test

// The payee screen's payee_fresh rule (SRCH-M13-05; DESIGN-COMPUTE §21.5's Screening the payee, D-SRCH-11) on
// computetest.FakeBase, read through the signer's own JSON-RPC client: once the policy's search line sets payee_fresh,
// a payee with code, a transaction count above zero, or an ETH or USDC balance at Base's latest block is refused,
// a fresh one signed, and a read that fails refuses too; without payee_fresh the lists alone decide and Base is not
// read for a payee.

import (
	"bytes"
	"context"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/searchsigner"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A list the test sets.
type testScreenList struct {
	name      string
	addresses []sidecar.WebSearchAddress
}

func (self *testScreenList) Name() string {
	return self.name
}

func (self *testScreenList) Fetch(ctx context.Context) (*searchsigner.SearchListFetch, error) {
	return &searchsigner.SearchListFetch{Addresses: slices.Clone(self.addresses)}, nil
}

// A Base source whose payee reads the test counts and can fail.
type testScreenSource struct {
	searchsigner.SearchBaseSource

	stateLock  sync.Mutex
	payeeReads int
	failing    bool
}

// Counts a payee read, failing it while the test says.
func (self *testScreenSource) payeeRead() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.payeeReads += 1
	if self.failing {
		return searchsigner.ErrSearchBaseRpc
	}
	return nil
}

func (self *testScreenSource) Code(ctx context.Context, address sidecar.WebSearchAddress, block searchsigner.SearchBaseBlockRef) ([]byte, error) {
	if err := self.payeeRead(); err != nil {
		return nil, err
	}
	return self.SearchBaseSource.Code(ctx, address, block)
}

func (self *testScreenSource) TransactionCount(ctx context.Context, address sidecar.WebSearchAddress, block searchsigner.SearchBaseBlockRef) (uint64, error) {
	if err := self.payeeRead(); err != nil {
		return 0, err
	}
	return self.SearchBaseSource.TransactionCount(ctx, address, block)
}

func (self *testScreenSource) Balance(ctx context.Context, address sidecar.WebSearchAddress, block searchsigner.SearchBaseBlockRef) (*big.Int, error) {
	if err := self.payeeRead(); err != nil {
		return nil, err
	}
	return self.SearchBaseSource.Balance(ctx, address, block)
}

func (self *testScreenSource) TokenBalance(ctx context.Context, token sidecar.WebSearchAddress, holder sidecar.WebSearchAddress, block searchsigner.SearchBaseBlockRef) (*big.Int, error) {
	if err := self.payeeRead(); err != nil {
		return nil, err
	}
	return self.SearchBaseSource.TokenBalance(ctx, token, holder, block)
}

// One signer on a fake chain, its own screen over a list naming none of the test's payees, fetched.
type testScreenWorld struct {
	t       testing.TB
	ctx     context.Context
	base    *computetest.FakeBase
	world   *searchsigner.TestWorld
	sources []*testScreenSource
}

// line with payee_fresh set on Parallel's entry, a copy.
func testScreenFreshLine(line *sidecar.WebSearchPolicyLine) *sidecar.WebSearchPolicyLine {
	fresh := *line
	fresh.Engines = nil
	for _, entry := range line.Engines {
		copied := *entry
		copied.PayeeFresh = len(entry.Payees) == 0
		fresh.Engines = append(fresh.Engines, &copied)
	}
	return &fresh
}

// The world, with payee_fresh in the policy's search line where fresh.
func newTestScreenWorld(t testing.TB, fresh bool) *testScreenWorld {
	t.Helper()
	self := &testScreenWorld{t: t, ctx: context.Background()}
	clock := sidecartest.NewFakeClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	base, err := computetest.NewFakeBase(&computetest.FakeBaseArgs{Clock: clock, Seed: "screen"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	self.base = base
	settings := searchsigner.DefaultSearchSignerSettings()
	settings.Enabled = true
	sources := []searchsigner.SearchBaseSource{}
	for _, source := range testSettleSources(t, base, settings) {
		wrapped := &testScreenSource{SearchBaseSource: source}
		self.sources = append(self.sources, wrapped)
		sources = append(sources, wrapped)
	}
	self.world = searchsigner.NewTestWorld(t, &searchsigner.TestWorldOptions{
		Settings:    settings,
		Asset:       sidecar.WebSearchAddress(base.Usdc()),
		Network:     base.Network(),
		ChainId:     base.ChainId(),
		Sources:     sources,
		Clock:       clock,
		OwnScreen:   true,
		ListSources: []searchsigner.SearchListSource{&testScreenList{name: "test_list", addresses: []sidecar.WebSearchAddress{searchsigner.DrawAddress("listed")}}},
	})
	if fresh {
		line := testScreenFreshLine(self.world.Line())
		self.world.SetLine(line)
	}
	if _, err := self.world.Signer().FetchLists(self.ctx); err != nil {
		t.Fatal(err)
	}
	return self
}

// A sign of payTo under label at the minute now.
func (self *testScreenWorld) sign(label string, payTo sidecar.WebSearchAddress) (*protocol.SearchSignResponse, *sidecar.WebSearchAnswerKey) {
	self.t.Helper()
	sealed, key := self.world.Seal(payTo, searchsigner.DrawNonce(label), 10_000)
	response, err := self.world.Signer().Sign(self.ctx, &protocol.SearchSignRequest{
		Ticket:      searchsigner.DrawTicket(label),
		Amount:      10_000,
		MinuteS:     self.world.Clock().Now().UTC().Truncate(time.Minute).Unix(),
		SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel,
	})
	if err != nil {
		self.t.Fatalf("sign: %v", err)
	}
	return response, key
}

// How many payee reads the sources answered.
func (self *testScreenWorld) payeeReads() int {
	reads := 0
	for _, source := range self.sources {
		source.stateLock.Lock()
		reads += source.payeeReads
		source.stateLock.Unlock()
	}
	return reads
}

// With payee_fresh: code, a nonce above zero, an ETH balance or a USDC balance each refused with the payee returned and
// nothing issued; a fresh address signed and its answer opened; a read that fails refused as lists_stale.
func TestSearchScreenPayeeFresh(t *testing.T) {
	world := newTestScreenWorld(t, true)
	pasts := map[string]func(address computetest.FakeEvmAddress){
		"code":  func(address computetest.FakeEvmAddress) { world.base.SetCode(address, []byte{0x60, 0x00}) },
		"nonce": func(address computetest.FakeEvmAddress) { world.base.SetTransactionCount(address, 1) },
		"eth":   func(address computetest.FakeEvmAddress) { world.base.SetEthBalance(address, big.NewInt(1)) },
		"usdc":  func(address computetest.FakeEvmAddress) { world.base.Fund(address, big.NewInt(1)) },
	}
	for label, past := range pasts {
		payee := searchsigner.DrawAddress(label)
		past(computetest.FakeEvmAddress(payee))
		response, _ := world.sign(label, payee)
		if response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED || !bytes.Equal(response.GetPayee(), payee[:]) {
			t.Fatalf("a payee with a past (%s) answered %s with %x", label, response.GetRefusal(), response.GetPayee())
		}
	}
	if count := world.world.Store().NonceCount(); count != 0 {
		t.Fatalf("%d refused payees' nonces were issued", count)
	}
	if pages := world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmSanctionsRecord); pages != float64(len(pasts)) {
		t.Fatalf("the refusals paged %v times, want %d", pages, len(pasts))
	}

	fresh := searchsigner.DrawAddress("fresh")
	response, key := world.sign("fresh", fresh)
	if response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED {
		t.Fatalf("a fresh payee answered %s", response.GetRefusal())
	}
	authorization, err := sidecar.WebSearchOpenAuthorization(key, response.GetSealedAuthorization())
	if err != nil || !bytes.Equal(authorization.GetTo(), fresh[:]) {
		t.Fatalf("a fresh payee's answer opened to %v, %v", authorization, err)
	}

	for _, source := range world.sources {
		source.stateLock.Lock()
		source.failing = true
		source.stateLock.Unlock()
	}
	response, _ = world.sign("unread", searchsigner.DrawAddress("unread"))
	if response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE {
		t.Fatalf("a payee no source could read answered %s", response.GetRefusal())
	}
}

// Without payee_fresh the lists alone decide: a payee with code signs, and no source is read for it; a listed one is
// refused all the same.
func TestSearchScreenListsOnlyWithoutPayeeFresh(t *testing.T) {
	world := newTestScreenWorld(t, false)
	payee := searchsigner.DrawAddress("code")
	world.base.SetCode(computetest.FakeEvmAddress(payee), []byte{0x60, 0x00})
	world.base.SetTransactionCount(computetest.FakeEvmAddress(payee), 3)
	response, _ := world.sign("code", payee)
	if response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED {
		t.Fatalf("a payee with a past answered %s without payee_fresh", response.GetRefusal())
	}
	if reads := world.payeeReads(); reads != 0 {
		t.Fatalf("Base was read %d times for a payee without payee_fresh", reads)
	}
	listed := searchsigner.DrawAddress("listed")
	response, _ = world.sign("listed", listed)
	if response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED {
		t.Fatalf("a listed payee answered %s", response.GetRefusal())
	}
}
