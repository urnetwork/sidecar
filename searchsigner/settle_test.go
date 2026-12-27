package searchsigner_test

// compute_search_settle and the reports (SRCH-M13-04; DESIGN-COMPUTE §21.5, §14.5, D-SRCH-13) on computetest.FakeBase,
// served as its two JSON-RPC sources and read through the signer's own client, with a fake clock: each authorization
// the signer signs is opened by the device's seal, submitted by the facilitator (or another sender) to the fake chain,
// which checks its signature as FiatToken does, and settled from the finalized head.

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/searchsigner"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// One signer on a fake chain.
type testSettleWorld struct {
	t           testing.TB
	ctx         context.Context
	clock       *sidecartest.FakeClock
	base        *computetest.FakeBase
	world       *searchsigner.TestWorld
	facilitator *computetest.FakeEvmKey
	stranger    *computetest.FakeEvmKey
}

// The signer's sources over base: cdp and alchemy, through its client.
func testSettleSources(t testing.TB, base *computetest.FakeBase, settings *searchsigner.SearchSignerSettings) []searchsigner.SearchBaseSource {
	t.Helper()
	sources := []searchsigner.SearchBaseSource{}
	for _, kind := range []computetest.FakeBaseSourceKind{computetest.FakeBaseCdp, computetest.FakeBaseAlchemy} {
		source, err := searchsigner.NewSearchBaseRpcSource(string(kind), base.Source(kind).Url(), base.HttpClient(), settings)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, source)
	}
	return sources
}

// A world at start: the chain's genesis at it, the payer funded, the facilitator listed, and the cursor started by a
// first pass at the genesis block.
func newTestSettleWorld(t testing.TB, start time.Time) *testSettleWorld {
	t.Helper()
	return newTestSettleWorldWith(t, start, nil)
}

// newTestSettleWorld's world with the world's options adjusted first, where adjust is given.
func newTestSettleWorldWith(t testing.TB, start time.Time, adjust func(options *searchsigner.TestWorldOptions)) *testSettleWorld {
	t.Helper()
	self := &testSettleWorld{t: t, ctx: context.Background(), clock: sidecartest.NewFakeClock(start)}
	base, err := computetest.NewFakeBase(&computetest.FakeBaseArgs{Clock: self.clock, Seed: "settle"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	self.base = base
	settings := searchsigner.DefaultSearchSignerSettings()
	settings.Enabled = true
	options := &searchsigner.TestWorldOptions{
		Settings: settings,
		Asset:    sidecar.WebSearchAddress(base.Usdc()),
		Network:  base.Network(),
		ChainId:  base.ChainId(),
		Sources:  testSettleSources(t, base, settings),
		Clock:    self.clock,
		NoCursor: true,
	}
	if adjust != nil {
		adjust(options)
	}
	self.world = searchsigner.NewTestWorld(t, options)
	base.Fund(computetest.FakeEvmAddress(self.world.Payer()), big.NewInt(1_000_000_000))
	self.facilitator = computetest.NewFakeEvmKey("settle", "facilitator")
	self.stranger = computetest.NewFakeEvmKey("settle", "stranger")
	if err := self.world.Signer().AddFacilitator(self.ctx, sidecar.WebSearchAddress(self.facilitator.Address())); err != nil {
		t.Fatal(err)
	}
	if _, err := self.world.Signer().Settle(self.ctx); err != nil {
		t.Fatalf("the first pass: %v", err)
	}
	if _, ok := self.world.Store().Cursor(); !ok {
		t.Fatal("the first pass started no cursor")
	}
	return self
}

// One search's authorization for label's ticket and nonce, to payTo: what the device opens.
func (self *testSettleWorld) authorize(label string, payTo sidecar.WebSearchAddress) (*protocol.ComputeSearchAuthorization, []byte) {
	self.t.Helper()
	ticket := searchsigner.DrawTicket(label)
	sealed, key := self.world.Seal(payTo, searchsigner.DrawNonce(label), 10_000)
	return self.world.MustSign(ticket, 10_000, sealed, key), ticket
}

// The authorization submitted to the chain by sender.
func (self *testSettleWorld) submit(sender computetest.FakeEvmAddress, authorization *protocol.ComputeSearchAuthorization) *computetest.FakeBaseReceipt {
	self.t.Helper()
	auth := &computetest.FakeTransferAuthorization{
		From:        computetest.FakeEvmAddress(authorization.GetFrom()),
		To:          computetest.FakeEvmAddress(authorization.GetTo()),
		Value:       new(big.Int).SetUint64(authorization.GetValue()),
		ValidAfter:  uint64(authorization.GetValidAfterS()),
		ValidBefore: uint64(authorization.GetValidBeforeS()),
		Nonce:       [32]byte(authorization.GetNonce()),
	}
	receipt, err := self.base.TransferWithAuthorization(sender, auth, authorization.GetSignature())
	if err != nil {
		self.t.Fatalf("the chain refused the authorization: %v", err)
	}
	return receipt
}

// Finalizes every block mined and runs a pass.
func (self *testSettleWorld) finalizeAndSettle() *searchsigner.SearchSettleResult {
	self.t.Helper()
	latest, _, _ := self.base.Heads()
	if err := self.base.Finalize(latest); err != nil {
		self.t.Fatal(err)
	}
	result, err := self.world.Signer().Settle(self.ctx)
	if err != nil {
		self.t.Fatalf("settle: %v", err)
	}
	return result
}

// The broker's pull: the reports, each answered as answer says, answered back.
func (self *testSettleWorld) pull(answer func(report *protocol.SearchSignerReport) protocol.SearchReportAnswer) []*protocol.SearchSignerReport {
	self.t.Helper()
	reports, err := self.world.Signer().Reports(self.ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	answers := &protocol.SearchSignerAnswers{}
	for _, report := range reports.GetReports() {
		answers.Answers = append(answers.Answers, &protocol.SearchSignerAnswer{Ticket: report.GetTicket(), Answer: answer(report)})
	}
	if err := self.world.Signer().Answer(self.ctx, answers); err != nil {
		self.t.Fatal(err)
	}
	return reports.GetReports()
}

// A broker that charges every settlement and releases every lapse.
func testBrokerAnswer(report *protocol.SearchSignerReport) protocol.SearchReportAnswer {
	if report.GetKind() == protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_LAPSED {
		return protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_RELEASED
	}
	return protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_CHARGED
}

// The UTC day t falls in, its start in Unix seconds.
func testUtcDayS(t time.Time) int64 {
	return t.UTC().Truncate(24 * time.Hour).Unix()
}

// A used nonce reported settled once across repeated passes and pulls, and counted once into its day, attributed.
func TestSearchSettleChargesOnce(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	authorization, ticket := world.authorize("one", searchsigner.DrawAddress("payee"))
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), authorization)
	result := world.finalizeAndSettle()
	if result.SettledCount != 1 || result.LapsedCount != 0 || result.OutOfBandCount != 0 {
		t.Fatalf("the pass settled %d, lapsed %d, out of band %d", result.SettledCount, result.LapsedCount, result.OutOfBandCount)
	}
	for i := 0; i < 3; i++ {
		if again := world.finalizeAndSettle(); again.SettledCount != 0 || again.BlockCount != 0 {
			t.Fatalf("a pass over no new block settled %d", again.SettledCount)
		}
	}
	reports, err := world.world.Signer().Reports(world.ctx)
	if err != nil || len(reports.GetReports()) != 1 {
		t.Fatalf("reported %d (%v)", len(reports.GetReports()), err)
	}
	report := reports.GetReports()[0]
	if !bytes.Equal(report.GetTicket(), ticket) || report.GetKind() != protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_SETTLED ||
		report.GetMinuteS() != time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC).Unix() || len(report.GetPayee()) != 0 || len(report.GetTransaction()) != 0 {
		t.Fatalf("the report is %v", report)
	}
	// the same pull again before the answer: the same report
	world.pull(testBrokerAnswer)
	// a repeated answer counts nothing more
	answers := &protocol.SearchSignerAnswers{Answers: []*protocol.SearchSignerAnswer{{Ticket: ticket, Answer: protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_CHARGED}}}
	if err := world.world.Signer().Answer(world.ctx, answers); err != nil {
		t.Fatal(err)
	}
	if again := world.pull(testBrokerAnswer); len(again) != 0 {
		t.Fatalf("an answered authorization was reported again: %v", again)
	}
	day := world.world.Store().DayOf(testUtcDayS(world.clock.Now()))
	if day.GetIssuedCount() != 1 || day.GetSettledCount() != 1 || day.GetAttributedCount() != 1 || day.GetUnattributedCount() != 0 ||
		day.GetSettledValue() != 10_000 || day.GetAttributedValue() != 10_000 {
		t.Fatalf("the day is %v", day)
	}
	if outcome, answer, _ := world.world.Store().NonceState(searchsigner.DrawNonce("one")); outcome != "settled" || answer != "attributed" {
		t.Fatalf("the nonce is %s %s", outcome, answer)
	}
}

// An authorization never submitted is final, lapsed, once a finalized block's time passes its window; the broker
// releases it and the day counts nothing settled.
func TestSearchSettleLapsesPastWindow(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	world.authorize("one", searchsigner.DrawAddress("payee"))
	// a block inside the window: still open
	world.clock.Advance(time.Minute)
	world.base.Mine(1)
	if result := world.finalizeAndSettle(); result.LapsedCount != 0 {
		t.Fatal("an authorization lapsed inside its window")
	}
	if reports := world.pull(testBrokerAnswer); len(reports) != 0 {
		t.Fatal("an open authorization was reported")
	}
	// past the window's end (the minute plus 120 s)
	world.clock.Advance(2 * time.Minute)
	world.base.Mine(1)
	if result := world.finalizeAndSettle(); result.LapsedCount != 1 {
		t.Fatalf("the pass lapsed %d", result.LapsedCount)
	}
	reports := world.pull(testBrokerAnswer)
	if len(reports) != 1 || reports[0].GetKind() != protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_LAPSED {
		t.Fatalf("reported %v", reports)
	}
	day := world.world.Store().DayOf(testUtcDayS(world.clock.Now()))
	if day.GetIssuedCount() != 1 || day.GetSettledCount() != 0 {
		t.Fatalf("the day is %v", day)
	}
	if outcome, answer, _ := world.world.Store().NonceState(searchsigner.DrawNonce("one")); outcome != "lapsed" || answer != "released" {
		t.Fatalf("the nonce is %s %s", outcome, answer)
	}
	if value := world.world.Metrics().Value("urnetwork_compute_signer_unsettled_nano_usd"); value != 0 {
		t.Fatalf("a lapsed authorization still counts unsettled: %v", value)
	}
}

// The sources disagreeing on a finalized block's hash: signing and settlement pause and page, nothing is counted,
// until a pass finds them agreeing.
func TestSearchSettleSourcesDisagree(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	authorization, _ := world.authorize("one", searchsigner.DrawAddress("payee"))
	world.clock.Advance(5 * time.Second)
	receipt := world.submit(world.facilitator.Address(), authorization)
	world.base.Source(computetest.FakeBaseAlchemy).Disagree(receipt.BlockNumber)
	result := world.finalizeAndSettle()
	if !result.Paused || result.SettledCount != 0 || !world.world.Signer().Paused() {
		t.Fatalf("a disagreement did not pause: %+v", result)
	}
	if world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmBaseDisagree) == 0 {
		t.Fatal("a disagreement did not page")
	}
	sealed, _ := world.world.Seal(searchsigner.DrawAddress("payee"), searchsigner.DrawNonce("two"), 10_000)
	response, err := world.world.Signer().Sign(world.ctx, &protocol.SearchSignRequest{
		Ticket: searchsigner.DrawTicket("two"), Amount: 10_000, MinuteS: world.clock.Now().Truncate(time.Minute).Unix(), SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel,
	})
	if err != nil || response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED {
		t.Fatalf("a paused signer answered %v %v", response, err)
	}
	if outcome, _, _ := world.world.Store().NonceState(searchsigner.DrawNonce("one")); outcome != "open" {
		t.Fatalf("a disputed block counted the nonce %s", outcome)
	}
	world.base.Source(computetest.FakeBaseAlchemy).Agree()
	result = world.finalizeAndSettle()
	if result.Paused || result.SettledCount != 1 || world.world.Signer().Paused() {
		t.Fatalf("agreeing again did not resume: %+v", result)
	}
}

// A reorg of the unsafe head moves nothing the cursor counted: an authorization mined in a block a reorg drops is not
// settled, and lapses; one re-included settles once.
func TestSearchSettleReorgOfUnsafeHead(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	dropped, _ := world.authorize("dropped", searchsigner.DrawAddress("payee"))
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), dropped)
	if result, err := world.world.Signer().Settle(world.ctx); err != nil || result.SettledCount != 0 {
		t.Fatalf("an unfinalized block settled: %+v %v", result, err)
	}
	if _, err := world.world.Signer().Watch(world.ctx); err != nil {
		t.Fatal(err)
	}
	if err := world.base.Reorg(1, false); err != nil {
		t.Fatal(err)
	}
	kept, _ := world.authorize("kept", searchsigner.DrawAddress("payee"))
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), kept)
	if err := world.base.Reorg(1, true); err != nil {
		t.Fatal(err)
	}
	if _, err := world.world.Signer().Watch(world.ctx); err != nil || world.world.Signer().Stopped() {
		t.Fatalf("the watcher stopped on a reorg: %v", err)
	}
	world.clock.Advance(3 * time.Minute)
	world.base.Mine(1)
	result := world.finalizeAndSettle()
	if result.SettledCount != 1 || result.LapsedCount != 1 {
		t.Fatalf("after the reorgs the pass settled %d and lapsed %d", result.SettledCount, result.LapsedCount)
	}
	if outcome, _, _ := world.world.Store().NonceState(searchsigner.DrawNonce("dropped")); outcome != "lapsed" {
		t.Fatalf("the dropped authorization is %s", outcome)
	}
	if outcome, _, _ := world.world.Store().NonceState(searchsigner.DrawNonce("kept")); outcome != "settled" {
		t.Fatalf("the kept authorization is %s", outcome)
	}
}

// A settlement by a sender outside the facilitator's addresses is reported out_of_band with its payee and transaction,
// for the broker's sanctions record, and counts as settled once the broker charges it.
func TestSearchSettleOutOfBand(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	payTo := searchsigner.DrawAddress("payee")
	authorization, ticket := world.authorize("one", payTo)
	world.clock.Advance(5 * time.Second)
	receipt := world.submit(world.stranger.Address(), authorization)
	if result := world.finalizeAndSettle(); result.OutOfBandCount != 1 || result.SettledCount != 0 {
		t.Fatalf("the pass made %d out of band, %d settled", result.OutOfBandCount, result.SettledCount)
	}
	reports := world.pull(testBrokerAnswer)
	if len(reports) != 1 {
		t.Fatalf("reported %d", len(reports))
	}
	report := reports[0]
	if !bytes.Equal(report.GetTicket(), ticket) || report.GetKind() != protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_OUT_OF_BAND ||
		!bytes.Equal(report.GetPayee(), payTo[:]) || !bytes.Equal(report.GetTransaction(), receipt.TxHash[:]) {
		t.Fatalf("the out-of-band report is %v", report)
	}
	day := world.world.Store().DayOf(testUtcDayS(world.clock.Now()))
	if day.GetSettledCount() != 1 || day.GetAttributedCount() != 1 {
		t.Fatalf("the day is %v", day)
	}
	if dump := world.world.Redis().Dump(); len(dump) != 0 {
		t.Fatalf("the answered out-of-band settlement left %d keys", len(dump))
	}
}

// The broker's unknown, and a ticket the signer's own Redis lost: both settled and unattributed, in the authorization
// minute's day; nothing joins either to a network.
func TestSearchSettleUnattributed(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	unknown, _ := world.authorize("unknown", searchsigner.DrawAddress("payee"))
	lost, _ := world.authorize("lost", searchsigner.DrawAddress("payee"))
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), unknown)
	world.submit(world.facilitator.Address(), lost)
	world.finalizeAndSettle()
	// the signer's Redis loses the second's ticket before the pull
	world.world.Redis().LoseKeys("{ssg}n:" + hex.EncodeToString(searchsigner.DrawNonce("lost")))
	reports := world.pull(func(report *protocol.SearchSignerReport) protocol.SearchReportAnswer {
		return protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_UNKNOWN
	})
	if len(reports) != 1 {
		t.Fatalf("reported %d, want the one whose ticket stands", len(reports))
	}
	day := world.world.Store().DayOf(testUtcDayS(world.clock.Now()))
	if day.GetSettledCount() != 2 || day.GetUnattributedCount() != 2 || day.GetAttributedCount() != 0 || day.GetUnattributedValue() != 20_000 {
		t.Fatalf("the day is %v", day)
	}
	if world.world.Metrics().Value("urnetwork_compute_signer_answers_total", "lost") != 1 {
		t.Fatal("the lost ticket was not counted")
	}
}

// An authorization of 23:59 settling after midnight counts to the earlier day, its minute's, never its block's.
func TestSearchSettleAcrossMidnight(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 23, 59, 30, 0, time.UTC))
	authorization, _ := world.authorize("late", searchsigner.DrawAddress("payee"))
	world.clock.Advance(time.Minute)
	receipt := world.submit(world.facilitator.Address(), authorization)
	if blockTime, _ := world.base.BlockTime(receipt.BlockNumber); blockTime.Day() != 30 {
		t.Fatalf("the settlement's block is at %s, not after midnight", blockTime)
	}
	world.finalizeAndSettle()
	world.pull(testBrokerAnswer)
	earlier := world.world.Store().DayOf(time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC).Unix())
	later := world.world.Store().DayOf(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC).Unix())
	if earlier.GetIssuedCount() != 1 || earlier.GetSettledCount() != 1 || earlier.GetAttributedCount() != 1 || later.GetSettledCount() != 0 {
		t.Fatalf("the days are %v and %v", earlier, later)
	}
	day, err := world.world.Signer().Day(world.ctx, &protocol.SearchSignerDayRequest{DayS: earlier.GetDayS()})
	if err != nil || day.GetSettledValue() != 10_000 {
		t.Fatalf("Day answered %v %v", day, err)
	}
}

// A search paid at the address the policy names for its engine is settled whoever sent it, also once a later policy
// names another address, while one an engine made an address for stays the facilitator's to settle.
func TestSearchSettleNamedPayeeAnySender(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	brave := world.world.Line().Engine(sidecar.WebSearchEngineBrave)
	sealed, key := world.world.SealOn(brave.Engine, brave.Payees[0], searchsigner.DrawNonce("brave"), 5_000)
	response, err := world.world.Signer().Sign(world.ctx, &protocol.SearchSignRequest{
		Ticket: searchsigner.DrawTicket("brave"), Amount: 5_000, MinuteS: world.clock.Now().Truncate(time.Minute).Unix(), SealedPayee: sealed, Engine: brave.Engine,
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := sidecar.WebSearchOpenAuthorization(key, response.GetSealedAuthorization())
	if err != nil {
		t.Fatalf("%s: %v", response.GetRefusal(), err)
	}
	line := *world.world.Line()
	line.Engines = []*sidecar.WebSearchPolicyEngine{{Engine: brave.Engine, Host: brave.Host, CeilingAmount: brave.CeilingAmount, Payees: []sidecar.WebSearchAddress{searchsigner.DrawAddress("the next address")}}}
	world.world.SetLine(&line)
	world.clock.Advance(5 * time.Second)
	world.submit(world.stranger.Address(), authorization)
	if result := world.finalizeAndSettle(); result.SettledCount != 1 || result.OutOfBandCount != 0 || result.Stopped {
		t.Fatalf("the pass: %+v", result)
	}
	if world.world.Metrics().Value("urnetwork_compute_signer_final_total", "settled", "brave") != 1 {
		t.Fatal("the settlement isn't counted as Brave's")
	}
}
