package searchsigner_test

// compute_search_watch (SRCH-M13-04; DESIGN-COMPUTE §21.5, §14.5, §14.7) on computetest.FakeBase: a USDC transfer from
// the payer that settles no authorization the signer issued, or a used nonce it did not issue, stops signing and
// refills and pages at once, at the unsafe head, and the stop holds until an operator restarts the signer.

import (
	"math/big"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/searchsigner"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Fails unless the signer answers a fresh sign stopped.
func requireSignerStopped(t testing.TB, world *testSettleWorld) {
	t.Helper()
	sealed, _ := world.world.Seal(searchsigner.DrawAddress("payee"), searchsigner.DrawNonce("after the stop"), 10_000)
	response, err := world.world.Signer().Sign(world.ctx, &protocol.SearchSignRequest{
		Ticket: searchsigner.DrawTicket("after the stop"), Amount: 10_000, MinuteS: world.clock.Now().Truncate(time.Minute).Unix(), SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel,
	})
	if err != nil || response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED {
		t.Fatalf("a stopped signer answered %v %v", response, err)
	}
}

// A plain USDC transfer from the payer, at the head: signing and refills stop, a page, and the stop is durable.
func TestSearchWatchForeignTransfer(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	// an honest settlement first: no stop
	authorization, _ := world.authorize("honest", searchsigner.DrawAddress("payee"))
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), authorization)
	if result, err := world.world.Signer().Watch(world.ctx); err != nil || result.Stopped {
		t.Fatalf("an honest settlement stopped the watcher: %+v %v", result, err)
	}
	if _, err := world.base.Transfer(computetest.FakeEvmAddress(world.world.Payer()), computetest.FakeEvmAddress(searchsigner.DrawAddress("thief")), big.NewInt(500_000)); err != nil {
		t.Fatal(err)
	}
	result, err := world.world.Signer().Watch(world.ctx)
	if err != nil || !result.Stopped {
		t.Fatalf("a foreign transfer did not stop the watcher: %+v %v", result, err)
	}
	if !world.world.Signer().Stopped() || world.world.Store().StopReason() != searchsigner.TestStopForeignTransfer {
		t.Fatal("the stop is not durable")
	}
	if world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmPayerTransfer) == 0 {
		t.Fatal("a foreign transfer did not page")
	}
	requireSignerStopped(t, world)
	// settlement goes on: the honest search is still charged
	if result := world.finalizeAndSettle(); result.SettledCount != 1 || !result.Stopped {
		t.Fatalf("the settle pass after the stop: %+v", result)
	}
}

// A used nonce the signer did not issue, signed by the payer key outside the signer: signing and refills stop and
// page, the watcher at the head and the settlement at finality alike.
func TestSearchWatchUnknownNonce(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 12, 0, 10, 0, time.UTC))
	minuteS := world.clock.Now().Truncate(time.Minute).Unix()
	auth := &computetest.FakeTransferAuthorization{
		From:        computetest.FakeEvmAddress(world.world.Payer()),
		To:          computetest.FakeEvmAddress(searchsigner.DrawAddress("thief")),
		Value:       big.NewInt(10_000),
		ValidAfter:  uint64(minuteS - 60),
		ValidBefore: uint64(minuteS + 120),
		Nonce:       [32]byte(searchsigner.DrawNonce("never issued")),
	}
	domain := &sidecar.WebSearchEip712Domain{Name: "USD Coin", Version: "2", ChainId: world.base.ChainId(), VerifyingContract: sidecar.WebSearchAddress(world.base.Usdc())}
	digest, err := sidecar.WebSearchTransferDigest(domain, &protocol.ComputeSearchAuthorization{
		From: auth.From[:], To: auth.To[:], Value: 10_000, ValidAfterS: int64(auth.ValidAfter), ValidBeforeS: int64(auth.ValidBefore), Nonce: auth.Nonce[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := testSignDigest(t, world, digest)
	world.clock.Advance(5 * time.Second)
	if _, err := world.base.TransferWithAuthorization(world.facilitator.Address(), auth, signature); err != nil {
		t.Fatalf("the chain refused the planted authorization: %v", err)
	}
	result, err := world.world.Signer().Watch(world.ctx)
	if err != nil || !result.Stopped || world.world.Store().StopReason() != searchsigner.TestStopUnknownNonce {
		t.Fatalf("an unknown nonce did not stop the watcher: %+v %v (stop %d)", result, err, world.world.Store().StopReason())
	}
	if world.world.Metrics().Value("urnetwork_compute_alarms_total", searchsigner.SearchSignerAlarmNonceUnknown) == 0 {
		t.Fatal("an unknown nonce did not page")
	}
	requireSignerStopped(t, world)
	if err := world.world.Signer().Restart(world.ctx); err != nil {
		t.Fatal(err)
	}
	// finality sees the same block and stops the signer again: the key that signed it is not to be trusted
	if result := world.finalizeAndSettle(); !result.Stopped || !world.world.Signer().Stopped() {
		t.Fatalf("finality did not stop the signer: %+v", result)
	}
}

// The payer key's signature of digest, r ‖ s ‖ v: what a leaked key would sign outside the signer.
func testSignDigest(t testing.TB, world *testSettleWorld, digest [32]byte) []byte {
	t.Helper()
	signature, err := sidecar.WebSearchEvmSignature(ecdsa.SignCompact(world.world.PayerKey(), digest[:], false))
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
