//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// TIER-27. Exactly one credit is silent. One more nano-USD triggers
// the estimate. An existing shortfall counts against available funds.
func TestComputeStorageThresholdAndShortfall(t *testing.T) {
	price := DefaultComputeStoragePrice()
	if price.Estimate(10_000_000_000) != nil || price.Estimate(20_277_777_777) != nil || price.Estimate(20_277_777_778) == nil {
		t.Fatal("the threshold must be strictly over one credit")
	}
	forecast := price.Estimate(40_000_000_000)
	if forecast == nil || forecast.RetentionNanoUsd != 1_972_602_740 || forecast.MonthNanoUsd != 2_000_000_000 {
		t.Fatalf("40 GB: %+v", forecast)
	}
	balance := &ComputeBalance{StorageReserve: &ComputeStorageReserve{AmountNanoUsd: 7, TargetNanoUsd: 10}, AvailableNanoUsd: forecast.RetentionNanoUsd + 3}
	if err := balance.CheckStorage(forecast); err != nil {
		t.Fatal(err)
	}
	balance.AvailableNanoUsd--
	refusal, ok := EvsErrorOf(balance.CheckStorage(forecast))
	if !ok || !refusal.computeBalance() || refusal.Quota.Limit != forecast.RetentionNanoUsd+10 || refusal.Quota.Used != 7 || !refusal.Quota.Upgrade || !strings.Contains(refusal.Error(), "insufficient_quota") {
		t.Fatalf("unfunded %+v", refusal)
	}
	if balance.CheckStorage(price.Estimate(math.MaxInt64)) == nil {
		t.Fatal("large copy overflowed")
	}
}

// The real compute client behind the EVS check.
type testStorageCompute struct{ *ComputeClient }

// Relay an EVS refusal as the selected sidecar would.
func (self testStorageCompute) ComputeNeeded(action string) { self.Needed(action) }

// A rebuild and parallel refusals from this push show the same estimate
// once and one prompt. No balance read for an island or a maintenance push.
func TestComputeStorageBeforeHostedUpload(t *testing.T) {
	var reads int
	host := newTestComputeHost(t, testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		"GET /compute/balance": func(*http.Request, []byte) (int, string) {
			reads++
			return 200, testComputeBalanceBody(ComputeAccountStateActive, 1, "")
		},
	}))
	client, err := NewComputeClient(&ComputeClientArgs{Host: host, Clock: newTestComputeClock(), manual: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	device := testStorageCompute{ComputeClient: client}
	ctx := evsStorageWriteContext(context.Background())
	sealed := &EvsSealedWrite{Plan: &EvsWritePlan{Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE)}, Segments: []*EvsSealedSegment{{PaddedSize: 100_000_000_000}, {PaddedSize: 100_000_000_000}}}
	check := evsStorageCheckOf(ctx)
	if err := check.beforeUpload(ctx, device, sealed); err != nil {
		t.Fatal(err)
	}
	sealed.Plan.Flags = 0
	if err := check.beforeUpload(ctx, nil, sealed); err != nil {
		t.Fatal(err)
	}
	if reads != 0 {
		t.Fatal("read a balance for maintenance or an island")
	}
	for _, key := range []string{"transfer_balance", "storage_bytes", "balance"} {
		check.notice(device, &EvsError{Status: 402, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, Quota: &protocol.EvsQuotaRefusal{LimitKey: key, Upgrade: true}})
	}
	refusal, ok := EvsErrorOf(check.beforeUpload(ctx, device, sealed))
	if !ok || !refusal.computeBalance() {
		t.Fatal("unfunded deposit allowed")
	}
	if err := evsStorageCheckOf(ctx).beforeUpload(ctx, device, sealed); err != refusal || reads != 1 {
		t.Fatalf("rebuild: %v after %d reads", err, reads)
	}
	var pending sync.WaitGroup
	for range 8 {
		pending.Go(func() { evsStorageCheckOf(ctx).notice(device, refusal) })
	}
	pending.Wait()
	estimate := host.nextEvent(t)
	if estimate.Kind != SidecarEventStorageEstimate || estimate.Outcome != "200000000000" {
		t.Fatalf("estimate: %+v", estimate)
	}
	var count int
	for len(host.events) > 0 {
		event := host.nextEvent(t)
		if event.Kind == SidecarEventComputeLow {
			continue
		}
		if event.Kind != SidecarEventComputeNeeded || event.Outcome != "storage" {
			t.Fatalf("unexpected event %+v", event)
		}
		count++
	}
	if count != 1 {
		t.Fatalf("%d prompts", count)
	}
}
