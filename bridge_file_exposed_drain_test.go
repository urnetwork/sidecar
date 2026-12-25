//go:build !ios_extension

package sidecar

// A withdrawn exposed route's prefix is drawn for no other route while its host still drains it (DESIGN §17.5 and
// §17.9).

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A remap draws no exposed prefix whose route still drains (§17.5's removed row, §17.9's one space): a withdrawn route's
// host serves it for 600 s, so a second device shared meanwhile takes the next address and never the first one's, in a
// filing and in a share's preflight alike. Past the drain by this host's clock, the log idle or not, the address is drawn
// again, and a route withdrawn with reset frees its own at once.
func TestBridgeRemapDrawsNoExposedPrefixThatStillDrains(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	ctx := context.Background()
	remap := func(device string) ([]byte, uint32) {
		t.Helper()
		filing, err := world.filer.Expose(ctx, world.mcp(), &BridgeRouteRequest{Prefixes: []netip.Prefix{netip.MustParsePrefix(device)}, Remap: true})
		if err != nil {
			t.Fatalf("%s: %v", device, err)
		}
		rule := world.ledger().Rule(filing.RuleId)
		if rule == nil || !rule.Active() {
			t.Fatalf("%s: %+v", device, rule)
		}
		return filing.RuleId, rule.Route.GetExposedPrefix().GetAddress()
	}
	phoneId, phone := remap("192.168.80.5/32")
	if phone != testBridgeIpv4(100, 80, 128, 1) {
		t.Fatalf("the first exposed address: %x", phone)
	}
	if _, err := world.filer.Close(ctx, world.mcp(), phoneId, false); err != nil {
		t.Fatal(err)
	}
	ledger := world.ledger()
	if len(ledger.UpperRanges()) != 0 {
		t.Fatalf("the log still holds %x", ledger.UpperRanges())
	}
	withdrawnMs := ledger.Rule(phoneId).Withdrawn.TimeMs

	if _, tablet := remap("192.168.80.6/32"); tablet != testBridgeIpv4(100, 80, 128, 2) {
		t.Errorf("a device shared while the first one's route drains: %x", tablet)
	}
	aliases, err := BridgeSharePreflight(world.ledger(), testBridgeShareTargets(32))
	if err != nil || aliases[0].GetAliasHostBits() != 0x8003 {
		t.Errorf("an alias planned while the route drains: %v, %v", aliases, err)
	}

	drained := time.UnixMilli(withdrawnMs).Add(600 * time.Second)
	world.clock.advance(drained.Add(-time.Millisecond).Sub(world.clock.Now()))
	// the log was idle meanwhile, and its next entry comes at the present time
	world.net.timeMs = world.clock.Now().UnixMilli() - 1000
	if _, camera := remap("192.168.80.7/32"); camera != testBridgeIpv4(100, 80, 128, 3) {
		t.Errorf("a device shared at the drain's last moment: %x", camera)
	}
	world.clock.advance(time.Millisecond)
	printerId, printer := remap("192.168.80.8/32")
	if printer != testBridgeIpv4(100, 80, 128, 1) {
		t.Errorf("a device shared past the drain: %x", printer)
	}

	if _, err := world.filer.Close(ctx, world.mcp(), printerId, true); err != nil {
		t.Fatal(err)
	}
	if rule := world.ledger().Rule(printerId); rule.Withdrawn == nil || rule.Withdrawn.Mode != bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_RESET {
		t.Fatalf("the reset route: %+v", rule)
	}
	if _, next := remap("192.168.80.9/32"); next != testBridgeIpv4(100, 80, 128, 1) {
		t.Errorf("a device shared after a reset: %x", next)
	}
}
