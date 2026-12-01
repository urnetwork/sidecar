//go:build !ios_extension && !sidecar_http

// The host's provider and the network's overlay blocks (QD-1523): a gate hands its provider the blocks it is served
// with, and the provider's settings name them, and only them, on a copy of the component's.

package sidecar

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A record's blocks: the block, and the one it replaced while that drains, each once. A prefix no reader takes as a
// block, a drain that has ended and no record name nothing.
func TestBridgeBlockPrefixesNameTheBlockAndTheDrainingOne(t *testing.T) {
	block := netip.MustParsePrefix("100.80.0.0/16")
	previous := netip.MustParsePrefix("10.7.0.0/16")
	record := &bridge.BridgeBlock{
		Ipv4Prefix:     testBridgePrefix(100, 80, 0, 0, 16),
		PreviousPrefix: testBridgePrefix(10, 7, 0, 0, 16),
		DrainUntil:     2000,
	}
	for _, c := range []struct {
		nowMs int64
		want  []netip.Prefix
	}{
		{nowMs: 1999, want: []netip.Prefix{block, previous}},
		{nowMs: 2000, want: []netip.Prefix{block}},
	} {
		if got := bridgeBlockPrefixes(record, c.nowMs); !slices.Equal(got, c.want) {
			t.Errorf("at %d: %v, want %v", c.nowMs, got, c.want)
		}
	}

	same := &bridge.BridgeBlock{
		Ipv4Prefix:     testBridgePrefix(100, 80, 0, 0, 16),
		PreviousPrefix: testBridgePrefix(100, 80, 0, 0, 16),
		DrainUntil:     2000,
	}
	if got := bridgeBlockPrefixes(same, 0); !slices.Equal(got, []netip.Prefix{block}) {
		t.Errorf("a block that replaced itself: %v", got)
	}
	refused := &bridge.BridgeBlock{
		Ipv4Prefix:     testBridgePrefix(100, 80, 7, 0, 24),
		PreviousPrefix: testBridgePrefix(198, 18, 0, 0, 16),
		DrainUntil:     2000,
	}
	if got := bridgeBlockPrefixes(refused, 0); len(got) != 0 {
		t.Errorf("blocks no reader takes named %v", got)
	}
	if got := bridgeBlockPrefixes(nil, 0); len(got) != 0 {
		t.Errorf("no record named %v", got)
	}
}

// A gate builds its provider with the blocks serve is handed.
func TestBridgeProviderGateHandsItsProviderTheBlocks(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var built [][]netip.Prefix
	parts := &bridgeProviderParts{
		newNat: func(ctx context.Context, settings *connect.LocalUserNatSettings) *connect.LocalUserNat {
			return nil
		},
		newProvider: func(client *connect.Client, nat *connect.LocalUserNat, blocks []netip.Prefix) (func(), error) {
			built = append(built, blocks)
			return func() {}, nil
		},
	}
	gate, err := newBridgeProviderGate(&SidecarEnv{Ctx: ctx, Log: NewNoopLogger()}, testBridgeHook{}, DefaultBridgeComponentSettings(), parts)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	blocks := []netip.Prefix{netip.MustParsePrefix("100.80.0.0/16")}
	if err := gate.serve(blocks); err != nil {
		t.Fatal(err)
	}
	if len(built) != 1 || !slices.Equal(built[0], blocks) {
		t.Fatalf("the provider was built with %v, want %v", built, blocks)
	}
}

// The provider's settings are a copy of the component's, connect's defaults for none, naming the blocks and nothing
// the component's settings named in their place; the component's own settings never change, so each generation's
// provider names its own compile's blocks.
func TestBridgeProviderSettingsNameTheBlocksOnACopy(t *testing.T) {
	blocks := []netip.Prefix{netip.MustParsePrefix("100.80.0.0/16"), netip.MustParsePrefix("10.7.0.0/16")}

	defaults := bridgeProviderSettings(DefaultBridgeComponentSettings(), blocks)
	if !slices.Equal(defaults.PublicUnicastPrefixes, blocks) {
		t.Errorf("the default provider names %v, want %v", defaults.PublicUnicastPrefixes, blocks)
	}
	if defaults.SecurityPolicyGenerator == nil {
		t.Error("the default provider has no policy generator")
	}

	settings := DefaultBridgeComponentSettings()
	settings.Provider = connect.DefaultRemoteUserNatProviderSettings()
	settings.Provider.MaxSourceCount = 3
	settings.Provider.PublicUnicastPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	providerSettings := bridgeProviderSettings(settings, blocks)
	if providerSettings == settings.Provider {
		t.Fatal("the provider's settings are the component's own")
	}
	if providerSettings.MaxSourceCount != 3 {
		t.Errorf("the provider's settings lost the component's: %d sources", providerSettings.MaxSourceCount)
	}
	if !slices.Equal(providerSettings.PublicUnicastPrefixes, blocks) {
		t.Errorf("the provider names %v, want %v", providerSettings.PublicUnicastPrefixes, blocks)
	}
	if !slices.Equal(settings.Provider.PublicUnicastPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Errorf("the component's settings changed to %v", settings.Provider.PublicUnicastPrefixes)
	}
	blocks[0] = netip.MustParsePrefix("198.51.100.0/24")
	if providerSettings.PublicUnicastPrefixes[0] != netip.MustParsePrefix("100.80.0.0/16") {
		t.Error("the provider's settings share the blocks' slice")
	}
}
