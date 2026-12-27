package device

// Direct links (D-PROTO-10, D-BRIDGE-5; owner decision 296): a link goes peer to peer where the two devices can reach
// each other, and stays on the relay where they cannot, connect moving it either way under the same Required session.
// A direct link shows each end's internet address to the other, so the compile says which may (BridgeRuleLink.direct):
// one to a device of this network while the network's direct_links is on, never a share's and never a paired device's.
// This file holds the host to what the compile said. A target in two compiles that differ in it is two targets, so a
// person who turns the setting off ends the direct links at the next compile.

import "context"

// The settings a host builds the link of ctx with, the context NewBridgeLink was handed: settings, with LinkAllowDirect
// held to what the rules allow this one link. A context of no build allows none. Nil settings are
// DefaultBridgeSettings.
func BridgeLinkBuildSettings(ctx context.Context, settings *BridgeSettings) *BridgeSettings {
	if settings == nil {
		settings = DefaultBridgeSettings()
	}
	built, _ := ctx.Value(bridgeLinkContextKey{}).(*bridgeLinkBuilt)
	if !settings.LinkAllowDirect || built != nil && built.link.target.Direct && !built.link.target.shareLink() {
		return settings
	}
	relayed := *settings
	relayed.LinkAllowDirect = false
	return &relayed
}

// Mobile settings for the dedicated links of an app or a page (OpenAppLink), which carry a model's calls and a harness's
// and never go direct.
func AppLinkBridgeSettings() *BridgeSettings {
	settings := MobileBridgeSettings()
	settings.LinkAllowDirect = false
	return settings
}
