//go:build !ios_extension && !sidecar_http

// The host's NAT and provider for one client generation (DESIGN-DETAILS 12.2.5's gate): the generation's LocalUserNat is
// built with the device role's hook in its settings, so no flow of it ever runs unhooked (12.1's D.3, a provider before
// its hook), and the RemoteUserNatProvider that lets a source's frames reach it is built only once the component's
// catch-up has run. Both end with the generation's context, and with them its flows, so a new generation keeps the sink
// and binds a new NAT when its hook is set.
//
// The provider takes contracts as the generation's client provides them; which sources may open one is C13's and the
// contract gate's (ACL-M4-01). A daemon's client sets ExposeVerifiedPeerClientKey (rpc_subprotocol.go), which the hook's
// VerifyPrincipal needs: with it off a peer reads as no session and is refused (BRIDGE-M4-10).
//
// The provider's policy judges the network's overlay blocks public unicast (QD-1523): connect holds all of 100.64/10 not
// public, so without them a flow the public rules judge, a forged source's or a share's while no share stands, would be
// refused before the hook decided it. Only this sidecar-owned host's provider names them, whose hook denies every mode
// but Network and FriendsAndFamily, so a flow the rule now passes is still the hook's to refuse; the sdk's exit NAT,
// whose public role hands such a flow to the public rules, names none. The blocks are the compile's in force when the
// provider is built, the block and the one it replaced while that drains; a block a later compile brings is named by
// the next generation's provider, and until then a flow the public rules judge there is refused as not public, the
// closed direction. Network flows and a standing share's never meet the rule.

package sidecar

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One generation's gate: its NAT from the start, its provider once serve runs.
type bridgeProviderGate struct {
	env         *SidecarEnv
	nat         *connect.LocalUserNat
	newProvider func(client *connect.Client, nat *connect.LocalUserNat, blocks []netip.Prefix) (func(), error)

	stateLock     sync.Mutex
	closeProvider func()
	closed        bool
}

// The connect parts a gate builds, which tests stand in for.
type bridgeProviderParts struct {
	// Builds the NAT from its settings, which carry the hook.
	newNat func(ctx context.Context, settings *connect.LocalUserNatSettings) *connect.LocalUserNat
	// Builds the provider over the generation's client and the NAT, its policy judging blocks public unicast, and the
	// function that closes it.
	newProvider func(client *connect.Client, nat *connect.LocalUserNat, blocks []netip.Prefix) (func(), error)
}

// connect's own parts, on the component's settings.
func defaultBridgeProviderParts(settings *BridgeComponentSettings) *bridgeProviderParts {
	return &bridgeProviderParts{
		newNat: func(ctx context.Context, natSettings *connect.LocalUserNatSettings) *connect.LocalUserNat {
			return connect.NewLocalUserNat(ctx, "bridge", natSettings)
		},
		newProvider: func(client *connect.Client, nat *connect.LocalUserNat, blocks []netip.Prefix) (func(), error) {
			provider, err := connect.TryNewRemoteUserNatProvider(client, nat, bridgeProviderSettings(settings, blocks))
			if err != nil {
				return nil, err
			}
			return provider.Close, nil
		},
	}
}

// A generation's provider settings: a copy of the component's, connect's defaults for none, its policy judging blocks
// public unicast in place of any prefixes the component's settings name.
func bridgeProviderSettings(settings *BridgeComponentSettings, blocks []netip.Prefix) *connect.RemoteUserNatProviderSettings {
	providerSettings := connect.DefaultRemoteUserNatProviderSettings()
	if settings.Provider != nil {
		copied := *settings.Provider
		providerSettings = &copied
	}
	providerSettings.PublicUnicastPrefixes = slices.Clone(blocks)
	return providerSettings
}

// The generation's NAT, built now with hook in a copy of the settings' NAT settings; no provider yet. hook must be
// the device role's, never nil: a NAT with no hook carries flows as before hooks existed.
func newBridgeProviderGate(env *SidecarEnv, hook connect.EgressHook, settings *BridgeComponentSettings, parts *bridgeProviderParts) (*bridgeProviderGate, error) {
	if hook == nil {
		return nil, errors.New("bridge provider: the device role gives no hook")
	}
	natSettings := connect.DefaultLocalUserNatSettings()
	if settings.Nat != nil {
		copied := *settings.Nat
		natSettings = &copied
	}
	natSettings.EgressHook = hook
	return &bridgeProviderGate{
		env:         env,
		nat:         parts.newNat(env.Ctx, natSettings),
		newProvider: parts.newProvider,
	}, nil
}

// Builds the provider on the generation's client, its policy judging blocks public unicast: from here on a source's
// frame can reach the NAT.
func (self *bridgeProviderGate) serve(blocks []netip.Prefix) error {
	closeProvider, err := self.newProvider(self.env.Client, self.nat, blocks)
	if err != nil {
		return err
	}
	keep := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.closeProvider = closeProvider
		return true
	}()
	if !keep {
		closeProvider()
		return errors.New("bridge provider: the generation ended")
	}
	return nil
}

// Ends the provider, then the NAT, and with it every flow the generation carried. Idempotent.
func (self *bridgeProviderGate) close() {
	var closeProvider func()
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.closed = true
		closeProvider = self.closeProvider
		return true
	}()
	if !first {
		return
	}
	if closeProvider != nil {
		closeProvider()
	}
	if self.nat != nil {
		self.nat.Close()
	}
}

// A block record's overlay blocks as a provider's policy names them: the block, and the one it replaced while that
// drains at nowMs. A prefix no reader takes is left out, and nil holds none.
func bridgeBlockPrefixes(block *bridge.BridgeBlock, nowMs int64) []netip.Prefix {
	prefixes := []netip.Prefix{}
	add := func(wire *bridge.BridgeIpv4Prefix) {
		if wire == nil {
			return
		}
		if prefix, err := bridgeCheckBlockPrefix(wire); err == nil && !slices.Contains(prefixes, prefix.netip()) {
			prefixes = append(prefixes, prefix.netip())
		}
	}
	add(block.GetIpv4Prefix())
	if nowMs < block.GetDrainUntil() {
		add(block.GetPreviousPrefix())
	}
	return prefixes
}
