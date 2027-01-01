//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Test ports and addresses pass through the real SidecarEgress session, not a test
// implementation of DNS resolution or dialing. The link maps only approved TEST-NET
// targets to local listeners.
type testCheckedDirectAutoEgress struct {
	t      *testing.T
	egress *sidecar.SidecarEgress
}

func (self *testCheckedDirectAutoEgress) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	self.t.Helper()
	if args.Egress != sidecar.AclComputeEgressAuto || args.ClientId != nil || args.Exit != "" || args.Country != "" || args.RequiredCountry != "" {
		self.t.Errorf("direct inference attempted a route other than unpinned auto: %+v", args)
	}
	return self.egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{
		Egress: args.Egress, ClientId: args.ClientId, Exit: args.Exit, Exclude: args.Exclude,
	})
}

// This covers the automatic preference between direct-model calls, not the
// user-selected egress modes in MODEL-9. A failed preference can relax only its
// exclusion before opening a window. An unavailable or refused window must not
// trigger authorization or send a provider request.
func TestDirectAutoEgressPreferenceExhaustionAndRecovery(t *testing.T) {
	exits := newTestEgressWorld(t)
	var exitA, exitB sidecar.Id
	exitA[0], exitB[0] = 0xa1, 0xb2
	offer := func(ids ...sidecar.Id) {
		exits.links.stateLock.Lock()
		defer exits.links.stateLock.Unlock()
		exits.links.exits = slices.Clone(ids)
	}
	providerAddr := netip.MustParseAddr("198.51.100.77")
	providerTarget := netip.AddrPortFrom(providerAddr, 443).String()
	offer(exitA)
	world := newTestDirectPathWorld(t, &testDirectPathOptions{
		model: func(model *computetest.FakeInferenceModel) {
			model.InputMicroUsdPerMillion = 0
			model.OutputMicroUsdPerMillion = 0
			model.CachedInputMicroUsdPerMillion = 0
		},
		egress: func(provider *computetest.FakeInferenceProvider) sidecar.ServiceEgressDialer {
			exits.doh.answer(provider.Host(), providerAddr)
			exits.publicDial = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != providerTarget {
					t.Errorf("unexpected public dial %s", address)
					return nil, errors.New("only the fixture provider is available")
				}
				return provider.DialContext(ctx, network, net.JoinHostPort(provider.Host(), "443"))
			}
			return &testCheckedDirectAutoEgress{t: t, egress: exits.egress(nil, nil)}
		},
	})
	world.provider.Script(testDirectTurn(), testDirectTurn(), testDirectTurn())
	openingBalance := world.provider.Balance(world.signer.Hotkey())
	infer := func(text string) {
		t.Helper()
		events, err := world.infer(world.call(text))
		if got := testDirectText(events); err != nil || got != "Hello" {
			t.Fatalf("%s: direct model returned %q, %v", text, got, err)
		}
		world.clock.Advance(time.Millisecond)
	}
	refuse := func(text, reason string, wantSuccessful int) {
		t.Helper()
		events, err := world.infer(world.call(text))
		if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorCapacity || !strings.Contains(err.Error(), reason) || len(events) != 0 {
			t.Fatalf("%s: got %d events and %v, want capacity refusal containing %q", text, len(events), err, reason)
		}
		if asks, calls, refusals, kept := len(world.broker.asked()), len(world.provider.Calls()), len(world.provider.Refusals()), len(world.settlement.kept()); asks != wantSuccessful || calls != wantSuccessful || refusals != 0 || kept != wantSuccessful {
			t.Fatalf("%s: got %d broker asks, %d provider calls, %d provider refusals, %d settlements", text, asks, calls, refusals, kept)
		}
	}

	infer("initial auto window")
	infer("reuse the sole eligible exit after exhausting the preference")
	offer()
	refuse("no automatic exits offered", "URnetwork's automatic exit isn't available now", 2)
	offer(exitB)
	infer("automatic exit returns after the outage")
	// A fresh window opens on A. Its unsafe answer cannot cause a retry on B
	// or authorize a call, even though both links can open.
	offer(exitA, exitB)
	exits.doh.answer(world.provider.Host(), netip.MustParseAddr("10.0.0.5"))
	refuse("public resolution returns a private address", string(sidecar.SidecarEgressCodeAddressRefused), 3)

	wantExcludes := [][]sidecar.Id{nil, {exitA}, nil, {exitA}, nil, {exitA}, {exitB}}
	asked := exits.links.askedArgs()
	if len(asked) != len(wantExcludes) {
		t.Fatalf("opened %d automatic selection attempts, want %d", len(asked), len(wantExcludes))
	}
	for i, request := range asked {
		if request.ClientId != nil || !slices.Equal(request.Exclude, wantExcludes[i]) {
			t.Errorf("attempt %d pinned %v or excluded %v, want no pin and exclusions %v", i+1, request.ClientId, request.Exclude, wantExcludes[i])
		}
	}
	dohTarget := netip.AddrPortFrom(testEgressDohAddr, 443).String()
	var providerDials []string
	for _, dial := range exits.exitDials() {
		switch {
		case strings.HasSuffix(dial, " "+providerTarget):
			providerDials = append(providerDials, dial)
		case !strings.HasSuffix(dial, " "+dohTarget):
			t.Errorf("unexpected dial %s", dial)
		}
	}
	wantDials := []string{exitA.String() + " " + providerTarget, exitA.String() + " " + providerTarget, exitB.String() + " " + providerTarget}
	if !slices.Equal(providerDials, wantDials) {
		t.Fatalf("provider dials %v, want %v", providerDials, wantDials)
	}
	successful := world.provider.Calls()
	saved := world.settlement.kept()
	for i, call := range successful {
		if call.State != computetest.FakeInferenceCallFinished || call.ChargeMicro != 0 || len(call.Receipts) != 1 ||
			!saved[i].Complete || saved[i].Nonce != call.Nonce || !bytes.Equal(saved[i].Receipt, []byte(call.Receipts[0])) {
			t.Errorf("call %d did not complete with the verified provider receipt and zero charge", i+1)
		}
	}
	if balance := world.provider.Balance(world.signer.Hotkey()); balance != openingBalance {
		t.Errorf("the fixture provider balance changed from %d to %d", openingBalance, balance)
	}
	t.Log("auto reused its only eligible exit, refused an empty route set before authorization, recovered on another exit, and refused a private answer without widening egress")
}
