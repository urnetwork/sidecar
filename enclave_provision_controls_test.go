//go:build !ios_extension && !sidecar_http && !js

// The broker and own-cloud controls can be installed on the same device.
// No test here supplies a broker client. A wrong route is an error.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A bound keeper over the signed synthetic vault with no real provider.
func testEnclaveBoundKeeper(world *testKeeperWorld, controls *EnclaveLifecycle) *EnclaveKeeper {
	controls.Store = world.keeper.Store
	controls.Keeper = world.keeper
	host := &EnclaveProvisioner{store: world.keeper.Store, lifecycle: controls}
	host.bindLifecycle()
	return controls.Keeper
}

// A fresh exact plan and the independent host must agree even after
// that host returns. Refuse a bare start, expiry and changed facts.
func TestEnclaveProvisionPlannedHandoff(t *testing.T) {
	for _, provider := range []string{EnclaveProviderCathedral, EnclaveProviderGcp} {
		world := newTestKeeperWorld(t, true, provider)
		world.facts.OwnAccount = EnclaveCloudKnown(provider)
		world.facts.Expires = world.clock.Now().Add(time.Hour)
		world.facts.View.PricePerHour = 1234
		k := testEnclaveBoundKeeper(world, &EnclaveLifecycle{})
		ctx := t.Context()
		card, err := k.Housekeep(ctx, world.enclaveId)
		if err != nil || !card.AskPerson || card.Replace || len(world.effects) != 0 {
			t.Fatal("missing independent host", card, err)
		}
		k.AuthorizeReplacement = func(context.Context, EnclaveProfileReplacement) error { return ErrSidecarGateDenied }
		card, err = k.Housekeep(ctx, world.enclaveId)
		if !errors.Is(err, ErrSidecarGateDenied) || !card.Replace {
			t.Fatal("refusal", card, err)
		}
		if k.StartNext(ctx, card.Target, true) == nil || k.StartNext(ctx, card.Target, false) == nil || len(world.effects) != 0 {
			t.Fatal("bare start")
		}
		k.AuthorizeReplacement = func(ctx context.Context, plan EnclaveProfileReplacement) error {
			world.facts.View.PricePerHour++
			return nil
		}
		if _, err = k.Housekeep(ctx, world.enclaveId); err == nil || len(world.effects) != 0 {
			t.Fatal("changed rate")
		}
		k.AuthorizeReplacement = func(ctx context.Context, plan EnclaveProfileReplacement) error {
			if plan.Provider != provider || plan.HourNanoUsd != 1235 || !plan.MakeBeforeBreak {
				return ErrSidecarGateDenied
			}
			return nil
		}
		if _, err = k.Housekeep(ctx, world.enclaveId); err != nil || !slices.Equal(world.effects, []string{"handoff"}) {
			t.Fatal(provider, err, world.effects)
		}
		k.AuthorizeReplacement = func(ctx context.Context, plan EnclaveProfileReplacement) error {
			world.clock.Advance(time.Hour)
			return nil
		}
		if _, err = k.Housekeep(ctx, world.enclaveId); err == nil || len(world.effects) != 1 {
			t.Fatal("expired while confirming")
		}
		card, err = k.Housekeep(ctx, world.enclaveId)
		if err != nil || !card.Expired || card.Replace || !card.AskPerson || len(world.effects) != 1 {
			t.Fatal("already expired", err)
		}
	}
}

// Removing a keeper from the latest signed settings never delegates
// an automatic replacement to the observing member.
func TestEnclaveProvisionReplacementNeedsKeeper(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.Expires = world.clock.Now().Add(time.Hour)
	world.facts.View.PricePerHour = 2345
	world.keeper.AuthorizeReplacement = func(context.Context, EnclaveProfileReplacement) error {
		t.Fatal("no keeper was chosen")
		return nil
	}
	k := testEnclaveBoundKeeper(world, &EnclaveLifecycle{})
	ctx := t.Context()
	read, err := k.Store.Read(ctx, world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Keeper = nil
	if _, err := k.Store.Write(ctx, read, read.File); err != nil {
		t.Fatal(err)
	}
	card, err := k.Housekeep(ctx, world.enclaveId)
	if err != nil || !card.AskPerson || card.Replace || len(world.effects) != 0 {
		t.Fatal("implicit keeper", err)
	}
}

// Neither own-cloud cleanup nor a verified restart can use a broker
// endpoint. A removed or absent control stops before the first write.
func TestEnclaveProvisionOwnCloudControls(t *testing.T) {
	ctx := t.Context()
	world := newTestKeeperWorld(t, false, EnclaveProviderAws)
	world.facts.OwnAccount = true
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.Revoked = true
	world.facts.ProviderLost = true
	n := 0
	stop := func(context.Context, EnclaveLifecycleTarget, EnclaveStopRecord) error { n++; return nil }
	revoke := func(context.Context, EnclaveLifecycleTarget, []byte) error { n++; return nil }
	controls := &EnclaveLifecycle{RecordStop: stop, Revoke: revoke}
	k := testEnclaveBoundKeeper(world, controls)
	card, err := k.Housekeep(ctx, world.enclaveId)
	if err != nil || !slices.Equal(world.effects, []string{"start"}) {
		t.Fatal("lost cloud", err)
	}
	target := card.Target
	key := make([]byte, sha256.Size)
	if controls.RecordStop(ctx, target, EnclaveStopRecord{}) == nil || controls.Revoke(ctx, target, key) == nil ||
		controls.Destroy(ctx, target, key) == nil || controls.RequestStop(ctx, target) == nil || n != 0 {
		t.Fatal("missing provider", n)
	}
	if _, err := controls.RequestStart(ctx, target); err == nil {
		t.Fatal("missing own-cloud start")
	}
	// of an incarnation that is not the settings', it asks for nothing and says so, in the words of its cause
	stale := target
	stale.Incarnation++
	if err := k.StartNext(ctx, stale, false); !enclaveStartAskedNothing(err) || !errors.Is(err, ErrEnclaveSettingsConflict) ||
		err.Error() != ErrEnclaveSettingsConflict.Error() || !slices.Equal(world.effects, []string{"start"}) {
		t.Fatal("a stale start", err, world.effects)
	}
	controls = &EnclaveLifecycle{RecordStop: stop, Revoke: revoke, Destroy: revoke,
		RequestStop:  func(context.Context, EnclaveLifecycleTarget) error { n++; return nil },
		RequestStart: func(context.Context, EnclaveLifecycleTarget) (EnclaveLifecycleTarget, error) { n++; return target, nil },
	}
	testEnclaveBoundKeeper(world, controls)
	changed := target
	changed.SidecarId = NewId()
	if controls.RequestStop(ctx, changed) == nil || controls.Destroy(ctx, changed, key) == nil || n != 0 {
		t.Fatal("wrong target")
	}
	if _, err := controls.RequestStart(ctx, target); err != nil {
		t.Fatal(err)
	}
	if controls.RecordStop(ctx, target, EnclaveStopRecord{}) != nil || controls.RequestStop(ctx, target) != nil ||
		controls.Revoke(ctx, target, key) != nil || controls.Destroy(ctx, target, key) != nil || n != 5 {
		t.Fatal("dedicated controls", n)
	}
}

// A card shows what the broker holds of the incarnation its settings name. A broker that answers nothing, or answers
// for another incarnation, leaves the card its settings and never fails the other cards.
func TestEnclaveProvisionerInspectsBrokerState(t *testing.T) {
	view := testEnclaveClientView()
	body, err := proto.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		status      int
		incarnation uint64
		shown       bool
	}{
		{status: http.StatusOK, incarnation: view.Incarnation, shown: true},
		{status: http.StatusOK, incarnation: view.Incarnation + 1},
		{status: http.StatusNotFound, incarnation: view.Incarnation},
		{status: http.StatusForbidden, incarnation: view.Incarnation},
	} {
		host := &EnclaveProvisioner{client: newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}},
			func(*http.Request) (*http.Response, error) {
				return testEnclaveClientReply(test.status, "application/x-protobuf", body), nil
			})}
		inspection, err := host.InspectEnclave(t.Context(), testEnclaveClientId, test.incarnation)
		if test.shown {
			if err != nil || inspection == nil || !proto.Equal(inspection.View, view) {
				t.Errorf("incarnation %d at status %d: %+v, %v", test.incarnation, test.status, inspection, err)
			}
			continue
		}
		if inspection != nil || !errors.Is(err, ErrEnclaveSettingsUnavailable) {
			t.Errorf("incarnation %d at status %d: %+v, %v", test.incarnation, test.status, inspection, err)
		}
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	host := &EnclaveProvisioner{client: newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}},
		func(request *http.Request) (*http.Response, error) { return nil, request.Context().Err() })}
	if _, err := host.InspectEnclave(ended, testEnclaveClientId, view.Incarnation); !errors.Is(err, context.Canceled) {
		t.Errorf("an ended read answered %v", err)
	}
}
