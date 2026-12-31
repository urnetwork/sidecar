//go:build !ios_extension && !sidecar_http && !js

// A real signed network and in-memory vault. No device is contacted.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The standing commitment and the current device observation can change
// independently of the sponsor's settings.
type testEnclaveKeeperChoice struct {
	*testEnclaveLaunch
	settings     *EnclaveKeeperSettings
	evidence     EnclaveKeeperDevice
	offline      bool
	observations int
	amount       int64
	file         *EnclaveSettingsFile
}

// Return the current observation, including deliberately stale responses.
func (self *testEnclaveKeeperChoice) ObserveEnclaveKeeper(ctx context.Context, networkId Id, deviceId Id) (*EnclaveKeeperDevice, error) {
	self.observations++
	observation := self.evidence
	return &observation, nil
}

// The host never adjusts this commitment as a side effect of changing settings.
func (self *testEnclaveKeeperChoice) EnclaveCommitment(_ context.Context, networkId Id, enclaveId Id) (int64, bool) {
	return self.amount, self.file.EnclaveId == enclaveId && networkId == self.net.log.State().NetworkId()
}

// The original keeper is offline. Only the observed device can take its place.
func newTestEnclaveKeeperChoice(t *testing.T, owner bool, indexer bool) *testEnclaveKeeperChoice {
	t.Helper()
	test := &testEnclaveKeeperChoice{testEnclaveLaunch: newTestEnclaveLaunch(t, owner), amount: 2_000_000_000}
	deviceId, err := test.launch.store.args.Self()
	if err != nil {
		t.Fatal(err)
	}
	test.evidence = EnclaveKeeperDevice{NetworkId: test.net.log.State().NetworkId(), DeviceId: deviceId, AlwaysOn: true, Daemon: true}
	test.file, _, _ = testEnclaveSettingsFile(t, EnclaveStepRunning)
	if indexer {
		_, args := testEnclaveBootstrap(t)
		test.file.Role = "indexer"
		args.Role, _ = enclaveSettingsRole(test.file.Role)
		test.file.Incarnations[0].Bootstrap, err = NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := MarshalEnclaveSettingsFile(test.file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.writer = deviceId
	test.vault.save(t, deviceId, test.file.EnclaveId, test.file.Name)
	test.vault.put(EnclaveSettingsPath(test.file.EnclaveId), deviceId, data)
	test.launch.host = test
	test.settings = &EnclaveKeeperSettings{
		local: test.launch,
		installed: func() (*EnclaveLauncher, error) {
			if test.offline {
				return nil, ErrEnclaveNoProvider
			}
			return test.launch, nil
		},
	}
	return test
}

// Re-read the exact bytes the vault accepted. Only Keeper may differ.
func (self *testEnclaveKeeperChoice) checkWrite(t *testing.T, keeper *Id) {
	t.Helper()
	file := *self.file
	file.Keeper = keeper
	expected, err := MarshalEnclaveSettingsFile(&file, DefaultEnclaveSettings())
	if err != nil || len(self.vault.written) != 1 || !bytes.Equal(self.vault.written[0], expected) ||
		self.request != nil || self.done != nil || self.amount != 2_000_000_000 {
		t.Fatal("keeper changed more than its field", len(self.vault.written), err)
	}
}

// The sponsor may choose a verified daemon. A network indexer requires an
// administrator. The separate standing amount is not a new reservation.
func TestEnclaveKeeperChoiceCurrentDevice(t *testing.T) {
	for _, indexer := range []bool{false, true} {
		test := newTestEnclaveKeeperChoice(t, indexer, indexer)
		next := test.evidence.DeviceId
		review, err := test.settings.Plan(t.Context(), test.file.EnclaveId, next.String())
		if err != nil || !review.Eligible || review.Current != test.file.Keeper.String() || review.Choice != next.String() ||
			!review.ReserveDefault || !review.CommitmentKnown || review.CommitmentNanoUsd != test.amount ||
			!strings.Contains(review.Terms, "cannot undo a stop") || !strings.Contains(review.Terms, "keychain stays open") || strings.Contains(review.Terms, "Owners") != indexer {
			t.Fatal("review", review, err)
		}
		raw, err := json.Marshal(review)
		if err != nil || bytes.Contains(raw, []byte("bootstrap")) || bytes.Contains(raw, []byte("secret")) {
			t.Fatal("unsafe review", err)
		}
		var unconfirmed SidecarActOrigin
		if err := test.settings.Confirm(t.Context(), *review, unconfirmed); !errors.Is(err, ErrSidecarGateDenied) || len(test.vault.written) != 0 {
			t.Fatal("accepted unconfirmed choice", err)
		}
		if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil || test.observations != 2 {
			t.Fatal("did not verify the appointment twice", test.observations, err)
		}
		test.checkWrite(t, &next)
		if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) || len(test.vault.written) != 1 {
			t.Fatal("stale approval", err)
		}
	}
}

// Explicit off works even when neither the provider nor the old device is
// available. Missing, zero and malformed ids can never clear that device.
func TestEnclaveKeeperChoiceOfflineWithdrawal(t *testing.T) {
	for _, indexer := range []bool{false, true} {
		test := newTestEnclaveKeeperChoice(t, indexer, indexer)
		test.offline = true
		id := test.file.EnclaveId
		for _, choice := range []string{"", " ", "OFF", " off", (Id{}).String(), "phone"} {
			if _, err := test.settings.Plan(t.Context(), id, choice); !errors.Is(err, ErrEnclaveSettingsInvalid) {
				t.Fatal("accepted", choice, err)
			}
		}
		review, err := test.settings.Plan(t.Context(), id, test.evidence.DeviceId.String())
		if err != nil || review.Eligible || review.CommitmentKnown {
			t.Fatal("offline review", review, err)
		}
		if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveKeeperUnavailable) {
			t.Fatal("assigned while offline", err)
		}
		review, err = test.settings.Plan(t.Context(), id, "off")
		if err != nil || !review.Eligible || review.ReserveDefault != indexer || review.Current == "off" {
			t.Fatal("withdrawal", review, err)
		}
		if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil || test.observations != 0 {
			t.Fatal("required the old keeper", err)
		}
		test.checkWrite(t, nil)
	}
}

// The host answers for the exact device and network each time.
func TestEnclaveKeeperChoiceRechecksObservation(t *testing.T) {
	test := newTestEnclaveKeeperChoice(t, false, false)
	good := test.evidence
	// a review holds the device's id in one text, whichever way it was asked for
	review, err := test.settings.Plan(t.Context(), test.file.EnclaveId, ToolIdDigits(good.DeviceId.String()))
	if err != nil || !review.Eligible || review.Choice != good.DeviceId.String() {
		t.Fatal(review, err)
	}
	for _, change := range []func(*EnclaveKeeperDevice){
		func(e *EnclaveKeeperDevice) { e.DeviceId = test.net.owner.sidecarId },
		func(e *EnclaveKeeperDevice) { e.NetworkId = testConfigId("another network") },
		func(e *EnclaveKeeperDevice) { e.AlwaysOn = false },
		func(e *EnclaveKeeperDevice) { e.Daemon = false },
	} {
		test.evidence = good
		change(&test.evidence)
		if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveKeeperUnavailable) || len(test.vault.written) != 0 {
			t.Fatal("stale observation", err)
		}
	}
	test.evidence = good
	test.net.consentedMember("another")
	if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) || len(test.vault.written) != 0 {
		t.Fatal("changed configuration", err)
	}
}

// Owning the network does not authorize a different member's restart.
func TestEnclaveKeeperChoiceSponsorAndIndexerAuthority(t *testing.T) {
	test := newTestEnclaveKeeperChoice(t, false, false)
	test.evidence.DeviceId = test.net.owner.sidecarId
	review, err := test.settings.Plan(t.Context(), test.file.EnclaveId, test.evidence.DeviceId.String())
	if err != nil || review.Eligible || test.observations != 0 {
		t.Fatal("another sponsor", review, err)
	}
	unauthorized := newTestEnclaveKeeperChoice(t, false, true)
	if _, err := unauthorized.settings.Plan(t.Context(), unauthorized.file.EnclaveId, "off"); !errors.Is(err, ErrEnclaveIndexerAdmin) {
		t.Fatal("member changed shared keeper", err)
	}
	shared := newTestEnclaveKeeperChoice(t, true, true)
	shared.evidence.DeviceId = shared.net.sponsorDevice.sidecarId
	review, err = shared.settings.Plan(t.Context(), shared.file.EnclaveId, shared.evidence.DeviceId.String())
	if err != nil || review.Eligible || shared.observations != 0 {
		t.Fatal("ordinary member as shared keeper", review, err)
	}
}
