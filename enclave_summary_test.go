//go:build !ios_extension && !sidecar_http

// Member summaries expose only verified status for the exact incarnation.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A synthetic local status source. It never contacts a provider.
type testEnclaveInspection struct {
	observed *EnclaveInspection
}

// Return a stored answer, including stale answers for the conflict tests.
func (self *testEnclaveInspection) InspectEnclave(ctx context.Context, id Id, incarnation uint64) (*EnclaveInspection, error) {
	if self.observed == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return self.observed, nil
}

// The real vault file in the synthetic fixture holds fields that have no
// place in a CLI response. Neither they nor a setup endpoint may appear.
func TestEnclaveSummaryVerifiedStatusAndPublicFields(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	file, private, bootstrap := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	data, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	directory.save(t, world.phone, file.EnclaveId, file.Name)
	directory.put(EnclaveSettingsPath(file.EnclaveId), world.phone, data)
	hash := EnclaveBootstrapSha256(bootstrap)
	view := &protocol.EnclaveView{
		EnclaveId: file.EnclaveId.Bytes(), Incarnation: file.Incarnations[0].Incarnation,
		State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, Unreachable: true,
		Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Shape: file.Shape, Provider: file.Provider,
		BootstrapSha256: hash[:], SetupHost: "setup-host.invalid", PricePerHour: 6_000_000,
	}
	source := &testEnclaveInspection{observed: &EnclaveInspection{
		View: view, Address: netip.MustParseAddr("2001:db8::1"), PrivateName: "studio.example",
	}}
	line := func(id string, locale string) (string, error) {
		if id != EnclaveCathedralDisclosureId || locale != "en" {
			t.Fatal("wrong disclosure", id, locale)
		}
		return "The operator can read the room.", nil
	}
	cards, err := store.summaries(t.Context(), "", "en", source, line)
	if err != nil || len(cards) != 1 {
		t.Fatal(cards, err)
	}
	card := cards[0]
	if card.State != "running" || !card.Unreachable || card.HourNanoUsd != 6_000_000 || card.Address != "2001:db8::1" ||
		card.Badge != EnclaveCathedralBadge || card.Label != "" || card.Disclosure == "" || card.Keeper == nil {
		t.Fatalf("incomplete card %+v", card)
	}
	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"setup-host.invalid", "setup_secret", "bootstrap", "attestation", "nonce",
		base64.StdEncoding.EncodeToString(private), base64.StdEncoding.EncodeToString(bootstrap)} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatal("private provisioning data reached a card")
		}
	}
	view.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	source.observed.StopCause = "balance"
	cards, err = store.summaries(t.Context(), file.Name, "en", source, line)
	if err != nil || len(cards) != 1 || cards[0].State != "stopped" || cards[0].StopCause != "balance" ||
		cards[0].Unreachable || cards[0].Address != "" || cards[0].PrivateName != "" {
		t.Fatal("stopped card", cards, err)
	}
	// the app tells the person of a hold by this cause; a cause that no list names is left out
	for observed, shown := range map[string]string{string(EnclaveStopHold): "hold", "mining": ""} {
		source.observed.StopCause = observed
		cards, err = store.summaries(t.Context(), file.Name, "en", source, line)
		if err != nil || len(cards) != 1 || cards[0].StopCause != shown {
			t.Fatal("stopped by", observed, cards, err)
		}
	}
	view.Incarnation++
	if cards, err := store.summaries(t.Context(), file.Name, "en", source, line); !errors.Is(err, ErrEnclaveSettingsConflict) || cards != nil {
		t.Fatal("mixed incarnations", err)
	}
	view.Incarnation--
	view.BootstrapSha256[0] ^= 1
	if cards, err := store.summaries(t.Context(), file.Name, "en", source, line); !errors.Is(err, ErrEnclaveSettingsConflict) || cards != nil {
		t.Fatal("mixed bootstraps", err)
	}
	source.observed = nil
	cards, err = store.summaries(t.Context(), file.Name, "en", source, line)
	if err != nil || len(cards) != 1 || cards[0].State != "unavailable" || cards[0].HourNanoUsd != 0 || cards[0].Disclosure == "" {
		t.Fatal("invented provider status", cards, err)
	}
}

// Match the signed approval for both sub-cent rates and whole cents.
func TestEnclaveSummaryExactHourlyPrice(t *testing.T) {
	for _, price := range []struct {
		amount uint64
		text   string
	}{
		{amount: 1, text: "$0.000000001"},
		{amount: 6_000_000, text: "$0.006"},
		{amount: 12_000_000, text: "$0.012"},
		{amount: 4_320_000_000, text: "$4.32"},
	} {
		if got := EnclavePriceText(price.amount); got != price.text {
			t.Fatalf("price %d: got %s, expected %s", price.amount, got, price.text)
		}
	}
}
