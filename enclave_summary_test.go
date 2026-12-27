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
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	cards, err := store.summaries(t.Context(), "", "en", source, line, nil)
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
	cards, err = store.summaries(t.Context(), file.Name, "en", source, line, nil)
	if err != nil || len(cards) != 1 || cards[0].State != "stopped" || cards[0].StopCause != "balance" ||
		cards[0].Unreachable || cards[0].Address != "" || cards[0].PrivateName != "" {
		t.Fatal("stopped card", cards, err)
	}
	// the app tells the person of a hold by this cause; a cause that no list names is left out
	for observed, shown := range map[string]string{string(EnclaveStopHold): "hold", "mining": ""} {
		source.observed.StopCause = observed
		cards, err = store.summaries(t.Context(), file.Name, "en", source, line, nil)
		if err != nil || len(cards) != 1 || cards[0].StopCause != shown {
			t.Fatal("stopped by", observed, cards, err)
		}
	}
	view.Incarnation++
	if cards, err := store.summaries(t.Context(), file.Name, "en", source, line, nil); !errors.Is(err, ErrEnclaveSettingsConflict) || cards != nil {
		t.Fatal("mixed incarnations", err)
	}
	view.Incarnation--
	view.BootstrapSha256[0] ^= 1
	if cards, err := store.summaries(t.Context(), file.Name, "en", source, line, nil); !errors.Is(err, ErrEnclaveSettingsConflict) || cards != nil {
		t.Fatal("mixed bootstraps", err)
	}
	source.observed = nil
	cards, err = store.summaries(t.Context(), file.Name, "en", source, line, nil)
	if err != nil || len(cards) != 1 || cards[0].State != "unavailable" || cards[0].HourNanoUsd != 0 || cards[0].Disclosure == "" {
		t.Fatal("invented provider status", cards, err)
	}
}

// An enclave that no device keeps says on its card what follows and how the person appoints one. One with a keeper says
// nothing of that.
func TestEnclaveSummarySaysWhenNoDeviceKeepsIt(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	directory.save(t, world.phone, testConfigId("the unkept enclave"), "studio")
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	data, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	directory.save(t, world.phone, file.EnclaveId, file.Name)
	directory.put(EnclaveSettingsPath(file.EnclaveId), world.phone, data)
	line := func(string, string) (string, error) { return "The operator can read the room.", nil }
	cards, err := store.summaries(t.Context(), "", "en", &testEnclaveInspection{}, line, nil)
	if err != nil || len(cards) != 2 {
		t.Fatal(cards, err)
	}
	for _, card := range cards {
		if card.Name == file.Name {
			if card.Keeper == nil || card.KeeperHint != "" {
				t.Fatalf("a kept enclave's card says %q", card.KeeperHint)
			}
			continue
		}
		if card.Keeper != nil || !strings.Contains(card.KeeperHint, "waits for you") || !strings.Contains(card.KeeperHint, "`ur enclave keeper studio <device>`") {
			t.Fatalf("the card of an enclave without a keeper says %q", card.KeeperHint)
		}
	}
}

// A card says the egress in force, not the settings' word for it: an enclave whose sponsor chose none reaches out under
// the network's exits, one made with auto does not under the network's none, and the indexer, which no settings open, has
// none until a row names it an exit (§11.8). A device that reads no rules, and an enclave that runs nowhere, have the
// settings' own.
func TestEnclaveSummaryEgressIsTheOneInForce(t *testing.T) {
	exits, none := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	for _, c := range []struct {
		name  string
		role  string
		saved string
		step  int
		rows  bridge.BridgeEgressMode
		blind bool
		want  string
	}{
		{name: "none under the network's exits", role: "agents", saved: "none", step: EnclaveStepRunning, rows: exits, want: "exits"},
		{name: "auto under the network's none", role: "agents", saved: "auto", step: EnclaveStepRunning, rows: none, want: "none"},
		{name: "direct under the network's none", role: "agents", saved: "direct", step: EnclaveStepRunning, rows: none, want: "none"},
		{name: "auto with no rule", role: "agents", saved: "auto", step: EnclaveStepRunning, want: "auto"},
		{name: "the indexer with no rule", role: "indexer", saved: "auto", step: EnclaveStepRunning, want: "none"},
		{name: "the indexer under the network's exits", role: "indexer", saved: "auto", step: EnclaveStepRunning, rows: exits, want: "exits"},
		{name: "a device that reads no rules", role: "agents", saved: "none", step: EnclaveStepRunning, rows: exits, blind: true, want: "none"},
		{name: "one not running yet", role: "agents", saved: "none", step: EnclaveStepAdmitted, rows: exits, want: "none"},
	} {
		world := newTestEnclaveStoreWorld()
		store, directory := testEnclaveDirectoryStore(t, world, world.phone)
		file, _, _ := testEnclaveSettingsFile(t, c.step)
		fixture := newAclTestFixture()
		owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
		tags := []Id{EnclaveTagAtom(), EnclaveIdTagAtom(file.EnclaveId)}
		for _, atom := range tags {
			fixture.rows.Atoms = append(fixture.rows.Atoms, &protocol.AclAtom{Atom: atom.Bytes(), TagOwnerMemberIds: [][]byte{owner.Bytes()}})
		}
		room := fixture.agent(owner, tags...)
		if c.rows != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED {
			rows, err := bridgeRowsWithEgress(nil, EnclaveTagAtom(), c.rows)
			if err != nil {
				t.Fatal(err)
			}
			fixture.rows.Bridge = rows
		}
		acl := fixture.state(t)
		if c.blind {
			acl = nil
		}
		file.Role, file.Egress, file.Incarnations[0].SidecarId = c.role, c.saved, &room
		if c.saved == "direct" {
			file.EgressOffEffectKey = strings.Repeat("5e", 32)
		}
		_, args := testEnclaveBootstrap(t)
		args.Role, _ = enclaveSettingsRole(c.role)
		bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		file.Incarnations[0].Bootstrap = bootstrap
		data, err := MarshalEnclaveSettingsFile(file, world.settings)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		directory.save(t, world.phone, file.EnclaveId, file.Name)
		directory.put(EnclaveSettingsPath(file.EnclaveId), world.phone, data)
		cards, err := store.summaries(t.Context(), "", "en", nil, nil, acl)
		if err != nil || len(cards) != 1 || cards[0].Egress != c.want {
			t.Errorf("%s: %+v, %v", c.name, cards, err)
		}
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
