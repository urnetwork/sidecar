//go:build !ios_extension

// Cover bounded site and relying party lookups and recheck the chosen account before releasing a credential.
package sidecar

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A browser origin is exact, including the scheme and port. Only saved URLs may carry a path.
func TestMailFillOriginRefusesAmbiguousSites(t *testing.T) {
	for _, site := range []string{"", "http://shop.example", "shop.example", "https://shop.example:8443", "https://user@shop.example",
		"https://shop.example/#notes", "https://shop.example?", "https://shop.example/login", "https://shop.example%2flogin",
		"https://shop.example/%2f", "https://shop.example..", "https://shop.example\\@attacker.example", "https://127.0.0.1", "https://invalid"} {
		if mailFillOrigin(site, false) != "" {
			t.Fatal("accepted an ambiguous requesting origin")
		}
	}
	if mailFillOrigin("https://SHOP.example.:443/", false) != "https://shop.example" ||
		mailFillOrigin("bücher.example/login#private", true) != "https://xn--bcher-kva.example" {
		t.Fatal("lost an unambiguous origin")
	}
	for _, bad := range []*MailFillQuery{nil, {}, {App: true, Origin: "https://shop.example", Max: 1}, {App: true, RpId: "shop.example", Max: 1},
		{Origin: "https://shop.example", RpId: "shop.example", Max: 1}, {RpId: "com", Max: 1}, {App: true, Max: DefaultMailVaultSettings().FillMaxCount + 1}} {
		if bad.valid(DefaultMailVaultSettings()) {
			t.Fatal("accepted a broad or mixed fill query")
		}
	}
}

// The chooser sees only this site's summaries. Selecting an account reads exactly one secret and checks site,
// erasures, live state and consent again. Nothing in the summary is useful as a password or an OTP seed.
func TestMailFillSummaryAndSelection(t *testing.T) {
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entry := testMailVaultEntry("shop@otter-4821.acme.root.example", "synthetic password")
	entry.Urls = []string{"https://shop.example/private?token=hidden", "https://SHOP.example.:443/login", "https://other.example/path"}
	stored, err := device.vault.PutVaultEntry(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := IdFromBytes(stored.GetEntryId())
	query := &MailFillQuery{Origin: "https://shop.example", Max: 1}
	accounts, err := device.vault.fillLogins(t.Context(), query)
	if err != nil || len(accounts.Logins) != 1 || accounts.More || !accounts.Logins[0].HasTotp || !accounts.Logins[0].HasPassword ||
		!slices.Equal(accounts.Logins[0].Urls, []string{query.Origin}) {
		t.Fatalf("wrong account summary: %v", err)
	}
	raw, err := json.Marshal(accounts)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{entry.Password, entry.Notes, string(entry.Totp.Secret), base64.StdEncoding.EncodeToString(entry.Totp.Secret), "private", "hidden", "other.example"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("a chooser summary disclosed private data")
		}
	}
	for _, site := range []string{"https://login.shop.example", "https://shop.example.evil.example", "https://notshop.example"} {
		got, err := device.vault.fillLogins(t.Context(), &MailFillQuery{Origin: site, Max: 1})
		if err != nil || len(got.Logins) != 0 {
			t.Fatal("a related or deceptive origin listed a login")
		}
		if _, err = device.vault.fillCredential(t.Context(), &MailFillSelection{EntryId: id, Origin: site}); !errors.Is(err, ErrMailVaultEntryAbsent) {
			t.Fatal("a different origin read a login")
		}
	}
	selected := &MailFillSelection{Origin: query.Origin, EntryId: id}
	password, err := device.vault.fillCredential(t.Context(), selected)
	if err != nil || password.Password != entry.Password || password.Username != entry.Username || password.Code != nil {
		t.Fatalf("password-only selection: %v", err)
	}
	selected.Code = true
	code, err := device.vault.fillCredential(t.Context(), selected)
	expected, until, _ := MailTotpCode(entry.Totp, device.clock.Now())
	if err != nil || code.Code == nil || code.Code.Code != expected || !code.Code.Until.Equal(until) || code.Password != "" || code.Username != "" {
		t.Fatalf("code-only selection: %v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := device.vault.fillCredential(cancelled, selected); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled fill released a credential")
	}
	device.authority.set(testMailVaultDeviceId, testMailVaultOwnerId, false)
	if _, err := device.vault.fillCredential(t.Context(), selected); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatal("a revoked device read a credential")
	}
	device.authority.set(testMailVaultDeviceId, testMailVaultOwnerId, true)
	stored.State = protocol.VaultEntryState_VAULT_ENTRY_BURNED
	if _, err = device.vault.PutVaultEntry(t.Context(), stored); err != nil {
		t.Fatal(err)
	}
	if _, err = device.vault.fillCredential(t.Context(), selected); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatal("a burned login was still selectable")
	}
}

// The passkey chooser gets its public id only for the exact relying party. The native app receives only canonical
// saved origins pending verification of delegation. A limit does not silently hide more choices.
func TestMailFillRelyingPartyAndBounds(t *testing.T) {
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	id := testMailPasskeyEntry(t, device)
	reg, err := device.vault.CreatePasskey(t.Context(), testMailPasskeyCreateArgs(id))
	if err != nil {
		t.Fatal(err)
	}
	got, err := device.vault.fillLogins(t.Context(), &MailFillQuery{RpId: testMailPasskeyRpId, Max: 1})
	if err != nil || len(got.Logins) != 1 || got.Logins[0].CredentialId != base64.RawURLEncoding.EncodeToString(reg.CredentialId[:]) ||
		got.Logins[0].HasPassword || got.Logins[0].HasTotp {
		t.Fatalf("wrong passkey summary: %v", err)
	}
	got, err = device.vault.fillLogins(t.Context(), &MailFillQuery{RpId: "other.example", Max: 1})
	if err != nil || len(got.Logins) != 0 {
		t.Fatal("another relying party listed a passkey")
	}
	if _, err := device.vault.PutVaultEntry(t.Context(), testMailVaultEntry("news@heron-1207.acme.root.example", "second password")); err != nil {
		t.Fatal(err)
	}
	got, err = device.vault.fillLogins(t.Context(), &MailFillQuery{App: true, Max: 1})
	if err != nil || len(got.Logins) != 1 || !got.More || got.Logins[0].CredentialId != "" {
		t.Fatalf("wrong bounded native summary: %v", err)
	}
	if err := device.vault.DeleteVaultEntry(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := device.vault.fillCredential(t.Context(), &MailFillSelection{EntryId: id, Origin: "https://shop.example"}); err == nil {
		t.Fatal("read an erased credential")
	}
}
