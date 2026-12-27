//go:build !ios_extension

// Cover bounded site and relying party lookups and recheck the chosen account before releasing a credential.
package sidecar

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
		{Origin: "https://shop.example", RpId: "shop.example", Max: 1}, {RpId: "com", Max: 1}, {RpId: "ur.io", Max: 1}, {App: true, Max: DefaultMailVaultSettings().FillMaxCount + 1},
		{RpId: "shop.example", WithCode: true, Max: 1}, {App: true, Max: 1, Cursor: "next"}, {App: true, Max: 1, Query: "\xff"},
		{App: true, Max: 1, Query: strings.Repeat("a", DefaultMailVaultSettings().FillQueryMaxByteCount+1)}} {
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

// Every page of a vault past the bounds, joined: each login is listed once, whichever bound ended a page, also when the
// entry a page ended at is deleted before the next.
func TestMailFillPagesListEveryLoginOnce(t *testing.T) {
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, func(settings *MailVaultSettings) {
		settings.FillMaxCount = 4
		settings.FillScanMaxCount = 7
	})
	want := map[Id]bool{}
	for i := range 23 {
		entry := testMailVaultEntry(fmt.Sprintf("shop@otter-%04d.acme.root.example", i), "synthetic password")
		entry.Title = fmt.Sprintf("Shop %02d", i)
		if i%5 != 0 {
			entry.Totp = nil
		}
		stored, err := device.vault.PutVaultEntry(t.Context(), entry)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := IdFromBytes(stored.GetEntryId())
		want[id] = i%5 == 0
	}
	pages := func(query MailFillQuery, between func(last Id)) (listed []*MailFillLogin, pageCount int) {
		for {
			page, err := device.vault.fillLogins(t.Context(), &query)
			if err != nil || len(page.Logins) > query.Max || page.More != (page.Cursor != "") {
				t.Fatalf("page %d: %v", pageCount, err)
			}
			if !slices.IsSortedFunc(page.Logins, func(a *MailFillLogin, b *MailFillLogin) int { return strings.Compare(a.Title, b.Title) }) {
				t.Fatal("a page is not in order")
			}
			listed = append(listed, page.Logins...)
			pageCount += 1
			if !page.More {
				return listed, pageCount
			}
			if pageCount > len(want) || page.Cursor == query.Cursor {
				t.Fatal("the pages do not end")
			}
			if between != nil {
				last, _ := parseMailVaultEntryName(page.Cursor)
				between(last)
			}
			query.Cursor = page.Cursor
		}
	}
	once := func(listed []*MailFillLogin) map[Id]bool {
		ids := map[Id]bool{}
		for _, login := range listed {
			if ids[login.EntryId] {
				t.Fatal("a login is listed twice")
			}
			ids[login.EntryId] = true
		}
		return ids
	}
	for _, query := range []MailFillQuery{{App: true, Max: 4}, {Origin: "https://shop.example", Max: 4}} {
		listed, _ := pages(query, nil)
		if ids := once(listed); len(ids) != len(want) {
			t.Fatalf("listed %d of %d", len(ids), len(want))
		}
	}
	// only logins with a code: most pages stop at the scan's bound, some with nothing in them
	codes, pageCount := pages(MailFillQuery{App: true, WithCode: true, Max: 4}, nil)
	if ids := once(codes); len(ids) != 5 || pageCount < 4 {
		t.Fatalf("listed %d logins with a code in %d pages", len(ids), pageCount)
	}
	for _, login := range codes {
		if !want[login.EntryId] || !login.HasTotp {
			t.Fatal("listed a login without a code")
		}
	}
	// the entry a page ended at is deleted before the next page
	gone := map[Id]bool{}
	listed, _ := pages(MailFillQuery{App: true, Max: 4}, func(last Id) {
		if err := device.vault.DeleteVaultEntry(t.Context(), last); err != nil {
			t.Fatal(err)
		}
		gone[last] = true
	})
	left := once(listed)
	for id := range want {
		if !left[id] && !gone[id] {
			t.Fatal("a deleted cursor lost another login")
		}
	}
}

// What the person types narrows by title, username and the sites listed, in any case, and by nothing else.
func TestMailFillQueryNarrows(t *testing.T) {
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	for _, login := range []struct{ title, username, url string }{
		{title: "Corner Shop", username: "sam", url: "https://shop.example/login"},
		{title: "Corner Bank", username: "sam.lee", url: "https://bank.example"},
		{title: "B\u00fccher", username: "reader", url: "https://b\u00fccher.example"},
	} {
		entry := testMailVaultEntry("shop@otter-4821.acme.root.example", "synthetic password")
		entry.Title, entry.Username, entry.Urls = login.title, login.username, []string{login.url, "http://hidden.example"}
		if _, err := device.vault.PutVaultEntry(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
	}
	for query, titles := range map[string][]string{
		"":                {"B\u00fccher", "Corner Bank", "Corner Shop"},
		"CORNER":          {"Corner Bank", "Corner Shop"},
		"corner  bank":    {"Corner Bank"},
		"lee":             {"Corner Bank"},
		"shop.example":    {"Corner Shop"},
		"B\u00dcCHER":     {"B\u00fccher"},
		"xn--bcher-kva":   {"B\u00fccher"},
		"hidden":          nil,
		"password":        nil,
		"otter":           nil,
		"corner nothing":  nil,
		"synthetic notes": nil,
	} {
		answer, err := device.vault.fillLogins(t.Context(), &MailFillQuery{App: true, Max: 8, Query: query})
		if err != nil || answer.More {
			t.Fatal(err)
		}
		var got []string
		for _, login := range answer.Logins {
			got = append(got, login.Title)
		}
		slices.Sort(got)
		if !slices.Equal(got, titles) {
			t.Fatalf("%q lists %q", query, got)
		}
	}
}
