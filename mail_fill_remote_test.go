//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Verify live pairing and consent before a remote fill can return any secret.
package sidecar

import (
	"errors"
	"fmt"
	"testing"
)

// A paired choice is a live, consented receiver request. No previous result supplies a password while away.
func TestMailFillRemoteRequiresLiveConsent(t *testing.T) {
	for _, consented := range []bool{true, false} {
		pair, receiver := newMailRemoteAppsTestPair(t, consented)
		device := pair.paired.client
		entry, err := receiver.client.PutVaultEntry(t.Context(), testMailVaultEntry(testMailIngestRecipient, "synthetic password"))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := IdFromBytes(entry.GetEntryId())
		query := &MailFillQuery{Origin: "https://shop.example", Max: 1}
		request := &MailFillSelection{EntryId: id, Origin: query.Origin}
		summary, listErr := device.FillLogins(t.Context(), query)
		credential, readErr := device.FillCredential(t.Context(), request)
		if !consented {
			if !errors.Is(listErr, ErrMailVaultNotConsented) || !errors.Is(readErr, ErrMailVaultNotConsented) {
				t.Fatal("a peer without consent received a fill")
			}
			continue
		}
		if listErr != nil || readErr != nil || len(summary.Logins) != 1 || credential.Password != entry.Password {
			t.Fatalf("paired selection: %v, %v", listErr, readErr)
		}
		pair.link.set(false, true)
		if _, err := device.FillCredential(t.Context(), request); err == nil {
			t.Fatal("a paired password came from cache")
		}
		if _, err := device.FillLogins(t.Context(), query); err == nil {
			t.Fatal("paired summaries came from cache")
		}
		if mailRemoteCallIsRead(MailRemoteCallFillCredential) || mailRemoteCallIsRead(MailRemoteCallFillLogins) {
			t.Fatal("fill routes became cacheable")
		}
	}
}

// A paired device narrows and pages the receiver's vault as its own.
func TestMailFillRemotePages(t *testing.T) {
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	for i := range 5 {
		entry := testMailVaultEntry(testMailIngestRecipient, "synthetic password")
		entry.Title = fmt.Sprintf("Shop %d", i)
		if _, err := receiver.client.PutVaultEntry(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
	}
	titles := map[string]bool{}
	query := &MailFillQuery{App: true, Max: 2}
	for pageCount := 1; ; pageCount += 1 {
		page, err := device.FillLogins(t.Context(), query)
		if err != nil || pageCount > 3 {
			t.Fatalf("page %d: %v", pageCount, err)
		}
		for _, login := range page.Logins {
			titles[login.Title] = true
		}
		if !page.More {
			break
		}
		query.Cursor = page.Cursor
	}
	if len(titles) != 5 {
		t.Fatalf("listed %d of 5", len(titles))
	}
	page, err := device.FillLogins(t.Context(), &MailFillQuery{App: true, Max: 2, Query: "shop 3"})
	if err != nil || page.More || len(page.Logins) != 1 || page.Logins[0].Title != "Shop 3" {
		t.Fatalf("a query through the pairing: %v", err)
	}
}
