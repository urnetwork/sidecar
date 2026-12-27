//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A login in Trash that shared its address is burned with it: put back, it doesn't read as if the address took mail. Its
// time in Trash runs on, and a login of another address there is left as it was.
func TestMailBurnerBurnsLoginsInTrashToo(t *testing.T) {
	world := newTestLoginEndWorld(t)
	ctx := t.Context()
	second, err := world.client.PutVaultEntry(ctx, &protocol.VaultEntry{Address: world.created.Address, Title: "A second shop", Urls: []string{"second.example"}})
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := world.client.PutVaultEntry(ctx, &protocol.VaultEntry{Address: "shop@otter-4821.acme.root.example", Title: "Elsewhere"})
	if err != nil {
		t.Fatal(err)
	}
	secondId, elsewhereId := Id(second.GetEntryId()), Id(elsewhere.GetEntryId())
	vault, err := world.client.Vault()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.trashEntry(ctx, elsewhereId); err != nil {
		t.Fatal(err)
	}
	trashed := func() map[Id]*MailTrashedLogin {
		t.Helper()
		logins, err := world.client.TrashedVaultEntries(ctx)
		if err != nil {
			t.Fatal(err)
		}
		entryIdLogins := map[Id]*MailTrashedLogin{}
		for _, login := range logins {
			entryIdLogins[login.EntryId] = login
		}
		return entryIdLogins
	}

	// the address stays for the second login, and so does the first one's in Trash
	if _, err := world.end(); err != nil {
		t.Fatal(err)
	}
	before := trashed()
	if first := before[world.created.EntryId]; len(before) != 2 || first == nil || first.Burned || !world.resolve(world.created.Address).Known {
		t.Fatalf("a login whose address is still used: %+v of %d", first, len(before))
	}

	// the second one's end burns it
	world.clock.now = world.clock.now.Add(24 * time.Hour)
	review, err := world.client.ReviewLoginEnd(ctx, secondId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.EndLogin(ctx, secondId, &MailLoginEndArgs{Review: review.Review, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	after := trashed()
	if len(after) != 3 || world.resolve(world.created.Address).Known {
		t.Fatalf("%d logins in Trash, or the address takes mail", len(after))
	}
	for _, entryId := range []Id{world.created.EntryId, secondId} {
		if login := after[entryId]; login == nil || !login.Burned {
			t.Fatalf("a login of the burned address: %+v", login)
		}
	}
	if after[world.created.EntryId].TrashedMillis != before[world.created.EntryId].TrashedMillis || *after[elsewhereId] != *before[elsewhereId] {
		t.Fatalf("Trash was %+v, %+v", after[world.created.EntryId], after[elsewhereId])
	}
	if err := world.client.PutBackVaultEntry(ctx, world.created.EntryId); err != nil {
		t.Fatal(err)
	}
	entry, err := world.client.VaultEntry(ctx, world.created.EntryId)
	if err != nil || entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_BURNED || entry.GetPassword() != "a synthetic password" {
		t.Fatalf("the login put back has state %s: %v", entry.GetState(), err)
	}
}
