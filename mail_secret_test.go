//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// One login's secrets and its new password (mail_secret.go; owner decision 1102) on mail_remote_apps_test.go's pair: a
// device with its own vault, and one that reaches it through its paired receiver. All of it is synthetic.

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The receiver and its paired device, both with the one login.
func newTestMailSecretPair(t *testing.T) (pair *mailRemoteTestPair, clients map[string]*MailClient, entryId Id) {
	t.Helper()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	entryId = NewId()
	if _, err := receiver.client.PutVaultEntry(t.Context(), &protocol.VaultEntry{
		EntryId: entryId.Bytes(), Address: testMailIngestRecipient, Title: "a synthetic shop", Username: "otter", Password: "first",
		Urls: []string{"https://shop.example/login"}, Notes: "a note",
		Totp:  &protocol.VaultTotp{Secret: []byte("12345678901234567890"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30},
		State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
	}); err != nil {
		t.Fatal(err)
	}
	return pair, map[string]*MailClient{"local": receiver.client, "paired": pair.paired.client}, entryId
}

// Each field is the login's own and is read afresh, by the vault's device and by a paired one, which keeps nothing of
// it and has nothing to answer with once its receiver is away.
func TestMailSecretReadsOneFieldAndKeepsNothing(t *testing.T) {
	ctx := t.Context()
	pair, clients, entryId := newTestMailSecretPair(t)
	for where, client := range clients {
		login, err := client.SecretLogin(ctx, entryId)
		if err != nil {
			t.Fatal(err)
		}
		if login.Site != "a synthetic shop (shop.example)" || login.Account != "otter" || !login.HasPassword || !login.HasCode || !login.HasNotes {
			t.Errorf("%s: %+v", where, login)
		}
		for field, value := range map[MailSecretField]string{MailSecretPassword: "first", MailSecretNotes: "a note"} {
			if secret, err := client.Secret(ctx, login, field); err != nil || string(secret.Value) != value || !secret.Until.IsZero() {
				t.Errorf("%s: %s: %v", where, field, err)
			}
		}
		code, err := client.Secret(ctx, login, MailSecretCode)
		if err != nil || len(code.Value) != 6 || !client.clock.Now().Before(code.Until) {
			t.Errorf("%s: the code: %+v, %v", where, code, err)
		}
		if _, err := client.Secret(ctx, login, "passkey"); !errors.Is(err, ErrMailSecretAbsent) {
			t.Errorf("%s: no such field: %v", where, err)
		}
		if _, err := client.SecretLogin(ctx, NewId()); !errors.Is(err, ErrMailVaultEntryAbsent) {
			t.Errorf("%s: no such login: %v", where, err)
		}
	}
	if cache := clients["paired"].remoteCache(); cache == nil {
		t.Error("the paired device has no cache to look into")
	} else if count, _ := cache.Usage(); count != 0 {
		t.Errorf("the paired device kept %d answers", count)
	}
	pair.link.set(false, true)
	if _, err := clients["paired"].SecretLogin(ctx, entryId); err == nil {
		t.Error("a paired device answered with its receiver away")
	}
}

// A login that was renamed, given another site or user, or deleted while the prompt stood is not the one the person
// allowed, also where the change is past what the prompt shows.
func TestMailSecretRefusesALoginThatChanged(t *testing.T) {
	ctx := t.Context()
	long := strings.Repeat("a long name ", 20)
	longer := long + "of another shop"
	username := "heron"
	for _, where := range []string{"local", "paired"} {
		_, clients, entryId := newTestMailSecretPair(t)
		client, local := clients[where], clients["local"]
		for _, change := range []*MailVaultEntryUpdate{
			{Title: &long}, {Title: &longer}, {Username: &username}, {Urls: &[]string{"https://shop.example/login", "https://other.example"}},
		} {
			login, err := client.SecretLogin(ctx, entryId)
			if err != nil {
				t.Fatal(err)
			}
			change.EntryId = entryId
			if _, err := local.UpdateVaultEntry(ctx, change); err != nil {
				t.Fatal(err)
			}
			if secret, err := client.Secret(ctx, login, MailSecretPassword); !errors.Is(err, ErrMailSecretChanged) || secret != nil {
				t.Errorf("%s: %v", where, err)
			}
		}
		login, err := client.SecretLogin(ctx, entryId)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.DeleteVaultEntry(ctx, entryId); err != nil {
			t.Fatal(err)
		}
		if secret, err := client.Secret(ctx, login, MailSecretPassword); !errors.Is(err, ErrMailSecretChanged) || secret != nil {
			t.Errorf("%s: a deleted login: %v", where, err)
		}
	}
}

// A new password leaves the old one in the history and on its own line of the notes, once however often it is asked
// for, on either device. A login without a password and words that would break the line change nothing.
func TestMailSecretRotatePasswordKeepsTheOldOne(t *testing.T) {
	ctx := t.Context()
	for _, where := range []string{"local", "paired"} {
		_, clients, entryId := newTestMailSecretPair(t)
		client, local := clients[where], clients["local"]
		for range 2 {
			if err := client.RotatePassword(ctx, entryId, "second", "until 23\u202fDec:"); err != nil {
				t.Fatal(err)
			}
		}
		entry, err := local.VaultEntry(ctx, entryId)
		if err != nil {
			t.Fatal(err)
		}
		if entry.GetPassword() != "second" || entry.GetNotes() != "a note\nuntil 23\u202fDec: first" ||
			!slices.Equal(entry.GetPasswordHistory(), []string{"first"}) || len(entry.GetTotp().GetSecret()) == 0 || entry.GetTitle() != "a synthetic shop" {
			t.Errorf("%s: after a rotation: %q, %q", where, entry.GetNotes(), entry.GetPasswordHistory())
		}
		for _, note := range []string{"", "two\nlines", "a\u2028break", strings.Repeat("n", mailSecretNoteMaxCount+1)} {
			if err := client.RotatePassword(ctx, entryId, "third", note); !errors.Is(err, ErrMailClientInvalid) {
				t.Errorf("%s: note %q: %v", where, note, err)
			}
		}
		if err := client.RotatePassword(ctx, entryId, "", "until now:"); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%s: no password: %v", where, err)
		}
		if err := client.RotatePassword(ctx, NewId(), "third", "until now:"); err == nil {
			t.Errorf("%s: a login that is not there was given a password", where)
		}
		bare := NewId()
		if _, err := local.PutVaultEntry(ctx, &protocol.VaultEntry{EntryId: bare.Bytes(), Title: "no password"}); err != nil {
			t.Fatal(err)
		}
		if err := client.RotatePassword(ctx, bare, "third", "until now:"); !errors.Is(err, ErrMailSecretNoLogin) {
			t.Errorf("%s: a login without a password: %v", where, err)
		}
		if after, err := local.VaultEntry(ctx, entryId); err != nil || after.GetPassword() != "second" || after.GetNotes() != entry.GetNotes() {
			t.Errorf("%s: a refused rotation changed the login: %v", where, err)
		}
	}
}

// A device that is not the owner's consented one reads no secret and changes no password.
func TestMailSecretNeedsAConsentedDevice(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, false)
	entryId := NewId()
	if _, err := receiver.client.PutVaultEntry(ctx, &protocol.VaultEntry{EntryId: entryId.Bytes(), Title: "shop", Password: "first"}); err != nil {
		t.Fatal(err)
	}
	device := pair.paired.client
	if _, err := device.SecretLogin(ctx, entryId); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("the login: %v", err)
	}
	if _, err := device.Secret(ctx, &MailSecretLogin{EntryId: entryId, Site: "shop", names: []string{"shop", "", ""}}, MailSecretPassword); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("the password: %v", err)
	}
	if err := device.RotatePassword(ctx, entryId, "second", "until now:"); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("a new password: %v", err)
	}
}

// A name cannot pass for the prompt's own words: no line of its own, no reversed text, no length that pushes the rest
// out of the dialog. A login without a title goes by its site, and one with nothing has no name.
func TestMailSecretNamesOnOneLine(t *testing.T) {
	for _, named := range []struct {
		entry   *protocol.VaultEntry
		site    string
		account string
	}{
		{entry: &protocol.VaultEntry{Title: "shop\n\nAllow this:\t\u202eyes\u200b", Username: " otter\r\n "}, site: "shop Allow this: yes", account: "otter"},
		{entry: &protocol.VaultEntry{Urls: []string{"not a site", "https://user:pass@x", "Shop.Example/a?b=c"}, Address: "a@b.example"}, site: "shop.example", account: "a@b.example"},
		{entry: &protocol.VaultEntry{Title: "shop.example", Urls: []string{"shop.example"}}, site: "shop.example"},
		{entry: &protocol.VaultEntry{Title: strings.Repeat("ö", 200)}, site: strings.Repeat("ö", mailSecretNameMaxCount) + "…"},
		{entry: &protocol.VaultEntry{}},
	} {
		login := mailSecretLoginOf(NewId(), named.entry)
		if login.Site != named.site || login.Account != named.account {
			t.Errorf("site %q, account %q", login.Site, login.Account)
		}
	}
}
