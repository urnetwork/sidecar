//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// The sealed copy that Apple's AutoFill extension fills from, and what it saved: what a copy holds and who gets one, here
// and through a paired receiver; an address that was made ahead, from its making to the site that has it; and an item
// written into the vault once, whatever the vault looks like by then.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

type mailFillCopyTestKeys struct {
	t     testing.TB
	fill  *ecdh.PrivateKey
	keys  *fill.Keys
	stamp []byte
}

func newMailFillCopyTestKeys(t testing.TB) *mailFillCopyTestKeys {
	t.Helper()
	made := &mailFillCopyTestKeys{t: t, stamp: bytes.Repeat([]byte{7}, fill.StampKeyByteCount), keys: &fill.Keys{}}
	for _, public := range []*[]byte{&made.keys.App, &made.keys.Fill} {
		private, err := ecdh.P256().GenerateKey(cryptorand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		*public, made.fill = private.PublicKey().Bytes(), private
	}
	return made
}

// The copy as the extension opens it.
func (self *mailFillCopyTestKeys) open(made *MailFillCopy) *fill.OpenedCopy {
	self.t.Helper()
	if err := fill.StampCopy(made.Sealed, self.stamp); err != nil {
		self.t.Fatal(err)
	}
	opened, err := fill.OpenCopy(bytes.NewReader(made.Sealed), self.stamp, self.fill, fill.DefaultCopySettings())
	if err != nil {
		self.t.Fatal(err)
	}
	return opened
}

func (self *mailFillCopyTestKeys) copyOf(client *MailClient) *fill.OpenedCopy {
	self.t.Helper()
	made, err := client.FillCopy(self.t.Context(), &MailFillCopyArgs{Keys: self.keys})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.open(made)
}

// The account whose login is titled title.
func testFillLogin(t testing.TB, opened *fill.OpenedCopy, title string) *fill.Login {
	t.Helper()
	for _, login := range opened.Logins {
		if login.Title == title {
			return login
		}
	}
	t.Fatalf("no login %q among %d", title, len(opened.Logins))
	return nil
}

// A copy has the live logins that fill something, with the passkey's key, and no notes, earlier password, page address or
// login in Trash. The names that the system gets tell nobody's account.
func TestMailFillCopyHoldsWhatFills(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := t.Context()
	entry := testMailVaultEntry("shop@acme.root.example", "synthetic password")
	stored, err := world.client.PutVaultEntry(ctx, entry)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := IdFromBytes(stored.GetEntryId())
	if _, err := world.client.CreatePasskey(ctx, &MailPasskeyCreateArgs{
		EntryId: id, RpId: "shop.example", UserHandle: []byte("a handle"), UserName: "pat", Client: MailPasskeyClient{ClientDataHash: make([]byte, 32)},
	}); err != nil {
		t.Fatal(err)
	}
	for _, other := range []*protocol.VaultEntry{
		{Title: "burned", Username: "b", Password: "synthetic burned", Urls: []string{"https://burned.example"}, State: protocol.VaultEntryState_VAULT_ENTRY_BURNED},
		{Title: "no site", Username: "n", Password: "synthetic siteless"},
		{Title: "nothing to fill", Urls: []string{"https://empty.example"}, Notes: "only notes"},
	} {
		if _, err := world.client.PutVaultEntry(ctx, other); err != nil {
			t.Fatal(err)
		}
	}
	keys := newMailFillCopyTestKeys(t)
	made, err := world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys})
	if err != nil || made.LoginCount != 1 || made.Unchanged || len(made.Mark) == 0 {
		t.Fatalf("the copy: %+v, %v", made, err)
	}
	for _, identity := range made.Identities {
		if identity.Label != "" {
			t.Errorf("an identity with the label %q", identity.Label)
		}
	}
	if len(made.Identities) != 3 {
		t.Errorf("%d identities for a password, a code and a passkey", len(made.Identities))
	}
	opened := keys.open(made)
	login := testFillLogin(t, opened, "a synthetic shop")
	secrets, err := opened.Secrets(login)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(login.Origins, []string{"https://shop.example"}) || secrets.Password != "synthetic password" || secrets.Totp == nil ||
		len(secrets.PasskeyKey) != 32 || login.Passkey.RpId != "shop.example" || opened.Zone != "acme.root.example" {
		t.Fatal("the login lost something on its way")
	}
	clientDataHash := bytes.Repeat([]byte{5}, 32)
	if _, _, err := fill.Assert(secrets.PasskeyKey, "shop.example", clientDataHash, true); err != nil {
		t.Fatalf("the passkey doesn't sign: %v", err)
	}

	again, err := world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys, Known: made.Mark})
	if err != nil || !again.Unchanged || again.Sealed != nil {
		t.Fatalf("a copy of the same: %+v, %v", again, err)
	}
	if other, err := world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: newMailFillCopyTestKeys(t).keys, Known: made.Mark}); err != nil || other.Unchanged {
		t.Fatalf("another key gets no copy: %v", err)
	}
	entry.EntryId, entry.Password = stored.GetEntryId(), "synthetic changed"
	if _, err := world.client.PutVaultEntry(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if again, err = world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys, Known: made.Mark}); err != nil || again.Unchanged {
		t.Fatalf("a changed password left the copy: %v", err)
	}
	for _, bad := range []*MailFillCopyArgs{nil, {}, {Keys: &fill.Keys{Fill: []byte("no point"), App: keys.keys.App}}} {
		if _, err := world.client.FillCopy(ctx, bad); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("a copy for no key: %v", err)
		}
	}
	world.parts.authority.set(world.device, world.member, false)
	if _, err := world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys}); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("a device without consent: %v", err)
	}
}

// An approval key of ur.io's, however it came into an entry, never leaves the vault for another app's page. The password does.
func TestMailFillCopyLeavesOutAnApprovalKey(t *testing.T) {
	passkeyOf := func(rpId string) *protocol.VaultEntry {
		return &protocol.VaultEntry{
			Title: "a site", Username: "mara", Password: "synthetic", Urls: []string{"https://" + rpId},
			Passkey: &protocol.VaultPasskey{RpId: rpId, CredentialId: Id{7}.Bytes(), PrivateKey: []byte("synthetic key"), UserHandle: []byte("u1")},
		}
	}
	for rpId, has := range map[string]bool{"shop.example": true, "ur.io": false, "sidecar.ur.io": false} {
		login := mailFillLoginOf(Id{1}, passkeyOf(rpId), []string{"https://" + rpId})
		if login == nil || !login.HasPassword || (login.Passkey != nil) != has || (len(login.Secrets.PasskeyKey) != 0) != has {
			t.Errorf("%s: %+v", rpId, login)
		}
	}
}

// A login saved before its site's address came to another network is in no copy for that address, and one with no other site
// is in none at all. The next copy after the address moved isn't the same as the one before.
func TestMailFillCopyLeavesOutAnAddressThatCameToAnotherNetwork(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := t.Context()
	vault, err := world.client.Vault()
	if err != nil {
		t.Fatal(err)
	}
	moved := map[string]time.Time{}
	clock := &mailFillMovedClock{current: world.clock.Now()}
	vault.fillMoved = newMailFillMoved(func() string { return "root.example" }, func(ctx context.Context) (map[string]time.Time, error) {
		return moved, nil
	}, clock)
	const site, below, other, outside = "https://ravenwood.root.example", "https://shop.ravenwood.root.example", "https://ravens.root.example", "https://shop.example"
	for title, urls := range map[string][]string{"some": {site, below, other, outside}, "only": {site}} {
		if _, err := world.client.PutVaultEntry(ctx, &protocol.VaultEntry{Title: title, Username: "pat", Password: "synthetic " + title, Urls: urls}); err != nil {
			t.Fatal(err)
		}
	}
	keys := newMailFillCopyTestKeys(t)
	before, err := world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys})
	if err != nil || before.LoginCount != 2 {
		t.Fatalf("before the address moved: %+v, %v", before, err)
	}
	if login := testFillLogin(t, keys.open(before), "some"); !slices.Equal(login.Origins, []string{site, below, other, outside}) {
		t.Fatalf("before the address moved: %q", login.Origins)
	}
	moved = map[string]time.Time{"ravenwood.root.example": world.clock.Now().Add(time.Hour)}
	clock.current = clock.current.Add(mailFillMovedAge)
	after, err := world.client.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys, Known: before.Mark})
	if err != nil || after.Unchanged || after.LoginCount != 1 {
		t.Fatalf("after the address moved: %+v, %v", after, err)
	}
	if login := testFillLogin(t, keys.open(after), "some"); !slices.Equal(login.Origins, []string{other, outside}) {
		t.Fatalf("after the address moved: %q", login.Origins)
	}
	for _, identity := range after.Identities {
		if strings.Contains(fmt.Sprintf("%+v", identity), "ravenwood") {
			t.Fatal("the system is still told of the address that moved")
		}
	}
}

// An address made ahead takes mail, is in no list, and is one site's once the extension gave it out.
func TestMailBurnerSpareFromItsMakingToItsSite(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	world.gate.asksOnceUnstanding = true
	ctx := t.Context()
	made, err := world.client.KeepSpareBurners(ctx, 1, 3, MailConfigActionArgs{})
	if err != nil || made != 2 {
		t.Fatalf("made %d of 2: %v", made, err)
	}
	if burners, err := world.client.Burners(ctx); err != nil || len(burners) != 0 {
		t.Fatalf("%d burners in the person's list: %v", len(burners), err)
	}
	if entries, err := world.client.VaultEntries(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("%d logins of no site: %v", len(entries), err)
	}
	keys := newMailFillCopyTestKeys(t)
	opened := keys.copyOf(world.client)
	if len(opened.Spares) != 2 || len(opened.Addresses) != 0 {
		t.Fatalf("spares %q, addresses %q", opened.Spares, opened.Addresses)
	}
	if other, err := world.client.fillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys}, NewId()); err != nil || other.SpareCount != 0 {
		t.Fatalf("another device of the member has %d of this one's: %v", other.SpareCount, err)
	}
	label := opened.Spares[0]
	address := "new@" + label + ".acme.root.example"
	if !world.resolve(address).Known {
		t.Fatal("an address that is given out takes no mail until the app runs")
	}
	saved := &fill.Saved{
		Id: fill.NewId(), Made: world.clock.Now().UnixMilli(), Origin: "https://new.example", Username: address, Address: address, Spare: label, Password: "synthetic new",
	}
	for range 2 {
		if err := world.client.SaveFilled(ctx, saved); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := world.client.VaultEntries(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("%d logins: %v", len(entries), err)
	}
	entryId := mailBurnerVaultEntryId(label)
	if entry := entries[0]; !bytes.Equal(entry.GetEntryId(), entryId[:]) || entry.GetAddress() != address || entry.GetTitle() != "new.example" ||
		entry.GetPassword() != "synthetic new" || len(entry.GetPasswordHistory()) != 0 {
		t.Fatal("the login is not the one that a burner's creation writes")
	}
	if burners, err := world.client.Burners(ctx); err != nil || len(burners) != 1 || burners[0].Label != label {
		t.Fatalf("the taken label is in no list: %v", err)
	}
	opened = keys.copyOf(world.client)
	if len(opened.Spares) != 1 || slices.Contains(opened.Spares, label) || !slices.Equal(opened.Addresses, []string{address}) {
		t.Fatalf("spares %q, addresses %q", opened.Spares, opened.Addresses)
	}
	// a burned label is gone, and what was saved with it is kept all the same
	gone := opened.Spares[0]
	if err := world.client.Burn(ctx, gone); err != nil {
		t.Fatal(err)
	}
	late := &fill.Saved{Id: fill.NewId(), Made: 1, Origin: "https://late.example", Username: "x@" + gone + ".acme.root.example", Spare: gone, Password: "synthetic late"}
	if err := world.client.SaveFilled(ctx, late); err != nil {
		t.Fatal(err)
	}
	if entry, err := world.client.VaultEntry(ctx, Id(late.Id)); err != nil || entry.GetPassword() != "synthetic late" {
		t.Fatalf("a login was lost with its label: %v", err)
	}
	// the plan's limit holds the labels made ahead, which keep no category from being made
	world.api.set(mailLimitBurnersActive, 2)
	if made, err := world.client.KeepSpareBurners(ctx, 0, 1, MailConfigActionArgs{}); err != nil || made != 1 {
		t.Fatalf("made %d within the limit: %v", made, err)
	}
	if _, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "second.example"}); err != nil {
		t.Fatalf("a category was refused for an address that waits: %v", err)
	}
	if made, err := world.client.KeepSpareBurners(ctx, 1, 3, MailConfigActionArgs{}); !errors.Is(err, ErrMailBurnerLimit) || made != 0 {
		t.Fatalf("made %d past the limit: %v", made, err)
	}
}

// The spare of a record is a device's id or nothing, and it is cleared once.
func TestMailBurnerSpareRecordRules(t *testing.T) {
	device, other := NewId(), NewId()
	live := protocol.MailBurnerState_MAIL_BURNER_LIVE
	spare := &protocol.MailBurner{State: live, Spare: device.Bytes()}
	taken := &protocol.MailBurner{State: live}
	if !mailBurnerRotationValid("otter-4821", spare) || !mailBurnerRotationValid("otter-4821", taken) ||
		mailBurnerRotationValid("otter-4821", &protocol.MailBurner{State: live, Spare: []byte("short")}) ||
		mailBurnerRotationValid("otter-4821", &protocol.MailBurner{State: live, Spare: make([]byte, 16)}) {
		t.Error("the shape of a spare")
	}
	if !mailBurnerRotationChangeAllowed(spare, taken) || !mailBurnerRotationChangeAllowed(spare, spare) || !mailBurnerRotationChangeAllowed(taken, taken) ||
		mailBurnerRotationChangeAllowed(taken, spare) || mailBurnerRotationChangeAllowed(spare, &protocol.MailBurner{State: live, Spare: other.Bytes()}) {
		t.Error("a taken label can be made spare again")
	}
}

// What was saved is written once and never lost, whatever became of the login meanwhile.
func TestMailFillSaveKeepsWhatASiteKnows(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := t.Context()
	client := world.client
	now := func() int64 { return world.clock.Now().UnixMilli() }
	save := func(saved *fill.Saved) {
		t.Helper()
		if saved.Id == (fill.Id{}) {
			saved.Id = fill.NewId()
		}
		for range 2 {
			if err := client.SaveFilled(ctx, saved); err != nil {
				t.Fatal(err)
			}
		}
	}
	entryOf := func(id Id) *protocol.VaultEntry {
		t.Helper()
		entry, err := client.VaultEntry(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	stored, err := client.PutVaultEntry(ctx, testMailVaultEntry("shop@acme.root.example", "synthetic first"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := IdFromBytes(stored.GetEntryId())

	// the same site and username: a new password of that login, its first one in the history
	world.clock.now = world.clock.now.Add(time.Minute)
	second := &fill.Saved{Made: now(), Origin: "https://shop.example", Username: "shop@acme.root.example", Password: "synthetic second"}
	save(second)
	if entry := entryOf(id); entry.GetPassword() != "synthetic second" || !slices.Equal(entry.GetPasswordHistory(), []string{"synthetic first"}) || entry.GetNotes() == "" {
		t.Fatal("a new password of a login")
	}
	// one that was saved before the login changed is kept among the earlier ones
	save(&fill.Saved{Made: now() - 3600000, LoginId: fill.Id(id), Password: "synthetic stale"})
	if entry := entryOf(id); entry.GetPassword() != "synthetic second" || !slices.Contains(entry.GetPasswordHistory(), "synthetic stale") {
		t.Fatal("an old password took the place of a new one, or was lost")
	}
	// a second run of an item after the person changed the password changes nothing
	world.clock.now = world.clock.now.Add(time.Minute)
	changed := proto.Clone(entryOf(id)).(*protocol.VaultEntry)
	changed.Password = "synthetic third"
	if _, err := client.PutVaultEntry(ctx, changed); err != nil {
		t.Fatal(err)
	}
	save(second)
	if entry := entryOf(id); entry.GetPassword() != "synthetic third" {
		t.Fatal("an item that was written already took a password back")
	}

	newPasskey := func(rpId string) *fill.SavedPasskey {
		t.Helper()
		made, err := fill.NewPasskey()
		if err != nil {
			t.Fatal(err)
		}
		return &fill.SavedPasskey{LoginPasskey: fill.LoginPasskey{RpId: rpId, Id: made.Id, UserHandle: []byte("a handle"), UserName: "pat"}, PrivateKey: made.PrivateKey}
	}
	asserts := func(entryId Id, rpId string) {
		t.Helper()
		if _, err := client.PasskeyAssertion(ctx, &MailPasskeyAssertionArgs{EntryId: entryId, RpId: rpId, Client: MailPasskeyClient{ClientDataHash: make([]byte, 32)}}); err != nil {
			t.Fatalf("a saved passkey does not sign: %v", err)
		}
	}
	// into the login that it names
	first := newPasskey("shop.example")
	save(&fill.Saved{Made: now(), LoginId: fill.Id(id), Passkey: first})
	asserts(id, "shop.example")
	// a login that has one meanwhile keeps it, and the new one gets a login of its own
	beside := &fill.Saved{Id: fill.NewId(), Made: now(), LoginId: fill.Id(id), Passkey: newPasskey("shop.example")}
	save(beside)
	if !bytes.Equal(entryOf(id).GetPasskey().GetCredentialId(), first.Id[:]) {
		t.Fatal("a passkey was replaced and nobody said so")
	}
	asserts(Id(beside.Id), "shop.example")
	replacing := newPasskey("shop.example")
	replacing.Replace = true
	world.clock.now = world.clock.now.Add(time.Minute)
	save(&fill.Saved{Made: now(), LoginId: fill.Id(id), Passkey: replacing})
	if !bytes.Equal(entryOf(id).GetPasskey().GetCredentialId(), replacing.Id[:]) {
		t.Fatal("the passkey was not replaced")
	}
	// for a login that is gone
	orphan := &fill.Saved{Id: fill.NewId(), Made: now(), LoginId: fill.NewId(), Passkey: newPasskey("login.gone.example")}
	save(orphan)
	asserts(Id(orphan.Id), "login.gone.example")
	if entry := entryOf(Id(orphan.Id)); entry.GetTitle() != "login.gone.example" {
		t.Fatalf("the title %q", entry.GetTitle())
	}
	// and one that was deleted after it was written stays deleted
	if err := client.DeleteVaultEntry(ctx, Id(orphan.Id)); err != nil {
		t.Fatal(err)
	}
	save(orphan)
	if _, err := client.VaultEntry(ctx, Id(orphan.Id)); !errors.Is(err, ErrMailVaultEntryAbsent) && !errors.Is(err, ErrMailVaultEntryDeleted) {
		t.Fatalf("a deleted login came back: %v", err)
	}
	if err := client.SaveFilled(ctx, &fill.Saved{Id: fill.NewId()}); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("an item with nothing in it: %v", err)
	}
	world.parts.vaultStore.failLock.Lock()
	world.parts.vaultStore.failWrites = 1
	world.parts.vaultStore.failLock.Unlock()
	cut := &fill.Saved{Id: fill.NewId(), Made: now(), Origin: "https://cut.example", Username: "x", Password: "synthetic cut"}
	if err := client.SaveFilled(ctx, cut); err == nil {
		t.Fatal("a failed write reads as saved")
	}
	save(cut)
	entryOf(Id(cut.Id))
}

// A paired phone's copy is sealed by its receiver, to the phone's own key and with the phone's own spare addresses, and
// what it saved is written there. Without the owner's consent, or with the receiver away, there is neither.
func TestMailFillCopyThroughThePairedReceiver(t *testing.T) {
	for _, consented := range []bool{true, false} {
		pair, receiver := newMailRemoteAppsTestPair(t, consented)
		pair.paired.gate.asksOnceUnstanding = true
		device := pair.paired.client
		ctx := context.Background()
		if _, err := receiver.client.PutVaultEntry(ctx, testMailVaultEntry("shop@acme.root.example", "synthetic password")); err != nil {
			t.Fatal(err)
		}
		keys := newMailFillCopyTestKeys(t)
		saved := &fill.Saved{Id: fill.NewId(), Made: 5, Origin: "https://new.example", Username: "pat", Password: "synthetic new"}
		if !consented {
			if _, err := device.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys}); !errors.Is(err, ErrMailVaultNotConsented) {
				t.Fatalf("a peer without consent got a copy: %v", err)
			}
			if err := device.SaveFilled(ctx, saved); !errors.Is(err, ErrMailVaultNotConsented) {
				t.Fatalf("a peer without consent saved: %v", err)
			}
			continue
		}
		if made, err := device.KeepSpareBurners(ctx, 0, 2, MailConfigActionArgs{}); err != nil || made != 2 {
			t.Fatalf("made %d: %v", made, err)
		}
		if own := keys.copyOf(receiver.client); len(own.Spares) != 0 {
			t.Fatal("the receiver has the phone's addresses")
		}
		made, err := device.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys})
		if err != nil || made.LoginCount != 1 || made.SpareCount != 2 || len(made.Identities) != 2 {
			t.Fatalf("the phone's copy: %+v, %v", made, err)
		}
		if bytes.Contains(made.Sealed, []byte("synthetic password")) {
			t.Fatal("a password crossed unsealed")
		}
		opened := keys.open(made)
		if secrets, err := opened.Secrets(testFillLogin(t, opened, "a synthetic shop")); err != nil || secrets.Password != "synthetic password" {
			t.Fatalf("the phone can't fill: %v", err)
		}
		if again, err := device.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys, Known: made.Mark}); err != nil || !again.Unchanged {
			t.Fatalf("the same copy again: %v", err)
		}
		saved.Spare, saved.Address = opened.Spares[0], "new@"+opened.Spares[0]+"."+opened.Zone
		if err := device.SaveFilled(ctx, saved); err != nil {
			t.Fatal(err)
		}
		if entry, err := receiver.client.VaultEntry(ctx, mailBurnerVaultEntryId(saved.Spare)); err != nil || entry.GetPassword() != "synthetic new" || !strings.HasPrefix(entry.GetAddress(), "new@") {
			t.Fatalf("the receiver has no such login: %v", err)
		}
		pair.link.set(false, true)
		if _, err := device.FillCopy(ctx, &MailFillCopyArgs{Keys: keys.keys}); err == nil {
			t.Fatal("a copy came from a cache")
		}
		if err := device.SaveFilled(ctx, saved); err == nil {
			t.Fatal("saved with the receiver away")
		}
	}
}
