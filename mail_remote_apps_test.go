//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// The apps' remote mail (D-SDK-41; STORAGE-814.md T63) on mail_remote_test.go's pair: a receiver R with the mail repos,
// a vault and burner limits (mail_burner_test.go's world), and a device E whose own store holds none, its calls
// reaching R's route in process as a paired peer's stream would carry them. E makes a burner through R under its own
// gate's use, R's gate asked nothing and a retry making nothing twice, then lists, pauses and burns it there; E reads
// and updates R's vault and reads its codes only as a consented device of R's member, the mail codes alone otherwise;
// E's group member acts and a group address's removal reach R, the group E selected checked at each call, and its group
// creation refuses with nothing asked; an unpaired E answers MAIL_ON_RECEIVER for every app call and an E whose
// receiver is away answers EVS_HOLDER_OFFLINE for every act, never queued. FS-148's app-host case on T2's paired
// islands is sidecartest/fault's fs148_apps_test.go.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// R and E as newMailRemoteTestPair makes them, R a burner world. With consented, the peer E speaks as is a consented
// device of R's member in R's state, which R's vault and codes ask of a paired device; without, it is a device R's
// state does not hold.
func newMailRemoteAppsTestPair(t *testing.T, consented bool) (*mailRemoteTestPair, *mailBurnerTestWorld) {
	t.Helper()
	ctx := context.Background()
	receiver := newMailBurnerTestWorld(t)
	pair := &mailRemoteTestPair{t: t, receiver: receiver.mailClientTestWorld, paired: newMailClientTestWorld(t), link: &mailRemoteTestLink{online: true, paired: true}}
	mailboxId, err := receiver.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	pair.mailboxId = mailboxId
	peerId := pair.paired.device
	if consented {
		// a second device of R's member, its admission signed by R's own consented device, as a laptop admits a phone
		peerId = receiver.repos.fixture.device(receiver.member, receiver.device.Bytes())
		receiver.repos.rebuild()
		engine := NewAclEngine(receiver.device, nil, nil, nil)
		if err := engine.Install(receiver.repos.state(), nil); err != nil {
			t.Fatal(err)
		}
		binding, _, err := receiver.client.bound()
		if err != nil {
			t.Fatal(err)
		}
		bound := *binding
		bound.Engine = engine
		receiver.client.Bind(&bound)
	}
	receiver.ingest.depositMessage(testMailIngestMessage("Welcome", "Your code is 482913."))
	receiver.ingestAll(mailboxId)
	pair.peer = &StoragePeer{
		NetworkId:         testNetworkId,
		ClientId:          NewId(),
		SidecarId:         peerId,
		IdentityPublicKey: []byte("the paired device's identity key"),
		Class:             StoragePeerPaired,
	}
	pair.handler = receiver.client.remoteHandler(func(ctx context.Context, peer *StoragePeer, call string) error {
		if _, paired := pair.link.state(); paired && peer.SidecarId == peerId {
			return nil
		}
		return ErrMailRemoteRefused
	}, nil)
	binding, _, err := pair.paired.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	remote := *binding
	remote.Remote = &mailRemoteTestBinding{
		link:     pair.link,
		receiver: MailPlaceReceiver{SidecarId: receiver.device, ClientId: NewId()},
		caller:   &mailRemoteTestCaller{link: pair.link, handler: pair.handler, peer: pair.peer, receiverId: receiver.device},
	}
	pair.paired.client.Bind(&remote)
	if _, err := pair.paired.client.Place(ctx); err != nil {
		t.Fatal(err)
	}
	return pair, receiver
}

// R's burner at label, nil for none.
func testMailRemoteAppsBurner(t *testing.T, receiver *mailBurnerTestWorld, label string) *MailBurnerInfo {
	t.Helper()
	burners, err := receiver.client.Burners(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, burner := range burners {
		if burner.Label == label {
			return burner
		}
	}
	return nil
}

// E's lists through R: a category by its current label or an earlier one, one address, All inboxes with its categories
// left out, and a page's place, each the page R's own app reads; a selection R refuses reads as it does at R; a flag E
// sets shows in E's next list; with R away the pages E read answer and no other does; and an unpaired E reads none.
func TestMailRemoteAppsListsThroughThePairedReceiver(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	created, err := receiver.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	rotated := testMailRotate(t, receiver, created.Address, false)
	testMailAppend(t, receiver.ingest.store,
		testMailInboxEntry(1, created.Address, 10),
		testMailInboxEntry(2, rotated.Address, 20),
		testMailInboxEntry(3, testMailIngestRecipient, 30),
	)
	inbox := &MailListArgs{Folder: MailFolderInbox}
	same := func(name string, selection *MailInboxSelect, args *MailListArgs) *MailInboxPage {
		t.Helper()
		calls := len(pair.link.calls)
		page, err := device.ListSelected(ctx, selection, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(pair.link.calls[calls:], []string{MailRemoteCallListSelected}) {
			t.Fatalf("%s asked R %v", name, pair.link.calls[calls:])
		}
		own, err := receiver.client.ListSelected(ctx, selection, args)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := mailRemoteJson(page)
		want, _ := mailRemoteJson(own)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: E reads %s, R %s", name, got, want)
		}
		return page
	}
	for _, label := range []string{rotated.Label, created.Label} {
		page := same("the category by "+label, &MailInboxSelect{BurnerLabels: []string{label}}, inbox)
		if ids := testMailInboxIds(page.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(2), testMailInboxIdOf(1)}) ||
			page.Messages[1].CategoryLabel != rotated.Label {
			t.Fatalf("the category by %s: %v", label, ids)
		}
	}
	if page := same("All inboxes", &MailInboxSelect{Inboxes: true}, inbox); len(page.Messages) == 0 ||
		slices.ContainsFunc(page.Messages, func(message *MailInboxMessage) bool { return message.BurnerLabel != "" }) {
		t.Fatalf("All inboxes %v", testMailInboxIds(page.Messages))
	}
	address := &MailInboxSelect{Addresses: []string{strings.ToUpper(testMailIngestRecipient)}}
	first := same("an address's first page", address, &MailListArgs{Folder: MailFolderInbox, Limit: 1})
	after, err := ParseMailListCursor(first.NextCursor)
	if err != nil || len(first.Messages) != 1 {
		t.Fatalf("the first page %+v: %v", first, err)
	}
	second := same("its second", address, &MailListArgs{Folder: MailFolderInbox, Limit: 1, After: after})
	if len(second.Messages) != 1 || second.Messages[0].Id == first.Messages[0].Id {
		t.Fatalf("the second page %+v", second)
	}
	if _, err := device.ListSelected(ctx, &MailInboxSelect{Inboxes: true, Addresses: []string{testMailIngestRecipient}}, inbox); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("All inboxes naming an address: %v", err)
	}

	ref, err := ParseMailMessageRef(first.Messages[0].Id)
	if err != nil {
		t.Fatal(err)
	}
	flagged := true
	if _, err := device.SetMessageFlags(ctx, []MailMessageRef{ref}, &MailInboxFlags{Flagged: &flagged}); err != nil {
		t.Fatal(err)
	}
	if page := same("after a flag", address, inbox); page.Messages[0].Id != first.Messages[0].Id || !page.Messages[0].Flagged {
		t.Fatalf("E's list after its flag %+v", page.Messages[0])
	}

	pair.link.set(false, true)
	if page, err := device.ListSelected(ctx, address, inbox); err != nil || len(page.Messages) == 0 {
		t.Fatalf("the page E kept while R is away: %v", err)
	}
	if _, err := device.ListSelected(ctx, &MailInboxSelect{Inboxes: true}, &MailListArgs{Folder: MailFolderSpam}); !isTestMailOffline(err, receiver.device) {
		t.Fatalf("a page E never read while R is away: %v", err)
	}
	pair.link.set(true, false)
	if _, err := device.ListSelected(ctx, address, inbox); !errors.Is(err, ErrMailOnReceiver) {
		t.Fatalf("an unpaired E's list: %v", err)
	}
	request, _ := mailRemoteJson(&mailRemoteListSelectedRequest{Inboxes: true})
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallListSelected, request); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("R answered an unpaired E: %v", err)
	}
	pair.link.set(true, true)
	for _, body := range []string{`{"folder":0,"address":"bo@x.test"}`, `{"folder":0,"extra":1}`, `{"folder":0,"burner_labels":["not a label"]}`} {
		if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallListSelected, []byte(body)); !errors.Is(err, ErrMailClientInvalid) {
			t.Fatalf("%s: %v", body, err)
		}
	}
}

// Whether err is EVS_HOLDER_OFFLINE naming holder.
func isTestMailOffline(err error, holder Id) bool {
	held, ok := EvsHolderOfflineOf(err)
	return ok && held.HolderId == holder
}

// Forwarding stands on the device the mail is on, and a paired one sets it there (owner decision 1593). Where neither
// proves internet mail no code goes, nothing is pending and the gate is not asked. A code that did go from the paired
// device is confirmed on it, and what it confirms stands at the receiver alone.
func TestMailRemoteForwardingIsTheReceivers(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	created, err := receiver.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if burners, err := device.Burners(ctx); err != nil || len(burners) != 1 {
		t.Fatalf("%d burners at the paired device: %v", len(burners), err)
	}
	actions, _ := pair.paired.gate.counts()
	if _, err := device.SetForward(ctx, &MailSetForwardArgs{Address: testMailForwardAddress, Burners: []string{created.Label}}); !errors.Is(err, ErrMailRemoteSendInternet) {
		t.Errorf("set: %v", err)
	}
	if _, err := device.ConfirmForward(ctx, "123456"); !errors.Is(err, ErrMailForwardNoCode) {
		t.Errorf("confirm: %v", err)
	}
	if count, _ := pair.paired.gate.counts(); count != actions {
		t.Errorf("a code nobody could send asked the gate %d times", count-actions)
	}
	if forward, err := receiver.client.Forward(ctx); err != nil || forward != nil {
		t.Errorf("a code that never left set the receiver's %v: %v", forward, err)
	}
	// the entry itself is the receiver's to read
	_, readErr := device.Forward(ctx)
	if on, ok := MailOnReceiverOf(readErr); !ok || on.Receiver == nil || on.Receiver.SidecarId != receiver.device {
		t.Errorf("read: %v", readErr)
	}

	salt := NewEvsRandomToken()
	if err := device.putForwardPending(&mailForwardPending{
		Address: testMailForwardAddress, Burners: []string{created.Label}, CodeSha256: hex.EncodeToString(mailForwardCodeSha256(salt[:], "123456")),
		Salt: hex.EncodeToString(salt[:]), SentMillis: device.clock.Now().UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.ConfirmForward(ctx, "654321"); !errors.Is(err, ErrMailForwardCodeWrong) {
		t.Errorf("another code: %v", err)
	}
	if forward, err := receiver.client.Forward(ctx); err != nil || forward != nil {
		t.Fatalf("before the code the receiver holds %v: %v", forward, err)
	}
	if _, err := device.ConfirmForward(ctx, "123456"); err != nil {
		t.Fatal(err)
	}
	forward, err := receiver.client.Forward(ctx)
	if err != nil || forward.GetAddress() != testMailForwardAddress || !slices.Equal(forward.GetBurners(), []string{created.Label}) {
		t.Fatalf("the receiver holds %v: %v", forward, err)
	}
}

// Acts a standing grant lets through on the paired device, which spend no use of its gate's and so come with no key:
// the receiver makes the burner and the address, and removes the address again.
func TestMailRemoteAppsActsUnderAStandingGrant(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	pair.paired.gate.standing = true

	first, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://www.shop.test/login"})
	if err != nil || first == nil || first.EntryId == (Id{}) || testMailRemoteAppsBurner(t, receiver, first.Label) == nil {
		t.Fatalf("a burner under a standing grant %+v: %v", first, err)
	}
	second, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://kettles.test"})
	if err != nil || second == nil || second.Label == first.Label {
		t.Fatalf("a second burner under a standing grant %+v: %v", second, err)
	}
	if burners, err := receiver.client.Burners(ctx); err != nil || len(burners) != 2 {
		t.Fatalf("R holds %d burners: %v", len(burners), err)
	}
	if created, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"}); err != nil || created == nil {
		t.Fatalf("an address under a standing grant %+v: %v", created, err)
	}
	if err := device.DeleteAlias(ctx, "cy", MailConfigActionArgs{}); err != nil {
		t.Fatalf("the removal of an address under a standing grant: %v", err)
	}
}

// E makes a burner through R: written into R's mailcfg and R's vault, under E's gate's use alone, a retry answering the
// same burner with no second run; then E lists it, pauses it and burns it at R, the vault entry reading burned there.
func TestMailRemoteAppsBurnerThroughThePairedReceiver(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	receiverActions := len(receiver.gate.actions)

	site := "https://www.shop.test/login"
	created, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: site})
	if err != nil || created == nil || !testMailBurnerLabelPattern.MatchString(created.Label) ||
		!strings.HasPrefix(created.Address, "shop@"+created.Label+".") || created.EntryId == (Id{}) || created.Info == nil {
		t.Fatalf("E's burner %+v: %v", created, err)
	}
	if burner := testMailRemoteAppsBurner(t, receiver, created.Label); burner == nil || burner.MailboxRepoId != pair.mailboxId ||
		burner.State != protocol.MailBurnerState_MAIL_BURNER_LIVE {
		t.Fatalf("R's burner %+v", burner)
	}
	if len(receiver.gate.actions) != receiverActions || len(pair.paired.gate.actions) != 1 ||
		pair.paired.gate.actions[0].Kind != SidecarActionAliasCreate || pair.paired.gate.runCount != 1 {
		t.Fatalf("the act's approval: R's gate saw %d, E's %d", len(receiver.gate.actions)-receiverActions, len(pair.paired.gate.actions))
	}
	entry, err := receiver.client.VaultEntry(ctx, created.EntryId)
	if err != nil || entry.GetAddress() != created.Address || !slices.Contains(entry.GetUrls(), site) {
		t.Fatalf("R's vault entry %+v: %v", entry, err)
	}

	again, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: site})
	if err != nil || again == nil || again.Label != created.Label || again.Address != created.Address || again.EntryId != created.EntryId {
		t.Fatalf("a retry of the burner %+v: %v", again, err)
	}
	if burners, err := receiver.client.Burners(ctx); err != nil || len(burners) != 1 || pair.paired.gate.runCount != 1 {
		t.Fatalf("a retry made the burner twice: %d burners, %d runs: %v", len(burners), pair.paired.gate.runCount, err)
	}

	listed, err := device.Burners(ctx)
	if err != nil || len(listed) != 1 || listed[0].Label != created.Label {
		t.Fatalf("E's burners %+v: %v", listed, err)
	}
	if err := device.PauseBurner(ctx, created.Address, true); err != nil {
		t.Fatal(err)
	}
	if burner := testMailRemoteAppsBurner(t, receiver, created.Label); burner == nil || burner.State != protocol.MailBurnerState_MAIL_BURNER_PAUSED {
		t.Fatalf("R's paused burner %+v", burner)
	}
	if listed, err := device.Burners(ctx); err != nil || len(listed) != 1 || listed[0].State != protocol.MailBurnerState_MAIL_BURNER_PAUSED {
		t.Fatalf("E's burners after the pause %+v: %v", listed, err)
	}
	if err := device.Burn(ctx, created.Label); err != nil {
		t.Fatal(err)
	}
	if burner := testMailRemoteAppsBurner(t, receiver, created.Label); burner == nil || burner.State != protocol.MailBurnerState_MAIL_BURNER_BURNED {
		t.Fatalf("R's burned burner %+v", burner)
	}
	if entry, err := receiver.client.VaultEntry(ctx, created.EntryId); err != nil || entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_BURNED {
		t.Fatalf("R's vault entry after the burn %+v: %v", entry, err)
	}
	if _, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: site}); !errors.Is(err, ErrMailConfigBurned) {
		t.Fatalf("the burned use's retry: %v", err)
	}
}

// E reads and changes R's vault as a consented device of R's member: the entries whole, one entry, an update naming
// the password alone that keeps the one-time auth, its Used at and its removal; the codes, a message's and the
// vault's TOTP; the groups and people as R reads them, E's member R's; a group's member adds and removals reaching R;
// and a group's creation and address removal refused on E, not built yet, nothing asked of R and no use reserved.
func TestMailRemoteAppsVaultCodesGroupsAndPeople(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	entryId := NewId()
	totp := &protocol.VaultTotp{Secret: []byte("12345678901234567890"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30}
	if _, err := receiver.client.PutVaultEntry(ctx, &protocol.VaultEntry{
		EntryId: entryId.Bytes(), Address: testMailIngestRecipient, Title: "example", Password: "first", Urls: []string{"example.com"},
		Totp: totp, State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
	}); err != nil {
		t.Fatal(err)
	}

	entries, err := device.VaultEntries(ctx)
	if err != nil || len(entries) != 1 || entries[0].GetPassword() != "first" || string(entries[0].GetTotp().GetSecret()) != string(totp.GetSecret()) {
		t.Fatalf("E's vault entries %+v: %v", entries, err)
	}
	entry, err := device.VaultEntry(ctx, entryId)
	if err != nil || entry.GetTitle() != "example" {
		t.Fatalf("E's vault entry %+v: %v", entry, err)
	}
	password := "second"
	updated, err := device.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{EntryId: entryId, Password: &password})
	if err != nil || updated.GetPassword() != password || updated.GetTitle() != "example" || len(updated.GetTotp().GetSecret()) == 0 {
		t.Fatalf("E's update %+v: %v", updated, err)
	}
	if atReceiver, err := receiver.client.VaultEntry(ctx, entryId); err != nil || atReceiver.GetPassword() != password || len(atReceiver.GetTotp().GetSecret()) == 0 {
		t.Fatalf("R's entry after E's update %+v: %v", atReceiver, err)
	}
	rotated := "third"
	if entry, err := device.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{EntryId: entryId, Password: &rotated, Rotate: true}); err != nil ||
		!strings.HasSuffix(entry.GetNotes(), " old password: second") {
		t.Fatalf("E's rotated password's notes %+v: %v", entry, err)
	}
	if _, err := device.UsedAt(ctx, entryId); err != nil {
		t.Fatalf("E's Used at: %v", err)
	}

	codes, err := device.OneTimeCodes(ctx, time.UnixMilli(0))
	if err != nil {
		t.Fatal(err)
	}
	sources := map[MailOneTimeCodeSource]bool{}
	for _, code := range codes {
		sources[code.Source] = true
		if code.Source == MailOneTimeCodeMail && code.Code != "482913" {
			t.Fatalf("E's mail code %+v", code)
		}
	}
	if !sources[MailOneTimeCodeMail] || !sources[MailOneTimeCodeTotp] {
		t.Fatalf("E's codes %+v", codes)
	}
	mailed, err := device.MailedOneTimeCodes(ctx, time.UnixMilli(0))
	if err != nil || len(mailed) != 1 || mailed[0].Code != "482913" || mailed[0].Source != MailOneTimeCodeMail {
		t.Fatalf("E's mailed codes %+v, %v", mailed, err)
	}

	if err := device.DeleteVaultEntry(ctx, entryId); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.client.VaultEntry(ctx, entryId); !errors.Is(err, ErrMailVaultEntryDeleted) && !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("R's entry after E's removal: %v", err)
	}
	if _, err := device.VaultEntry(ctx, entryId); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("E's read of the removed entry: %v", err)
	}

	groups, err := device.Groups(ctx)
	atReceiver, receiverErr := receiver.client.Groups(ctx)
	if err != nil || receiverErr != nil || len(groups) != len(atReceiver) {
		t.Fatalf("E's groups %+v, R's %+v: %v, %v", groups, atReceiver, err, receiverErr)
	}
	people, err := device.People(ctx)
	if err != nil || len(people) == 0 {
		t.Fatalf("E's people %+v: %v", people, err)
	}
	me := 0
	for _, person := range people {
		if person.Me {
			me += 1
			if person.MemberId != receiver.member {
				t.Fatalf("E's own member %v is not R's", person.MemberId)
			}
		}
	}
	if me != 1 {
		t.Fatalf("E's people name %d of its own", me)
	}

	calls := len(pair.link.calls)
	if err := device.AddGroupMember(ctx, "nogroup", receiver.member); err == nil || len(pair.link.calls) != calls+1 ||
		pair.link.calls[calls] != MailRemoteCallGroupMemberAdd {
		t.Fatalf("E's group add of an absent group: %v, calls %v", err, pair.link.calls[calls:])
	}
	if err := device.RemoveGroupMemberForRepo(ctx, "nogroup", NewId(), receiver.member); err == nil ||
		pair.link.calls[len(pair.link.calls)-1] != MailRemoteCallGroupMemberRemove {
		t.Fatalf("E's group removal of an absent group: %v, calls %v", err, pair.link.calls[calls:])
	}
	calls = len(pair.link.calls)
	actions := len(pair.paired.gate.actions)
	if _, err := device.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true}); !errors.Is(err, ErrMailRemoteGroupAddress) {
		t.Fatalf("E's group creation: %v", err)
	}
	if _, err := device.CreateAdminInbox(ctx, &MailCreateAdminInboxArgs{Confirmed: true}, nil); !errors.Is(err, ErrMailRemoteAdminInbox) {
		t.Fatalf("E's admin inbox: %v", err)
	}
	if len(pair.link.calls) != calls || len(pair.paired.gate.actions) != actions {
		t.Fatalf("E's refused group or admin inbox asked R %v or reserved %d uses", pair.link.calls[calls:], len(pair.paired.gate.actions)-actions)
	}
	if inbox, err := device.AdminInbox(ctx); err != nil || inbox.State != MailAdminInboxAbsent || inbox.MayCreate {
		t.Fatalf("E's reading of the admin inbox: %+v, %v", inbox, err)
	}
}

// E removes the address of a group R made through R as an alias's removal goes (alias_record, then alias_delete under
// E's gate at the record's head), each call carrying the group repo E selected: an empty one is refused on E with
// nothing asked, a stale one is refused by R's alias_record before E's gate reserves anything, an alias_delete whose
// group R's record no longer delivers to removes nothing, and the selected group's removal retires the address alone,
// under E's gate's use, R's gate asked nothing.
func TestMailRemoteAppsRemovesAGroupAddressThroughTheReceiver(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, false)
	device := pair.paired.client
	repo, err := receiver.client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	groupRepoId := repo.RepoId()
	receiver.configAuthority.own(groupRepoId, receiver.device)
	groupCount := func() int {
		t.Helper()
		groups, err := receiver.client.Groups(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(groups)
	}
	if groupCount() != 1 {
		t.Fatalf("R holds %d groups", groupCount())
	}

	calls := len(pair.link.calls)
	pairedActions, _ := pair.paired.gate.counts()
	if err := device.DeleteGroupAddress(ctx, "team", Id{}, MailConfigActionArgs{}); !errors.Is(err, ErrMailConfigInvalid) {
		t.Fatalf("E's removal with an empty group repo: %v", err)
	}
	if len(pair.link.calls) != calls {
		t.Fatalf("E's removal with an empty group repo asked R %v", pair.link.calls[calls:])
	}
	staleRepoId := NewId()
	if err := device.DeleteGroupAddress(ctx, "team", staleRepoId, MailConfigActionArgs{}); !errors.Is(err, ErrMailConfigGroupChanged) {
		t.Fatalf("E's removal of a stale group: %v", err)
	}
	if !slices.Equal(pair.link.calls[calls:], []string{MailRemoteCallAliasRecord}) {
		t.Fatalf("E's removal of a stale group asked R %v", pair.link.calls[calls:])
	}
	if again, _ := pair.paired.gate.counts(); again != pairedActions || groupCount() != 1 {
		t.Fatalf("E's removal of a stale group reserved %d uses, R holds %d groups", again-pairedActions, groupCount())
	}

	// R checks the group again at alias_delete: a record read for the group, a removal naming another, nothing removed
	recordRequest, err := mailRemoteJson(&mailRemoteAliasRecordRequest{LocalPart: "team", ExpectedGroupRepoId: &groupRepoId})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallAliasRecord, recordRequest)
	if err != nil {
		t.Fatal(err)
	}
	record := &mailRemoteAliasRecord{}
	if err := mailRemoteReplyInto(reply, record); err != nil || !record.complete() || record.Alias != "team" {
		t.Fatalf("R's group record %+v: %v", record, err)
	}
	refused := func(name string, request *mailRemoteAliasDeleteRequest, want error) {
		t.Helper()
		body, err := mailRemoteJson(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallAliasDelete, body); !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refused("a removal of another group's address", &mailRemoteAliasDeleteRequest{
		LocalPart: "team", Record: record, ExpectedGroupRepoId: &staleRepoId, EffectKey: []byte("a stale group's use"),
	}, ErrMailConfigGroupChanged)
	empty := Id{}
	refused("a removal naming an empty group repo", &mailRemoteAliasDeleteRequest{
		LocalPart: "team", Record: record, ExpectedGroupRepoId: &empty, EffectKey: []byte("an empty group's use"),
	}, ErrMailClientInvalid)
	if groupCount() != 1 {
		t.Fatalf("a refused group removal removed: R holds %d groups", groupCount())
	}

	receiverActions, _ := pair.receiver.gate.counts()
	pairedActions, runs := pair.paired.gate.counts()
	if err := device.DeleteGroupAddress(ctx, "team", groupRepoId, MailConfigActionArgs{}); err != nil {
		t.Fatal(err)
	}
	if groupCount() != 0 || !mailRepoStands(receiver.repos.state().Repo(groupRepoId)) {
		t.Fatal("E's group address removal did not retire only the address at R")
	}
	receiverActionsAfter, _ := pair.receiver.gate.counts()
	pairedActionsAfter, runsAfter := pair.paired.gate.counts()
	if receiverActionsAfter != receiverActions || pairedActionsAfter != pairedActions+1 || runsAfter != runs+1 {
		t.Fatalf("the group removal's approval: R's gate saw %d, E's %d and ran %d", receiverActionsAfter-receiverActions,
			pairedActionsAfter-pairedActions, runsAfter-runs)
	}
	stored, err := ParseStoredCanonicalAction(pair.paired.gate.actions[pairedActions].Canonical)
	if err != nil {
		t.Fatal(err)
	}
	config, err := receiver.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	action := stored.Action
	if SidecarActionKind(action.GetKind()) != SidecarActionAliasDelete || !bytes.Equal(action.GetRepoId(), config.store.RepoId().Bytes()) ||
		action.GetPath() != record.Path || action.GetAlias() != "team" || action.GetBaseVersion() != record.BaseVersion {
		t.Fatalf("E's group removal names %+v, R's record %+v", action, record)
	}

	// R holds no such address now: a second removal reserves nothing on E
	if err := device.DeleteGroupAddress(ctx, "team", groupRepoId, MailConfigActionArgs{}); err == nil {
		t.Fatal("a second group removal passed")
	}
	if again, _ := pair.paired.gate.counts(); again != pairedActionsAfter {
		t.Fatalf("a second group removal reserved %d uses", again-pairedActionsAfter)
	}
}

// R reads its vault for no paired device that is not a consented device of its member, nor computes it the vault's
// codes: E's entries answer MAIL_NOT_CONSENTED's error and its codes are the mail's alone.
func TestMailRemoteAppsVaultRefusesAPeerNotConsented(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, false)
	device := pair.paired.client
	entryId := NewId()
	if _, err := receiver.client.PutVaultEntry(ctx, &protocol.VaultEntry{
		EntryId: entryId.Bytes(), Address: testMailIngestRecipient, Title: "example", Password: "first",
		Totp:  &protocol.VaultTotp{Secret: []byte("12345678901234567890"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30},
		State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.VaultEntries(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("E's vault entries: %v", err)
	}
	if _, err := device.VaultEntry(ctx, entryId); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("E's vault entry: %v", err)
	}
	password := "second"
	if _, err := device.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{EntryId: entryId, Password: &password}); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("E's update: %v", err)
	}
	if atReceiver, err := receiver.client.VaultEntry(ctx, entryId); err != nil || atReceiver.GetPassword() != "first" {
		t.Fatalf("R's entry after E's refused update %+v: %v", atReceiver, err)
	}
	codes, err := device.OneTimeCodes(ctx, time.UnixMilli(0))
	if err != nil || len(codes) == 0 {
		t.Fatalf("E's codes %+v: %v", codes, err)
	}
	for _, code := range codes {
		if code.Source != MailOneTimeCodeMail {
			t.Fatalf("E got a vault code %+v", code)
		}
	}
}

// With R away, E's burners answer from its cache and every app act answers EVS_HOLDER_OFFLINE naming R, nothing
// reserved on E's gate and nothing asked of R; unpaired, every app call answers MAIL_ON_RECEIVER naming R.
func TestMailRemoteAppsAwayAndUnpaired(t *testing.T) {
	ctx := context.Background()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	if _, err := device.Burners(ctx); err != nil {
		t.Fatal(err)
	}
	pair.link.set(false, true)
	if _, err := device.Burners(ctx); err != nil {
		t.Fatalf("E's cached burners while R is away: %v", err)
	}
	calls := len(pair.link.calls)
	offline := func(name string, err error) {
		t.Helper()
		held, ok := EvsHolderOfflineOf(err)
		if !ok || held.HolderId != receiver.device {
			t.Fatalf("%s while R is away: %v", name, err)
		}
	}
	_, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "example.com"})
	offline("burner_create", err)
	offline("burn", device.Burn(ctx, "heron-0007"))
	offline("burner_pause", device.PauseBurner(ctx, "heron-0007", true))
	password := "second"
	_, err = device.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{EntryId: NewId(), Password: &password})
	offline("vault_update", err)
	offline("vault_delete", device.DeleteVaultEntry(ctx, NewId()))
	_, err = device.OneTimeCodes(ctx, time.UnixMilli(0))
	offline("one_time_codes", err)
	offline("group_member_add", device.AddGroupMember(ctx, "team", receiver.member))
	if len(pair.link.calls) != calls || len(pair.paired.gate.actions) != 0 {
		t.Fatalf("E asked R %v or reserved %d uses while R was away", pair.link.calls[calls:], len(pair.paired.gate.actions))
	}

	pair.link.set(true, false)
	onReceiver := func(name string, err error) {
		t.Helper()
		named, ok := MailOnReceiverOf(err)
		if !ok || named.Receiver == nil || named.Receiver.SidecarId != receiver.device {
			t.Fatalf("%s unpaired: %v", name, err)
		}
	}
	_, err = device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "example.com"})
	onReceiver("burner_create", err)
	_, err = device.Burners(ctx)
	onReceiver("burners", err)
	_, err = device.VaultEntries(ctx)
	onReceiver("vault_entries", err)
	_, err = device.OneTimeCodes(ctx, time.UnixMilli(0))
	onReceiver("one_time_codes", err)
	_, err = device.Groups(ctx)
	onReceiver("groups", err)
	_, err = device.People(ctx)
	onReceiver("people", err)
	onReceiver("group_member_add", device.AddGroupMember(ctx, "team", receiver.member))
	_, err = device.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	onReceiver("group_create", err)
	if len(pair.link.calls) != calls || len(pair.paired.gate.actions) != 0 {
		t.Fatalf("an unpaired E asked R %v or reserved %d uses", pair.link.calls[calls:], len(pair.paired.gate.actions))
	}
}
