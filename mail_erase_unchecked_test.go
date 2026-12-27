// Mail and saved passwords under an ERASE that nobody here can vouch for (evs_erase_judged.go): it destroys nothing,
// hides nothing and refuses nothing. What it names is listed for review while it still opens.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// How long after the pushes of a store's first clock the removed device deleted.
const mailUncheckedTestErasedAfter = time.Hour

// A mail repo whose ERASEs of erasureId a removed device signed, and nothing vouches for. A message whose key it
// destroyed reads erased, as evs says.
type mailUncheckedTestStore struct {
	*mailEraseTestStore
	erasureId Id
	eraserId  Id
}

func (self *mailUncheckedTestStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	erasures, err := self.mailEraseTestStore.Erasures(ctx, afterVersion)
	for _, erasure := range erasures {
		if erasure.ErasureId == self.erasureId {
			erasure.EraserSidecarId, erasure.Unchecked = self.eraserId, true
			erasure.Time = time.UnixMilli(testMailIngestPushMillis).Add(mailUncheckedTestErasedAfter)
		}
	}
	return erasures, err
}

func (self *mailUncheckedTestStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	content, version, err := self.mailEraseTestStore.Read(ctx, path, maxByteCount)
	if errors.Is(err, ErrEvsEntryRefused) {
		return nil, 0, ErrEvsErased
	}
	return content, version, err
}

func (self *mailUncheckedTestStore) ReadStanding(ctx context.Context, path string, maxByteCount int, fresh bool) ([]byte, *mailStanding, error) {
	content, standing, err := self.mailEraseTestStore.ReadStanding(ctx, path, maxByteCount, fresh)
	if errors.Is(err, ErrEvsEntryRefused) {
		return nil, nil, ErrEvsErased
	}
	return content, standing, err
}

// Every push from now on is signed this long after the removed device deleted, or before it where that is negative.
func (self *mailUncheckedTestStore) pushAfterErase(after time.Duration) {
	self.pushClock = &mailTestClock{now: time.UnixMilli(testMailIngestPushMillis).Add(mailUncheckedTestErasedAfter + after)}
}

func (self *mailUncheckedTestStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	return mailTestReadBlob(ctx, self, path, maxByteCount)
}

// Signs the ERASE: the keys of paths go, and note names what it says is gone.
func (self *mailUncheckedTestStore) sign(t *testing.T, note []byte, paths ...string) {
	t.Helper()
	keys := []*EvsErasedKey{}
	for _, path := range paths {
		for _, slotId := range self.slotIdsOf(path) {
			keys = append(keys, &EvsErasedKey{SlotId: slotId})
		}
	}
	if len(keys) == 0 {
		t.Fatal("no key to erase")
	}
	if err := self.mailEraseTestStore.Erase(t.Context(), &EvsEraseArgs{ErasureId: self.erasureId, Complete: true, Keys: keys, Note: note}); err != nil {
		t.Fatal(err)
	}
}

// The mailbox of the tests with such an ERASE to come.
func newMailUncheckedTestWorld(t *testing.T) (*mailEraseTestWorld, *mailUncheckedTestStore) {
	world := newMailEraseTestWorld(t)
	store := &mailUncheckedTestStore{mailEraseTestStore: world.eraseStore, erasureId: NewId(), eraserId: NewId()}
	world.repo.erasureSource = store.Erasures
	return world, store
}

func (self *mailEraseTestWorld) eraserOver(store mailEraseStore) *MailEraser {
	return newMailEraser(self.repoId, store, self.repo, &MailEraserArgs{
		SidecarId: NewId(), Authority: self.authority, Purge: self.purge, Clock: self.clock,
	})
}

// The mail it names stays in the lists and opens, a deposit it names is taken in, and no device purges or finishes
// it. A message whose key it destroyed is left out of the lists. The person's own erasure then erases.
func TestMailUncheckedEraseLeavesTheMail(t *testing.T) {
	ctx := t.Context()
	world, store := newMailUncheckedTestWorld(t)
	ids := world.ingestMessages("burnt", "named", "other")
	burnt, named, other := ids[0], ids[1], ids[2]
	late := world.depositMessage(testMailIngestMessage("late", "body")).id
	store.sign(t, mailErasureNote([]mailErasedMessage{
		{Month: world.month, MessageId: burnt}, {Month: world.month, MessageId: named}, {Month: world.month, MessageId: late},
	}, nil), MailMessagePath(world.month, burnt))

	eraser := world.eraserOver(store)
	if unchecked, err := eraser.UncheckedErasures(ctx); err != nil || len(unchecked) != 1 || unchecked[0].EraserSidecarId != store.eraserId ||
		!slices.Equal(unchecked[0].Messages, []MailUncheckedMessage{{Month: world.month, MessageId: named}}) {
		t.Fatalf("listed for review before the deposit is taken in: %+v, %v", unchecked, err)
	}
	if resumed, err := eraser.Resume(ctx); err != nil || len(resumed) != 0 {
		t.Errorf("a device went on from it: %+v, %v", resumed, err)
	}
	if len(world.purge.messageIds) != 0 {
		t.Errorf("a device purged %d messages for it", len(world.purge.messageIds))
	}

	ingestor := newMailIngestor(world.repoId, world.repo, store, &MailIngestArgs{
		SidecarId: NewId(), Root: testMailIngestRoot, Authority: world.mailIngestTestWorld.authority,
		Alarm: func(alarm *MailIngestAlarm) { t.Errorf("an alarm: %+v", alarm) },
	})
	ingestor.eraser = eraser
	if pass, err := ingestor.Ingest(ctx); err != nil || pass.Ingested != 1 || pass.Erased != 0 || pass.Consumed != 1 {
		t.Fatalf("the ingest: %+v, %v", pass, err)
	}
	if held := store.openableVersions(MailMessagePath(world.month, named)); len(held) != 1 {
		t.Error("the ingest's pass destroyed the message it names")
	}

	view := NewMailView(&MailViewArgs{MailboxId: world.repoId, Mailbox: store, Settings: DefaultMailStoreSettings()})
	page, err := view.List(ctx, &MailListArgs{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	listed := []Id{}
	for _, entry := range page.Entries {
		listed = append(listed, mailEntryId(entry.Entry))
	}
	for _, id := range []Id{named, other, late} {
		if !slices.Contains(listed, id) {
			t.Errorf("the list lost message %s", id)
		}
		if _, err := view.Entry(ctx, world.month, id); err != nil {
			t.Errorf("message %s: %v", id, err)
		}
	}
	if len(listed) != 3 {
		t.Errorf("%d messages listed", len(listed))
	}
	if _, err := view.Entry(ctx, world.month, burnt); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("the message whose key is gone: %v", err)
	}

	if erasure, err := eraser.Erase(ctx, world.month, []Id{named}); err != nil || erasure.State != MailErasureDone {
		t.Fatalf("the person's erasure: %+v, %v", erasure, err)
	}
	if held := store.openableVersions(MailMessagePath(world.month, named)); len(held) != 0 {
		t.Error("the person's erasure left the message open")
	}
	if unchecked, err := eraser.UncheckedErasures(ctx); err != nil || len(unchecked) != 1 ||
		!slices.Equal(unchecked[0].Messages, []MailUncheckedMessage{{Month: world.month, MessageId: late}}) {
		t.Fatalf("listed for review after it: %+v, %v", unchecked, err)
	}
}

// A deposit it names whose key it destroyed stands without an alarm: nobody consumes it for the ERASE, and there is
// nothing to alarm about.
func TestMailIngestLeavesADepositAnUncheckedEraseBurnt(t *testing.T) {
	ctx := t.Context()
	world, store := newMailUncheckedTestWorld(t)
	deposit := world.depositMessage(testMailIngestMessage("burnt", "body"))
	next := world.depositMessage(testMailIngestMessage("next", "body")).id
	if err := world.eraseStore.Erase(ctx, &EvsEraseArgs{
		ErasureId: store.erasureId, Complete: true, Keys: []*EvsErasedKey{{SlotId: deposit.slotId}},
		Note: mailErasureNote([]mailErasedMessage{{Month: world.month, MessageId: deposit.id}}, nil),
	}); err != nil {
		t.Fatal(err)
	}
	ingestor := newMailIngestor(world.repoId, world.repo, store, &MailIngestArgs{
		SidecarId: NewId(), Root: testMailIngestRoot, Authority: world.mailIngestTestWorld.authority,
		Alarm: func(alarm *MailIngestAlarm) { t.Errorf("an alarm: %+v", alarm) },
	})
	pass, err := ingestor.Ingest(ctx)
	if err != nil || pass.Ingested != 1 || pass.Left != 1 || pass.Erased != 0 || !slices.Equal(world.rowIds(), []Id{next}) {
		t.Fatalf("the ingest: %+v, %v", pass, err)
	}
}

// The passwords it names stay, open and take changes; one whose key it destroyed reads deleted. No device destroys
// one for it. One is listed for review until it changes: a change made after the ERASE, or so close to it that either may
// have been first, is not what that device deleted. A deletion held to the version before the change deletes nothing. The
// person's own deletion then deletes.
func TestMailVaultUncheckedEraseLeavesThePasswords(t *testing.T) {
	ctx := t.Context()
	store := &mailUncheckedTestStore{mailEraseTestStore: newMailEraseTestStore(), erasureId: NewId(), eraserId: NewId()}
	open := func() *MailVault {
		return newMailVault(store, testMailVaultOwnerId, testMailVaultDeviceId, newMailVaultTestAuthority(testMailVaultDeviceId, testMailVaultOwnerId),
			&mailTestClock{now: time.UnixMilli(1793923200000)}, NewNoopLogger(), DefaultMailVaultSettings())
	}
	vault := open()
	entryIds := []Id{}
	for _, address := range []string{"burnt@otter-4821.acme.root.example", "named@otter-4821.acme.root.example"} {
		entry, err := vault.PutVaultEntry(ctx, testMailVaultEntry(address, "a password"))
		if err != nil {
			t.Fatal(err)
		}
		entryIds = append(entryIds, recordIdOf(entry.GetEntryId()))
	}
	burnt, named := entryIds[0], entryIds[1]
	store.sign(t, []byte(MailVaultPath(burnt)+"\n"+MailVaultPath(named)), MailVaultPath(burnt))

	vault = open()
	entries, err := vault.VaultEntries(ctx)
	if err != nil || len(entries) != 1 || recordIdOf(entries[0].GetEntryId()) != named {
		t.Fatalf("the vault lists %d entries: %v", len(entries), err)
	}
	if _, err := vault.VaultEntry(ctx, burnt); !errors.Is(err, ErrMailVaultEntryDeleted) {
		t.Errorf("the entry whose key is gone: %v", err)
	}
	unchecked, err := vault.UncheckedDeletions(ctx, false)
	if err != nil || len(unchecked) != 1 || unchecked[0].EraserSidecarId != store.eraserId || len(unchecked[0].Entries) != 1 || unchecked[0].Entries[0].EntryId != named {
		t.Fatalf("listed for review: %+v, %v", unchecked, err)
	}
	listedVersion := unchecked[0].Entries[0].Version
	// ten minutes before it by the clocks, which may be ten minutes off each
	store.pushAfterErase(-10 * time.Minute)
	entries[0].Notes = "changed after the ERASE"
	if _, err := vault.PutVaultEntry(ctx, entries[0]); err != nil {
		t.Errorf("a change of the entry it names: %v", err)
	}
	for _, fresh := range []bool{false, true} {
		if unchecked, err := vault.UncheckedDeletions(ctx, fresh); err != nil || len(unchecked) != 0 {
			t.Errorf("listed for review after its change: %+v, %v", unchecked, err)
		}
	}
	if err := vault.deleteEntryAt(ctx, named, listedVersion); !errors.Is(err, errMailVaultEntryChanged) {
		t.Errorf("a deletion of the version before the change: %v", err)
	}
	// changed between that comparison and the ERASE
	if err := vault.shred(ctx, MailVaultPath(named), NewId(), false, listedVersion); !errors.Is(err, errMailVaultEntryChanged) {
		t.Errorf("a deletion that began before the change: %v", err)
	}
	if err := vault.ResumeVaultDeletions(ctx); err != nil {
		t.Fatal(err)
	}
	if entry, err := vault.VaultEntry(ctx, named); err != nil || entry.GetPassword() != "a password" {
		t.Fatalf("the entry it names after another device's pass: %v", err)
	}

	if err := vault.DeleteVaultEntry(ctx, named); err != nil {
		t.Fatal(err)
	}
	if unchecked, err := vault.UncheckedDeletions(ctx, true); err != nil || len(unchecked) != 0 {
		t.Errorf("listed after the person deleted it: %+v, %v", unchecked, err)
	}
	if held := store.openableVersions(MailVaultPath(named)); len(held) != 0 {
		t.Error("the person's deletion left the password open")
	}
}
