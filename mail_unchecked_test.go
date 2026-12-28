//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// What a removed device had deleted and nobody can check, over a member's device with mail on: the person is asked once,
// and only their own answer deletes.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The parts of a client whose vault stands on a store of its own.
type mailUncheckedTestParts struct {
	*mailClientTestParts
	logins    *mailUncheckedTestStore
	authority *mailVaultTestAuthority
}

func (self *mailUncheckedTestParts) vault(mailboxId Id, ownerMemberId Id, args *MailVaultArgs) *MailVault {
	return newMailVault(self.logins, ownerMemberId, args.SidecarId, self.authority, args.Clock, nil, DefaultMailVaultSettings())
}

// A mailbox and a vault where a removed device deleted two messages and two logins that still stand, and one of each
// whose key went.
type mailUncheckedTestCase struct {
	t         *testing.T
	erase     *mailEraseTestWorld
	mail      *mailUncheckedTestStore
	logins    *mailUncheckedTestStore
	messages  []Id
	otherId   Id
	loginIds  []Id
	names     []string
	useClient func(client *MailClient)
}

func newMailUncheckedTestCase(t *testing.T) *mailUncheckedTestCase {
	t.Helper()
	erase, mail := newMailUncheckedTestWorld(t)
	ids := erase.ingestMessages("burnt", "first", "second", "other")
	named := []mailErasedMessage{}
	for _, id := range ids[:3] {
		named = append(named, mailErasedMessage{Month: erase.month, MessageId: id})
	}
	mail.sign(t, mailErasureNote(named, nil), MailMessagePath(erase.month, ids[0]))
	return &mailUncheckedTestCase{
		t: t, erase: erase, mail: mail, messages: ids[1:3], otherId: ids[3],
		logins: &mailUncheckedTestStore{mailEraseTestStore: newMailEraseTestStore(), erasureId: NewId(), eraserId: mail.eraserId},
	}
}

// Has world's client hold this mailbox and this vault, the vault's logins written and their deletion signed.
func (self *mailUncheckedTestCase) use(world *mailClientTestWorld, mailboxId Id) {
	self.t.Helper()
	world.erases = map[Id]*mailEraseTestWorld{mailboxId: self.erase}
	world.eraserOf = func(repoId Id, args *MailEraserArgs) *MailEraser {
		return newMailEraser(repoId, self.mail, self.erase.repo, args)
	}
	self.useClient = func(client *MailClient) {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.partsOverride = &mailUncheckedTestParts{
			mailClientTestParts: &mailClientTestParts{world: world}, logins: self.logins, authority: newMailVaultTestAuthority(world.device, world.member),
		}
		client.vaults = map[Id]*MailVault{}
	}
	self.useClient(world.client)
	paths := []string{}
	note := []byte{}
	for _, address := range []string{"burnt@otter-4821.acme.root.example", "a@otter-4821.acme.root.example", "b@otter-4821.acme.root.example"} {
		entry, err := world.client.PutVaultEntry(self.t.Context(), testMailVaultEntry(address, "a synthetic password"))
		if err != nil {
			self.t.Fatal(err)
		}
		loginId := recordIdOf(entry.GetEntryId())
		paths = append(paths, MailVaultPath(loginId))
		note = append(note, MailVaultPath(loginId)+"\n"...)
		if 1 < len(paths) {
			self.loginIds = append(self.loginIds, loginId)
			self.names = append(self.names, mailVaultLoginName(entry))
		}
	}
	slices.Sort(self.names)
	self.logins.sign(self.t, note[:len(note)-1], paths[0])
	// another process of the device, which reads the deletion
	self.useClient(world.client)
}

// Fails unless each of the two messages and the two logins stands or is gone as told.
func (self *mailUncheckedTestCase) stands(when string, messages []bool, logins []bool) {
	self.t.Helper()
	for i, messageId := range self.messages {
		if held := len(self.mail.openableVersions(MailMessagePath(self.erase.month, messageId))) != 0; held != messages[i] {
			self.t.Errorf("%s: message %d stands %t", when, i, held)
		}
	}
	for i, loginId := range self.loginIds {
		if held := len(self.logins.openableVersions(MailVaultPath(loginId))) != 0; held != logins[i] {
			self.t.Errorf("%s: login %d stands %t", when, i, held)
		}
	}
	if len(self.mail.openableVersions(MailMessagePath(self.erase.month, self.otherId))) == 0 {
		self.t.Errorf("%s: a message that nobody deleted is gone", when)
	}
}

// The one row client asks about, nil for none.
func (self *mailUncheckedTestCase) review(client *MailClient) *MailUncheckedReview {
	self.t.Helper()
	reviews, err := client.UncheckedDeletions(self.t.Context())
	if err != nil || 1 < len(reviews) {
		self.t.Fatalf("asked about: %+v, %v", reviews, err)
	}
	if len(reviews) == 0 {
		return nil
	}
	if reviews[0].SidecarId != self.mail.eraserId {
		self.t.Fatalf("another device's: %+v", reviews[0])
	}
	return reviews[0]
}

// One row says how much a removed device had deleted. An answer nobody confirmed, one that is none, and one about
// something else than was shown do nothing. What the person keeps stands and isn't asked about again, after a restart
// either; what they delete goes, and nothing else does.
func TestMailUncheckedDeletionsWaitForThePerson(t *testing.T) {
	ctx := t.Context()
	unchecked := newMailUncheckedTestCase(t)
	world := newMailTrashTestWorldOf(t, unchecked.erase)
	unchecked.use(world.mailClientTestWorld, world.mailboxId)
	all := []bool{true, true}

	review := unchecked.review(world.client)
	if review == nil || review.LoginCount != 2 || review.MessageCount != 2 || !slices.Equal(review.LoginNames, unchecked.names) || review.LoginMoreCount != 0 || review.Review == "" {
		t.Fatalf("asked about: %+v, want the logins %q", review, unchecked.names)
	}
	world.pass()
	unchecked.stands("after the trash's pass", all, all)
	for name, c := range map[string]struct {
		args *MailUncheckedAnswerArgs
		want error
	}{
		"nothing":       {want: ErrMailClientInvalid},
		"not confirmed": {args: &MailUncheckedAnswerArgs{SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: review.Review}, want: ErrMailClientInvalid},
		"no answer":     {args: &MailUncheckedAnswerArgs{SidecarId: review.SidecarId, Review: review.Review, Confirmed: true}, want: ErrMailClientInvalid},
		"not what was shown": {args: &MailUncheckedAnswerArgs{SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: "another", Confirmed: true},
			want: ErrMailUncheckedChanged},
		"another device": {args: &MailUncheckedAnswerArgs{SidecarId: NewId(), Answer: MailUncheckedDelete, Review: review.Review, Confirmed: true},
			want: ErrMailUncheckedChanged},
	} {
		if _, err := world.client.AnswerUncheckedDeletions(ctx, c.args); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	unchecked.stands("after answers that are none", all, all)

	// one of each was kept before, so the row is of the others alone
	kept := &mailUncheckedKeptFile{Kept: []Id{unchecked.messages[0], unchecked.loginIds[0]}}
	if err := mailTrashWriteFile(world.client.store, mailUncheckedKeptFileName, kept); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
		SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: review.Review, Confirmed: true,
	}); !errors.Is(err, ErrMailUncheckedChanged) {
		t.Fatalf("an answer to an earlier row: %v", err)
	}
	review = unchecked.review(world.client)
	if review == nil || review.LoginCount != 1 || review.MessageCount != 1 {
		t.Fatalf("asked about beside what was kept: %+v", review)
	}
	answered, err := world.client.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
		SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: review.Review, Confirmed: true,
	})
	if err != nil || *answered != (MailUncheckedAnswered{LoginCount: 1, MessageCount: 1}) {
		t.Fatalf("deleted: %+v, %v", answered, err)
	}
	unchecked.stands("after the person's deletion", []bool{true, false}, []bool{true, false})
	if review := unchecked.review(world.client); review != nil {
		t.Errorf("asked about after both answers: %+v", review)
	}

	// kept by the person's own answer, on a mailbox where nothing was answered
	unchecked = newMailUncheckedTestCase(t)
	world = newMailTrashTestWorldOf(t, unchecked.erase)
	unchecked.use(world.mailClientTestWorld, world.mailboxId)
	review = unchecked.review(world.client)
	answered, err = world.client.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
		SidecarId: review.SidecarId, Answer: MailUncheckedKeep, Review: review.Review, Confirmed: true,
	})
	if err != nil || *answered != (MailUncheckedAnswered{}) {
		t.Fatalf("kept: %+v, %v", answered, err)
	}
	world.restart()
	unchecked.useClient(world.client)
	if review := unchecked.review(world.client); review != nil {
		t.Errorf("asked about again: %+v", review)
	}
	world.pass()
	unchecked.stands("after the person kept them", all, all)

	// a device that may not read the person's logins is told nothing of them
	world.client.partsOverride.(*mailUncheckedTestParts).authority = newMailVaultTestAuthority(NewId(), world.member)
	world.client.vaults = map[Id]*MailVault{}
	if reviews, err := world.client.UncheckedDeletions(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("a device that isn't consented read %+v, %v", reviews, err)
	}
}

// What the person changes after the removed device's deletion is theirs: such a login stands and nobody asks about it. One
// that changes while the question is shown, or while the yes is carried out, stands too, and the page is read again.
func TestMailUncheckedDeletionsLeaveWhatChangedSince(t *testing.T) {
	ctx := t.Context()
	unchecked := newMailUncheckedTestCase(t)
	world := newMailTrashTestWorldOf(t, unchecked.erase)
	unchecked.use(world.mailClientTestWorld, world.mailboxId)
	change := func(loginId Id, password string) {
		t.Helper()
		entry, err := world.client.VaultEntry(ctx, loginId)
		if err != nil {
			t.Fatal(err)
		}
		entry.Password = password
		if _, err := world.client.PutVaultEntry(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}
	yes := func(review *MailUncheckedReview) (*MailUncheckedAnswered, error) {
		t.Helper()
		return world.client.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
			SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: review.Review, Confirmed: true,
		})
	}
	all := []bool{true, true}

	// changed while the question is shown, and then no longer asked about
	shown := unchecked.review(world.client)
	unchecked.logins.pushAfterErase(24 * time.Hour)
	change(unchecked.loginIds[0], "a newer password")
	if answered, err := yes(shown); !errors.Is(err, ErrMailUncheckedChanged) {
		t.Fatalf("a yes over the older password: %+v, %v", answered, err)
	}
	unchecked.stands("after a yes over the older password", all, all)
	review := unchecked.review(world.client)
	if review == nil || review.LoginCount != 1 || len(review.LoginNames) != 1 || review.MessageCount != 2 {
		t.Fatalf("asked about after the change: %+v", review)
	}
	answered, err := yes(review)
	if err != nil || *answered != (MailUncheckedAnswered{LoginCount: 1, MessageCount: 2}) {
		t.Fatalf("deleted: %+v, %v", answered, err)
	}
	unchecked.stands("after a yes to the rest", []bool{false, false}, []bool{true, false})
	if entry, err := world.client.VaultEntry(ctx, unchecked.loginIds[0]); err != nil || entry.GetPassword() != "a newer password" {
		t.Fatalf("the changed login: %v", err)
	}

	// changed by another device while the yes is carried out: what went is told, and the changed one stands
	unchecked = newMailUncheckedTestCase(t)
	world = newMailTrashTestWorldOf(t, unchecked.erase)
	unchecked.use(world.mailClientTestWorld, world.mailboxId)
	review = unchecked.review(world.client)
	unchecked.logins.pushAfterErase(24 * time.Hour)
	last := slices.Index(unchecked.loginIds, slices.MaxFunc(unchecked.loginIds, Id.Cmp))
	unchecked.logins.beforeErase = func() { change(unchecked.loginIds[last], "a newer password") }
	answered, err = yes(review)
	if err != nil || *answered != (MailUncheckedAnswered{LoginCount: 1, LoginLeftCount: 1, MessageLeftCount: 2}) {
		t.Fatalf("deleted in part: %+v, %v", answered, err)
	}
	unchecked.stands("after a change during the deletion", all, []bool{last == 0, last == 1})
	if review := unchecked.review(world.client); review == nil || review.LoginCount != 0 || review.MessageCount != 2 {
		t.Fatalf("asked about after it: %+v", review)
	}
}

// A row names the first 20 logins and says how many more there are.
func TestMailUncheckedDeletionsCountWhatTheyDoNotName(t *testing.T) {
	unchecked := newMailUncheckedTestCase(t)
	world := newMailTrashTestWorldOf(t, unchecked.erase)
	unchecked.use(world.mailClientTestWorld, world.mailboxId)
	if review := unchecked.review(world.client); review.LoginCount != 2 || review.LoginMoreCount != 0 {
		t.Fatalf("two logins: %+v", review)
	}

	// 21 that stand, the case's two among them, and one more whose key went
	note := MailVaultPath(unchecked.loginIds[0]) + "\n" + MailVaultPath(unchecked.loginIds[1])
	for i := range mailUncheckedNameMaxCount - 1 {
		entry, err := world.client.PutVaultEntry(t.Context(), testMailVaultEntry(fmt.Sprintf("more%d@otter-4821.acme.root.example", i), "a synthetic password"))
		if err != nil {
			t.Fatal(err)
		}
		note += "\n" + MailVaultPath(recordIdOf(entry.GetEntryId()))
	}
	burnt, err := world.client.PutVaultEntry(t.Context(), testMailVaultEntry("burnt2@otter-4821.acme.root.example", "a synthetic password"))
	if err != nil {
		t.Fatal(err)
	}
	burntPath := MailVaultPath(recordIdOf(burnt.GetEntryId()))
	unchecked.logins.sign(t, []byte(note+"\n"+burntPath), burntPath)
	unchecked.useClient(world.client)
	review := unchecked.review(world.client)
	if review == nil || review.LoginCount != mailUncheckedNameMaxCount+1 || len(review.LoginNames) != mailUncheckedNameMaxCount || review.LoginMoreCount != 1 {
		t.Fatalf("%d logins: %+v", mailUncheckedNameMaxCount+1, review)
	}
	data, err := json.Marshal(review)
	if err != nil || !bytes.Contains(data, []byte(`"login_more_count":1`)) {
		t.Fatalf("told as %s, %v", data, err)
	}
}

// A device paired with a receiver, as a phone is with the person's computer, asks and answers through it. Only a device of
// the same person does.
func TestMailUncheckedDeletionsFromAPairedDevice(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	unchecked := newMailUncheckedTestCase(t)
	unchecked.use(receiver.mailClientTestWorld, pair.mailboxId)
	device := pair.paired.client
	review := unchecked.review(device)
	if review == nil || review.LoginCount != 2 || review.MessageCount != 2 {
		t.Fatalf("E asks about: %+v", review)
	}
	if _, err := device.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
		SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: "another", Confirmed: true,
	}); !errors.Is(err, ErrMailUncheckedChanged) {
		t.Fatalf("E's answer to something else than was shown: %v", err)
	}
	unchecked.stands("after it", []bool{true, true}, []bool{true, true})
	answered, err := device.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
		SidecarId: review.SidecarId, Answer: MailUncheckedDelete, Review: review.Review, Confirmed: true,
	})
	if err != nil || *answered != (MailUncheckedAnswered{LoginCount: 2, MessageCount: 2}) {
		t.Fatalf("E's deletion: %+v, %v", answered, err)
	}
	unchecked.stands("after E's deletion", []bool{false, false}, []bool{false, false})

	pair, _ = newMailRemoteAppsTestPair(t, false)
	if reviews, err := pair.paired.client.UncheckedDeletions(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("a device that isn't its person's: %+v, %v", reviews, err)
	}
}
