//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Burner's search and its selected lists on mail_remote_test.go's pair: R searches its own mailbox on its engine, and a
// paired E lists a selection and searches through R, over what E kept while R is away. mail_search_test.go has the
// engine's stand-in and what a search asks of it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Gives client an engine that answers hits.
func testMailSearchBind(t *testing.T, client *MailClient, hits ...SearchHit) *mailSearchTestEngine {
	t.Helper()
	binding, _, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	engine := &mailSearchTestEngine{pages: [][]SearchHit{hits}}
	bound := *binding
	bound.Search = engine.search
	client.Bind(&bound)
	return engine
}

// Find answers each hit once, in its latest state and as the list names its message, and passes over a hit an indexer
// disproved, an erased message and one of another repo; an answer cut at its limit says so.
func TestMailFindNamesEachMessageOnce(t *testing.T) {
	ctx := context.Background()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	erase := testMailErase(t, world, mailboxId)
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"Welcome", "Goodbye", "Third", "Fourth"} {
		world.ingest.depositMessage(testMailIngestMessage(subject, "Your code is 482913."))
	}
	world.ingestAll(mailboxId)
	listed, err := world.client.ListSelected(ctx, nil, &MailListArgs{})
	if err != nil || len(listed.Messages) != 4 {
		t.Fatalf("the list: %+v, %v", listed, err)
	}
	hit := func(index int, state SearchHitState) SearchHit {
		ref, err := ParseMailMessageRef(listed.Messages[index].Id)
		if err != nil {
			t.Fatal(err)
		}
		return SearchHit{
			Repo: mailboxId, Path: MailMessagePath(ref.Month, ref.Id), DocKind: int(IndexDocMail), State: state,
			Fields: []SearchField{{Field: indexFieldSubject, Text: listed.Messages[index].Subject}},
		}
	}
	elsewhere, erased := hit(0, SearchVerified), hit(3, SearchVerified)
	elsewhere.Repo = testMailGroupId
	gone, err := ParseMailMessageRef(listed.Messages[3].Id)
	if err != nil {
		t.Fatal(err)
	}
	erase(gone)
	testMailSearchBind(t, world.client, erased, elsewhere, hit(0, SearchNear), hit(2, SearchUnmatched), hit(0, SearchVerified), hit(1, SearchPossible))

	result, err := world.client.Find(ctx, &MailFindArgs{Text: "code"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Hits) != 2 || result.Limited || result.Kept ||
		result.Hits[0].Id != listed.Messages[0].Id || result.Hits[0].Subject != listed.Messages[0].Subject || result.Hits[0].State != SearchVerified ||
		result.Hits[1].Id != listed.Messages[1].Id || result.Hits[1].State != SearchPossible {
		t.Fatalf("the search found %+v", result)
	}
	result, err = world.client.Find(ctx, &MailFindArgs{Text: "code", Limit: 1})
	if err != nil || len(result.Hits) != 1 || !result.Limited {
		t.Fatalf("an answer of one: %+v, %v", result, err)
	}
	for _, args := range []*MailFindArgs{nil, {}, {Text: "  "}, {Text: "code", Limit: -1}, {Text: "code", UntilMillis: -1}} {
		if _, err := world.client.Find(ctx, args); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("a search of %+v: %v", args, err)
		}
	}
}

// A paired device lists a selection through the receiver and reads the page it kept while that is away. It refused every
// selection before, so a paired phone's inbox showed nothing.
func TestMailRemoteListsASelectionThroughTheReceiver(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	inboxes, args := &MailInboxSelect{Inboxes: true}, &MailListArgs{Folder: MailFolderInbox, Limit: 50}
	want, err := pair.receiver.client.ListSelected(ctx, inboxes, args)
	if err != nil || len(want.Messages) != 1 {
		t.Fatalf("R's page %+v: %v", want, err)
	}
	for _, online := range []bool{true, false} {
		pair.link.set(online, true)
		page, err := device.ListSelected(ctx, inboxes, args)
		if err != nil || len(page.Messages) != 1 || page.Messages[0].Id != want.Messages[0].Id || page.Messages[0].Subject != "Welcome" ||
			page.Messages[0].AddressKind != want.Messages[0].AddressKind || page.NextCursor != want.NextCursor {
			t.Fatalf("E's page with R online %t: %+v, %v", online, page, err)
		}
	}
	if _, err := device.ListSelected(ctx, &MailInboxSelect{Addresses: []string{testMailIngestRecipient}}, args); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a selection E never read, with R away: %v", err)
	}
	pair.link.set(true, true)
	page, err := device.ListSelected(ctx, &MailInboxSelect{Addresses: []string{"nobody@sender.example"}}, args)
	if err != nil || page.Messages == nil || len(page.Messages) != 0 {
		t.Fatalf("a selection of no message: %+v, %v", page, err)
	}
	if _, err := device.ListSelected(ctx, &MailInboxSelect{Inboxes: true, Addresses: []string{testMailIngestRecipient}}, args); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("a selection R refuses: %v", err)
	}
	pair.link.set(true, false)
	if _, err := device.ListSelected(ctx, inboxes, args); !errors.Is(err, ErrMailOnReceiver) {
		t.Fatalf("a selection once unpaired: %v", err)
	}
}

// A paired device's search runs on the receiver's engine as it was asked, and while the receiver is away over the pages
// and messages this device read, saying so; the query itself is never kept, and a receiver with no engine is no empty
// answer.
func TestMailRemoteSearchesAtTheReceiverAndWhatWasKept(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	if _, err := device.Find(ctx, &MailFindArgs{Text: "code"}); !errors.Is(err, ErrMailSearchUnavailable) {
		t.Fatalf("a search at an R with no engine: %v", err)
	}
	engine := testMailSearchBind(t, pair.receiver.client, SearchHit{
		Repo: pair.mailboxId, Path: MailMessagePath(pair.message.Month, pair.message.Id), DocKind: int(IndexDocMail), State: SearchVerified,
		Fields: []SearchField{{Field: indexFieldSubject, Text: "Welcome"}},
	})
	since := time.UnixMilli(int64(testMailIngestReceiveMillis)).Add(-time.Hour)
	result, err := device.Find(ctx, &MailFindArgs{Text: "code", Trash: true, SinceMillis: since.UnixMilli(), Limit: 9})
	if err != nil || len(result.Hits) != 1 || result.Hits[0].Subject != "Welcome" || result.Hits[0].State != SearchVerified || result.Limited || result.Kept {
		t.Fatalf("E's search %+v: %v", result, err)
	}
	if request := engine.last(); request.Text != "code" || !request.IncludeTrash || request.IncludeSpam || !request.Since.Equal(since) || !request.Until.IsZero() || request.PageSize != 9 {
		t.Fatalf("R's engine was asked %+v", request)
	}
	if count, _ := device.remoteCache().Usage(); count != 0 {
		t.Fatalf("E kept %d replies of a search", count)
	}

	kept := func(args *MailFindArgs) *MailFindResult {
		t.Helper()
		pair.link.set(false, true)
		defer pair.link.set(true, true)
		result, err := device.Find(ctx, args)
		if err != nil || !result.Kept || !result.Limited {
			t.Fatalf("E's search with R away %+v: %v", result, err)
		}
		return result
	}
	if result := kept(&MailFindArgs{Text: "welcome"}); len(result.Hits) != 0 {
		t.Fatalf("E read nothing yet and finds %+v", result.Hits)
	}
	if _, err := device.ListSelected(ctx, nil, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	if result := kept(&MailFindArgs{Text: "WELCOME"}); len(result.Hits) != 1 || result.Hits[0].Subject != "Welcome" {
		t.Fatalf("E finds %+v in the page it kept", result.Hits)
	}
	if result := kept(&MailFindArgs{Text: "welcome " + testMailIngestRecipient}); len(result.Hits) != 1 {
		t.Fatalf("E finds %d messages by the address they came to", len(result.Hits))
	}
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	if result := kept(&MailFindArgs{Text: "482913 welcome"}); len(result.Hits) != 1 {
		t.Fatalf("E finds %d messages by a page's word and a text's", len(result.Hits))
	}
	received := time.UnixMilli(int64(testMailIngestReceiveMillis))
	for _, args := range []*MailFindArgs{
		{Text: "482913 goodbye"}, {Text: "482913", SinceMillis: received.Add(time.Hour).UnixMilli()}, {Text: "482913", UntilMillis: received.Add(-time.Hour).UnixMilli()},
	} {
		if result := kept(args); len(result.Hits) != 0 {
			t.Errorf("E's search of %+v finds %d messages", args, len(result.Hits))
		}
	}
	trash := true
	if _, err := device.SetMessageFlags(ctx, []MailMessageRef{{Month: pair.message.Month, Id: pair.message.Id}}, &MailInboxFlags{Trash: &trash}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	if result := kept(&MailFindArgs{Text: "482913"}); len(result.Hits) != 0 {
		t.Fatalf("a message in Trash is found: %+v", result.Hits)
	}
	if result := kept(&MailFindArgs{Text: "482913", Trash: true}); len(result.Hits) != 1 {
		t.Fatalf("a search of Trash too finds %+v", result.Hits)
	}
}

// R's mailbox with its erasure notes, which mask an erased message from each read, as a store on evs does.
type mailRemoteErasingStore struct {
	*mailTestStore
	repo *mailIngestTestRepo
}

// The notes of R's repo.
func (self *mailRemoteErasingStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	return self.repo.Erasures(ctx, afterVersion)
}

// R's parts with that mailbox.
type mailRemoteErasingParts struct {
	*mailClientTestParts
}

// R's mailbox with its notes, whichever repo is asked for.
func (self *mailRemoteErasingParts) store(repoId Id) mailStore {
	return &mailRemoteErasingStore{mailTestStore: self.world.ingest.store, repo: self.world.ingest.repo}
}

// Has world read its mailbox's erasures, and answers what erases a message there, as an executed ERASE and its purge do.
func testMailErase(t *testing.T, world *mailClientTestWorld, mailboxId Id) func(ref MailMessageRef) {
	t.Helper()
	client := world.client
	client.partsOverride = &mailRemoteErasingParts{mailClientTestParts: client.partsOverride.(*mailClientTestParts)}
	client.stateLock.Lock()
	client.views = map[Id]*MailView{}
	client.stateLock.Unlock()
	return func(ref MailMessageRef) {
		t.Helper()
		world.ingest.repo.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: ref.Month, MessageId: ref.Id}}, nil))
		if err := (&mailClientPurge{client: client}).PurgeMail(context.Background(), mailboxId, []Id{ref.Id}); err != nil {
			t.Fatal(err)
		}
	}
}

// What erases the pair's message at R.
func testMailRemoteErase(t *testing.T, pair *mailRemoteTestPair) func() {
	t.Helper()
	erase := testMailErase(t, pair.receiver, pair.mailboxId)
	return func() {
		t.Helper()
		erase(MailMessageRef{Month: pair.message.Month, Id: pair.message.Id})
	}
}

// What a paired device kept of a message goes once the receiver erased it or changed its flags, by the app, over IMAP
// or while the paired device's process was away: the offline search found it as it was read, with its whole text, long
// after it was moved to Trash or erased. A kept message that still stands stays, whatever else moved.
func TestMailRemoteForgetsAKeptMessageTheReceiverChanged(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	erase := testMailRemoteErase(t, pair)
	receiver, device := pair.receiver.client, pair.paired.client
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	keep := func() {
		t.Helper()
		if _, err := device.ReadMessage(ctx, ref); err != nil {
			t.Fatal(err)
		}
		if _, err := device.Read(ctx, pair.message); err != nil {
			t.Fatal(err)
		}
	}
	ask := func() {
		t.Helper()
		if _, ok := device.pollRemoteChanges(ctx); !ok {
			t.Fatal("the poll answered nothing")
		}
	}
	found := func(trash bool) int {
		t.Helper()
		pair.link.set(false, true)
		defer pair.link.set(true, true)
		result, err := device.Find(ctx, &MailFindArgs{Text: "482913", Trash: trash})
		if err != nil || !result.Kept {
			t.Fatalf("E's search with R away %+v: %v", result, err)
		}
		return len(result.Hits)
	}
	gone := func(what string) {
		t.Helper()
		if count := found(true); count != 0 {
			t.Errorf("%s: a search with R away finds %d messages", what, count)
		}
		if count, _ := device.remoteCache().Usage(); count != 0 {
			t.Errorf("%s: E keeps %d replies", what, count)
		}
	}
	setTrash := func(trash bool) {
		t.Helper()
		if _, err := receiver.SetMessageFlags(ctx, []MailMessageRef{ref}, &MailInboxFlags{Trash: &trash}); err != nil {
			t.Fatal(err)
		}
	}

	// new mail moves the revision, and the kept message stands; so it does at a receiver that restarted
	keep()
	ask()
	pair.receiver.ingest.depositMessage(testMailIngestMessage("Second", "Nothing to see."))
	pair.receiver.ingestAll(pair.mailboxId)
	ask()
	if count := found(false); count != 1 {
		t.Fatalf("after new mail E finds %d messages, want the one it kept", count)
	}
	if receiver.remoteRevision() == pair.receiver.newClient().remoteRevision() {
		t.Fatal("a receiver that restarted answers the revision it did before")
	}

	setTrash(true)
	ask()
	gone("moved to Trash at R")
	keep()
	ask()
	if plain, all := found(false), found(true); plain != 0 || all != 1 {
		t.Fatalf("a message read in Trash is found %d times, %d with Trash", plain, all)
	}

	store, err := receiver.ImapStore()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Select(ctx, MailImapFolderTrash)
	if err != nil || len(snapshot.Messages) != 1 {
		t.Fatalf("R's Trash over IMAP %+v: %v", snapshot, err)
	}
	if _, err := store.Transfer(ctx, MailImapFolderTrash, MailImapFolderInbox, snapshot.Messages, true); err != nil {
		t.Fatal(err)
	}
	ask()
	gone("moved out of Trash over IMAP")

	// E's process ends with a page and the message kept, and R moves the message before the next one's first ask
	keep()
	if _, err := device.ListSelected(ctx, nil, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	ask()
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	restart := func() {
		device = pair.paired.newClient()
		device.Bind(binding)
	}
	restart()
	ask()
	if count := found(false); count != 1 {
		t.Fatalf("a restarted E finds %d messages with nothing moved", count)
	}
	restart()
	setTrash(true)
	ask()
	gone("moved to Trash while E's app was closed")

	// a receiver that does not know the call can't say what still stands
	keep()
	ask()
	caller := binding.Remote.(*mailRemoteTestBinding).caller
	handler := caller.handler
	caller.handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/"+MailRemoteCallKept) {
			writeMailRemoteError(w, http.StatusNotFound, mailRemoteCodeInvalid)
			return
		}
		handler.ServeHTTP(w, request)
	})
	receiver.noteRemoteServed()
	ask()
	gone("asked of a receiver on an earlier build")
	caller.handler = handler

	// erased at R, and opened on E before its next ask
	keep()
	erase()
	if _, err := device.ReadMessage(ctx, ref); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Fatalf("E opens a message R erased: %v", err)
	}
	gone("opened after R erased it")
}

// The next ask after an erasure at the receiver takes what the paired device kept of the message.
func TestMailRemoteForgetsAKeptMessageTheReceiverErased(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	erase := testMailRemoteErase(t, pair)
	device := pair.paired.client
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	if _, ok := device.pollRemoteChanges(ctx); !ok {
		t.Fatal("the first poll answered nothing")
	}
	if count, _ := device.remoteCache().Usage(); count != 1 {
		t.Fatalf("E keeps %d replies of the message it read", count)
	}
	erase()
	if _, ok := device.pollRemoteChanges(ctx); !ok {
		t.Fatal("the second poll answered nothing")
	}
	if count, _ := device.remoteCache().Usage(); count != 0 {
		t.Fatalf("E keeps %d replies of a message R erased", count)
	}
	pair.link.set(false, true)
	result, err := device.Find(ctx, &MailFindArgs{Text: "482913", Trash: true})
	if err != nil || len(result.Hits) != 0 {
		t.Fatalf("E's search with R away finds %+v: %v", result, err)
	}
}

// A receiver of an earlier build cannot say which kept messages still stand, so a paired device keeps none across a
// change there: with the receiver away, one opened before the change is told as on the receiver, offline, not as gone,
// and it is kept again once the person opens it with the receiver back.
func TestMailRemoteKeepsAMessageAgainAfterAnEarlierReceiversChange(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	caller, current := binding.Remote.(*mailRemoteTestBinding).caller, pair.handler
	caller.handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, MailRemoteCallKept) {
			writeMailRemoteError(w, http.StatusNotFound, mailRemoteCodeInvalid)
			return
		}
		current.ServeHTTP(w, request)
	})
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	open := func() error {
		_, err := device.ReadMessage(ctx, ref)
		return err
	}
	ask := func() {
		t.Helper()
		if _, ok := device.pollRemoteChanges(ctx); !ok {
			t.Fatal("the poll answered nothing")
		}
	}
	ask()
	for range 2 {
		if err := open(); err != nil {
			t.Fatal(err)
		}
		ask()
		pair.link.set(false, true)
		if err := open(); err != nil {
			t.Fatalf("a kept message with the receiver away and nothing changed: %v", err)
		}
		pair.link.set(true, true)
		pair.receiver.client.noteRemoteServed()
		ask()
		pair.link.set(false, true)
		if _, offline := EvsHolderOfflineOf(open()); !offline {
			t.Fatalf("a message opened before the change, with the receiver away: %v", open())
		}
		pair.link.set(true, true)
	}
}

// Kept messages the receiver cannot look up now hold up no others: an erased one goes at the next ask though those asked
// before it failed.
func TestMailRemoteForgetsPastAMessageTheReceiverCannotRead(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	erase := testMailRemoteErase(t, pair)
	device := pair.paired.client
	settings := *DefaultMailRemoteSettings()
	settings.KeptCheckMessageCount = 1
	device.settings.Remote = &settings
	cache := device.remoteCache()
	// of a month before the erased one's, so it is asked first
	unread := MailMessageRef{Month: MailYearMonthOf(1), Id: NewId()}
	kept, err := cache.Put(MailRemoteCallRead, []byte("another"), mailRemoteKept{message: unread.String()}, testMailRemoteReply(`{}`, 1))
	if err != nil {
		t.Fatal(err)
	}
	kept.Close()
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	caller, current := binding.Remote.(*mailRemoteTestBinding).caller, pair.handler
	asked := 0
	caller.handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, MailRemoteCallKept) {
			if asked += 1; asked == 1 {
				writeMailRemoteError(w, http.StatusInternalServerError, mailRemoteCodeFailed)
				return
			}
		}
		current.ServeHTTP(w, request)
	})
	erase()
	if _, ok := device.pollRemoteChanges(ctx); !ok {
		t.Fatal("the poll answered nothing")
	}
	if count, _ := cache.Usage(); count != 1 || asked != 2 {
		t.Fatalf("E keeps %d replies after %d questions, want the one R could not look up", count, asked)
	}
}

// So it is where one question names them all: the receiver cannot look up a message of another month, and the erased one
// goes all the same.
func TestMailRemoteForgetsBesideAMonthTheReceiverCannotRead(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	erase := testMailRemoteErase(t, pair)
	device := pair.paired.client
	cache := device.remoteCache()
	unread := MailMessageRef{Month: MailYearMonthOf(1), Id: NewId()}
	kept, err := cache.Put(MailRemoteCallRead, []byte("another"), mailRemoteKept{message: unread.String()}, testMailRemoteReply(`{}`, 1))
	if err != nil {
		t.Fatal(err)
	}
	kept.Close()
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	caller, current := binding.Remote.(*mailRemoteTestBinding).caller, pair.handler
	asked := 0
	caller.handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, MailRemoteCallKept) {
			asked += 1
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Error(err)
			}
			if bytes.Contains(body, []byte(unread.String())) {
				writeMailRemoteError(w, http.StatusInternalServerError, mailRemoteCodeFailed)
				return
			}
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		current.ServeHTTP(w, request)
	})
	erase()
	if _, ok := device.pollRemoteChanges(ctx); !ok {
		t.Fatal("the poll answered nothing")
	}
	// both, then each month by itself
	if count, _ := cache.Usage(); count != 1 || asked != 3 {
		t.Fatalf("E keeps %d replies after %d questions, want the one R could not look up", count, asked)
	}
}
