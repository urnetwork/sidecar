//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Burner's search and its selected lists on mail_remote_test.go's pair: R searches its own mailbox on its engine, and a
// paired E lists a selection and searches through R, over what E kept while R is away. mail_search_test.go has the
// engine's stand-in and what a search asks of it.

package sidecar

import (
	"context"
	"errors"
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

// SearchMessages answers each hit as the message's own row with how it matched, once a message, and passes over a hit an
// indexer disproved, one the list holds no message for and one of another repo; a page cut at its size says so.
func TestMailSearchMessagesNamesEachMessageOnce(t *testing.T) {
	ctx := context.Background()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	world.ingest.depositMessage(testMailIngestMessage("Welcome", "Your code is 482913."))
	world.ingest.depositMessage(testMailIngestMessage("Goodbye", "No code here."))
	world.ingestAll(mailboxId)
	listed, err := world.client.ListSelected(ctx, nil, &MailListArgs{})
	if err != nil || len(listed.Messages) != 2 {
		t.Fatalf("the list: %+v, %v", listed, err)
	}
	hit := func(index int, state SearchHitState) SearchHit {
		ref, err := ParseMailMessageRef(listed.Messages[index].Id)
		if err != nil {
			t.Fatal(err)
		}
		return SearchHit{Repo: mailboxId, Path: MailMessagePath(ref.Month, ref.Id), DocKind: int(IndexDocMail), State: state}
	}
	absent, elsewhere := hit(0, SearchVerified), hit(0, SearchVerified)
	absent.Path = MailMessagePath(MailYearMonthOf(testMailIngestReceiveMillis), NewId())
	elsewhere.Repo = testMailGroupId
	testMailSearchBind(t, world.client, absent, elsewhere, hit(1, SearchUnmatched), hit(0, SearchNear), hit(0, SearchVerified), hit(1, SearchPossible))

	page, err := world.client.SearchMessages(ctx, &MailSearchArgs{Text: "code"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 2 || !page.Complete || page.Kept ||
		page.Messages[0].Id != listed.Messages[0].Id || page.Messages[0].Subject != listed.Messages[0].Subject || page.Messages[0].Match != MailSearchMatchNear ||
		page.Messages[1].Id != listed.Messages[1].Id || page.Messages[1].Match != MailSearchMatchPossible {
		t.Fatalf("the search found %+v", page)
	}
	page, err = world.client.SearchMessages(ctx, &MailSearchArgs{Text: "code", PageSize: 1})
	if err != nil || len(page.Messages) != 1 || page.Complete {
		t.Fatalf("a page of one: %+v, %v", page, err)
	}
	for _, args := range []*MailSearchArgs{nil, {}, {Text: "  "}, {Text: "code", PageSize: -1}} {
		if _, err := world.client.SearchMessages(ctx, args); !errors.Is(err, ErrMailClientInvalid) {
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
	if _, err := device.SearchMessages(ctx, &MailSearchArgs{Text: "code"}); !errors.Is(err, ErrMailUnbound) {
		t.Fatalf("a search at an R with no engine: %v", err)
	}
	engine := testMailSearchBind(t, pair.receiver.client, SearchHit{
		Repo: pair.mailboxId, Path: MailMessagePath(pair.message.Month, pair.message.Id), DocKind: int(IndexDocMail), State: SearchVerified,
	})
	since := time.UnixMilli(int64(testMailIngestReceiveMillis)).Add(-time.Hour)
	page, err := device.SearchMessages(ctx, &MailSearchArgs{Text: "code", IncludeTrash: true, Since: since, PageSize: 9})
	if err != nil || len(page.Messages) != 1 || page.Messages[0].Subject != "Welcome" || page.Messages[0].Match != MailSearchMatchConfirmed || !page.Complete || page.Kept {
		t.Fatalf("E's search %+v: %v", page, err)
	}
	if request := engine.last(); request.Text != "code" || !request.IncludeTrash || request.IncludeSpam || !request.Since.Equal(since) || !request.Until.IsZero() || request.PageSize != 9 {
		t.Fatalf("R's engine was asked %+v", request)
	}
	if count, _ := device.remoteCache().Usage(); count != 0 {
		t.Fatalf("E kept %d replies of a search", count)
	}

	kept := func(args *MailSearchArgs) *MailSearchPage {
		t.Helper()
		pair.link.set(false, true)
		defer pair.link.set(true, true)
		page, err := device.SearchMessages(ctx, args)
		if err != nil || !page.Kept || page.Complete {
			t.Fatalf("E's search with R away %+v: %v", page, err)
		}
		return page
	}
	if page := kept(&MailSearchArgs{Text: "welcome"}); len(page.Messages) != 0 {
		t.Fatalf("E read nothing yet and finds %+v", page.Messages)
	}
	if _, err := device.ListSelected(ctx, nil, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	if page := kept(&MailSearchArgs{Text: "WELCOME"}); len(page.Messages) != 1 || page.Messages[0].Subject != "Welcome" {
		t.Fatalf("E finds %+v in the page it kept", page.Messages)
	}
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	if page := kept(&MailSearchArgs{Text: "482913 welcome"}); len(page.Messages) != 1 {
		t.Fatalf("E finds %d messages by a page's word and a text's", len(page.Messages))
	}
	received := time.UnixMilli(int64(testMailIngestReceiveMillis))
	for _, args := range []*MailSearchArgs{{Text: "482913 goodbye"}, {Text: "482913", Since: received.Add(time.Hour)}, {Text: "482913", Until: received.Add(-time.Hour)}} {
		if page := kept(args); len(page.Messages) != 0 {
			t.Errorf("E's search of %+v finds %d messages", args, len(page.Messages))
		}
	}
	trash := true
	if _, err := device.SetMessageFlags(ctx, []MailMessageRef{{Month: pair.message.Month, Id: pair.message.Id}}, &MailInboxFlags{Trash: &trash}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}); err != nil {
		t.Fatal(err)
	}
	if page := kept(&MailSearchArgs{Text: "482913"}); len(page.Messages) != 0 {
		t.Fatalf("a message in Trash is found: %+v", page.Messages)
	}
	if page := kept(&MailSearchArgs{Text: "482913", IncludeTrash: true}); len(page.Messages) != 1 || !page.Messages[0].Trash {
		t.Fatalf("a search of Trash too finds %+v", page.Messages)
	}
}
