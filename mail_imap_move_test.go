//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether message n of a test world's mailbox carries the archive label, as another device's view reads f/.
func testMailImapWorldArchived(t *testing.T, network *testMailImapNetwork, n uint64) bool {
	t.Helper()
	flags, err := testMailView(network.mailbox, nil, nil).Flags(context.Background(), MailYearMonthOf(testMailImapBaseMillis+n*1000), testMailId(n))
	if err != nil {
		t.Fatal(err)
	}
	return flags.HasLabel(MailLabelArchive)
}

// A stock client's archive (QD-1477): the server offers MOVE, LIST shows Archive as \Archive (RFC 6154), a UID MOVE
// into Archive answers COPYUID and an EXPUNGE and sets the archive label in f/, the message then listing in Archive;
// a MOVE back to INBOX clears the label; a COPY into Archive archives as well, with its EXPUNGE from INBOX; a COPY or
// MOVE the store does not make answers NO [CANNOT], writing nothing; and under EXAMINE neither moves anything.
func TestMailImapMoveIntoArchiveAndBack(t *testing.T) {
	world := newTestMailImapWorld(t, nil)
	network := world.networks[0]
	expunged := make(chan uint32, 8)
	client := world.client(&imapclient.UnilateralDataHandler{Expunge: func(seqNum uint32) { expunged <- seqNum }})
	awaitExpunge := func(want uint32) {
		t.Helper()
		select {
		case seqNum := <-expunged:
			if seqNum != want {
				t.Fatalf("EXPUNGE %d, want %d", seqNum, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("no EXPUNGE %d", want)
		}
	}
	if err := client.Login(MailLocalCredentialUser, network.secret).Wait(); err != nil {
		t.Fatal(err)
	}
	if !client.Caps().Has(imap.CapMove) {
		t.Fatal("the server does not offer MOVE")
	}
	listed, err := client.List("", "*", nil).Collect()
	if err != nil {
		t.Fatal(err)
	}
	archiveListed := slices.ContainsFunc(listed, func(data *imap.ListData) bool {
		return data.Mailbox == MailImapFolderArchive && slices.Contains(data.Attrs, imap.MailboxAttrArchive)
	})
	if !archiveListed {
		t.Fatalf("LIST shows no \\Archive: %+v", listed)
	}

	if _, err := client.Select(MailImapFolderInbox, nil).Wait(); err != nil {
		t.Fatal(err)
	}
	moved, err := client.Move(imap.UIDSetNum(1), MailImapFolderArchive).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if moved.UIDValidity == 0 || moved.SourceUIDs == nil || moved.DestUIDs == nil {
		t.Fatalf("no COPYUID: %+v", moved)
	}
	if source, dest := moved.SourceUIDs.String(), moved.DestUIDs.String(); source != "1" || dest != "1" {
		t.Errorf("COPYUID %s into %s", source, dest)
	}
	awaitExpunge(1)
	if !testMailImapWorldArchived(t, network, 1) {
		t.Fatal("the MOVE set no archive label")
	}
	status, err := client.Status(MailImapFolderArchive, &imap.StatusOptions{NumMessages: true}).Wait()
	if err != nil || status.NumMessages == nil || *status.NumMessages != 1 {
		t.Fatalf("Archive's status %+v, %v", status, err)
	}

	// back out of Archive into INBOX: the label cleared
	selected, err := client.Select(MailImapFolderArchive, nil).Wait()
	if err != nil || selected.NumMessages != 1 {
		t.Fatalf("Archive selected %+v, %v", selected, err)
	}
	if _, err := client.Move(imap.UIDSetNum(1), MailImapFolderInbox).Wait(); err != nil {
		t.Fatal(err)
	}
	awaitExpunge(1)
	if testMailImapWorldArchived(t, network, 1) {
		t.Fatal("the MOVE back left the archive label")
	}

	// a COPY into Archive archives too, the message leaving INBOX
	selected, err = client.Select(MailImapFolderInbox, nil).Wait()
	if err != nil || selected.NumMessages != 2 {
		t.Fatalf("INBOX selected %+v, %v", selected, err)
	}
	copied, err := client.Copy(imap.UIDSetNum(2), MailImapFolderArchive).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if copied.UIDValidity == 0 || copied.SourceUIDs.String() != "2" {
		t.Errorf("COPYUID %+v", copied)
	}
	awaitExpunge(1)
	if !testMailImapWorldArchived(t, network, 2) {
		t.Fatal("the COPY set no archive label")
	}

	// what the store does not make refuses, NO [CANNOT], and writes nothing
	before := network.mailbox.paths()
	for _, refused := range []func() error{
		func() error { _, err := client.Copy(imap.UIDSetNum(3), MailImapFolderTrash).Wait(); return err },
		func() error { _, err := client.Move(imap.UIDSetNum(3), MailImapFolderSent).Wait(); return err },
	} {
		var imapErr *imap.Error
		if err := refused(); !errors.As(err, &imapErr) || imapErr.Type != imap.StatusResponseTypeNo || imapErr.Code != imap.ResponseCodeCannot {
			t.Errorf("a refused move answered %v", err)
		}
	}
	if !slices.Equal(network.mailbox.paths(), before) {
		t.Error("a refused move wrote")
	}

	// under EXAMINE nothing moves
	if _, err := client.Select(MailImapFolderInbox, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Move(imap.UIDSetNum(3), MailImapFolderArchive).Wait(); err == nil {
		t.Error("a MOVE under EXAMINE answered OK")
	}
	if testMailImapWorldArchived(t, network, 1) {
		t.Error("a MOVE under EXAMINE archived")
	}
}

// SEARCH inside Archive (QD-1477) asks the engine without spam and without trash, as INBOX does, since the folder
// leaves both out, and its text terms find the archived message the engine verified, never one of INBOX's; inside
// INBOX the same hits find the other.
func TestMailImapSearchInArchiveAsksWithoutSpam(t *testing.T) {
	month := MailYearMonth(202611)
	engine := &mailSearchTestEngine{}
	world := newTestMailImapSearchWorld(t, testMailMailboxId, nil, engine.search)
	world.deliver(1, "message 1", "", "a body")
	world.deliver(2, "message 2", "", "a body")
	testMailFlag(t, world.mailbox, 9, &MailFlagChange{Month: month, MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: MailLabelArchive})
	engine.pages = [][]SearchHit{{
		{Repo: testMailMailboxId, Path: MailMessagePath(month, testMailId(1)), DocKind: int(IndexDocMail), State: SearchVerified},
		{Repo: testMailMailboxId, Path: MailMessagePath(month, testMailId(2)), DocKind: int(IndexDocMail), State: SearchVerified},
	}}
	criteria := &imap.SearchCriteria{Body: []string{"body"}}
	got, err := world.search(MailImapFolderArchive, criteria)
	if err != nil || !slices.Equal(got, []uint64{1}) {
		t.Fatalf("SEARCH in Archive: %v, %v", got, err)
	}
	if request := engine.last(); request.IncludeSpam || request.IncludeTrash || !slices.Equal(request.Repos, []Id{testMailMailboxId}) {
		t.Errorf("Archive's request %+v", request)
	}
	got, err = world.search(MailImapFolderInbox, criteria)
	if err != nil || !slices.Equal(got, []uint64{2}) {
		t.Fatalf("SEARCH in INBOX: %v, %v", got, err)
	}
}
