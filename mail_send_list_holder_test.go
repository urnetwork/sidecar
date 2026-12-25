//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The list of sends while the mail's holder is away (mail_send_list.go; owner decision 816): a send this device's own
// queue holds is told, and the answer says the rest is not.

package sidecar

import "testing"

// Away from the mailbox's holder the open sends are those this device queued, and the list says that others may be
// missing.
func TestMailListSendsTellsItsOwnQueueWhileTheHolderIsAway(t *testing.T) {
	world := newMailSentHolderWorld(t)
	sent, _, _ := world.queue()
	// this device never listed the mailbox, so the holder alone has its copies
	open, err := world.client.ListSends(t.Context(), &MailSendListArgs{Open: true})
	if err != nil {
		t.Fatal(err)
	}
	if !open.Untold || len(open.Sends) != 1 || *open.Sends[0].SendId != sent.SendId || open.Sends[0].State != MailSendStateOnItsWay {
		t.Fatalf("away from the holder the open sends are %+v", open)
	}
}

// A page of sends follows the Sent folder's own list: withheld where that is, and where the cache still answers it, the
// same copies. One of a send whose copy waits on this device either holds it or says that something is untold.
func TestMailListSendsFollowsTheSentFolderWhileTheHolderIsAway(t *testing.T) {
	world := newMailSentHolderWorld(t)
	// the person looked at their sends while the holder was there
	if page, err := world.client.ListSends(t.Context(), nil); err != nil || len(page.Sends) != 0 || page.Untold {
		t.Fatalf("before any send %+v, %v", page, err)
	}
	sent, _, _ := world.queue()
	folder, folderErr := world.client.List(t.Context(), &MailListArgs{Folder: MailFolderSent})
	page, err := world.client.ListSends(t.Context(), nil)
	switch {
	case SmtpMailboxHolderAway(folderErr):
		if !SmtpMailboxHolderAway(err) {
			t.Errorf("the Sent folder is withheld and a page of sends is not: %+v, %v", page, err)
		}
	case folderErr != nil || err != nil:
		t.Fatalf("away from the holder the Sent folder says %v and the sends %v", folderErr, err)
	case len(page.Sends) != len(folder.Entries):
		t.Errorf("the Sent folder holds %d copies and the sends are %+v", len(folder.Entries), page)
	case len(page.Sends) == 0 && !page.Untold:
		t.Errorf("a send waits on this device and the page tells of none: %+v", page)
	case len(page.Sends) != 0 && (page.Sends[0].SendId == nil || *page.Sends[0].SendId != sent.SendId || page.Sends[0].State != MailSendStateOnItsWay):
		t.Errorf("the send that waits is told as %+v", page.Sends[0])
	}
	if open, err := world.client.ListSends(t.Context(), &MailSendListArgs{Open: true}); err != nil || len(open.Sends) != 1 || *open.Sends[0].SendId != sent.SendId {
		t.Errorf("its open sends: %+v, %v", open, err)
	}
}
