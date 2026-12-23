//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The list of sends while the mail's holder is away (mail_send_list.go; owner decision 816): a send this device's own
// queue holds is told, and the answer says the rest is not.

package sidecar

import "testing"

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

// A page of Sent is withheld as the Sent folder's own list is: the copies it erased since are told by the holder alone.
func TestMailListSendsWithholdsAPageOfSentWhileTheHolderIsAway(t *testing.T) {
	world := newMailSentHolderWorld(t)
	// the person looked at their sends while the holder was there
	if page, err := world.client.ListSends(t.Context(), nil); err != nil || len(page.Sends) != 0 || page.Untold {
		t.Fatalf("before any send %+v, %v", page, err)
	}
	sent, _, _ := world.queue()
	if _, err := world.client.List(t.Context(), &MailListArgs{Folder: MailFolderSent}); !SmtpMailboxHolderAway(err) {
		t.Fatalf("the Sent folder away from its holder: %v", err)
	}
	if page, err := world.client.ListSends(t.Context(), nil); !SmtpMailboxHolderAway(err) {
		t.Errorf("a page of sends away from the holder: %+v, %v", page, err)
	}
	if open, err := world.client.ListSends(t.Context(), &MailSendListArgs{Open: true}); err != nil || len(open.Sends) != 1 || *open.Sends[0].SendId != sent.SendId {
		t.Errorf("its open sends: %+v, %v", open, err)
	}
}
