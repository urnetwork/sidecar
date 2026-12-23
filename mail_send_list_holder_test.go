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

func TestMailListSendsShowsTheQueuedCopyWhileTheHolderIsAway(t *testing.T) {
	world := newMailSentHolderWorld(t)
	// the person looked at their sends while the holder was there
	if page, err := world.client.ListSends(t.Context(), nil); err != nil || len(page.Sends) != 0 || page.Untold {
		t.Fatalf("before any send %+v, %v", page, err)
	}
	sent, _, _ := world.queue()
	page, err := world.client.ListSends(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, send := range page.Sends {
		found = found || send.SendId != nil && *send.SendId == sent.SendId && send.State == MailSendStateOnItsWay
	}
	if !found {
		t.Errorf("the sent copy waiting for its holder is not among %+v", page.Sends)
	}
}
