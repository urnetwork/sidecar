//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"testing"
)

// A person whose only app is a phone's or ur.io's page, with no other device in the network: mail turned on asks them
// once, their yes makes the app the receiver, and a mail from outside goes over the sender's TLS and SMTP into their
// mailbox. The stores and the edge are stand-ins, and a page's profile runs here on this leg, not in a browser.
func TestMailOneAppAloneReceivesAMessage(t *testing.T) {
	for _, profile := range []MailHostProfile{MailHostProfileAndroid, MailHostProfileIos, MailHostProfilePage} {
		t.Run(string(profile), func(t *testing.T) {
			world := newTestMailReceivingWorld(t)
			ApplyMobileMailSettings(world.mail.client.settings, profile)
			sessions := newMailSessionTestServer(t, world.receivers, nil)
			world.serve = sessions.server.Serve
			world.approve(t)
			if status := world.pass(); !status.Listening || !status.Serving {
				t.Fatalf("the app after the person's yes: %+v", status)
			}

			sent := testMailSessionMessage("alone")
			sender := sessions.open(testMailSessionIngress(t))
			sender.envelope(testMailSessionAlice)
			codes, replies := sender.data(sent)
			if code := <-codes; code != 250 {
				t.Fatalf("the sender's mail: %d %s", code, <-replies)
			}
			deposits := sessions.takenDeposits()
			if len(deposits) != 1 || !bytes.Equal(deposits[0].message, sent) {
				t.Fatalf("%d deposits of one mail", len(deposits))
			}

			mailbox := newMailIngestTestWorld(t)
			mailbox.receiverId = testMailSessionReceiverId
			mailbox.repo.deposit(mailbox.receiverId, mailbox.receiverId, testMailIngestPlaintext(t, deposits[0].message, deposits[0].trailer))
			mailbox.ingest(mailbox.ingestor(nil))
			if len(mailbox.messages) != 1 || len(mailbox.messagePaths()) != 1 {
				t.Fatalf("%d messages at %q", len(mailbox.messages), mailbox.messagePaths())
			}
			message := mailbox.messages[0]
			if message.ByteCount != uint64(len(sent)) || !message.ReceiverDeposit || !message.Untrusted || message.Entry.GetSubject() != "alone" {
				t.Errorf("the message in the mailbox: %+v", message)
			}
		})
	}
}
