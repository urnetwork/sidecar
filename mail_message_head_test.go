//go:build !sidecar_http && !ios_extension && (!js || sidecar_page)

package sidecar

// What a run's card shows of a message its agent read (DESIGN-UI.md Q-UI-147): mail_read's details name where the
// message landed, its sender and its subject as the tool returned them, and later the mailbox's index does, with no more
// of sign-in mail that was withheld than the agent was given. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The one message of the world's mailbox, by a mail_list and a mail_read of a run: the read's result and what names it.
func testMailHeadRead(t *testing.T, mail *testHarnessMail) (*HarnessToolResult, *harnessMailDetails, MailMessageRef) {
	t.Helper()
	run := newTestHarnessMailRun()
	listed := mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`)))
	messages := testHarnessMailListed(t, listed).Messages
	if len(messages) != 1 {
		t.Fatalf("the list %+v", messages)
	}
	if strings.Contains(listed.Text, `"address"`) || strings.Contains(string(listed.Details), `"address"`) {
		t.Errorf("a list names the address: %s, %s", listed.Text, listed.Details)
	}
	result := mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+messages[0].Id+`"}`)))
	details := &harnessMailDetails{}
	if err := json.Unmarshal(result.Details, details); err != nil || len(details.Messages) != 1 || details.MailReference == nil {
		t.Fatalf("the read's details %s, %v", result.Details, err)
	}
	ref, err := ParseMailMessageRef(details.MailReference.MessageIds[0])
	if err != nil {
		t.Fatal(err)
	}
	return result, details, ref
}

func TestMailReadsCardNamesTheMessage(t *testing.T) {
	ctx := context.Background()
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage("Lunch", "At noon."))
	result, details, ref := testMailHeadRead(t, mail)
	read := details.Messages[0]
	if read.Address != testMailIngestRecipient || read.From != "Ada <ada@sender.example>" || read.Subject != "Lunch" {
		t.Errorf("the details' message %+v", read)
	}
	// what the model reads is as it was
	if strings.Contains(result.Text, `"address"`) {
		t.Errorf("the model reads the address of the details: %s", result.Text)
	}

	head, err := mail.world.client.ReadMessageHead(ctx, ref, false)
	if err != nil {
		t.Fatal(err)
	}
	if head.Id != ref.String() || head.RepoId != mail.mailboxId || head.Address != read.Address || head.From != read.From ||
		head.Subject != read.Subject || head.Seen {
		t.Errorf("the head %+v", head)
	}
	// the index doesn't tell what was withheld of it, so its subject stays out
	if head, err := mail.world.client.ReadMessageHead(ctx, ref, true); err != nil || head.Subject != "" || head.From != read.From {
		t.Errorf("a withheld message's head %+v, %v", head, err)
	}
	if head, err := mail.world.client.ReadMessageHead(ctx, MailMessageRef{Month: ref.Month, Id: NewId()}, false); !errors.Is(err, ErrMailViewEntryAbsent) || head != nil {
		t.Errorf("no such message's head %+v, %v", head, err)
	}
}

// A sign-in code in the subject is in no card where it was withheld from the agent, and is in it where the person lets
// agents read sign-in mail.
func TestMailReadsCardWithholdsSignInMail(t *testing.T) {
	for _, mode := range []HarnessSignInMail{HarnessSignInMailWithhold, HarnessSignInMailAllow} {
		mail := newTestHarnessMail(t, nil)
		mail.tools.signInMail = func(ctx context.Context) HarnessSignInMail { return mode }
		mail.deposit(testMailIngestMessage("Your verification code is 482913", "Your verification code is 482913."))
		_, details, ref := testMailHeadRead(t, mail)
		withheld := mode == HarnessSignInMailWithhold
		if details.MailReference.SignInWithheld != withheld {
			t.Fatalf("%s: the reference %+v", mode, details.MailReference)
		}
		head, err := mail.world.client.ReadMessageHead(context.Background(), ref, withheld)
		if err != nil {
			t.Fatal(err)
		}
		for name, subject := range map[string]string{"details": details.Messages[0].Subject, "head": head.Subject} {
			if subject == "" || strings.Contains(subject, "482913") == withheld {
				t.Errorf("%s: the subject in the %s is %q", mode, name, subject)
			}
		}
		if withheld && (head.Code != "" || strings.Contains(head.Snippet, "482913")) {
			t.Errorf("the withheld head has the code: %+v", head)
		}
	}
}
