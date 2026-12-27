//go:build !sidecar_http && !ios_extension

package sidecar

import "context"

// One message as ReadMessage names it, from the mailbox's index as it is now: nothing of its content is loaded where the
// mailbox is here, and no flag is set. It is what a run's card says of a message its agent read (DESIGN-UI.md
// Q-UI-147), whose record keeps the message's id alone (§23.11).
//
// With withholdSignIn it is no more than an agent was given of sign-in mail that was withheld from it: a code or a link
// is masked in the sender and the subject, and where the index doesn't tell what to mask there is no subject.
func (self *MailClient) ReadMessageHead(ctx context.Context, ref MailMessageRef, withholdSignIn bool) (*MailInboxMessage, error) {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	var head *MailInboxMessage
	text := ""
	if remote != nil {
		read, err := remote.readInboxMessage(ctx, ref)
		if err != nil {
			return nil, err
		}
		head, text = &read.MailInboxMessage, read.Text
	} else {
		viewEntry, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
		if err != nil {
			return nil, err
		}
		head = mailInboxMessageOf(viewEntry, self.inboxRoot(), self.inboxAddressKinds(ctx))
		text = head.Snippet
	}
	if withholdSignIn {
		mailInboxWithhold(head, text)
	}
	return head, nil
}

// Masks message as the withholding gives it to an agent (harness_mail_signin.go), by what text, its text or the start of
// it, tells.
func mailInboxWithhold(message *MailInboxMessage, text string) {
	signIn := MailSignInClassify(message.From, message.Subject, text, message.Code)
	masker := newMailSignInMasker(signIn)
	message.From, message.Subject = masker.text(message.From), masker.text(message.Subject)
	message.Snippet, message.Code = MailSignInWithhold(signIn), ""
	if signIn.Class == MailSignInNone {
		message.Subject = ""
	}
}
