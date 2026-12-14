//go:build !ios_extension && !sidecar_http

// The approving device's own read of a message a kind-25 event cites (DESIGN-COMPUTE §23.8's Sources, §23.9's card;
// MAILCAL-M13-06): ApprovalCalendarSources over the Sidecar's mail, its sender, subject and snippet as the device reads
// them and its whole text for the card's flags. The message is the member's own mail on the member's own device, so it
// reaches the person's eyes alone; a sign-in message's words are withheld here as from a model (harness_mail_signin.go),
// since a card is no place to read a code, and the code or link is masked in the text its flags are read from, since a
// flag tells whether an event's title, which an agent wrote, is in that text. No read sets a flag, and one that takes
// longer than ApprovalSourceReadTimeout reads as none, so a mailbox that does not answer holds no request back. Safe for
// concurrent use.

package sidecar

import (
	"context"
	"fmt"
)

// Registers the approver's read of the Sidecar's mail.
func init() {
	registerApprovalCalendarSources(func(sidecar *Sidecar) ApprovalCalendarSources {
		sources := &calendarApprovalSources{mail: sidecar.Mail, clock: sidecar.clock}
		if sidecar.settings != nil {
			sources.settings = sidecar.settings.Calendar
		}
		return sources
	})
}

// ApprovalCalendarSources over the member's mail, read at each call.
type calendarApprovalSources struct {
	mail func() (*MailClient, error)
	// nil takes DefaultCalendarSettings
	settings *CalendarSettings
	// nil reads real time
	clock Clock
}

// See ApprovalCalendarSources.
func (self *calendarApprovalSources) ApprovalCalendarSource(ctx context.Context, messageId string) (*ApprovalCalendarSource, error) {
	month, id, err := harnessMailParseId(messageId)
	if err != nil {
		return nil, err
	}
	client, err := self.mail()
	if err != nil {
		return nil, err
	}
	settings := self.settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := clockOrReal(self.clock).AfterFunc(settings.ApprovalSourceReadTimeout, cancel)
	defer stop()
	read, err := client.ReadForAgent(ctx, &HarnessMailReadArgs{Month: month, Id: id, Calendar: settings})
	if err != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrApprovalCalendarSourceTimeout, err)
	}
	if err != nil {
		return nil, err
	}
	entry, text := read.Entry, read.Body
	if signIn := MailSignInClassify(entry.GetFrom(), entry.GetSubject(), read.Body, entry.GetOneTimeCode()); signIn.Class != MailSignInNone {
		entry, text = MailSignInWithholdEntry(entry, signIn), newMailSignInMasker(signIn).text(text)
	}
	return &ApprovalCalendarSource{Sender: entry.GetFrom(), Subject: entry.GetSubject(), Snippet: entry.GetSnippet(), Text: text}, nil
}
