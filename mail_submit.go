//go:build !sidecar_http && !ios_extension

// MailClient.SubmitMessage: a message already written, taken through §15.10's steps as Send takes a draft, on every
// device that sends. The submission port hands it a mail client's (mail_submission_session.go), and a person's spam
// report its own (mail_spam_report.go). Nothing here logs an address or a subject (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/mail"
	"slices"
)

// What SubmitMessage sends.
type MailSubmitArgs struct {
	// The message as its client wrote it, RFC 5322.
	Message []byte
	// The message in place of Message, read at offsets and never held whole (R-EVS-14, owner decision 815): the
	// blob a session took DATA into, which its caller closes once SubmitMessage has answered.
	Source BlobSource
	// The envelope's recipients, RCPT TO's addresses: who gets it, Bcc included.
	Recipients []string
	// See mailSendContent.asksEach.
	asksEach bool
}

// The one From address of message's header, lowercase: ErrMailSendInvalid where it names none or several. The header
// alone is read, at most mailHeaderMaxByteCount.
func mailSubmitFrom(message BlobSource) (string, error) {
	header := mailHeaderReader(message)
	defer header.Close()
	parsed, err := mail.ReadMessage(header)
	if err != nil {
		return "", fmt.Errorf("%w: no header", ErrMailSendInvalid)
	}
	addresses, err := parsed.Header.AddressList("From")
	if err != nil || len(addresses) != 1 {
		return "", fmt.Errorf("%w: not one From", ErrMailSendInvalid)
	}
	return dnsAsciiLower(addresses[0].Address), nil
}

// Sends a submitted message to its envelope's recipients through §15.10's steps (mail_send.go): its From held to
// mail:<alias>#send, its member part deposited, its internet part queued at o/ once the gate passes the send. A
// submission is no run, so untainted (§16.6's spend step 1).
func (self *MailClient) SubmitMessage(ctx context.Context, args *MailSubmitArgs) (*MailSendResult, error) {
	settings := self.sendSettings()
	if args == nil {
		return nil, fmt.Errorf("%w: no message", ErrMailSendInvalid)
	}
	// the message read at offsets wherever the send reads it, no copy of it made (owner decision 815)
	message := args.Source
	if message == nil {
		message = bytes.NewReader(args.Message)
	}
	if message.Size() == 0 || int64(settings.MessageMaxByteCount) < message.Size() {
		return nil, fmt.Errorf("%w: no message, or one past its bound", ErrMailSendInvalid)
	}
	// a header past the bound has a Bcc no bounded read strips, so it is refused before the gate, not after
	if _, _, _, err := mailSourceHeader(message); errors.Is(err, errMailHeaderUnbounded) {
		return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	} else if err != nil {
		return nil, err
	}
	recipients := slices.Clone(args.Recipients)
	from, err := mailSubmitFrom(message)
	if err != nil {
		return nil, err
	}
	if err := self.awaitSeat(ctx, mailSeatSend); err != nil {
		return nil, err
	}
	plan, err := self.planSendFrom(ctx, from, "", recipients)
	if err != nil {
		return nil, err
	}
	content := &mailSendContent{raw: message, asksEach: args.asksEach}
	return self.sendPlanned(ctx, plan, content, MailConfigActionArgs{}, func(ctx context.Context) (*mailSendPlan, error) {
		return self.planSendFrom(ctx, from, "", recipients)
	})
}
