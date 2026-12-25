//go:build !ios_extension && !sidecar_http && !js

// A reply the list's server took and returned later (D-BW-8). The send's
// own result says sent by then. The notice comes back as ordinary mail to
// the mailbox's bounce address, so ingest reads it and corrects the
// history as it files the notice. The block holds either way.
//
// Anyone can write a notice. One counts only when it names the reply's
// Message-ID, whose 16 random bytes went to the list's server alone.
package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The send named by a report that a delivery failed for good (RFC 3464,
// RFC 6522), or false for any other message.
func mailBlockReturned(message io.Reader, settings *MailBlockSettings) (Id, bool) {
	reader := bufio.NewReader(io.LimitReader(message, int64(settings.NoticeMaxByteCount)))
	header, err := textproto.NewReader(reader).ReadMIMEHeader()
	if err != nil {
		return Id{}, false
	}
	kind, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || kind != "multipart/report" || !strings.EqualFold(params["report-type"], "delivery-status") || params["boundary"] == "" {
		return Id{}, false
	}
	var sendId Id
	failed := false
	parts := multipart.NewReader(reader, params["boundary"])
	for range settings.NoticePartMaxCount {
		part, err := parts.NextPart()
		if err != nil {
			break
		}
		kind, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			continue
		}
		fields := textproto.NewReader(bufio.NewReader(part))
		switch kind {
		case "message/delivery-status":
			// one block for the message, then one a recipient
			for {
				block, err := fields.ReadMIMEHeader()
				failed = failed || strings.EqualFold(strings.TrimSpace(block.Get("Action")), "failed")
				if err != nil || len(block) == 0 {
					break
				}
			}
		case "text/rfc822-headers", "message/rfc822":
			// the header block may end the part with no empty line
			original, _ := fields.ReadMIMEHeader()
			sendId = mailBlockSendId(original.Get("Message-Id"))
		}
	}
	return sendId, failed && sendId != (Id{})
}

// Whether err is of a file that was read and is no record this device can use, which it is at every read, and not of a
// read that failed.
func mailBlockUnread(err error) bool {
	return errors.Is(err, errMailBlockInvalid) || errors.Is(err, ErrMailOutcomeFileInvalid) || errors.Is(err, ErrMailStoreTooLarge)
}

// The send a Message-ID of MailOutboxMessageId's form names, or none.
func mailBlockSendId(messageId string) Id {
	name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(messageId), "<"), "@")
	raw, err := evsTokenEncoding.DecodeString(strings.ToLower(name))
	if err != nil {
		return Id{}
	}
	sendId, err := IdFromBytes(raw)
	if err != nil {
		return Id{}
	}
	return sendId
}

// Marks the automatic reply a notice returns as failed, where the notice was
// received inside the reply's own window: in a downgrade's grace it waits
// for weeks before it is filed. A concurrent change is this call's error,
// so the notice is read again before it is filed. A record that does not
// decode is no such error: the history keeps what it says, and the notice
// is filed, since an error would hold it and all the mail after it.
func (self *MailClient) mailBlockBounce(ctx context.Context, repo Id, deposit *protocol.MailDeposit, receiveTime time.Time, message BlobSource) error {
	// a delivery notice uses the null reverse path
	if message == nil || len(deposit.GetMailFrom()) != 0 {
		return nil
	}
	mailboxId, err := self.mailboxId()
	if err != nil || mailboxId != repo {
		return nil
	}
	limit := min(message.Size(), int64(self.settings.Vault.blockSettings().NoticeMaxByteCount))
	sendId, ok := mailBlockReturned(io.NewSectionReader(message, 0, limit), self.settings.Vault.blockSettings())
	if !ok {
		return nil
	}
	book, err := self.blockBook(ctx)
	if mailBlockUnread(err) {
		self.log.Warningf("[mail]a returned reply is not noted, a block decision does not decode: %v", err)
		return nil
	}
	if err != nil {
		return err
	}
	mailbox, _, err := self.sendMailbox()
	if err != nil {
		return err
	}
	for _, record := range book.decisions {
		if record.Card.Unsubscribe != "mailto" || (record.State != "queued" && record.State != "sent") || !receiveTime.Before(record.deadline()) {
			continue
		}
		sent, _, err := mailbox.ReadSendOutcomes(ctx, record.effectKey())
		if errors.Is(err, ErrSmtpMailboxNotFound) || mailBlockUnread(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(sent[:], sendId[:]) {
			continue
		}
		failed := *record
		failed.fail("bounce")
		failed.Claim = Id{}
		failed.ClaimUntil = 0
		return book.save(ctx, []*mailBlockDecision{&failed}, true)
	}
	return nil
}
