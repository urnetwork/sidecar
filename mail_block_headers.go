//go:build !ios_extension && !sidecar_http

// Read only the bounded header and the receiver's own evidence. Nothing
// supplied by a list is opened while the owner is choosing cards.
package sidecar

import (
	"context"
	"io"
	"net/mail"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Parse the URI's one address separately from its fields. Never interpret
// to, cc, bcc, from or any other header field as an instruction to send.
func mailBlockReply(raw string) (*MailSendArgs, error) {
	uri, err := url.Parse(raw)
	if err != nil || uri.Scheme != "mailto" || uri.Host != "" || uri.Fragment != "" || uri.Opaque == "" {
		return nil, ErrMailUnsubscribeTarget
	}
	address, err := url.PathUnescape(uri.Opaque)
	if err != nil || strings.ContainsAny(address, ",;<> \t\r\n\x00") {
		return nil, ErrMailUnsubscribeTarget
	}
	to, err := mail.ParseAddress(address)
	if err != nil || to.Address != address {
		return nil, ErrMailUnsubscribeTarget
	}
	args := &MailSendArgs{To: []string{address}, Subject: "unsubscribe", Text: "unsubscribe"}
	seen := map[string]bool{}
	for _, item := range strings.Split(uri.RawQuery, "&") {
		name, value, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		name, err = url.PathUnescape(name)
		if err != nil {
			return nil, ErrMailUnsubscribeTarget
		}
		name = strings.ToLower(name)
		if name != "subject" && name != "body" {
			continue
		}
		value, err = url.PathUnescape(value)
		if err != nil || strings.ContainsRune(value, 0) || seen[name] {
			return nil, ErrMailUnsubscribeTarget
		}
		seen[name] = true
		if name == "subject" {
			if strings.ContainsAny(value, "\r\n") {
				return nil, ErrMailUnsubscribeTarget
			}
			args.Subject = value
		} else {
			args.Text = value
		}
	}
	return args, nil
}

// The one unambiguous mailto destination, or empty if the list syntax fails.
func mailBlockReplyTarget(list string) string {
	target := ""
	for {
		start, ok := strings.CutPrefix(strings.TrimLeft(list, " \t"), "<")
		value, rest, end := strings.Cut(start, ">")
		if !ok || !end || strings.ContainsAny(value, " \t\r\n<") {
			return ""
		}
		scheme, _, ok := strings.Cut(value, ":")
		if !ok {
			return ""
		}
		if strings.EqualFold(scheme, "mailto") {
			if _, err := mailBlockReply(value); err != nil || target != "" {
				return ""
			}
			target = value
		} else if !strings.EqualFold(scheme, "https") {
			return ""
		}
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			return target
		}
		if list, ok = strings.CutPrefix(rest, ","); !ok {
			return ""
		}
	}
}

// Chooses a signed, supported request or an explanation for offering only Block.
func (self *mailBlockMessage) method(ctx context.Context, header textproto.MIMEHeader, original *io.SectionReader, passes []mailUnsubscribeSigner, own bool) {
	// Keep the optional resubscribe link even when only Block is available.
	// URL checks are local. A manual action is required to follow a link.
	policy := &FetchClient{settings: DefaultFetchSettings()}
	if links := header.Values("List-Subscribe"); len(links) == 1 {
		if link, err := mailUnsubscribeTarget(links[0], policy); err == nil {
			self.subscribe = link.String()
		}
	}
	lists, posts := header.Values("List-Unsubscribe"), header.Values("List-Unsubscribe-Post")
	if len(lists) == 0 {
		return
	}
	self.unsubscribe = "none"
	self.why = "list_header"
	if len(lists) != 1 || len(posts) > 1 {
		return
	}
	if !own {
		self.why = "not_own_address"
		return
	}
	if !self.dmarc || !self.verified || !mailSignatureCovers(ctx, original, passes, true, false) {
		self.why = "sender_authentication"
		return
	}
	link, err := mailUnsubscribeTarget(lists[0], policy)
	if len(posts) == 1 {
		if strings.TrimSpace(posts[0]) != mailUnsubscribeOneClick || !mailUnsubscribeCovered(ctx, original, passes) {
			return
		}
		if err == nil {
			self.unsubscribe = "post"
			self.target = link.String()
			self.why = ""
			return
		}
	}
	if target := mailBlockReplyTarget(lists[0]); target != "" {
		self.unsubscribe = "mailto"
		self.target = target
		self.why = ""
		return
	}
	if err == nil && len(posts) == 0 {
		self.why = "website"
		self.target = link.String()
	}
}

// The header and sealed evidence from a bounded view of the original message. Its list may be left only where the message
// came to an admin or id address of the person's own.
func mailBlockRead(ctx context.Context, settings *MailBlockSettings, content *Blob, entry *MailViewEntry, message *MailInboxMessage) (*mailBlockMessage, textproto.MIMEHeader, error) {
	return mailBlockReadOwn(ctx, settings, content, entry, message, mailUnsubscribeScope(entry, message) == nil)
}

// mailBlockRead with whether the message's list may be left from the address it came to.
func mailBlockReadOwn(ctx context.Context, settings *MailBlockSettings, content *Blob, entry *MailViewEntry, message *MailInboxMessage, own bool) (*mailBlockMessage, textproto.MIMEHeader, error) {
	size := int64(message.ByteCount)
	offset := content.Size() - size
	limit := DefaultMailParseSettings().HeaderMaxByteCount
	if size <= 0 || offset < 0 || int64(limit) < offset {
		return nil, nil, ErrMailUnsubscribeHeader
	}
	original := io.NewSectionReader(content, offset, size)
	header, err := mailUnsubscribeHeader(original, limit)
	if err != nil {
		return nil, nil, err
	}
	sender, err := mail.ParseAddress(header.Get("From"))
	if err != nil || len(header.Values("From")) != 1 {
		return nil, header, nil
	}
	item := &mailBlockMessage{address: sender.Address, name: sender.Name, ref: message.Id, inbox: message.Address, subject: message.Subject, read: message.Seen, spam: message.Spam}
	if len(header.Values("List-Id")) == 1 {
		value := header.Get("List-Id")
		item.list = mailBlockList(settings, value)
		if name, _, ok := strings.Cut(value, "<"); ok && strings.TrimSpace(name) != "" {
			item.name = strings.TrimSpace(name)
		}
	}
	precedence := strings.ToLower(strings.TrimSpace(header.Get("Precedence")))
	item.bulk = precedence == "bulk" || precedence == "list"
	var passes []mailUnsubscribeSigner
	if results := entry.Entry.GetAuthResults(); offset != 0 && results != nil && !results.GetEvidenceUnavailable() && results.GetDkim() == protocol.DkimVerdict_DKIM_PASS {
		prefix := make([]byte, offset)
		if _, err := content.ReadAt(prefix, 0); err != nil {
			return nil, nil, err
		}
		var sealed bool
		passes, sealed = mailUnsubscribeSealedPasses(prefix)
		item.verified = len(passes) > 0 && mailSignatureCovers(ctx, original, passes, false, false)
		item.dmarc = sealed && results.GetDmarc() == protocol.DmarcVerdict_DMARC_PASS
	} else if results != nil && !results.GetEvidenceUnavailable() {
		item.dmarc = results.GetDmarc() == protocol.DmarcVerdict_DMARC_PASS
	}
	// a forged sender writes the same words, and checks that failed or are unknown vouch for none (§15.9.2, D-BW-12)
	item.needed = item.dmarc && (message.Code != "" || mailBlockSensitive(message.Subject, message.Snippet))
	item.method(ctx, header, original, passes, own)
	return item, header, nil
}
