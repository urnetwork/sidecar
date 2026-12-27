//go:build !ios_extension

// §15.7's reads (R-MAIL-10, R-MAIL-13, I-7, I-9, I-11; MAIL-M7-17): MailClient's List, Read and ListAddress, the data
// behind mail_list, mail_read and ur://mail/{alias}. They link no connect, go-smtp or mox, so the page Worker reads
// mail as the daemon does, over the bound EvsClient's head reads (§18.4), and decide nothing: every label, score and
// result is what ingest sealed (D-MAIL-14).
//
//	list     the member's mailbox through MailView: its i/ entries and the group messages its r/ references name,
//	         with f/'s flags, newest first, a page at a time
//	read     one message: its text (the first text part, decoded), its header fields, its attachments as links to
//	         fetch, never their bytes, the label with its stated basis (MailLabelOfEntry), and a trust mark. Outside
//	         mail is untrusted, so §16 taints a run that reads it before any byte of it reaches an agent (R-MAIL-10,
//	         I-9); a same-network message whose signer may send as its From is a member's (D-MAIL-8). The message is
//	         never held whole (R-EVS-14, owner decision 815): it is read into a blob (mailStore.ReadBlob) and
//	         parsed from there, its header fields read only as far as the parse reads a header section
//	address  the entries of one address, for ur://mail/{alias}, reading at most AddressScanMaxCount entries a page
//	remote   on a Community device whose store holds no mail repos, each is the receiver's answer through remote
//	         mail where this device is paired with it, or MAIL_ON_RECEIVER where it is not (mail_remote.go)
//
// A header value is one line, its encoded words decoded, held to ReadHeaderValueMaxByteCount, since a header is a
// sender's text. Nothing here names a credential (I-7) or logs an address (I-13).

package sidecar

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/textproto"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether a message may be acted on as a person's: outside mail never is (R-MAIL-10).
type MailTrust string

const (
	// Outside mail: §16 taints a run that reads it (I-9).
	MailTrustUntrusted MailTrust = "untrusted"
	// A same-network deposit whose signer may send as its From (D-MAIL-8).
	MailTrustMember MailTrust = "member"
)

// The trust a mail receiver gave: one this device does not know is outside mail's.
func (self MailTrust) received() MailTrust {
	if self == MailTrustMember {
		return MailTrustMember
	}
	return MailTrustUntrusted
}

// The header fields Read returns, in this order, each as often as the message carries it.
var mailReadHeaderNames = []string{
	"From", "Sender", "Reply-To", "To", "Cc", "Subject", "Date", "Message-ID", "In-Reply-To", "References",
	"Authentication-Results",
}

// What Read reads: a message as a list named it.
type MailReadArgs struct {
	Month MailYearMonth
	Id    Id
}

// One header field as Read returns it.
type MailReadHeader struct {
	Name  string
	Value string
}

// One attachment as Read returns it: what it is and where to fetch it, never its bytes.
type MailReadAttachment struct {
	// Its place among the message's attachments, from 0.
	Index     int
	Name      string
	Type      string
	ByteCount uint64
	// ur://mail/<repo>/<yyyymm>/<message>/<index>: the message's repo, month and id, which the bytes stay inside
	// (§15.7: attachments are never extracted, since content addressing would leak equality). A person's app saves one by
	// its Index (SaveAttachment).
	Link string
}

// One message as Read returns it.
type MailReadResult struct {
	// The repo the message is in: the mailbox, or a group's.
	RepoId Id
	Entry  *protocol.IndexEntry
	Flags  *MailFlags
	Spam   bool
	// It waits in a read-only mailbox (MailViewEntry.Waiting).
	Waiting bool
	// The first text part's text, decoded, at most the parse's bound.
	Text    string
	Headers []*MailReadHeader
	// Only the app learns whether to show the unsubscribe control. Never expose its target.
	listMail    bool
	Attachments []*MailReadAttachment
	// More attachments than Attachments lists.
	AttachmentCount int
	Trust           MailTrust
	// The label's name and the words stated beside it (§15.5): its basis, never a claim of path confidentiality.
	Label          string
	LabelStatement string
}

// The mailbox's view over the bound repos, built once a mailbox.
func (self *MailClient) view() (*MailView, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	return self.viewOf(mailboxId)
}

// The view List and Read answer from: view's, and on an agents' enclave its sponsor's (readMailboxId).
func (self *MailClient) readView() (*MailView, error) {
	mailboxId, err := self.readMailboxId()
	if err != nil {
		return nil, err
	}
	return self.viewOf(mailboxId)
}

// The view of one mailbox over the bound repos.
func (self *MailClient) viewOf(mailboxId Id) (*MailView, error) {
	binding, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if view := self.views[mailboxId]; view != nil {
		return view, nil
	}
	view := NewMailView(&MailViewArgs{
		MailboxId: mailboxId,
		Mailbox:   mailListedStore(parts.store(mailboxId)),
		Groups: func(ctx context.Context, repoId Id) (mailStore, error) {
			return mailListedStore(parts.store(repoId)), nil
		},
		PassAway: true,
		Settings: self.settings.Store,
	})
	if self.standsWithLock(binding) {
		self.views[mailboxId] = view
	}
	return view, nil
}

// One page of the member's mail (mail_list), newest first. On a device paired with the Community receiver it is the
// receiver's page (mail_remote.go).
func (self *MailClient) List(ctx context.Context, args *MailListArgs) (*MailListPage, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.list(ctx, MailRemoteCallList, "", args)
	}
	view, err := self.readView()
	if err != nil {
		return nil, err
	}
	return self.listPages(ctx, view).List(ctx, args)
}

// The entries of one address (ur://mail/{alias}): the folder's pages read through until a page's worth of address's
// entries, at most AddressScanMaxCount entries read, so a mailbox of other mail costs a bounded read. address is
// compared as an IndexEntry holds it, lowercase. Next resumes where the scan stopped.
func (self *MailClient) ListAddress(ctx context.Context, address string, args *MailListArgs) (*MailListPage, error) {
	if address == "" {
		return nil, fmt.Errorf("%w: no address", ErrMailClientInvalid)
	}
	address = strings.ToLower(address)
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.list(ctx, MailRemoteCallListAddress, address, args)
	}
	view, err := self.readView()
	if err != nil {
		return nil, err
	}
	scan := &MailListArgs{}
	if args != nil {
		copied := *args
		scan = &copied
	}
	limit := scan.Limit
	if limit <= 0 {
		limit = self.settings.Store.PageEntryCount
	}
	result := &MailListPage{}
	pages := self.listPages(ctx, view)
	scanned := 0
	for {
		page, err := pages.List(ctx, scan)
		if err != nil {
			return nil, err
		}
		result.Unreadable += page.Unreadable
		for _, entry := range page.Entries {
			scanned += 1
			if strings.ToLower(entry.Entry.GetAddress()) == address {
				result.Entries = append(result.Entries, entry)
			}
			if limit <= len(result.Entries) || self.settings.AddressScanMaxCount <= scanned {
				result.Next = &MailListCursor{Time: entry.Entry.GetTime(), Id: mailEntryId(entry.Entry)}
				return result, nil
			}
		}
		if page.Next == nil {
			return result, nil
		}
		scan.After = page.Next
	}
}

// entry's message id, zero where it holds none.
func mailEntryId(entry *protocol.IndexEntry) Id {
	id, _ := IdFromBytes(entry.GetId())
	return id
}

// One message (mail_read): see the file header's read row.
func (self *MailClient) Read(ctx context.Context, args *MailReadArgs) (*MailReadResult, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no message", ErrMailClientInvalid)
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.readMessage(ctx, args)
	}
	viewEntry, err := self.readEntry(ctx, args)
	if err != nil {
		return nil, err
	}
	message, err := self.readMessage(ctx, viewEntry.RepoId, args, nil)
	if err != nil {
		return nil, err
	}
	return self.readResult(args, viewEntry, message)
}

// The message's entry as the mailbox has it now, the repo's erasures read afresh, or as it waits in a read-only one
// (mail_grace_list.go). What is kept of a message the mailbox no longer holds is let go.
func (self *MailClient) readEntry(ctx context.Context, args *MailReadArgs) (*MailViewEntry, error) {
	view, err := self.readView()
	if err != nil {
		return nil, err
	}
	viewEntry, err := view.Entry(ctx, args.Month, args.Id)
	if errors.Is(err, ErrMailViewEntryAbsent) {
		waiting, waitingErr := self.waitingEntry(ctx, args)
		if !errors.Is(waitingErr, ErrMailViewEntryAbsent) {
			return waiting, waitingErr
		}
		// err is the month's own word, which says whether all of it was read
		self.messageReads().forget(args.Month, args.Id)
	}
	return viewEntry, err
}

// The repo one message stands in now, as List and Read would find it, for what asks only whether it still stands: nothing
// of it is answered. seenIn is the repo it was last seen in, zero for none known. ErrMailViewEntryAbsent where it was
// erased; errMailViewMonthPart, which is one too, where this device cannot tell; errMailReceiverAway where the receiver
// this device is paired with, whose kept copies say nothing of an erasure since, does not answer.
func (self *MailClient) messageRepo(ctx context.Context, month MailYearMonth, id Id, seenIn Id) (Id, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return Id{}, err
		}
		return remote.messageRepo(ctx, month, id)
	}
	view, err := self.readView()
	if err != nil {
		return Id{}, err
	}
	repoId, err := view.entryRepo(ctx, month, id, seenIn)
	if !errors.Is(err, ErrMailViewEntryAbsent) {
		return repoId, err
	}
	// one that waits in a read-only mailbox is in no month before it is filed
	waiting, waitingErr := self.waitingEntry(ctx, &MailReadArgs{Month: month, Id: id})
	switch {
	case waitingErr == nil:
		return waiting.RepoId, nil
	case errors.Is(waitingErr, ErrMailViewEntryAbsent):
		return Id{}, err
	}
	return Id{}, waitingErr
}

// The messages kept for agents' reads.
func (self *MailClient) messageReads() *mailKeptReads {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.keptReads
}

// What the message's content gives a read: read once, into a blob, and parsed from there. more, nil for none, reads it
// too, from its start, and adds to what is read.
func (self *MailClient) readMessage(ctx context.Context, repoId Id, args *MailReadArgs, more func(message *mailParseSource, read *mailMessageRead)) (*mailMessageRead, error) {
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	content, _, err := mailShownStore(parts.store(repoId)).ReadBlob(ctx, MailMessagePath(args.Month, args.Id), int64(self.settings.ReadMaxByteCount))
	if errors.Is(err, ErrEvsPathAbsent) {
		// one that waits in a read-only mailbox has no file yet, and is read from its deposit
		var read *mailMessageRead
		waitingErr := self.readWaiting(ctx, args, func(_ *MailWaiting, content BlobSource) (err error) {
			read, err = self.readContent(func() io.ReadCloser { return NewBlobReader(content) }, more)
			return err
		})
		if errors.Is(waitingErr, ErrMailViewEntryAbsent) {
			return nil, err
		}
		return read, waitingErr
	}
	if err != nil {
		return nil, err
	}
	defer content.Close()
	return self.readContent(func() io.ReadCloser { return content.Reader() }, more)
}

// readMessage of an m/ file's content, which open answers a new reader of each time.
func (self *MailClient) readContent(open func() io.ReadCloser, more func(message *mailParseSource, read *mailMessageRead)) (read *mailMessageRead, err error) {
	parseSettings := self.parseSettings()
	read = &mailMessageRead{}
	parseReader := open()
	read.parsed, err = MailParseMessage(parseReader, parseSettings)
	parseReader.Close()
	if err != nil {
		return nil, err
	}
	headerReader := open()
	read.headers, read.listMail, err = mailReadHeaders(headerReader, parseSettings.HeaderMaxByteCount, self.settings.ReadHeaderMaxCount, self.settings.ReadHeaderValueMaxByteCount)
	headerReader.Close()
	if err != nil {
		return nil, err
	}
	if more != nil {
		moreReader := open()
		source := &mailParseSource{reader: moreReader}
		more(source, read)
		moreReader.Close()
		if source.err != nil {
			return nil, source.err
		}
	}
	return read, nil
}

// The parse's bounds.
func (self *MailClient) parseSettings() *MailParseSettings {
	if self.settings.Ingest == nil || self.settings.Ingest.Parse == nil {
		return DefaultMailParseSettings()
	}
	return self.settings.Ingest.Parse
}

// A read of the message viewEntry names, of what its content gave: the caller's own to change, but for the header
// fields, which a caller replaces.
func (self *MailClient) readResult(args *MailReadArgs, viewEntry *MailViewEntry, message *mailMessageRead) (*MailReadResult, error) {
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	entry := viewEntry.Entry
	result := &MailReadResult{
		RepoId:          viewEntry.RepoId,
		Entry:           entry,
		Flags:           viewEntry.Flags,
		Spam:            viewEntry.Spam,
		Waiting:         viewEntry.Waiting,
		Text:            message.parsed.Text,
		Headers:         slices.Clone(message.headers),
		listMail:        message.listMail,
		AttachmentCount: message.parsed.AttachmentCount,
		Trust:           MailTrustMember,
	}
	if MailEntryUntrusted(entry) {
		result.Trust = MailTrustUntrusted
	}
	for index, attachment := range message.parsed.Attachments {
		result.Attachments = append(result.Attachments, &MailReadAttachment{
			Index:     index,
			Name:      attachment.GetName(),
			Type:      attachment.GetType(),
			ByteCount: attachment.GetSize(),
			Link:      fmt.Sprintf("ur://mail/%s/%s/%s/%d", viewEntry.RepoId, args.Month, args.Id, index),
		})
	}
	burner := false
	if binding.Network != nil {
		if recipient, err := ParseMailRecipient(binding.Network().Root, entry.GetAddress()); err == nil {
			burner = recipient.Kind == MailAddressKindBurner
		}
	}
	// whether the recipient's domain publishes an MTA-STS policy is not known here, so no basis cites one
	label := MailLabelOfEntry(entry, nil, burner, false)
	result.Label = mailLabelName(label.Label)
	result.LabelStatement = label.Statement()
	return result, nil
}

// The header fields of message that Read returns, in mailReadHeaderNames' order, at most maxCount, each one line of
// its decoded value held to maxByteCount bytes of valid UTF-8. The header section is read as far as the parse reads
// it, headerMaxByteCount (MailParseSettings), and one that does not parse or passes that gives what parsed before it.
// Only message's own error, a store failing mid-read, is an error.
func mailReadHeaders(message io.Reader, headerMaxByteCount int, maxCount int, maxByteCount int) ([]*MailReadHeader, bool, error) {
	source := &mailParseSource{reader: message}
	source.limit(headerMaxByteCount, 1)
	reader := textproto.NewReader(bufio.NewReaderSize(source, mailParseBufferByteCount))
	header, _ := reader.ReadMIMEHeader()
	if source.err != nil {
		return nil, false, source.err
	}
	listMail := len(header.Values("List-Id")) > 0 || len(header.Values("List-Unsubscribe")) > 0
	decoder := &mime.WordDecoder{}
	headers := []*MailReadHeader{}
	for _, name := range mailReadHeaderNames {
		for _, value := range header.Values(name) {
			if maxCount <= len(headers) {
				return headers, listMail, nil
			}
			decoded, err := decoder.DecodeHeader(value)
			if err != nil {
				decoded = value
			}
			headers = append(headers, &MailReadHeader{Name: name, Value: mailReadHeaderValue(decoded, maxByteCount)})
		}
	}
	return headers, listMail, nil
}

// value as one line: CR, LF and other controls as spaces, runs of space as one, invalid UTF-8 replaced, and at most
// maxByteCount bytes, cut on a rune's edge.
func mailReadHeaderValue(value string, maxByteCount int) string {
	builder := strings.Builder{}
	space := false
	for _, r := range strings.ToValidUTF8(value, "�") {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if r == ' ' {
			if space {
				continue
			}
			space = true
		} else {
			space = false
		}
		if maxByteCount < builder.Len()+utf8.RuneLen(r) {
			break
		}
		builder.WriteRune(r)
	}
	return strings.TrimSpace(builder.String())
}
