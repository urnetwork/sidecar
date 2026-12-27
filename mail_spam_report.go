//go:build !ios_extension && !sidecar_http

// Spam reports (DESIGN §15.9's mail tool 3, §21.8). What the person said is spam is reported a minute later, so that
// Undo is in time, by the device they said it on or the next of theirs that opens.
//
//	URnetwork   told of a message that was sent through it: one whose DKIM signature, under a network's own domain, our
//	            receiver verified. The report is the message's headers, at most 64 KiB, and never its text or files. It
//	            goes to POST /abuse/report, which has no sign-in, so it names nobody who reported. On unless the person
//	            turned it off, and only once they read what it sends (ReportsSince).
//	the sender's provider   told of any other, where the person turned that on: a mail of theirs to abuse@ the domain
//	            that signed the message, with the whole message as a file. It asks for approval as any mail that leaves
//	            the network does, one at a time, and is made once for a message.
//
// A message the person said is spam before they turned a report on is not reported.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/urnetwork/sidecar/protocol"
)

// The route's category of a report from here.
const mailSpamReportCategory = "spam"

// What takes a report: *SidecarApi, or a test's.
type mailSpamReporter interface {
	ReportSpamHeaders(ctx context.Context, headerBlock []byte) error
}

// POST /abuse/report with one header block. It carries no sign-in: the answer is the same whatever the headers name.
func (self *SidecarApi) ReportSpamHeaders(ctx context.Context, headerBlock []byte) error {
	reply := &struct {
		Received bool `json:"received"`
	}{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: "POST /abuse/report", operation: "abuse_report", method: "POST", url: self.settings.ApiUrl + "/abuse/report",
	}, &struct {
		Category     string   `json:"category"`
		HeaderBlocks []string `json:"header_blocks"`
	}{Category: mailSpamReportCategory, HeaderBlocks: []string{string(headerBlock)}}, reply)
	if err == nil && !reply.Received {
		return ErrSidecarApiReply
	}
	return err
}

// The person said that something is spam: reports are looked for once Undo is past.
func (self *MailClient) noteSpamReports() {
	due := self.clock.Now().Add(self.settings.Vault.spamChoiceSettings().ReportDelay)
	func() {
		self.spam.stateLock.Lock()
		defer self.spam.stateLock.Unlock()
		self.spam.reportsDue = due
		// one of them may be marked anew
		self.spam.unreported = nil
	}()
	// a wake, whose look then waits for the time
	self.changedMailBlocks()
}

// One look for messages to report, where one is due. How long until the next, 0 where none is.
func (self *MailClient) passSpamReports(ctx context.Context) time.Duration {
	due := func() time.Time {
		self.spam.stateLock.Lock()
		defer self.spam.stateLock.Unlock()
		return self.spam.reportsDue
	}()
	now := self.clock.Now()
	switch {
	case due.IsZero():
		return 0
	case now.Before(due):
		return due.Sub(now)
	}
	next, err := self.reportSpam(ctx)
	if ctx.Err() != nil {
		return 0
	}
	settings := self.settings.Vault.spamChoiceSettings()
	if err != nil {
		next = settings.ReportRetryInterval
		apiErr := &SidecarApiError{}
		if errors.As(err, &apiErr) && 0 < apiErr.RetryAfterMs {
			next = max(next, time.Duration(apiErr.RetryAfterMs)*time.Millisecond)
		}
	}
	func() {
		self.spam.stateLock.Lock()
		defer self.spam.stateLock.Unlock()
		switch {
		case !self.spam.reportsDue.Equal(due):
			// another message was marked meanwhile
			next = max(self.spam.reportsDue.Sub(self.clock.Now()), time.Millisecond)
		case next == 0:
			self.spam.reportsDue = time.Time{}
		default:
			self.spam.reportsDue = self.clock.Now().Add(next)
		}
	}()
	return next
}

// Reports what the person said is spam. How long until more is due, 0 for nothing.
func (self *MailClient) reportSpam(ctx context.Context) (time.Duration, error) {
	vault, err := self.Vault()
	if err != nil {
		// this device's mail has no private settings
		return 0, nil
	}
	choice, err := vault.spamChoice(ctx)
	if errors.Is(err, ErrMailVaultNotConsented) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	reports := choice.ReportsSince != 0 && !choice.ReportsOff
	if !reports && choice.ProviderSince == 0 {
		return 0, nil
	}
	settings := vault.settings.spamChoiceSettings()
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return 0, err
	}
	now := self.clock.Now()
	cutoff := uint64(max(now.Add(-settings.ReportLookbackTime).UnixMilli(), 0))
	oldest, newest := now.Add(-settings.ReportTimeout).UnixMilli(), now.Add(-settings.ReportDelay).UnixMilli()
	wait := time.Duration(0)
	count := 0
	args := &MailListArgs{Folder: MailFolderSpam}
	for {
		page, err := view.List(ctx, args)
		if err != nil {
			return 0, err
		}
		for _, entry := range page.Entries {
			if entry.Entry == nil || entry.Waiting {
				continue
			}
			if entry.Entry.GetTime() < cutoff {
				return wait, nil
			}
			if entry.Flags == nil || !entry.Flags.VerdictSpam {
				continue
			}
			said := int64(entry.Flags.VerdictSpamTimeMillis)
			mayReport := reports && choice.ReportsSince <= said && !entry.Flags.HasLabel(MailLabelSpamReported)
			mayMail := choice.ProviderSince != 0 && choice.ProviderSince <= said && !entry.Flags.HasLabel(mailLabelSpamProviderAsked)
			if said < oldest || !mayReport && !mayMail || self.spam.isUnreported(mailEntryId(entry.Entry)) {
				continue
			}
			if newest < said {
				// Undo is not past
				if left := time.Duration(said-newest) * time.Millisecond; wait == 0 || left < wait {
					wait = min(left, settings.ReportDelay)
				}
				continue
			}
			if settings.ReportMaxCount <= count {
				return settings.ReportRetryInterval, nil
			}
			asked, err := self.reportSpamMessage(ctx, entry, mayReport, mayMail)
			if err != nil {
				return 0, err
			}
			if asked {
				count += 1
			}
		}
		if page.Next == nil {
			return wait, nil
		}
		args.After = page.Next
	}
}

// Whether a message has nobody to tell of it.
func (self *mailSpamParts) isUnreported(messageId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.unreported[messageId]
}

func (self *mailSpamParts) setUnreported(messageId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unreported == nil || mailSpamLimitedMaxCount <= len(self.unreported) {
		self.unreported = map[Id]bool{}
	}
	self.unreported[messageId] = true
}

// Tells URnetwork of one message, or its sender's provider. Whether either was told.
func (self *MailClient) reportSpamMessage(ctx context.Context, entry *MailViewEntry, mayReport bool, mayMail bool) (bool, error) {
	messageId := mailEntryId(entry.Entry)
	ref := MailMessageRef{Month: MailYearMonthOf(entry.Entry.GetTime()), Id: messageId}
	head, domains, err := self.spamHead(ctx, entry)
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	carried := self.spamCarried(domains)
	switch {
	case carried && mayReport:
		binding, _, err := self.bound()
		if err != nil {
			return false, err
		}
		reporter, ok := binding.Api.(mailSpamReporter)
		if !ok {
			return false, nil
		}
		if err := reporter.ReportSpamHeaders(ctx, head); err != nil {
			apiErr := &SidecarApiError{}
			if errors.As(err, &apiErr) && (apiErr.Status == http.StatusBadRequest || apiErr.Status == http.StatusRequestEntityTooLarge) {
				// it will never be taken
				self.spam.setUnreported(messageId)
				return false, nil
			}
			return false, err
		}
		if err := self.setListRuleLabel(ctx, ref, MailLabelSpamReported, true); err != nil && !errors.Is(err, ErrMailViewEntryAbsent) {
			return false, err
		}
		self.changedMailBlocks()
		return true, nil
	case !carried && mayMail:
		if address := mailSpamProviderAddress(domains, entry.Entry.GetFrom()); address != "" {
			return self.mailSpamProvider(ctx, ref, entry, address)
		}
	}
	// a switch that is turned on later counts for what is marked after it
	self.spam.setUnreported(messageId)
	return false, nil
}

// The message's head as it was received, under what our receiver found of it, through its last whole line within the
// route's bound, and the domains whose signatures our receiver verified. Our own field stands first, whatever the
// message says of itself below it.
func (self *MailClient) spamHead(ctx context.Context, entry *MailViewEntry) ([]byte, []string, error) {
	_, parts, err := self.bound()
	if err != nil {
		return nil, nil, err
	}
	path := MailMessagePath(MailYearMonthOf(entry.Entry.GetTime()), mailEntryId(entry.Entry))
	content, _, err := parts.store(entry.RepoId).ReadBlob(ctx, path, int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return nil, nil, err
	}
	defer content.Close()
	reader := content.Reader()
	defer reader.Close()
	head, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.Vault.spamChoiceSettings().ReportHeaderMaxByteCount)))
	if err != nil {
		return nil, nil, err
	}
	if end := bytes.Index(head, []byte("\r\n\r\n")); 0 <= end {
		head = head[:end+4]
	} else if end := bytes.LastIndex(head, []byte("\r\n")); 0 <= end {
		head = head[:end+2]
	}
	if entry.Entry.GetAuthResults().GetDkim() != protocol.DkimVerdict_DKIM_PASS || entry.Entry.GetMerged() {
		return head, nil, nil
	}
	return head, mailSpamVerifiedDomains(head), nil
}

// The domains of the passed signatures that head's first field names, which is our receiver's (MailIngestHeaders).
func mailSpamVerifiedDomains(head []byte) []string {
	field := []byte{}
	for index, line := range bytes.SplitAfter(head, []byte("\r\n")) {
		if 0 < index && !bytes.HasPrefix(line, []byte("\t")) && !bytes.HasPrefix(line, []byte(" ")) {
			break
		}
		field = append(field, line...)
	}
	name, value, ok := strings.Cut(string(field), ":")
	if !ok || textproto.CanonicalMIMEHeaderKey(name) != "Authentication-Results" {
		return nil
	}
	domains := []string{}
	for _, clause := range strings.Split(value, ";") {
		words := strings.Fields(clause)
		if len(words) == 0 || words[0] != "dkim=pass" {
			continue
		}
		for _, word := range words[1:] {
			if domain, ok := strings.CutPrefix(word, "header.d="); ok {
				if domain = dnsAsciiLower(domain); isMailHostName(domain) && !slices.Contains(domains, domain) {
					domains = append(domains, domain)
				}
			}
		}
	}
	return domains
}

// Whether one of the domains that signed a message is a network's own at URnetwork, other than this one's.
func (self *MailClient) spamCarried(domains []string) bool {
	network := self.inboxNetwork()
	if network.Root == "" {
		return false
	}
	return slices.ContainsFunc(domains, func(domain string) bool {
		rest, ok := strings.CutSuffix(domain, "."+network.Root)
		if !ok {
			return false
		}
		label := rest[strings.LastIndexByte(rest, '.')+1:]
		return label != network.Label && label != network.Alias && !slices.Contains(network.RetiringAliases, label)
	})
}

// Where the provider that signed the message with one of domains takes reports (RFC 2142), "" for none. A signer that isn't
// from's own domain goes first: that one is the provider, while from's own may be the spammer's.
func mailSpamProviderAddress(domains []string, from string) string {
	sender, _ := publicsuffix.EffectiveTLDPlusOne(mailSignInDomain(from))
	address := ""
	for _, domain := range domains {
		own, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			continue
		}
		if own != sender {
			return "abuse@" + own
		}
		address = "abuse@" + own
	}
	return address
}

// What a mail to a sender's provider says, above the message it carries.
const (
	mailSpamProviderSubject = "Spam report"
	mailSpamProviderText    = "This is a spam report. The attached message was signed by your domain and came to my mailbox. I did not ask for it."
	mailSpamProviderFile    = "message.eml"
)

// Makes the mail to the sender's provider, with the whole message, and waits beside the look for the person's approval
// of it. Whether it was made: one that waits is the only one.
func (self *MailClient) mailSpamProvider(ctx context.Context, ref MailMessageRef, entry *MailViewEntry, address string) (bool, error) {
	free := func() bool {
		self.spam.stateLock.Lock()
		defer self.spam.stateLock.Unlock()
		if self.spam.providerAsking {
			return false
		}
		self.spam.providerAsking = true
		return true
	}()
	if !free {
		return false, nil
	}
	done := func() {
		self.spam.stateLock.Lock()
		defer self.spam.stateLock.Unlock()
		self.spam.providerAsking = false
	}
	args, err := self.spamProviderMail(ctx, ref, entry, address)
	if err == nil {
		// before it is made, so no crash makes a second
		err = self.setListRuleLabel(ctx, ref, mailLabelSpamProviderAsked, true)
	}
	if err != nil {
		done()
		if errors.Is(err, ErrMailViewEntryAbsent) || errors.Is(err, ErrMailDraftFilesTooLarge) || errors.Is(err, errMailSpamNoSender) {
			self.spam.setUnreported(ref.Id)
			return false, nil
		}
		return false, err
	}
	go func() {
		defer done()
		// more may wait behind this one
		defer self.noteSpamReports()
		if _, err := self.SendOnApproval(ctx, args, func(Id) {}); err != nil {
			self.log.Infof("[mail]a spam report to a provider did not go out: %v", err)
		}
		for _, file := range args.Files {
			_ = self.DetachDraftFile(ctx, args.DraftId, file.Id)
		}
	}()
	return true, nil
}

// The message came to an address that the person doesn't send from.
var errMailSpamNoSender = errors.New("no address to report from")

// The mail to address about one message, from the address it came to.
func (self *MailClient) spamProviderMail(ctx context.Context, ref MailMessageRef, entry *MailViewEntry, address string) (*MailSendArgs, error) {
	message, err := self.ReadMessage(ctx, ref)
	if err != nil {
		return nil, err
	}
	if message.ReplyFrom == "" || message.AddressKind == "group" || message.BurnerLabel != "" {
		return nil, errMailSpamNoSender
	}
	limit := self.settings.Vault.spamChoiceSettings().ProviderMessageMaxByteCount
	if uint64(limit) < entry.Entry.GetSize() {
		return nil, ErrMailDraftFilesTooLarge
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	content, _, err := parts.store(entry.RepoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return nil, err
	}
	defer content.Close()
	reader := content.Reader()
	defer reader.Close()
	draftId := NewId()
	file, err := self.AttachDraftFile(ctx, draftId, mailSpamProviderFile, reader)
	if err != nil {
		return nil, err
	}
	return &MailSendArgs{
		From: message.ReplyFrom, To: []string{address}, Subject: mailSpamProviderSubject, Text: mailSpamProviderText,
		DraftId: draftId, Files: []*MailDraftFile{file},
		// it carries a whole message, so an earlier yes counts for no later one
		asksEach: true,
	}, nil
}
