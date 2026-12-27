//go:build !ios_extension && !sidecar_http

// A person's report of a message as spam (DESIGN.md §15.9's Mail tool 3, §21.8's Burner's reports; owner decisions 911
// and 918; QD-1768, QD-1819; DEC-4, MAIL-6; DESIGN-UI.md B18 and B20): MailClient.ReportSpam, which the sdk's
// Inbox().ReportSpam calls in process and ur daemon's mail.report_spam calls for a remote-mode app. It runs on a
// person's confirmed tap alone, never on the filter's word, a model's or an agent's:
//
//	scope      a received message at one of the person's inboxes or a group's, never a burner's category, a sent copy or
//	           a same-network deposit
//	verdict    the message becomes the person's spam, as SetMessageFlags says it, whether or not a report follows
//	notice     MailSpamReportNotice, the design's own words, before the first report: until the person has read it,
//	           which their private preferences keep for every device of theirs, the call sends nothing and answers it
//	network    on at first. For a message whose sealed evidence says URnetwork carried it, POST /abuse/mail-report takes
//	           the Received field this device's receiver added and the message's own header section, byte for byte
//	           through its blank line, and nothing else: no body, no attachment and no Authentication-Results. For any
//	           other message nothing is sent
//	provider   off at first. For a message URnetwork did not carry, one RFC 5965 report carrying the whole message goes to
//	           abuse@ the domain of the provider whose DKIM signature passed at reception, from the address the message
//	           reached, as any mail this device sends, but §5.4's gate asks the person about each, and their yes
//	           approves the address for no other mail: the message named it, so it may be the spammer's
//	once       each report leaves a label of its own on the message (MailLabelReported, MailLabelReportedProvider), so no
//	           device of the person's sends it again
//
// Carried by URnetwork is what reception sealed, never what a header claims: a DKIM signature that passed for a domain
// under the root, or an SPF pass for an envelope there, which a custom domain's mail keeps (§14.6). An X-UR-Ref anyone
// can write counts for nothing. api joins the headers itself and trusts none of this.
//
// The provider is a signer that is not the From's own organization, such as a sending service, or a public mailbox
// provider. A message signed by its sender's own domain alone names no provider: abuse@ there would tell a spammer the
// address is read.
//
// Nothing here logs an address, a header or a domain (I-13). A paired device of a Community network refuses, since the
// message and the preferences are the receiver's. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/urnetwork/sidecar/protocol"
)

// What a person reads before their first report and beside the switches: §15.9's Mail tool 3, word for word, which
// §2.8's api-14 row keeps to. A change of either is a change of both.
const MailSpamReportNotice = "When you report spam that was sent through URnetwork, this device sends URnetwork the message's headers, never its text or attachments. " +
	"Headers name the sender, the subject, your address and the servers the message passed through. " +
	"URnetwork uses them only to find the network that sent the message, then deletes them, your address included. " +
	"The report is not linked to your account. " +
	"Reporting is on at first; you can turn it off here. " +
	"If you also turn on reporting to the sender's provider, that provider gets the whole message and your address."

// What became of one of a report's two destinations.
const (
	// The report was sent, now or before.
	MailSpamReportStateReported = "reported"
	// The person's switch for it is off.
	MailSpamReportStateOff = "off"
	// The person has not read the notice, so nothing was sent.
	MailSpamReportStateNotice = "notice"
	// It is not this destination's: URnetwork did not carry the message, or, for the provider, it did.
	MailSpamReportStateNotCarried = "not_carried"
	// No signature that passed names a provider beside the sender's own domain.
	MailSpamReportStateNoProvider = "no_provider"
	// The provider's report waits for the person's approval, whose id the answer carries. Reporting again after it sends.
	MailSpamReportStatePending = "pending"
	// Nothing was sent and the same report would be refused again.
	MailSpamReportStateRefused = "refused"
	// It did not go through. Reporting again tries again.
	MailSpamReportStateFailed = "failed"
)

// The User-Agent product of a report to a provider, the local part RFC 2142 gives it, and the media type parts of RFC
// 5965. Format values.
const (
	mailSpamReportUserAgentToken = "ur-spam-report"
	mailSpamReportAbuseLocalPart = "abuse"
	mailSpamReportBoundaryPrefix = "ur-spam-report-"
)

// What opens the field that says who gave this message to the receiver.
var mailSpamReportReceived = []byte("Received: ")

var (
	// The call was not a person's confirmed tap.
	ErrMailSpamReportConfirmation = errors.New("mail_spam_report_confirmation_required")
	// The message is no received message at one of the person's inboxes or groups.
	ErrMailSpamReportScope = errors.New("mail_spam_report_scope_refused")
	// This device reads its mail through another, which holds the message and the preferences.
	ErrMailSpamReportPaired = errors.New("mail_spam_report_paired: report it on the device that receives the mail")
)

// The route a report to URnetwork takes, which *SidecarApi has beside MailApi's. An Api without it reports nothing.
type MailSpamReportApi interface {
	AbuseMailReport(ctx context.Context, headers []byte) error
}

// The person's reporting switches as their private preferences hold them.
type MailSpamReportPreference struct {
	// Reports of mail URnetwork carried go to its spam controls. On at first.
	ToNetwork bool `json:"to_network"`
	// Reports of other mail go to the sender's provider, the whole message with the person's address. Off at first.
	ToProvider bool `json:"to_provider"`
	// The person has read Notice, on any of their devices.
	NoticeSeen bool `json:"notice_seen"`
	// MailSpamReportNotice, to be shown beside the switches and before the first report.
	Notice string `json:"notice"`
}

// A change of them. A switch left out keeps its value, and NoticeSeen says the person read the notice just now, which
// nothing takes back.
type MailSpamReportPreferenceUpdate struct {
	ToNetwork  *bool `json:"to_network,omitempty"`
	ToProvider *bool `json:"to_provider,omitempty"`
	NoticeSeen bool  `json:"notice_seen,omitempty"`
}

// What ReportSpam takes beside the message.
type MailSpamReportArgs struct {
	// The person's own tap, confirmed in the app's UI: false refuses before anything is read.
	Confirmed bool
	// The person read MailSpamReportNotice in the app before this tap.
	NoticeSeen bool
}

// What became of a report. The message is the person's spam whatever the two states say.
type MailSpamReportResult struct {
	Network  string `json:"network"`
	Provider string `json:"provider"`
	// The approval a pending report to the provider waits on.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// Set while nothing may be sent before the person has read it.
	Notice string `json:"notice,omitempty"`
}

// The person's reporting switches, the defaults where none are set.
func (self *MailClient) SpamReportPreference(ctx context.Context) (*MailSpamReportPreference, error) {
	if err := self.spamReportHere(ctx); err != nil {
		return nil, err
	}
	mailbox, err := self.inboxPreferenceMailbox(AclEvsRead)
	if err != nil {
		return nil, err
	}
	preferences, _, err := readMailInboxPreferences(ctx, mailbox.store, self.inboxPreferenceFormat(), false)
	if err != nil {
		return nil, err
	}
	return mailSpamReportPreferenceOf(preferences), nil
}

// Changes the person's reporting switches, only the fields update names, at the newest version of their preferences.
func (self *MailClient) SetSpamReportPreference(ctx context.Context, update *MailSpamReportPreferenceUpdate) error {
	if update == nil || update.ToNetwork == nil && update.ToProvider == nil && !update.NoticeSeen {
		return fmt.Errorf("%w: provide a report setting to change", ErrMailClientInvalid)
	}
	if err := self.awaitSeat(ctx, mailSeatMailbox); err != nil {
		return err
	}
	if err := self.spamReportHere(ctx); err != nil {
		return err
	}
	mailbox, err := self.inboxPreferenceMailbox(AclEvsWrite)
	if err != nil {
		return err
	}
	now := uint64(max(0, self.clock.Now().UnixMilli()))
	return self.changeInboxPreferences(ctx, mailbox, self.inboxPreferenceFormat(), func(preferences *protocol.MailInboxPreferences) bool {
		return applyMailSpamReportPreference(preferences, update, now)
	})
}

// Applies a partial change of the switches. False means there is nothing to write.
func applyMailSpamReportPreference(preferences *protocol.MailInboxPreferences, update *MailSpamReportPreferenceUpdate, nowMillis uint64) bool {
	reports := preferences.Reports
	if reports == nil {
		reports = &protocol.MailReportPreferences{}
	}
	networkOff, providerOn, noticeMillis := reports.NetworkOff, reports.ProviderOn, reports.NoticeTimeMs
	if update.ToNetwork != nil {
		networkOff = !*update.ToNetwork
	}
	if update.ToProvider != nil {
		providerOn = *update.ToProvider
	}
	if update.NoticeSeen && noticeMillis == 0 {
		noticeMillis = max(1, nowMillis)
	}
	if networkOff == reports.NetworkOff && providerOn == reports.ProviderOn && noticeMillis == reports.NoticeTimeMs {
		return false
	}
	reports.NetworkOff, reports.ProviderOn, reports.NoticeTimeMs = networkOff, providerOn, noticeMillis
	preferences.Reports = reports
	return true
}

// The switches preferences hold, as a person sees them.
func mailSpamReportPreferenceOf(preferences *protocol.MailInboxPreferences) *MailSpamReportPreference {
	reports := preferences.GetReports()
	return &MailSpamReportPreference{
		ToNetwork:  !reports.GetNetworkOff(),
		ToProvider: reports.GetProviderOn(),
		NoticeSeen: reports.GetNoticeTimeMs() != 0,
		Notice:     MailSpamReportNotice,
	}
}

// Refuses on a device that reads its mail through its network's receiver.
func (self *MailClient) spamReportHere(ctx context.Context) error {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return err
	}
	if remote != nil {
		return ErrMailSpamReportPaired
	}
	return nil
}

// Marks ref as the person's spam and reports it as their switches say (see the file header).
func (self *MailClient) ReportSpam(ctx context.Context, ref MailMessageRef, args *MailSpamReportArgs) (*MailSpamReportResult, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrMailSpamReportConfirmation
	}
	if err := self.spamReportHere(ctx); err != nil {
		return nil, err
	}
	binding, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	entryOf := func() (*MailViewEntry, error) {
		view, _, _, err := self.inboxView(nil)
		if err != nil {
			return nil, err
		}
		return view.Entry(ctx, ref.Month, ref.Id)
	}
	viewEntry, err := entryOf()
	if err != nil {
		return nil, err
	}
	message := mailInboxMessageOf(viewEntry, self.inboxRoot(), self.inboxAddressKinds(ctx))
	if err := mailSpamReportScope(viewEntry, message); err != nil {
		return nil, err
	}
	if args.NoticeSeen {
		if err := self.SetSpamReportPreference(ctx, &MailSpamReportPreferenceUpdate{NoticeSeen: true}); err != nil {
			return nil, err
		}
	}
	preference, err := self.SpamReportPreference(ctx)
	if err != nil {
		return nil, err
	}
	if message.Verdict != MailInboxVerdictSpam {
		if _, err := self.SetMessageFlags(ctx, []MailMessageRef{ref}, &MailInboxFlags{Verdict: MailInboxVerdictSpam}); err != nil {
			return nil, err
		}
		// read again for the verdict's own time, which dates the report
		if viewEntry, err = entryOf(); err != nil {
			return nil, err
		}
	}
	result := &MailSpamReportResult{Network: MailSpamReportStateOff, Provider: MailSpamReportStateOff}
	if !preference.ToNetwork && !preference.ToProvider {
		return result, nil
	}
	if !preference.NoticeSeen {
		result.Notice = preference.Notice
		if preference.ToNetwork {
			result.Network = MailSpamReportStateNotice
		}
		if preference.ToProvider {
			result.Provider = MailSpamReportStateNotice
		}
		return result, nil
	}

	content, _, err := parts.store(viewEntry.RepoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return nil, err
	}
	defer content.Close()
	settings := self.inboxSettings().spamReportSettings()
	report, err := readMailSpamReport(content, viewEntry.Entry, self.inboxRoot(), settings)
	if err != nil {
		return nil, err
	}
	flags := viewEntry.Flags
	if flags == nil {
		flags = &MailFlags{}
	}
	if preference.ToNetwork {
		result.Network = MailSpamReportStateNotCarried
		if report.carried {
			result.Network = self.reportSpamToNetwork(ctx, binding, ref, flags, report, settings)
		}
	}
	if preference.ToProvider {
		switch {
		case report.carried:
			result.Provider = MailSpamReportStateNotCarried
		case report.provider == "":
			result.Provider = MailSpamReportStateNoProvider
		default:
			result.Provider, result.ApprovalId = self.reportSpamToProvider(ctx, ref, viewEntry.Entry, flags, report)
		}
	}
	return result, ctx.Err()
}

// The file header's scope row, from what ingest sealed of the message.
func mailSpamReportScope(viewEntry *MailViewEntry, message *MailInboxMessage) error {
	if viewEntry.Entry == nil || message.BurnerLabel != "" || slices.Contains(message.Labels, MailLabelSent) {
		return ErrMailSpamReportScope
	}
	switch message.AddressKind {
	case "admin", "id", "group":
	default:
		return ErrMailSpamReportScope
	}
	switch viewEntry.Entry.GetTlsLabel() {
	case protocol.MailTlsLabel_MAIL_TLS_VALIDATED, protocol.MailTlsLabel_MAIL_TLS_OPPORTUNISTIC:
		return nil
	}
	// a sent copy, a same-network deposit or mail no receiver labeled: nothing says who sent it from outside
	return ErrMailSpamReportScope
}

// What a stored message gives a report. original is read at offsets of the message's blob, which must stay open.
type mailSpamReport struct {
	// URnetwork carried it (the file header's evidence).
	carried bool
	// The registrable domain of the provider that signed it, "" for none.
	provider string
	// The Received field ingest wrote, empty where it wrote none, then the message's own header section through its
	// blank line; nil where the section does not end within the bound, or ends in a bare line feed, past which a report
	// would carry the message's text.
	headers  []byte
	received []byte
	original *io.SectionReader
	// SHA-256 over the message as received, which names the report.
	sha256 [sha256.Size]byte
	// The message holds a byte past ASCII.
	eightBit bool
}

// Reads what a report says out of content, the m/ blob as ingest wrote it: its added fields, then the message as
// received, of entry's size. root is the network label root, whose networks URnetwork carries mail for.
func readMailSpamReport(content *Blob, entry *protocol.IndexEntry, root string, settings *MailSpamReportSettings) (*mailSpamReport, error) {
	originalSize := int64(entry.GetSize())
	prefixSize := content.Size() - originalSize
	report := &mailSpamReport{}
	if originalSize <= 0 || prefixSize < 0 {
		return report, nil
	}
	report.original = io.NewSectionReader(content, prefixSize, originalSize)
	if 0 < prefixSize && prefixSize <= int64(settings.HeaderMaxByteCount) {
		prefix := make([]byte, prefixSize)
		if _, err := content.ReadAt(prefix, 0); err != nil {
			return nil, err
		}
		if clauses, next, ok := mailSealedAuthClauses(prefix); ok {
			report.carried, report.provider = mailSpamReportEvidence(clauses, root, mailFromDomain(entry.GetFrom()))
			if bytes.HasPrefix(prefix[next:], mailSpamReportReceived) && bytes.HasSuffix(prefix, []byte("\r\n")) {
				report.received = prefix[next:]
			}
		}
	}
	section := make([]byte, min(originalSize, int64(max(0, settings.HeaderMaxByteCount-len(report.received)))))
	if _, err := report.original.ReadAt(section, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if end := bytes.Index(section, abuseMailReportBlankLine); 0 < end {
		headers := slices.Concat(report.received, section[:end+len(abuseMailReportBlankLine)])
		if AbuseMailReportHeadersWhole(headers) {
			report.headers = headers
		}
	}
	digest := sha256.New()
	scan := &mailSpamReportScan{out: digest}
	if _, err := io.Copy(scan, io.NewSectionReader(report.original, 0, originalSize)); err != nil {
		return nil, err
	}
	digest.Sum(report.sha256[:0])
	report.eightBit = scan.eightBit
	return report, nil
}

// Passes a message through to out and notes a byte past ASCII.
type mailSpamReportScan struct {
	out      io.Writer
	eightBit bool
}

// See io.Writer.
func (self *mailSpamReportScan) Write(p []byte) (int, error) {
	if !self.eightBit {
		self.eightBit = slices.ContainsFunc(p, func(value byte) bool { return 0x80 <= value })
	}
	return self.out.Write(p)
}

// What the clauses reception sealed say (the file header's evidence and provider): whether URnetwork carried the
// message, and the registrable domain of the provider that signed it. fromDomain is the message's From domain.
func mailSpamReportEvidence(clauses []string, root string, fromDomain string) (carried bool, provider string) {
	underRoot := func(domain string) bool {
		return root != "" && strings.HasSuffix(domain, "."+root)
	}
	fromOrganization, _ := publicsuffix.EffectiveTLDPlusOne(dnsAsciiLower(fromDomain))
	own := ""
	for _, clause := range clauses {
		words := strings.Split(clause, " ")
		if len(words) < 2 {
			continue
		}
		switch words[0] {
		case "spf=pass":
			if domain, ok := strings.CutPrefix(words[1], "smtp.mailfrom="); ok && isMailHostName(domain) && underRoot(domain) {
				carried = true
			}
		case "dkim=pass":
			domain, ok := strings.CutPrefix(words[1], "header.d=")
			if !ok || !isMailHostName(domain) {
				continue
			}
			if underRoot(domain) {
				carried = true
				continue
			}
			organization, err := publicsuffix.EffectiveTLDPlusOne(domain)
			switch {
			case err != nil:
			case mailBlockPublicInbox(organization):
				own = organization
			case organization != fromOrganization && provider == "":
				provider = organization
			}
		}
	}
	if provider == "" {
		provider = own
	}
	return carried, provider
}

// Sends the message's headers to URnetwork's spam controls, once, and answers the state.
func (self *MailClient) reportSpamToNetwork(ctx context.Context, binding *MailBinding, ref MailMessageRef, flags *MailFlags, report *mailSpamReport, settings *MailSpamReportSettings) string {
	if flags.HasLabel(MailLabelReported) {
		return MailSpamReportStateReported
	}
	api, ok := binding.Api.(MailSpamReportApi)
	if !ok || len(report.received) == 0 || report.headers == nil {
		// no route, or headers api cannot join: the hop that names the sending address, or the section's end, is missing
		return MailSpamReportStateRefused
	}
	ctx, cancel := context.WithTimeout(ctx, settings.RequestTimeout)
	defer cancel()
	testHookBarrier("mail.spam_report.network.before", "")
	err := api.AbuseMailReport(ctx, report.headers)
	testHookBarrier("mail.spam_report.network.after", "")
	if err != nil {
		self.log.Warningf("[mail]a spam report did not reach URnetwork")
		refusal := &SidecarApiError{}
		if errors.As(err, &refusal) && (refusal.Status == http.StatusBadRequest || refusal.Status == http.StatusForbidden) {
			return MailSpamReportStateRefused
		}
		return MailSpamReportStateFailed
	}
	self.noteSpamReported(ctx, ref, MailLabelReported)
	return MailSpamReportStateReported
}

// Sends the whole message to its sender's provider as mail of the person's, once, and answers the state with the
// approval a pending one waits on. The bytes are the same at every call, so a call after the approval spends it.
func (self *MailClient) reportSpamToProvider(ctx context.Context, ref MailMessageRef, entry *protocol.IndexEntry, flags *MailFlags, report *mailSpamReport) (string, *Id) {
	if flags.HasLabel(MailLabelReportedProvider) {
		return MailSpamReportStateReported, nil
	}
	recipient := mailSpamReportAbuseLocalPart + "@" + report.provider
	message, err := CopyToBlob(self.store, self.newBlobBudget(), mailSpamReportMessage(entry, flags.SpamTimeMillis, recipient, report), -1)
	if err != nil {
		self.log.Warningf("[mail]a spam report to a provider was not written")
		return MailSpamReportStateFailed, nil
	}
	defer message.Close()
	if err := self.mailSpamReportSendable(message, entry); errors.Is(err, ErrSmtpAssemble) {
		// octets no mail server takes, a bare CR among them: said now, before the person is asked, not by a send that fails
		return MailSpamReportStateRefused, nil
	} else if err != nil {
		self.log.Warningf("[mail]a spam report to a provider was not read back")
		return MailSpamReportStateFailed, nil
	}
	testHookBarrier("mail.spam_report.provider.before", "")
	sent, err := self.SubmitMessage(ctx, &MailSubmitArgs{Source: message, Recipients: []string{recipient}, asksEach: true})
	testHookBarrier("mail.spam_report.provider.after", "")
	pending := &ApprovalPendingError{}
	switch {
	case errors.As(err, &pending):
		approvalId := pending.ApprovalId
		return MailSpamReportStatePending, &approvalId
	case errors.Is(err, ErrMailSendInvalid), errors.Is(err, ErrMailSendFromRefused), errors.Is(err, ErrSidecarGateDenied),
		errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalRefused):
		return MailSpamReportStateRefused, nil
	case err != nil:
		self.log.Warningf("[mail]a spam report to a provider was not sent")
		return MailSpamReportStateFailed, nil
	}
	if sent.missed {
		return MailSpamReportStateFailed, nil
	}
	for _, outcome := range sent.Recipients {
		switch outcome.Outcome {
		case MailSendQueued:
		case MailSendInternetRefused:
			return MailSpamReportStateRefused, nil
		default:
			return MailSpamReportStateFailed, nil
		}
	}
	self.noteSpamReported(ctx, ref, MailLabelReportedProvider)
	return MailSpamReportStateReported, nil
}

// Whether the report can go as mail: §14.6's assembly of it, made and dropped. ErrSmtpAssemble where it cannot.
func (self *MailClient) mailSpamReportSendable(message BlobSource, entry *protocol.IndexEntry) error {
	_, domain, _ := strings.Cut(dnsAsciiLower(entry.GetAddress()), "@")
	declared, err := mailSendDeclareMessageId(message, MailOutboxMessageId(Id{}, domain))
	if err != nil {
		return err
	}
	wire, err := AssembleSmtpMessage(&SmtpAssembleArgs{
		Source: declared, Store: self.store, Budget: self.newBlobBudget(), HeaderFromDomain: domain, MessageIdDomain: domain,
		Now: self.clock.Now(), Settings: self.smtpSenderSettings(),
	})
	if err != nil {
		return err
	}
	wire.Close()
	return nil
}

// Leaves label on the message, which keeps every device from sending the same report again. A label that did not write
// costs at most one more report, which api counts once.
func (self *MailClient) noteSpamReported(ctx context.Context, ref MailMessageRef, label string) {
	hlc := NewMailHlc(self.clock)
	view, mailboxId, parts, err := self.inboxView(hlc)
	if err == nil {
		// read through the month, so the op's clock is past every op of it
		_, err = view.Entry(ctx, ref.Month, ref.Id)
	}
	if err == nil {
		writer := NewMailFlagWriter(parts.store(mailboxId), hlc, self.sidecarId, self.settings.Store)
		_, err = writer.Apply(ctx, []*MailFlagChange{{
			Month: ref.Month, MessageId: ref.Id, Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: label,
		}})
	}
	if err != nil {
		self.log.Warningf("[mail]a spam report was sent and not noted on its message")
		return
	}
	self.invalidateMonth(mailboxId, ref.Month)
}

// The report to a provider, RFC 5965's three parts: what it is in words, the machine's part, and the message as
// received under the Received field this network's receiver wrote. Every byte follows from the stored message and the
// verdict's time, so the report made twice is one message.
func mailSpamReportMessage(entry *protocol.IndexEntry, verdictMillis uint64, recipient string, report *mailSpamReport) io.Reader {
	from := dnsAsciiLower(entry.GetAddress())
	name := hex.EncodeToString(report.sha256[:])
	boundary := mailSpamReportBoundaryPrefix + name[:32]
	encoding := "7bit"
	if report.eightBit {
		encoding = "8bit"
	}
	date := func(millis uint64) string {
		return time.UnixMilli(int64(min(millis, mailLastMillis))).UTC().Format(mailReceivedDateLayout)
	}
	head := "From: " + from + "\r\n" +
		"To: " + recipient + "\r\n" +
		"Subject: Spam report\r\n" +
		"Date: " + date(verdictMillis) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/report; report-type=feedback-report;\r\n\tboundary=\"" + boundary + "\"\r\n" +
		"\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" +
		"This is a spam report. The person who reads " + from + "\r\n" +
		"marked the message below as spam. It passed a DKIM check for your domain.\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: message/feedback-report\r\n\r\n" +
		"Feedback-Type: abuse\r\n" +
		"User-Agent: " + mailSpamReportUserAgent(Version) + "\r\n" +
		"Version: 1\r\n" +
		"Arrival-Date: " + date(entry.GetTime()) + "\r\n" +
		"\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: message/rfc822\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: " + encoding + "\r\n\r\n"
	return io.MultiReader(
		strings.NewReader(head), bytes.NewReader(report.received),
		io.NewSectionReader(report.original, 0, report.original.Size()),
		strings.NewReader("\r\n--"+boundary+"--\r\n"),
	)
}

// The User-Agent a report names: ur-spam-report/<version>, a development build's version dev.
func mailSpamReportUserAgent(version string) string {
	if version == "" {
		version = fetchUserAgentDevelopmentVersion
	}
	return mailSpamReportUserAgentToken + "/" + version
}
