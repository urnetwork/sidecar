// MailReportsFeed: the outside mailbox providers that report on a domain's mail (DESIGN §14.8; INTEGRATION.md 10.8 item
// 5): DMARC aggregates (RFC 9990), TLS reports (RFC 8460) and complaints (ARF, RFC 5965), one feed a provider. It
// builds each report as such a provider sends it, on smtp_report_fixtures.go's builders, signs it with the provider's
// own DKIM key, and hands it to Deliver, which a world makes an SMTP session with the platform's listener.
//
// A feed misbehaves the ways providers and forgers do: Repeat sends the same bytes again, as a provider whose 250 was
// lost does; Unsigned and Tampered are reports nobody can attribute; and Flood sends many at once. Sent lists every
// delivery with what the receiver answered, so a test counts what was taken, refused and deferred.
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// A feed with nowhere to deliver.
var ErrMailReportsUndeliverable = errors.New("mail reports feed: no delivery")

// What a report is.
type MailReportKind string

const (
	MailReportDmarc     MailReportKind = "dmarc"
	MailReportTls       MailReportKind = "tls"
	MailReportComplaint MailReportKind = "complaint"
)

// How an aggregate's file is packed.
type MailReportPacking string

const (
	// The default: what providers send.
	MailReportGzip MailReportPacking = "gzip"
	MailReportZip  MailReportPacking = "zip"
	// The file as it is.
	MailReportPlain MailReportPacking = "plain"
)

type MailReportsFeedSettings struct {
	// The DKIM selector of the feed's own key.
	DkimSelector string
	// How many deliveries a flood runs at once.
	FloodConnectionCount int
}

func DefaultMailReportsFeedSettings() *MailReportsFeedSettings {
	return &MailReportsFeedSettings{DkimSelector: "feed1", FloodConnectionCount: 8}
}

type MailReportsFeedArgs struct {
	// The provider's domain, a .example name.
	Domain string
	// nil: real time.
	Clock Clock
	// Signs a message as the provider's own. nil: a key of the feed's, whose record DkimRecord names for the world's
	// DNS.
	Sign func(ctx context.Context, message []byte) ([]byte, error)
	// Sends raw to recipient, answering the receiver's refusal as an error.
	Deliver func(ctx context.Context, recipient string, raw []byte) error
	// nil: DefaultMailReportsFeedSettings.
	Settings *MailReportsFeedSettings
}

// One report, ready to send.
type MailReport struct {
	Kind      MailReportKind
	Recipient string
	// The report's own id, which a receiver counts it once by. Empty for a complaint, which has none.
	ReportId string
	// The message as it goes, signature and all.
	Raw []byte
}

// One delivery a feed made.
type MailReportDelivery struct {
	Report *MailReport
	Time   time.Time
	// nil once the receiver took it.
	Err error
}

type MailReportsFeed struct {
	args     *MailReportsFeedArgs
	settings *MailReportsFeedSettings
	clock    Clock
	dkimKey  *SmtpDkimFixtureKey

	stateLock  sync.Mutex
	builtCount int
	deliveries []*MailReportDelivery
}

func NewMailReportsFeed(args *MailReportsFeedArgs) *MailReportsFeed {
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailReportsFeedSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return &MailReportsFeed{args: args, settings: settings, clock: clock, dkimKey: NewSmtpDkimFixtureRsaKey(settings.DkimSelector, args.Domain)}
}

// The name and the TXT record of the feed's own key, for the world's DNS.
func (self *MailReportsFeed) DkimRecord() (name string, record string) {
	return self.dkimKey.RecordName(), self.dkimKey.TxtRecord()
}

// A DMARC aggregate of the day from begin, to a domain's report address.
type DmarcReportArgs struct {
	Recipient string
	ReportId  string
	Begin     time.Time
	Records   []*SmtpFixtureDmarcRecord
	// The policy the reporter read, for a report whose reader compares it; nil is BuildSmtpDmarcXml's.
	Policy *SmtpFixtureDmarcPolicy
	// "": MailReportGzip.
	Packing MailReportPacking
	// What the mail says beside its attachment, one ASCII line; "": the fixture's own.
	Text string
}

func (self *MailReportsFeed) Dmarc(ctx context.Context, args *DmarcReportArgs) (*MailReport, error) {
	xml := BuildSmtpDmarcXml(self.args.Domain, args.ReportId, args.Begin, args.Records)
	if args.Policy != nil {
		xml = BuildSmtpDmarcPolicyXml(self.args.Domain, args.ReportId, args.Begin, args.Policy, args.Records)
	}
	mediaType, name, data := "text/xml", "report.xml", xml
	switch args.Packing {
	case "", MailReportGzip:
		mediaType, name, data = "application/gzip", "report.xml.gz", SmtpFixtureGzip(xml)
	case MailReportZip:
		mediaType, name, data = "application/zip", "report.zip", SmtpFixtureZip("report.xml", xml)
	case MailReportPlain:
	default:
		return nil, fmt.Errorf("mail reports feed: unknown packing %q", args.Packing)
	}
	message := BuildSmtpAggregateMessage(self.args.Domain, args.Recipient, mediaType, name, data)
	if args.Text != "" {
		message = bytes.Replace(message, []byte(smtpFixtureAggregateText), []byte(args.Text), 1)
	}
	return self.build(ctx, MailReportDmarc, args.Recipient, args.ReportId, message)
}

// One record of a report: count messages from sourceIp claiming headerFrom, whose DKIM signature by the same domain
// gave result, "pass" or "fail". SPF never aligns, as URnetwork's sends do not (D-SMTP-5).
func DmarcRecordOf(headerFrom string, sourceIp string, selector string, count int, result string) *SmtpFixtureDmarcRecord {
	disposition := "none"
	if result != "pass" {
		disposition = "reject"
	}
	return &SmtpFixtureDmarcRecord{
		SourceIp: sourceIp, Count: count, HeaderFrom: headerFrom, Disposition: disposition, DkimAligned: result, SpfAligned: "fail",
		DkimDomain: headerFrom, DkimSelector: selector, DkimResult: result,
	}
}

// A TLS report of the day from begin.
type TlsReportArgs struct {
	Recipient string
	ReportId  string
	Begin     time.Time
	// Each with the ResultType of its failures, such as sts-policy-fetch-error.
	Policies []*SmtpFixtureTlsRptPolicy
}

func (self *MailReportsFeed) Tls(ctx context.Context, args *TlsReportArgs) (*MailReport, error) {
	json := BuildSmtpTlsRptJson(self.args.Domain, args.ReportId, args.Begin, args.Policies)
	message := BuildSmtpAggregateMessage(self.args.Domain, args.Recipient, "application/tlsrpt+gzip", "report.json.gz", SmtpFixtureGzip(json))
	return self.build(ctx, MailReportTls, args.Recipient, args.ReportId, message)
}

// A person's complaint about a message, as their provider passes it on.
type ComplaintArgs struct {
	Recipient string
	// RFC 5965's type; "": abuse.
	FeedbackType string
	// The message complained of, as it arrived.
	Message []byte
	// Whether the provider encloses its headers alone.
	IsHeadersOnly bool
}

func (self *MailReportsFeed) Complaint(ctx context.Context, args *ComplaintArgs) (*MailReport, error) {
	feedbackType := args.FeedbackType
	if feedbackType == "" {
		feedbackType = "abuse"
	}
	message := BuildSmtpArfReport(self.args.Domain, feedbackType, args.Message, args.IsHeadersOnly)
	return self.build(ctx, MailReportComplaint, args.Recipient, "", message)
}

// Names the message its own recipient, id and time, since the builders write fixed ones, and signs it.
func (self *MailReportsFeed) build(ctx context.Context, kind MailReportKind, recipient string, reportId string, message []byte) (*MailReport, error) {
	number := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.builtCount += 1
		return self.builtCount
	}()
	message = mailReportSetHeader(message, "To", recipient)
	message = mailReportSetHeader(message, "Message-ID", fmt.Sprintf("<%s-%d@%s>", kind, number, self.args.Domain))
	message = mailReportSetHeader(message, "Date", self.clock.Now().UTC().Format(time.RFC1123Z))
	raw := []byte{}
	if self.args.Sign != nil {
		signed, err := self.args.Sign(ctx, message)
		if err != nil {
			return nil, err
		}
		raw = signed
	} else {
		raw = SignSmtpDkimFixture(message, self.dkimKey, &SmtpDkimFixtureOptions{HeaderRelaxed: true, BodyRelaxed: true})
	}
	return &MailReport{Kind: kind, Recipient: recipient, ReportId: reportId, Raw: raw}, nil
}

// message with its header field name, which it has once and unfolded, reading value.
func mailReportSetHeader(message []byte, name string, value string) []byte {
	header, body, _ := bytes.Cut(message, []byte("\r\n\r\n"))
	lines := strings.Split(string(header), "\r\n")
	for i, line := range lines {
		if fieldName, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(fieldName, name) {
			lines[i] = name + ": " + value
		}
	}
	return slices.Concat([]byte(strings.Join(lines, "\r\n")), []byte("\r\n\r\n"), body)
}

// The report as someone who holds no key of the provider's sends it: the same message with no signature.
func (self *MailReport) Unsigned() *MailReport {
	forged := *self
	fields := fixtureHeaderFields(string(self.Raw[:bytes.Index(self.Raw, []byte("\r\n\r\n"))+2]))
	unsigned := []byte{}
	for _, field := range fields {
		if !strings.EqualFold(field.name, "DKIM-Signature") {
			unsigned = append(unsigned, field.raw...)
		}
	}
	forged.Raw = append(unsigned, self.Raw[bytes.Index(self.Raw, []byte("\r\n\r\n"))+2:]...)
	return &forged
}

// The report with one signed header changed after signing, so its signature stands and does not verify.
func (self *MailReport) Tampered() *MailReport {
	forged := *self
	forged.Raw = mailReportSetHeader(self.Raw, "Subject", "Report, altered on its way")
	return &forged
}

// Sends report once and answers what the receiver did.
func (self *MailReportsFeed) Send(ctx context.Context, report *MailReport) error {
	err := ErrMailReportsUndeliverable
	if self.args.Deliver != nil {
		err = self.args.Deliver(ctx, report.Recipient, report.Raw)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deliveries = append(self.deliveries, &MailReportDelivery{Report: report, Time: self.clock.Now(), Err: err})
	return err
}

// Sends the same bytes count times more, as a provider that lost the answer does. Answers the first refusal.
func (self *MailReportsFeed) Repeat(ctx context.Context, report *MailReport, count int) error {
	var firstErr error
	for range count {
		if err := self.Send(ctx, report); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Sends count reports that build makes, each its own, FloodConnectionCount at a time, and answers how many the
// receiver took. A refusal is an answer, which Sent holds; only a report that could not be built ends the flood.
func (self *MailReportsFeed) Flood(ctx context.Context, count int, build func(ctx context.Context, index int) (*MailReport, error)) (int, error) {
	indexes := make(chan int, count)
	for index := range count {
		indexes <- index
	}
	close(indexes)
	var senders sync.WaitGroup
	var countLock sync.Mutex
	takenCount := 0
	buildErrs := []error{}
	for range max(1, self.settings.FloodConnectionCount) {
		senders.Go(func() {
			for index := range indexes {
				report, err := build(ctx, index)
				if err != nil {
					countLock.Lock()
					buildErrs = append(buildErrs, fmt.Errorf("report %d: %w", index, err))
					countLock.Unlock()
					return
				}
				if self.Send(ctx, report) == nil {
					countLock.Lock()
					takenCount += 1
					countLock.Unlock()
				}
			}
		})
	}
	senders.Wait()
	return takenCount, errors.Join(buildErrs...)
}

// Every delivery, in the order they ended.
func (self *MailReportsFeed) Sent() []*MailReportDelivery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.deliveries)
}
