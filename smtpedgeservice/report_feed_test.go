// sidecartest's MailReportsFeed against the real intake: each kind it builds is taken, counted once and refused as a
// provider's own report is, so a hosted case may stand on the feed.

package smtpedgeservice_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/smtpedgeservice"
)

// A feed of domain whose key is in the intake's DNS and whose mail the intake takes; an outcome that keeps nothing is
// a refusal.
func newTestReportsFeed(t *testing.T, ti *testIntake, domain string) *sidecartest.MailReportsFeed {
	t.Helper()
	feed := sidecartest.NewMailReportsFeed(&sidecartest.MailReportsFeedArgs{
		Domain: domain,
		Clock:  sidecartest.NewFakeClock(ti.arrival),
		Deliver: func(ctx context.Context, recipient string, raw []byte) error {
			outcome, err := ti.intake.Accept(ctx, &smtpedgeservice.SmtpReportMessage{Recipient: recipient, ArrivalTime: ti.arrival, Raw: raw})
			switch {
			case err != nil:
				return err
			case outcome == smtpedgeservice.SmtpReportOutcomeCounted, outcome == smtpedgeservice.SmtpReportOutcomeDuplicate, outcome == smtpedgeservice.SmtpReportOutcomeComplaint:
				return nil
			}
			return errors.New(string(outcome))
		},
	})
	ti.txt.Set(feed.DkimRecord())
	return feed
}

// Every packing of an aggregate and a TLS report count once however often they are sent, and a forgery counts nothing.
func TestReportsFeedAggregatesCountOnce(t *testing.T) {
	ti := newTestIntake(t, false)
	feed := newTestReportsFeed(t, ti, "mailbox.example")
	recipient := ti.tokens.Add(sidecar.NewId()) + "@rpt.report.example"
	begin := time.Date(2026, time.November, 2, 0, 0, 0, 0, time.UTC)
	records := []*sidecartest.SmtpFixtureDmarcRecord{
		sidecartest.DmarcRecordOf("quietnet.root.example", "192.0.2.10", "abcdefghijklmnopqrstuvwxyz", 5, "pass"),
		sidecartest.DmarcRecordOf("quietnet.root.example", "192.0.2.10", "abcdefghijklmnopqrstuvwxyz", 2, "fail"),
	}
	for i, packing := range []sidecartest.MailReportPacking{"", sidecartest.MailReportZip, sidecartest.MailReportPlain} {
		report, err := feed.Dmarc(ti.ctx, &sidecartest.DmarcReportArgs{Recipient: recipient, ReportId: fmt.Sprintf("day-%d", i), Begin: begin, Records: records, Packing: packing})
		if err != nil {
			t.Fatal(err)
		}
		for name, forged := range map[string]*sidecartest.MailReport{"unsigned": report.Unsigned(), "tampered": report.Tampered()} {
			if err := feed.Send(ti.ctx, forged); err == nil || err.Error() != string(smtpedgeservice.SmtpReportOutcomeUnverified) {
				t.Fatalf("an %s report in %q: %v", name, packing, err)
			}
		}
		if err := errors.Join(feed.Send(ti.ctx, report), feed.Repeat(ti.ctx, report, 2)); err != nil {
			t.Fatalf("packed as %q: %v", packing, err)
		}
	}
	report, err := feed.Tls(ti.ctx, &sidecartest.TlsReportArgs{Recipient: recipient, ReportId: "tls-1", Begin: begin, Policies: []*sidecartest.SmtpFixtureTlsRptPolicy{
		{PolicyType: "sts", PolicyDomain: "quietnet.root.example", FailureCount: 3, ResultType: "sts-policy-fetch-error", SendingMtaIp: "198.51.100.33"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := feed.Send(ti.ctx, report); err != nil {
		t.Fatal(err)
	}
	if count := len(ti.store.Aggregates()); count != 4 {
		t.Fatalf("%d aggregates from 4 reports", count)
	}
	if counted, repeated := ti.reports("dmarc", "counted"), ti.reports("dmarc", "duplicate"); counted != 3 || repeated != 6 {
		t.Fatalf("%v counted, %v duplicates", counted, repeated)
	}
	if sent := feed.Sent(); len(sent) != 16 || sent[0].Err == nil || sent[15].Err != nil || sent[15].Report != report {
		t.Fatalf("the feed kept %d deliveries", len(sent))
	}
}

// A complaint names the message it is about, and one with its headers alone is a complaint too.
func TestReportsFeedComplaints(t *testing.T) {
	ti := newTestIntake(t, true)
	feed := newTestReportsFeed(t, ti, "loop.example")
	ti.keys.Add(func() sidecar.Id {
		networkId := sidecar.NewId()
		ti.join.Attribute("quietnet.root.example", networkId, "high")
		return networkId
	}())
	message := (&sidecartest.SmtpFixtureMessage{FromDomain: "quietnet.root.example", MessageId: "<m1@quietnet.root.example>", XUrRef: "1.abcdefghijklmnopqrstuvwxyz234567ab", Subject: "hi", Body: "body"}).Bytes()
	for i, args := range []*sidecartest.ComplaintArgs{
		{Recipient: "root@rpt.report.example", Message: message},
		{Recipient: "root@rpt.report.example", Message: message, FeedbackType: "not-spam", IsHeadersOnly: true},
	} {
		report, err := feed.Complaint(ti.ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		if err := feed.Send(ti.ctx, report); err != nil {
			t.Fatalf("complaint %d: %v", i, err)
		}
	}
	complaints := ti.store.Complaints()
	if len(complaints) != 2 || complaints[0].Type != smtpedgeservice.SmtpComplaintTypeAbuse || complaints[1].Type != smtpedgeservice.SmtpComplaintTypeNotSpam ||
		complaints[0].XUrRef != "1.abcdefghijklmnopqrstuvwxyz234567ab" {
		t.Fatalf("%d complaints: %+v", len(complaints), complaints)
	}
}

// A flood sends every report once, whatever its connections do.
func TestReportsFeedFlood(t *testing.T) {
	ti := newTestIntake(t, false)
	feed := newTestReportsFeed(t, ti, "mailbox.example")
	recipient := ti.tokens.Add(sidecar.NewId()) + "@rpt.report.example"
	taken, err := feed.Flood(ti.ctx, 40, func(ctx context.Context, index int) (*sidecartest.MailReport, error) {
		return feed.Dmarc(ctx, &sidecartest.DmarcReportArgs{
			// every tenth repeats the one before it
			Recipient: recipient, ReportId: fmt.Sprintf("flood-%d", index-index%10/9), Begin: time.Date(2026, time.November, 2, 0, 0, 0, 0, time.UTC),
			Records: []*sidecartest.SmtpFixtureDmarcRecord{sidecartest.DmarcRecordOf("quietnet.root.example", "192.0.2.10", "abcdefghijklmnopqrstuvwxyz", 1, "pass")},
		})
	})
	if err != nil || taken != 40 || len(feed.Sent()) != 40 {
		t.Fatalf("%d taken of %d sent, %v", taken, len(feed.Sent()), err)
	}
	if count := len(ti.store.Aggregates()); count != 36 {
		t.Fatalf("%d aggregates from 36 different reports", count)
	}
}
