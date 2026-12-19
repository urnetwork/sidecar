// Verify the signed report path without retaining failure reasons or caller
// addresses on daily counters. Only a newly accepted report can signal.
package smtpedgeservice_test

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/smtpedgeservice"
)

// Capture only the transient flags paired with the actual inserted counts.
type testTlsSignalStore struct {
	*sidecartest.FakeSmtpEdgeStore
	checks [][]bool
}

// Keep the normal store's report identity and duplicate handling.
func (self *testTlsSignalStore) InsertTlsAggregate(ctx context.Context, report *smtpedgeservice.SmtpAggregateReport, signals []bool) (bool, error) {
	inserted, err := self.InsertAggregate(ctx, report)
	if inserted && err == nil {
		self.checks = append(self.checks, slices.Clone(signals))
	}
	return inserted, err
}

// A signed, compressed policy report goes through verification, attribution
// and count merging. The second policy must never inherit the first one's flag.
func TestMailDnsTlsReportSignals(t *testing.T) {
	intake := newTestIntake(t, false)
	store := &testTlsSignalStore{FakeSmtpEdgeStore: intake.store}
	deps := &smtpedgeservice.SmtpReportIntakeDeps{
		Tokens: intake.tokens, Labels: intake.labels, Keys: intake.keys, Txt: intake.txt, Log: intake.log,
	}
	host := sidecartest.NewFakeHost(intake.ctx, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), intake.faults, nil, nil)
	service, err := smtpedgeservice.NewSmtpReportIntake(host.ServiceHost(), store, deps, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	intake.intake = service
	recipient := intake.tokens.Add(sidecar.NewId()) + "@rpt.report.example"
	for index, sample := range []struct {
		reason                                                     string
		noDetails, badCount, zeroDetail, zeroTotal, later, trigger bool
	}{
		{reason: "tlsa-invalid", trigger: true},
		{reason: "dnssec-invalid", trigger: true},
		{reason: "sts-policy-fetch-error", trigger: true},
		{reason: "sts-webpki-invalid", trigger: true},
		{reason: "validation-failure", trigger: true},
		{reason: "certificate-expired"},
		{reason: "certificate-expired", later: true, trigger: true},
		{reason: "dnssec-invalid", noDetails: true},
		{reason: "dnssec-invalid", badCount: true},
		{reason: "dnssec-invalid", badCount: true, later: true, trigger: true},
		{reason: ""},
		{reason: "sts-policy-fetch-error-extra"},
		{reason: "validation-failure", zeroDetail: true},
		{reason: "validation-failure", zeroTotal: true},
	} {
		data := sidecartest.BuildSmtpTlsRptJson("reporter.example", fmt.Sprintf("reported-%d", index), time.Date(2026, time.November, 2, 0, 0, 0, 0, time.UTC), []*sidecartest.SmtpFixtureTlsRptPolicy{
			{PolicyType: "sts", PolicyDomain: "quietnet.root.example", FailureCount: 3, SendingMtaIp: "198.51.100.33"},
			{PolicyType: "sts", PolicyDomain: "quietnet.root.example", FailureCount: 4, SendingMtaIp: "198.51.100.34"},
			{PolicyType: "tlsa", PolicyDomain: "quietnet.root.example", FailureCount: 1, SendingMtaIp: "198.51.100.35"},
		})
		data = bytes.Replace(data, []byte("certificate-expired"), []byte(sample.reason), 1)
		if sample.noDetails {
			data = bytes.Replace(data, []byte(`"failure-details"`), []byte(`"unrelated"`), 1)
		}
		if sample.badCount {
			data = bytes.Replace(data, []byte(`"failed-session-count":3`), []byte(`"failed-session-count":"none"`), 1)
		}
		if sample.later {
			data = bytes.Replace(data, []byte(`}]`), []byte(`},{"result-type":"tlsa-invalid","failed-session-count":1}]`), 1)
		}
		if sample.zeroDetail {
			data = bytes.Replace(data, []byte(`"failed-session-count":3`), []byte(`"failed-session-count":0`), 1)
		}
		if sample.zeroTotal {
			data = bytes.Replace(data, []byte(`"total-failure-session-count":3`), []byte(`"total-failure-session-count":0`), 1)
		}
		message := sidecartest.BuildSmtpAggregateMessage("reporter.example", recipient, "application/tlsrpt+gzip", "report.json.gz", sidecartest.SmtpFixtureGzip(data))
		raw := sidecartest.SignSmtpDkimFixture(message, intake.reporterKey, &sidecartest.SmtpDkimFixtureOptions{Headers: []string{"from", "subject"}})
		before := len(store.checks)
		if index == 0 {
			if outcome := intake.accept(t, recipient, message); outcome != smtpedgeservice.SmtpReportOutcomeUnverified || len(store.checks) != before {
				t.Fatalf("unsigned report got %s with %d signals", outcome, len(store.checks)-before)
			}
		}
		if outcome := intake.accept(t, recipient, raw); outcome != smtpedgeservice.SmtpReportOutcomeCounted {
			t.Fatalf("case %d got %s", index, outcome)
		}
		if outcome := intake.accept(t, recipient, raw); outcome != smtpedgeservice.SmtpReportOutcomeDuplicate {
			t.Fatalf("case %d repeated with %s", index, outcome)
		}
		if sample.trigger {
			if len(store.checks) != before+1 || !slices.Equal(store.checks[before], []bool{true, false}) {
				t.Fatalf("case %d got %+v", index, store.checks[before:])
			}
		} else if len(store.checks) != before {
			t.Fatalf("case %d scheduled a check", index)
		}
		reports := store.Aggregates()
		if len(reports) != index+1 {
			t.Fatalf("case %d counted %d reports", index, len(reports))
		}
		report := reports[index]
		want := uint64(7)
		if sample.zeroTotal {
			want = 4
		}
		if len(report.Counts) != 2 || report.Counts[1].FailureCount != 1 || report.Counts[0].FailureCount != want {
			t.Fatalf("case %d changed aggregate counts", index)
		}
		for _, count := range report.Counts {
			if strings.Contains(fmt.Sprintf("%+v", count), "198.51.100.") {
				t.Fatal("sender address persisted")
			}
		}
	}
	for _, line := range intake.log.Lines() {
		if strings.Contains(line, "198.51.100.") || strings.Contains(line, "sts-policy-fetch-error") {
			t.Fatal("failure detail reached the log")
		}
	}
}
