// A verified network token can preserve a third-party sender's sealed
// report even though the sender adds no platform delivery count.
package smtpedgeservice_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/smtpedgeservice"
)

// This store supports guided review and refuses any attempt to retain a
// sender outside a separately authorized management agreement.
type guidedReportStore struct {
	*sidecartest.FakeSmtpEdgeStore
	lost     bool
	owner    sidecar.Id
	verified string
	managed  string
	refused  bool
}

// Only the customer's verified domain is eligible for a sealed copy.
func (self *guidedReportStore) VerifiedDmarcDomains(ctx context.Context, networkId sidecar.Id) ([]string, error) {
	if self.refused || networkId != self.owner {
		return nil, errors.New("verification unavailable")
	}
	return []string{self.verified}, nil
}

// Simulate the store's current ownership check before committing a
// zero-contribution identity. No sender data may accompany it.
func (self *guidedReportStore) InsertGuidedAggregate(ctx context.Context, report *smtpedgeservice.SmtpAggregateReport, networkId sidecar.Id, domains []string, sources []smtpedgeservice.SmtpDmarcSource) (bool, error) {
	if networkId != self.owner || len(domains) != 1 || domains[0] != self.verified || self.lost {
		return false, errors.New("withdrawn authority or unexpected source")
	}
	if self.managed == "" && len(sources) > 0 || self.managed != "" && (len(sources) != 1 || sources[0].Domain != self.managed) {
		return false, errors.New("wrong retained audience")
	}
	return self.InsertAggregate(ctx, report)
}

// One separately managed domain can occur alongside a guided one.
func (self *guidedReportStore) ManagedDmarcDomains(context.Context, sidecar.Id) ([]string, error) {
	if self.managed != "" {
		return []string{self.managed}, nil
	}
	return nil, nil
}

// A managed write would leak an unconsented sender.
func (self *guidedReportStore) InsertManagedAggregate(context.Context, *smtpedgeservice.SmtpAggregateReport, sidecar.Id, []smtpedgeservice.SmtpDmarcSource) (bool, error) {
	return false, errors.New("source retention without consent")
}

// The real signature, MIME and aggregate paths run before the first
// insert. Both a mixed report and an all-external one must remain complete.
func TestMailGuidedTokenIntake(t *testing.T) {
	intake := newTestIntake(t, false)
	owner := sidecar.NewId()
	private := intake.keys.Add(owner)
	store := &guidedReportStore{FakeSmtpEdgeStore: intake.store, owner: owner, verified: "shop.example"}
	host := sidecartest.NewFakeHost(intake.ctx, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), intake.faults, nil, nil)
	service, err := smtpedgeservice.NewSmtpReportIntake(host.ServiceHost(), store, &smtpedgeservice.SmtpReportIntakeDeps{
		Tokens: intake.tokens, Labels: intake.labels, Keys: intake.keys, Txt: intake.txt, Log: intake.log,
	}, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	intake.intake = service
	recipient := intake.tokens.Add(owner) + "@rpt.report.example"
	rows := intakeDmarcRecords()
	rows[0].HeaderFrom = store.verified
	rows[2].HeaderFrom = store.verified
	for index, sample := range []struct {
		id       string
		data     []*sidecartest.SmtpFixtureDmarcRecord
		platform uint64
	}{
		{id: "external", data: rows[2:]},
		{id: "mixed", data: []*sidecartest.SmtpFixtureDmarcRecord{rows[2], rows[0]}, platform: 5},
	} {
		raw := dmarcAggregate(intake.reporterKey, recipient, "reporter.example", sample.id, sample.data)
		if got := intake.accept(t, recipient, raw); got != smtpedgeservice.SmtpReportOutcomeCounted {
			t.Fatalf("%s got %s", sample.id, got)
		}
		if got := intake.accept(t, recipient, raw); got != smtpedgeservice.SmtpReportOutcomeDuplicate {
			t.Fatalf("%s replay got %s", sample.id, got)
		}
		reports, copies := store.Aggregates(), store.Complaints()
		if len(reports) != index+1 || len(copies) != index+1 || reports[index].ReportId != sample.id || len(reports[index].Counts) != 1 {
			t.Fatal("wrong report identity or duplicate home")
		}
		count, copyRow := reports[index].Counts[0], copies[index]
		if count.MessageCount != sample.platform || count.DkimPassCount != sample.platform || count.Domain != store.verified ||
			count.NetworkId != owner || copyRow.NetworkId != owner || copyRow.Domain != store.verified || copyRow.Type != smtpedgeservice.SmtpComplaintTypeRua {
			t.Fatal("third-party contribution or wrong home")
		}
		opened, err := smtpedgeservice.OpenSealedReport(private, owner, intake.arrival, copyRow.SealedReport)
		if err != nil || !bytes.Equal(opened, raw) {
			t.Fatal("incomplete sealed report", err)
		}
	}
	store.lost = true
	stale := dmarcAggregate(intake.reporterKey, recipient, "reporter.example", "withdrawn", rows[2:])
	if _, err := intake.intake.Accept(intake.ctx, &smtpedgeservice.SmtpReportMessage{Recipient: recipient, ArrivalTime: intake.arrival, Raw: stale}); err == nil {
		t.Fatal("lost owner still authorized a home")
	}
	store.lost = false
	store.verified = "unrelated.example"
	raw := dmarcAggregate(intake.reporterKey, recipient, "reporter.example", "unverified-domain", rows[2:])
	if outcome := intake.accept(t, recipient, raw); outcome != smtpedgeservice.SmtpReportOutcomeEmpty {
		t.Fatalf("unrelated domain %s", outcome)
	}
	store.refused = true
	if _, err := intake.intake.Accept(intake.ctx, &smtpedgeservice.SmtpReportMessage{Recipient: recipient, ArrivalTime: intake.arrival, Raw: raw}); err == nil {
		t.Fatal("indeterminate ownership did not request retry")
	}
	if len(store.Aggregates()) != 2 || len(store.Complaints()) != 2 {
		t.Fatal("unverified owner received report")
	}
}

// Keep a complete index on a missing drop key. Only the independently
// managed domain can contribute a source, even in the same transaction.
func TestMailGuidedIntakeNoKey(t *testing.T) {
	intake := newTestIntake(t, false)
	owner := sidecar.NewId()
	store := &guidedReportStore{FakeSmtpEdgeStore: intake.store, owner: owner, verified: "shop.example", managed: "managed.example"}
	service, err := smtpedgeservice.NewSmtpReportIntake(intake.host.ServiceHost(), store, &smtpedgeservice.SmtpReportIntakeDeps{
		Tokens: intake.tokens, Labels: intake.labels, Keys: intake.keys, Txt: intake.txt, Log: intake.log,
	}, testSettings())
	if err != nil {
		t.Fatal(err)
	}
	intake.intake = service
	recipient := intake.tokens.Add(owner) + "@rpt.report.example"
	first := intakeDmarcRecords()[2]
	first.HeaderFrom = store.verified
	second := intakeDmarcRecords()[2]
	second.HeaderFrom = store.managed
	raw := dmarcAggregate(intake.reporterKey, recipient, "reporter.example", "isolated", []*sidecartest.SmtpFixtureDmarcRecord{first, first, second})
	if got := intake.accept(t, recipient, raw); got != smtpedgeservice.SmtpReportOutcomeCounted {
		t.Fatal(got)
	}
	reports := store.Aggregates()
	if len(reports) != 1 || len(reports[0].Counts) != 2 || len(store.Complaints()) != 0 {
		t.Fatal("lost identity or invented a home")
	}
	for index, domain := range []string{store.verified, store.managed} {
		row := reports[0].Counts[index]
		if row.Domain != domain || row.MessageCount != 0 || row.NetworkId != owner {
			t.Fatal("wrong identity or added external traffic")
		}
	}
}
