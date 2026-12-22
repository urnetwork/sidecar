package sidecartest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A network's audit events from firstSeq, chained as §7.11 says from prev, "" for 32 zero bytes.
func testAuditEvents(t testing.TB, networkId string, start time.Time, firstSeq int64, count int, prev string) []*SiemAuditEvent {
	t.Helper()
	if prev == "" {
		prev = strings.Repeat("0", 64)
	}
	events := []*SiemAuditEvent{}
	for i := range count {
		event := &SiemAuditEvent{
			Seq: firstSeq + int64(i), Time: start.Add(time.Duration(i) * time.Second), ActorKind: "user", ActorId: sidecar.NewId().String(),
			Action: "member.invite", TargetKind: "member", TargetId: sidecar.NewId().String(), Result: "ok", PrevSha256: prev,
		}
		chain, err := siemAuditChain(networkId, event)
		if err != nil {
			t.Fatal(err)
		}
		event.ChainSha256, prev = chain, chain
		events = append(events, event)
	}
	return events
}

// Sends a delivery as api's sender does and answers the sink's status, 0 when none came.
func testAuditDeliver(t testing.TB, sink *AuditWebhookSink, webhookId string, key []byte, signTime time.Time, networkId string, events []*SiemAuditEvent) int {
	t.Helper()
	body, err := json.Marshal(map[string]any{"webhook_id": webhookId, "network_id": networkId, "events": events})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%d.%s", signTime.Unix(), body)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, sink.Url(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Urnetwork-Webhook-Id", webhookId)
	request.Header.Set("Urnetwork-Signature", fmt.Sprintf("t=%d,v1=%s", signTime.Unix(), hex.EncodeToString(mac.Sum(nil))))
	response, err := sink.Party().HttpClient().Do(request)
	if err != nil {
		return 0
	}
	response.Body.Close()
	return response.StatusCode
}

// What verifies is kept once whatever is repeated; a wrong key, an unknown webhook, an old signature and a body that
// names another webhook are refused, each with its reason, and reach no store.
func TestAuditWebhookSinkTakesOnlyWhatVerifies(t *testing.T) {
	clock := NewFakeClock(DefaultClockStart())
	sink, err := NewAuditWebhookSink(clock, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	networkId, webhookId, key := sidecar.NewId().String(), sidecar.NewId().String(), []byte("fixture webhook key")
	sink.AddWebhook(webhookId, key)
	events := testAuditEvents(t, networkId, clock.Now(), 1, 4, "")

	day := sink.Party().AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultRefuse, Until: clock.Now().Add(23 * time.Hour)})
	lost := func() *OutsidePartyFault {
		for range 3 {
			if status := testAuditDeliver(t, sink, webhookId, key, clock.Now(), networkId, events[:2]); status != http.StatusServiceUnavailable {
				t.Fatalf("during the outage a delivery answered %d", status)
			}
			clock.Advance(8 * time.Hour)
		}
		return sink.Party().AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultLoseAnswer, Count: 1})
	}()
	if status := testAuditDeliver(t, sink, webhookId, key, clock.Now(), networkId, events[:2]); status != 0 {
		t.Fatalf("a lost answer arrived as %d", status)
	}
	for _, page := range [][]*SiemAuditEvent{events[:2], events[2:]} {
		if status := testAuditDeliver(t, sink, webhookId, key, clock.Now(), networkId, page); status != http.StatusNoContent {
			t.Fatalf("a delivery answered %d", status)
		}
	}
	if day.ActedCount() != 3 || lost.ActedCount() != 1 {
		t.Fatalf("the faults acted %d and %d times", day.ActedCount(), lost.ActedCount())
	}
	if err := errors.Join(sink.Check(), sink.Siem().Check(), sink.AwaitDeliveries(t.Context(), 3)); err != nil {
		t.Fatal(err)
	}
	if held := sink.Siem().Audit(networkId); len(held) != 4 || held[3].Seq != 4 || sink.Siem().RepeatCount() != 2 {
		t.Fatalf("the log system holds %d events and %d repeats", len(held), sink.Siem().RepeatCount())
	}

	other := sidecar.NewId().String()
	sink.AddWebhook(other, key)
	wants := []struct {
		webhookId string
		key       []byte
		signTime  time.Time
		err       error
	}{
		{webhookId: webhookId, key: []byte("guess"), signTime: clock.Now(), err: ErrAuditWebhookSignature},
		{webhookId: sidecar.NewId().String(), key: key, signTime: clock.Now(), err: ErrAuditWebhookUnknown},
		{webhookId: webhookId, key: key, signTime: clock.Now().Add(-time.Hour), err: ErrAuditWebhookStale},
		{webhookId: webhookId, key: key, signTime: clock.Now().Add(time.Hour), err: ErrAuditWebhookStale},
	}
	for i, want := range wants {
		if status := testAuditDeliver(t, sink, want.webhookId, want.key, want.signTime, networkId, events); status != http.StatusUnauthorized {
			t.Errorf("forgery %d answered %d", i, status)
		}
	}
	judged := sink.Deliveries()
	for i, want := range wants {
		if delivery := judged[len(judged)-len(wants)+i]; !errors.Is(delivery.Err, want.err) {
			t.Errorf("forgery %d was refused for %v, want %v", i, delivery.Err, want.err)
		}
	}
	if len(sink.Siem().Audit(networkId)) != 4 || sink.Check() == nil {
		t.Error("a forgery reached the log system, or left no mark")
	}
}

// The chain check finds a changed field, a missing event, an event moved to another network, a first event that is not
// the first, and a second story.
func TestSiemSinkChecksTheChain(t *testing.T) {
	networkId := sidecar.NewId().String()
	start := DefaultClockStart()
	late := testAuditEvents(t, networkId, start, 40, 5, strings.Repeat("ab", 32))
	whole := NewSiemSink()
	whole.TakeAudit(networkId, late)
	if err := whole.Check(); err != nil {
		t.Fatalf("a run that starts at seq 40: %v", err)
	}
	copies := func() []*SiemAuditEvent {
		events := []*SiemAuditEvent{}
		for _, event := range late {
			eventCopy := *event
			events = append(events, &eventCopy)
		}
		return events
	}
	for i, want := range []struct {
		change func(sink *SiemSink)
		err    error
	}{
		{change: func(sink *SiemSink) {
			events := copies()
			events[2].Result = "refused"
			sink.TakeAudit(networkId, events)
		}, err: ErrSiemChain},
		{change: func(sink *SiemSink) {
			sink.TakeAudit(networkId, append(copies()[:2], copies()[3:]...))
		}, err: ErrSiemGap},
		{change: func(sink *SiemSink) { sink.TakeAudit(sidecar.NewId().String(), copies()) }, err: ErrSiemChain},
		{change: func(sink *SiemSink) {
			sink.TakeAudit(networkId, testAuditEvents(t, networkId, start, 1, 2, strings.Repeat("ab", 32)))
		}, err: ErrSiemChain},
		{change: func(sink *SiemSink) {
			sink.TakeAudit(networkId, copies())
			second := copies()
			second[4].Action = "member.remove"
			sink.TakeAudit(networkId, second)
		}, err: ErrSiemConflict},
	} {
		sink := NewSiemSink()
		want.change(sink)
		if err := sink.Check(); !errors.Is(err, want.err) {
			t.Errorf("change %d: %v, want %v", i, err, want.err)
		}
	}
}

// Each export format's lines are kept once by entry, and a line of another shape is refused with its number.
func TestSiemSinkTakesExports(t *testing.T) {
	ocsf := func(uid string, typeUid int) string {
		return fmt.Sprintf(`{"activity_id":1,"category_uid":6,"class_uid":6003,"metadata":{"product":{"name":"sidecar","vendor_name":"URnetwork"},"uid":%q,"version":"1.3.0"},"severity_id":1,"time":1793700000000,"type_uid":%d}`, uid, typeUid)
	}
	otel := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"attributes":[{"key":"sidecar.entry","value":{"stringValue":"e1"}}]}]}]}]}`
	sink := NewSiemSink()
	for _, want := range []struct {
		format SiemExportFormat
		export string
		count  int
		held   int
		failed bool
	}{
		{format: SiemExportOcsf, export: ocsf("e1", 600301) + "\n" + ocsf("e2", 600301) + "\n", count: 2, held: 2},
		{format: SiemExportOcsf, export: ocsf("e2", 600301), count: 1, held: 2},
		{format: SiemExportOcsf, export: ocsf("e3", 600301) + "\n" + ocsf("e4", 600302) + "\n", count: 1, held: 3, failed: true},
		{format: SiemExportOtel, export: otel + "\n", count: 1, held: 1},
		{format: SiemExportJsonl, export: `{"entry":"e1","v":1}` + "\n", count: 1, held: 1},
		{format: SiemExportJsonl, export: `{"entry":"e1"} {"entry":"e2"}` + "\n", held: 1, failed: true},
		{format: "csv", export: "a,b\n", failed: true},
	} {
		count, err := sink.TakeExport(want.format, strings.NewReader(want.export))
		if count != want.count || (err != nil) != want.failed || want.failed && !errors.Is(err, ErrSiemLine) || len(sink.Exports(want.format)) != want.held {
			t.Errorf("%s: %d lines, %v, %d held", want.format, count, err, len(sink.Exports(want.format)))
		}
	}
	if err := sink.Check(); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.TakeExport(SiemExportJsonl, strings.NewReader(`{"entry":"e1","v":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := sink.Check(); !errors.Is(err, ErrSiemConflict) {
		t.Errorf("an entry with two contents: %v", err)
	}
}
