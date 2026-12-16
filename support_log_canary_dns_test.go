//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testDnsSupportTransport func(request *http.Request) (*http.Response, error)

func (transport testDnsSupportTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func newTestDnsSupportClient(t *testing.T, transport http.RoundTripper, log *SupportLog) *DnsClient {
	t.Helper()
	client, err := NewDnsClient(&DnsClientArgs{
		DnsUrl:    "https://dns.test.example",
		Transport: transport,
		ServiceToken: func(context.Context, string, []string) (string, error) {
			return testSupportLogCanaryStrings[1], nil
		},
		NetworkId:  NewId(),
		Clock:      newSupportLogTestClock(),
		SupportLog: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func init() {
	registerSupportLogCanaryDriver("dns", testSupportLogCanaryDriveDns)
}

// Sends canary names, values, tokens and error messages through the real DNS write client.
func testSupportLogCanaryDriveDns(t *testing.T, log *SupportLog) {
	index := 0
	client := newTestDnsSupportClient(t, testDnsSupportTransport(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Authorization") != "Bearer "+testSupportLogCanaryStrings[1] {
			t.Fatal("the canary token did not reach the fake transport")
		}
		status, answer := http.StatusOK, []byte("{\"version\":2}")
		if index%2 != 0 {
			status = http.StatusForbidden
			answer = mustJson(&dnsApiErrorBody{Code: DnsApiCodeRefused, Message: testSupportLogCanaryStrings[index]})
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(answer)))}, nil
	}), log)
	for i, text := range testSupportLogCanaryStrings {
		index = i
		_, err := client.SetRecord(t.Context(), &DnsRecordUpsert{Name: text, Type: "TXT", Values: []string{text}}, nil)
		if (err != nil) != (i%2 != 0) {
			t.Fatalf("write %d returned the wrong outcome: %t", i, err != nil)
		}
	}
}

// One DNS write's reply and the one support-log event it must leave.
type testDnsRecordWriteSupportScenario struct {
	name    string
	status  int
	body    string
	err     error
	retry   bool
	remove  bool
	version uint64
	wantErr bool
	code    string
	reason  string
}

func TestDnsRecordWriteSupportOutcomes(t *testing.T) {
	privateError := errors.New(testSupportLogCanaryStrings[2])
	for _, scenario := range []*testDnsRecordWriteSupportScenario{
		{name: "confirmed", status: http.StatusOK, body: "{\"version\":12}", version: 12, code: "records_confirmed"},
		{name: "unknown_reply_fields", status: http.StatusOK, body: "{\"version\":12,\"meta\":{\"version\":14}}", version: 12, code: "records_confirmed"},
		{name: "zero_version", status: http.StatusOK, body: "{\"version\":0}", remove: true, code: "records_confirmed"},
		{name: "renewed_token", status: http.StatusOK, body: "{\"version\":5}", version: 5, retry: true, code: "records_confirmed"},
		{name: "accepted_after_token_refresh", status: http.StatusAccepted, body: "{\"version\":5}", version: 5, retry: true, code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "refused_token", status: http.StatusUnauthorized, retry: true, wantErr: true, code: "records_refused", reason: "authorization"},
		{name: "conflict", status: http.StatusConflict, wantErr: true, code: "records_refused", reason: "conflict"},
		{name: "quota", status: http.StatusTooManyRequests, wantErr: true, code: "records_refused", reason: "quota"},
		{name: "unknown_http_error", status: http.StatusServiceUnavailable, wantErr: true, code: "records_unconfirmed", reason: "unavailable"},
		{name: "lost_answer", err: privateError, wantErr: true, code: "records_unconfirmed", reason: "unavailable"},
		{name: "typed_transport_error", err: &DnsApiError{Status: http.StatusConflict}, wantErr: true, code: "records_unconfirmed", reason: "unavailable"},
		{name: "canceled", err: context.Canceled, wantErr: true, code: "records_unconfirmed", reason: "canceled"},
		{name: "malformed_reply", status: http.StatusOK, body: "{\"version\":", wantErr: true, code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "missing_version", status: http.StatusOK, body: "{}", code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "null_version", status: http.StatusOK, body: "{\"version\":null}", code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "wrong_case", status: http.StatusOK, body: "{\"VERSION\":12}", version: 12, code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "exact_and_alias", status: http.StatusOK, body: "{\"version\":12,\"VERSION\":14}", version: 14, code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "duplicate_version", status: http.StatusOK, body: "{\"version\":12,\"version\":14}", version: 14, code: "records_unconfirmed", reason: "invalid_reply"},
		{name: "identical_duplicate_version", status: http.StatusOK, body: "{\"version\":12,\"version\":12}", version: 12, code: "records_unconfirmed", reason: "invalid_reply"},
	} {
		checkDnsRecordWriteSupportScenario(t, scenario)
	}
}

// Runs one scenario's write on a fresh support log and checks its reply, its requests and its one dns event. A
// failure names the scenario and ends only that scenario, so the table's other rows still run.
func checkDnsRecordWriteSupportScenario(t *testing.T, scenario *testDnsRecordWriteSupportScenario) {
	t.Helper()
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	requests, forgotten := 0, 0
	client := newTestDnsSupportClient(t, testDnsSupportTransport(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Method != http.MethodPost || request.URL.Path != DnsRecordsPath {
			t.Errorf("%s: unexpected DNS route for request %d", scenario.name, requests)
		}
		if requests == 1 && scenario.retry {
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		if scenario.err != nil {
			return nil, scenario.err
		}
		body := scenario.body
		if scenario.wantErr && scenario.status != http.StatusOK {
			body = string(mustJson(&dnsApiErrorBody{Code: DnsApiCodeRefused, Message: testSupportLogCanaryStrings[0]}))
		}
		return &http.Response{StatusCode: scenario.status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}), log)
	client.forgetServiceToken = func(string, []string) { forgotten++ }

	var answer *DnsRecordsAnswer
	var err error
	name := "rr.lbl0000001.root.example."
	if scenario.remove {
		answer, err = client.DeleteRecord(t.Context(), &DnsRecordDelete{Name: name, Type: "TXT"}, nil)
	} else {
		answer, err = client.SetRecord(t.Context(), &DnsRecordUpsert{Name: name, Type: "TXT", Values: []string{"sample"}}, nil)
	}
	if (err != nil) != scenario.wantErr || err == nil && (answer == nil || answer.Version != scenario.version) {
		t.Errorf("%s: the write changed its reply: %+v, %v", scenario.name, answer, err)
		return
	}
	wantRequests, wantForgotten := 1, 0
	if scenario.retry {
		wantRequests, wantForgotten = 2, 1
	}
	if requests != wantRequests || forgotten != wantForgotten {
		t.Errorf("%s: got %d requests and %d token invalidations", scenario.name, requests, forgotten)
		return
	}
	var dnsEvents []*SupportLogBundleEvent
	for _, event := range testSupportLogBundle(t, log, nil).Document.Events {
		if event.Component == "dns" {
			dnsEvents = append(dnsEvents, event)
		}
	}
	if len(dnsEvents) != 1 || dnsEvents[0].Code != scenario.code {
		t.Errorf("%s: expected one %s event, got %+v", scenario.name, scenario.code, dnsEvents)
		return
	}
	fields := dnsEvents[0].Fields
	if scenario.reason == "" && len(fields) != 0 ||
		scenario.reason != "" && (len(fields) != 1 || fields["dns_write_reason"] != scenario.reason) {
		t.Errorf("%s: unexpected event fields: %+v", scenario.name, fields)
	}
}

func TestDnsRecordWriteSupportReceiptsAfterLostEffectReply(t *testing.T) {
	clock := newSupportLogTestClock()
	log := openTestSupportLog(t, t.TempDir(), nil, clock)
	network := NewId()
	block := newTestDnsBlock(testDnsClientZone(network, 3))
	block.loseFirst = true
	client := newTestDnsSupportClient(t, block, log)
	action := testDnsClientAction(t, "shop.lbl0000001.root.example.", "192.0.2.44")
	approvalId := NewId()
	effectKey := ApprovalEffectKey(approvalId, action.ActionId(approvalId))
	ctx := withApprovalSpend(t.Context(), &ApprovalSpend{
		ApprovalId: approvalId, Decisions: [][]byte{[]byte(testSupportLogCanaryStrings[0])}, Action: action.Bytes,
	})
	effect := client.RecordEffect(action.Bytes, nil)
	if _, err := effect.Run(ctx, effectKey[:]); err == nil || errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("the lost write reply must remain uncertain: %v", err)
	}
	clock.advance(time.Second)
	if _, err := effect.Run(ctx, effectKey[:]); err != nil {
		t.Fatal(err)
	}
	if _, writes := block.counts(); writes != 1 {
		t.Fatalf("the confirmed retry wrote the record %d times", writes)
	}
	document := testSupportLogBundle(t, log, nil).Document
	unconfirmed := testSupportLogEvents(document, "dns.records_unconfirmed")
	confirmed := testSupportLogEvents(document, "dns.records_confirmed")
	refused := testSupportLogEvents(document, "dns.records_refused")
	if len(unconfirmed) != 1 || unconfirmed[0].Fields["dns_write_reason"] != "unavailable" ||
		len(confirmed) != 1 || len(refused) != 0 || unconfirmed[0].T >= confirmed[0].T {
		t.Fatalf("expected one unavailable diagnostic followed by a confirmed response, got %+v", document.Events)
	}
}
