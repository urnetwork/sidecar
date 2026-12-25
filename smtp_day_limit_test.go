//go:build !sidecar_http && !js && !ios_extension

package sidecar

// The day limit a held send ran into (smtp_day_limit.go).

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// GET /smtp/status as a sender reads it. A limit of none, one the plan leaves out and one the network is not held to
// are never the one that is used up.
func TestSidecarApiSmtpStatusNamesTheSpentDayLimit(t *testing.T) {
	for body, want := range map[string]*SmtpDayLimit{
		`{"enforced":true,"limits":{"smtp_connections_per_day":5,"smtp_recipients_per_day":100},"today":{"connection_count":5,"recipient_count":5,"byte_count":900}}`: {
			Key: SmtpDayLimitConnections, Count: 5},
		`{"enforced":true,"limits":{"smtp_connections_per_day":5,"smtp_recipients_per_day":100},"today":{"connection_count":2,"recipient_count":100,"byte_count":900}}`: {
			Key: SmtpDayLimitRecipients, Count: 100},
		`{"enforced":true,"limits":{"smtp_connections_per_day":-1,"smtp_bytes_per_day":800},"today":{"connection_count":9,"recipient_count":9,"byte_count":900}}`: {
			Key: SmtpDayLimitBytes, Count: 800},
		`{"enforced":true,"limits":{"smtp_connections_per_day":5},"today":{"connection_count":4,"recipient_count":4,"byte_count":900}}`:  nil,
		`{"enforced":true,"limits":{"smtp_connections_per_day":0},"today":{"connection_count":0,"recipient_count":0,"byte_count":0}}`:    nil,
		`{"enforced":false,"limits":{"smtp_connections_per_day":5},"today":{"connection_count":5,"recipient_count":5,"byte_count":900}}`: nil,
		`{"enforced":true,"limits":{"smtp_connections_per_day":5}}`:                                                                      nil,
	} {
		transport := answerWith(http.StatusOK, body)
		status, err := newTestSidecarApi(t, transport).SmtpStatus(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if got := status.SpentDayLimit(); (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("%s names %+v, want %+v", body, got, want)
		}
		request, _ := transport.onlyRequest(t)
		if request.Method != "GET" || request.URL.String() != validSidecarSettings().ApiUrl+"/smtp/status" || request.Header.Get("Authorization") != "Bearer "+testByJwt {
			t.Errorf("request %s %s", request.Method, request.URL)
		}
	}
	for _, body := range []string{`{}`, `{"enforced":true}`, `{"limits":{}}`, `[]`} {
		if _, err := newTestSidecarApi(t, answerWith(http.StatusOK, body)).SmtpStatus(context.Background()); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v, want a malformed reply", body, err)
		}
	}
}

// The mail routes of a client whose network's mail status is status, or err.
type testSmtpStatusApi struct {
	MailApi
	status    *SmtpNetworkStatus
	err       error
	readCount int
}

// Counts the read and answers the status, or its error.
func (self *testSmtpStatusApi) SmtpStatus(ctx context.Context) (*SmtpNetworkStatus, error) {
	self.readCount++
	return self.status, self.err
}

// A send held back before it reached a mail server names the daily limit the network has used up. One held for another
// reason, one whose wait is over and one that reached its server name none, and neither does a status that cannot be
// read, which changes nothing else of the result.
func TestMailSendResultNamesTheDayLimitThatHoldsASend(t *testing.T) {
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	sent, err := world.client.Send(ctx, testMailSubmitDraft())
	if err != nil {
		t.Fatal(err)
	}
	spent := &SmtpNetworkStatus{
		Enforced: true, Limits: map[string]int64{SmtpDayLimitConnections: 5}, TodayCounts: map[string]int64{SmtpDayLimitConnections: 5},
	}
	left := &SmtpNetworkStatus{
		Enforced: true, Limits: map[string]int64{SmtpDayLimitConnections: 5}, TodayCounts: map[string]int64{SmtpDayLimitConnections: 4},
	}
	now := world.client.clock.Now()
	waiting := SmtpDomainOutcome{Domain: "elsewhere.example", Outcome: SmtpOutcomeDeferred, RetryAfter: time.Hour, UpdateTime: now}
	over, reached := waiting, waiting
	over.UpdateTime, over.RetryAfter = now.Add(-2*time.Hour), time.Hour
	reached.TlsLevel = SmtpTlsLevelDane
	for name, testCase := range map[string]struct {
		outcome   SmtpDomainOutcome
		api       *testSmtpStatusApi
		readCount int
		named     bool
	}{
		"the day's sends are used":  {outcome: waiting, api: &testSmtpStatusApi{status: spent}, readCount: 1, named: true},
		"the day has sends left":    {outcome: waiting, api: &testSmtpStatusApi{status: left}, readCount: 1},
		"the status does not read":  {outcome: waiting, api: &testSmtpStatusApi{err: ErrSidecarApiReply}, readCount: 1},
		"its wait is over":          {outcome: over, api: &testSmtpStatusApi{status: spent}},
		"a mail server put it off":  {outcome: reached, api: &testSmtpStatusApi{status: spent}},
		"an api without the status": {outcome: waiting},
	} {
		binding, _, err := world.client.bound()
		if err != nil {
			t.Fatal(err)
		}
		rebound := *binding
		rebound.Api = world.api
		if testCase.api != nil {
			testCase.api.MailApi = world.api
			rebound.Api = testCase.api
		}
		world.client.Bind(&rebound)
		world.writeOutcomes(sent.EffectKey, &SmtpDomainOutcome{Domain: "outside.example", Outcome: SmtpOutcomeSent, UpdateTime: now, TlsLevel: SmtpTlsLevelDane}, &testCase.outcome)
		result, err := world.client.SendResult(ctx, sent.SendId)
		if err != nil || len(result.Domains) != 2 {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		held := result.Domains[1]
		if result.Domains[0].DayLimit != nil || (held.DayLimit != nil) != testCase.named ||
			testCase.named && *held.DayLimit != (SmtpDayLimit{Key: SmtpDayLimitConnections, Count: 5}) {
			t.Errorf("%s names %+v", name, held.DayLimit)
		}
		if held.Outcome != SmtpOutcomeDeferred || held.RetryAfter != testCase.outcome.RetryAfter {
			t.Errorf("%s changed the outcome: %+v", name, held)
		}
		if testCase.api != nil && testCase.api.readCount != testCase.readCount {
			t.Errorf("%s read the status %d times, want %d", name, testCase.api.readCount, testCase.readCount)
		}
	}
}
