package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One device's calls to a FakeSupport, as the support client spells them.
type testSupportDevice struct {
	t       testing.TB
	support *FakeSupport
	token   string
}

// The answer's status and JSON.
func (self *testSupportDevice) call(method string, path string, headers map[string]string, body []byte) (int, map[string]any, []byte) {
	self.t.Helper()
	request, err := http.NewRequestWithContext(self.t.Context(), method, "https://"+self.support.Host()+path, bytes.NewReader(body))
	if err != nil {
		self.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+self.token)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := self.support.HttpClient().Do(request)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	answer := map[string]any{}
	json.Unmarshal(data, &answer)
	return response.StatusCode, answer, data
}

// Posts body under ref, tier and approver: a new item, or a follow-up of entry.
func (self *testSupportDevice) post(entry string, ref string, tier sidecar.SupportTier, approved string, body any) (int, map[string]any) {
	self.t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	path := "/v1/entries"
	if entry != "" {
		path += "/" + entry + "/followups"
	}
	status, answer, _ := self.call(http.MethodPost, path, map[string]string{
		"Idempotency-Key": ref, "Support-Tier": string(tier), "Support-Approved": approved, "Content-Type": "application/json",
	}, encoded)
	return status, answer
}

func testSupportRef(number int) string {
	return fmt.Sprintf("%032x", number)
}

// A person's message.
func testSupportBody(ref string, text string) *sidecar.SupportBody {
	return &sidecar.SupportBody{
		V: 1, Product: sidecar.SupportProductUrnetwork, ClientRef: ref, Kind: "bug", Text: text, Sender: &sidecar.SupportBodySender{Person: true}, Disclosure: 1,
	}
}

// An agent's message no person saw.
func testSupportAgentBody(ref string, text string) *sidecar.SupportBody {
	body := testSupportBody(ref, text)
	body.Sender = &sidecar.SupportBodySender{Agent: "builder", Where: "harness"}
	return body
}

// A workspace with two devices of one member and one of another network's.
func newTestSupport(t testing.TB, args *FakeSupportArgs) (support *FakeSupport, laptop *testSupportDevice, phone *testSupportDevice, other *testSupportDevice) {
	t.Helper()
	clock := NewFakeClock(DefaultClockStart())
	args.Clock = clock
	support, err := NewFakeSupport(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(support.Close)
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	expiresAt := clock.Now().Add(time.Hour)
	support.Admit("laptop", FakeSupportDevice(networkId, memberId, sidecar.NewId(), expiresAt))
	support.Admit("phone", FakeSupportDevice(networkId, memberId, sidecar.NewId(), expiresAt))
	support.Admit("other", FakeSupportDevice(sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), expiresAt))
	device := func(token string) *testSupportDevice {
		return &testSupportDevice{t: t, support: support, token: token}
	}
	return support, device("laptop"), device("phone"), device("other")
}

// A whole conversation: a person writes, their agent follows up with its log, people answer without a model and mark
// it fixed, only the member's devices read it, and each event wakes with its place alone.
func TestFakeSupportConversation(t *testing.T) {
	hints := make(chan *FakeSupportHint, 16)
	support, laptop, phone, other := newTestSupport(t, &FakeSupportArgs{Hint: func(hint *FakeSupportHint) { hints <- hint }})
	personRef, agentRef := testSupportRef(1), testSupportRef(2)
	status, answer := phone.post("", personRef, sidecar.SupportTierHuman, "", testSupportBody(personRef, "The panel stops."))
	if status != http.StatusCreated || answer["id"] != "100001" || answer["status"] != "received" || answer["seq"] != 1.0 {
		t.Fatalf("a new item answered %d %v", status, answer)
	}
	entry := answer["id"].(string)
	bundle := []byte("synthetic bundle")
	sum := sha256.Sum256(bundle)
	agentBody := testSupportAgentBody(agentRef, "The build failed.")
	agentBody.Entry = entry
	agentBody.Bundle = &sidecar.SupportBodyAttachment{Sha256: hex.EncodeToString(sum[:]), Bytes: int64(len(bundle))}
	if status, answer := laptop.post(entry, agentRef, sidecar.SupportTierAgent, sidecar.SupportApprovedNone, agentBody); status != http.StatusCreated || answer["seq"] != 2.0 {
		t.Fatalf("a follow-up answered %d %v", status, answer)
	}
	attachment := map[string]string{"Idempotency-Key": agentRef + "-0", "Content-Type": "application/gzip"}
	for _, want := range []struct {
		data   []byte
		status int
	}{{data: []byte("other bytes"), status: http.StatusUnprocessableEntity}, {data: bundle, status: http.StatusCreated}, {data: bundle, status: http.StatusOK}} {
		if status, answer, _ := laptop.call(http.MethodPost, "/v1/entries/"+entry+"/attachments", attachment, want.data); status != want.status {
			t.Fatalf("an attachment answered %d %v, want %d", status, answer, want.status)
		}
	}
	if !bytes.Equal(support.Attachment(agentRef+"-0"), bundle) || len(support.Attachments()) != 1 || support.AttemptCount(agentRef+"-0") != 3 {
		t.Fatal("the workspace does not hold the log once")
	}

	desk := support.Desk("Rae Fixture")
	if waiting, err := desk.List(t.Context(), "received"); err != nil || len(waiting) != 1 || waiting[0].Id != entry {
		t.Fatalf("the workspace lists %d items, %v", len(waiting), err)
	}
	if _, err := desk.Reply(t.Context(), entry, "We are looking."); err != nil {
		t.Fatal(err)
	}
	if answer, err := desk.MarkFixed(t.Context(), entry, "next", "Fixed."); err != nil || answer.Status != "fixed" || answer.IsFinal {
		t.Fatalf("fixed in the next release answered %+v, %v", answer, err)
	}
	if answer, err := desk.MarkFixed(t.Context(), entry, "1.4.0", ""); err != nil || !answer.IsFinal {
		t.Fatalf("fixed in a release answered %+v, %v", answer, err)
	}
	shown, err := desk.Show(t.Context(), entry)
	if err != nil || shown.Seq != 6 || len(shown.Events) != 6 || shown.Events[3].Author != "Rae Fixture" || shown.Events[2].ByteCount != int64(len(bundle)) {
		t.Fatalf("the workspace shows %+v, %v", shown, err)
	}
	if len(support.TriageReads()) != 0 {
		t.Fatal("a model read a message nobody authorized it to")
	}

	_, _, stream := phone.call(http.MethodGet, "/v1/events?scope=member&include=note,body", nil, nil)
	for _, want := range []string{"The panel stops.", "The build failed.", "We are looking.", `"type":"fixed_in"`, `"fixed_in":"1.4.0"`, "id: 6\n"} {
		if !strings.Contains(string(stream), want) {
			t.Errorf("the member's events hold no %q", want)
		}
	}
	if strings.Contains(string(stream), "Rae Fixture") {
		t.Error("a customer sees who at support wrote")
	}
	if _, _, rest := phone.call(http.MethodGet, "/v1/events?scope=member&cursor=5", nil, nil); strings.Count(string(rest), "event:") != 1 || strings.Contains(string(rest), "Fixed.") {
		t.Errorf("past its cursor the phone read %q", rest)
	}
	if _, _, stream := other.call(http.MethodGet, "/v1/events?scope=member&include=note,body", nil, nil); len(stream) != 0 {
		t.Errorf("another member read %q", stream)
	}
	if status, _, _ := other.call(http.MethodGet, "/v1/entries/"+entry+"/status", nil, nil); status != http.StatusNotFound {
		t.Errorf("another member's status read answered %d", status)
	}
	if len(hints) != 6 {
		t.Fatalf("%d hints for 6 events", len(hints))
	}
	if hint := <-hints; hint.Entry != entry || hint.Seq != 1 || hint.MemberId == nil {
		t.Fatalf("the first hint is %+v", hint)
	}
	if err := support.Party().Check(); err != nil {
		t.Fatal(err)
	}
}

// A lost answer, a repeat and an outbox's lookup all find the one message.
func TestFakeSupportKeepsARepeatedMessageOnce(t *testing.T) {
	support, laptop, _, _ := newTestSupport(t, &FakeSupportArgs{})
	ref := testSupportRef(7)
	lost := support.Party().AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultLoseAnswer, Method: http.MethodPost, Count: 1})
	encoded, err := json.Marshal(testSupportBody(ref, "Once."))
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+support.Host()+"/v1/entries", bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer laptop")
	request.Header.Set("Idempotency-Key", ref)
	request.Header.Set("Support-Tier", "human")
	if _, err := support.HttpClient().Do(request); err == nil {
		t.Fatal("the lost answer arrived")
	}
	if err := support.AwaitMessages(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if status, answer := laptop.post("", ref, sidecar.SupportTierHuman, "", testSupportBody(ref, "Once.")); status != http.StatusOK || answer["replayed"] != true {
		t.Fatalf("the repeat answered %d %v", status, answer)
	}
	if status, _, data := laptop.call(http.MethodGet, "/v1/entries?client_ref="+ref, nil, nil); status != http.StatusOK || !strings.Contains(string(data), `"id":"100001"`) {
		t.Fatalf("the lookup answered %d %s", status, data)
	}
	if len(support.Messages()) != 1 || support.AttemptCount(ref) != 2 || lost.ActedCount() != 1 {
		t.Fatalf("%d messages from %d attempts", len(support.Messages()), support.AttemptCount(ref))
	}
}

// The checks a device can fail, each with the service's status and code.
func TestFakeSupportRefusals(t *testing.T) {
	support, laptop, _, other := newTestSupport(t, &FakeSupportArgs{})
	ref := testSupportRef(1)
	type change func(body *sidecar.SupportBody)
	for i, want := range []struct {
		tier     sidecar.SupportTier
		approved string
		change   change
		status   int
		code     string
	}{
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Disclosure = 0 }, status: 422, code: "disclosure_required"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Text = "" }, status: 422, code: "invalid_text"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Sender.Agent = "builder" }, status: 422, code: "tier_not_allowed"},
		{tier: sidecar.SupportTierReleased, approved: "none", change: func(body *sidecar.SupportBody) {
			body.Sender = &sidecar.SupportBodySender{Agent: "builder"}
		}, status: 422, code: "tier_not_allowed"},
		{tier: sidecar.SupportTierAgent, approved: "none", change: func(body *sidecar.SupportBody) {
			body.Sender = &sidecar.SupportBodySender{Agent: "builder"}
			body.Files = []*sidecar.SupportBodyAttachment{{Sha256: strings.Repeat("a", 64), Bytes: 1}}
		}, status: 422, code: "approval_required"},
		{tier: "loud", change: func(body *sidecar.SupportBody) {}, status: 422, code: "invalid_tier"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Product = "other" }, status: 422, code: "product_not_served"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Kind = "rant" }, status: 422, code: "invalid_kind"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Kind = "review" }, status: 422, code: "invalid_rating"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Worked = "yes" }, status: 422, code: "invalid_worked"},
		{tier: sidecar.SupportTierHuman, change: func(body *sidecar.SupportBody) { body.Kind, body.Worked = "fix_check", "yes" }, status: 422, code: "entry_required"},
	} {
		body := testSupportBody(ref, "Text.")
		want.change(body)
		if status, answer := laptop.post("", ref, want.tier, want.approved, body); status != want.status || answer["error"] != want.code {
			t.Errorf("case %d answered %d %v, want %d %s", i, status, answer, want.status, want.code)
		}
	}
	if status, answer, _ := laptop.call(http.MethodPost, "/v1/entries", map[string]string{"Idempotency-Key": ref, "Support-Tier": "human"}, []byte(`{"v":1,"secret_notes":"x"}`)); status != 422 || answer["field"] != "secret_notes" {
		t.Errorf("an unknown field answered %d %v", status, answer)
	}
	stranger := &testSupportDevice{t: t, support: support, token: "guess"}
	if status, _ := stranger.post("", ref, sidecar.SupportTierHuman, "", testSupportBody(ref, "Text.")); status != http.StatusUnauthorized {
		t.Errorf("a guessed token answered %d", status)
	}
	if len(support.Messages()) != 0 {
		t.Fatal("a refused message was kept")
	}
	networkId := func() string {
		if status, _ := laptop.post("", ref, sidecar.SupportTierHuman, "", testSupportBody(ref, "Text.")); status != http.StatusCreated {
			t.Fatalf("a good message answered %d", status)
		}
		return support.Messages()[0].NetworkId.String()
	}()
	desk := support.Desk("Rae Fixture")
	if err := desk.Pause(t.Context(), networkId, ""); err != nil {
		t.Fatal(err)
	}
	second := testSupportRef(2)
	if status, answer := laptop.post("", second, sidecar.SupportTierHuman, "", testSupportBody(second, "More.")); status != http.StatusForbidden || answer["error"] != "support_paused" {
		t.Errorf("a paused network's message answered %d %v", status, answer)
	}
	if status, _ := other.post("", second, sidecar.SupportTierHuman, "", testSupportBody(second, "More.")); status != http.StatusCreated {
		t.Errorf("another network's message answered %d", status)
	}
	if status, _, _ := laptop.call(http.MethodDelete, "/v1/entries/100001", nil, nil); status != http.StatusOK || support.Message(ref) != nil {
		t.Errorf("a deleted item answered %d and is still held", status)
	}
	if _, err := desk.Reply(t.Context(), "100001", "Late."); !errors.Is(err, ErrSupportDeskRefused) {
		t.Errorf("a reply to a deleted item: %v", err)
	}
}

// An automatic report is its closed fields alone, and a second of one code joins the first.
func TestFakeSupportReportsCoalesce(t *testing.T) {
	support, laptop, phone, _ := newTestSupport(t, &FakeSupportArgs{})
	report := func(ref string) *sidecar.SupportReportBody {
		return &sidecar.SupportReportBody{
			V: 1, Product: sidecar.SupportProductUrnetwork, ClientRef: ref, Tier: sidecar.SupportTierAuto,
			Report: &sidecar.SupportReportFields{Registry: 1, Component: "daemon", Code: "started", Severity: "info", Occurrences: "1", FirstSeenDay: "2026-11-03"},
			Client: &sidecar.SupportReportClient{Version: "1.2.3", Os: "linux", Arch: "arm64"},
			Sender: &sidecar.SupportBodySender{Person: true}, Disclosure: 1,
		}
	}
	first, second, third := testSupportRef(1), testSupportRef(2), testSupportRef(3)
	if status, answer := laptop.post("", first, sidecar.SupportTierAuto, "", report(first)); status != http.StatusCreated {
		t.Fatalf("a report answered %d %v", status, answer)
	}
	if status, answer := phone.post("", second, sidecar.SupportTierAuto, "", report(second)); status != http.StatusOK || answer["coalesced"] != true || answer["id"] != "100001" {
		t.Fatalf("a second report answered %d %v", status, answer)
	}
	undeclared := report(third)
	undeclared.Report.Code = "made_up"
	if status, answer := laptop.post("", third, sidecar.SupportTierAuto, "", undeclared); status != 422 || answer["field"] != "report.code" {
		t.Fatalf("an undeclared code answered %d %v", status, answer)
	}
	if status, _ := laptop.post("100001", third, sidecar.SupportTierHuman, "", testSupportBody(third, "About that.")); status != http.StatusNotFound {
		t.Fatalf("a follow-up of a report answered %d", status)
	}
	shown, err := support.Desk("Rae Fixture").Show(t.Context(), "100001")
	if err != nil || !strings.Contains(string(shown.Report), "started") || strings.Contains(string(shown.Report), first) || len(shown.Body) != 0 {
		t.Fatalf("the workspace shows a report as %+v, %v", shown, err)
	}
}

// A model reads a message only under terms authorized whole, and only one sent under that disclosure version.
func TestFakeSupportTriageNeedsExactTerms(t *testing.T) {
	support, laptop, _, _ := newTestSupport(t, &FakeSupportArgs{})
	ref := testSupportRef(1)
	if status, _ := laptop.post("", ref, sidecar.SupportTierHuman, "", testSupportBody(ref, "Read me.")); status != http.StatusCreated {
		t.Fatalf("answered %d", status)
	}
	terms := FakeSupportTriageTerms{Provider: "Fixture Models", Account: "acct-1", Endpoint: "https://model.example/v1", Retention: "none", DisclosureVersion: 1}
	support.AuthorizeTriage(terms)
	for i, change := range []func(terms *FakeSupportTriageTerms){
		func(terms *FakeSupportTriageTerms) { terms.Provider = "Other Models" },
		func(terms *FakeSupportTriageTerms) { terms.Account = "acct-2" },
		func(terms *FakeSupportTriageTerms) { terms.Endpoint = "https://other.example/v1" },
		func(terms *FakeSupportTriageTerms) { terms.Retention = "30 days" },
		func(terms *FakeSupportTriageTerms) { terms.DisclosureVersion = 2 },
	} {
		changed := terms
		change(&changed)
		if _, err := support.Triage("100001", changed); !errors.Is(err, ErrFakeSupportTriageUnauthorized) {
			t.Errorf("change %d: %v", i, err)
		}
	}
	newer := terms
	newer.DisclosureVersion = 2
	support.AuthorizeTriage(newer)
	if _, err := support.Triage("100001", newer); !errors.Is(err, ErrFakeSupportTriageUnauthorized) {
		t.Errorf("a message under disclosure 1 was read under 2: %v", err)
	}
	if body, err := support.Triage("100001", terms); err != nil || body.Text != "Read me." || len(support.TriageReads()) != 1 {
		t.Fatalf("the authorized read: %v, %d reads", err, len(support.TriageReads()))
	}
	support.WithdrawTriage(terms)
	if _, err := support.Triage("100001", terms); !errors.Is(err, ErrFakeSupportTriageUnauthorized) {
		t.Errorf("after the terms were withdrawn: %v", err)
	}
}

// A person working from an old list is refused, a repeated write is one write, and the table's gaps are refused.
func TestSupportDeskWritesOverWhatItRead(t *testing.T) {
	support, laptop, _, _ := newTestSupport(t, &FakeSupportArgs{})
	ref := testSupportRef(1)
	laptop.post("", ref, sidecar.SupportTierHuman, "", testSupportBody(ref, "Text."))
	desk := support.Desk("Rae Fixture")
	writeId := testSupportRef(99)
	note := &SupportDeskWrite{ExpectedSeq: 1, Note: "One."}
	for i, isReplayed := range []bool{false, true} {
		if answer, err := desk.Write(t.Context(), "100001", "notes", writeId, note); err != nil || answer.IsReplayed != isReplayed || answer.Seq != 2 {
			t.Fatalf("write %d answered %+v, %v", i, answer, err)
		}
	}
	for _, want := range []struct {
		route string
		write *SupportDeskWrite
		code  string
	}{
		{route: "notes", write: &SupportDeskWrite{ExpectedSeq: 1, Note: "Late."}, code: "stale_or_conflicting_write"},
		{route: "notes", write: &SupportDeskWrite{ExpectedSeq: 2}, code: "invalid_write"},
		{route: "status", write: &SupportDeskWrite{ExpectedSeq: 2, To: "wont_fix"}, code: "invalid_transition"},
		{route: "status", write: &SupportDeskWrite{ExpectedSeq: 2, To: "fixed"}, code: "invalid_transition"},
		{route: "status", write: &SupportDeskWrite{ExpectedSeq: 2, To: "closed", Reason: "bored"}, code: "invalid_transition"},
	} {
		var refusal *SupportDeskError
		if _, err := desk.Write(t.Context(), "100001", want.route, "", want.write); !errors.As(err, &refusal) || refusal.Code != want.code {
			t.Errorf("%s %+v: %v, want %s", want.route, want.write, err, want.code)
		}
	}
	wrong := NewSupportDesk(&SupportDeskArgs{HttpClient: support.HttpClient(), Origin: "https://" + support.Host(), Credential: "bGFwdG9w", Author: "Mallory"})
	if _, err := wrong.List(context.Background(), ""); !errors.Is(err, ErrSupportDeskRefused) {
		t.Errorf("a wrong credential: %v", err)
	}
}
