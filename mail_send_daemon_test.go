//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// mail.check_send, mail.send_result and mail.send (QD-853, owner decision 288) on the dispatcher with no socket, over a
// Sidecar holding an identity and the test's backends: three network methods, none a Confirm one; check_send answering
// a draft's domains as JSON in the root's numbers; send_result answering a known send and refusing an unknown or a
// missing id; the composition's backends taking the call's Sidecar's MailClient (QD-1122), unbound while it binds
// nothing, and end to end over MAIL-M7-17's client world a check by its bound sender and a send's result by its id from
// or/; params read strictly; and mail.send over MAIL-M7-18's send world answering the approval the gate holds it for,
// nothing kept or deposited, then the send_id once a decision passes it.

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A daemon hosting one network's Sidecar, the send methods over backends registered.
type mailSendDaemonTestWorld struct {
	daemon    *Daemon
	sidecar   *Sidecar
	networkId Id
}

func newMailSendDaemonTestWorld(t *testing.T, backends *DaemonMailSendBackends) *mailSendDaemonTestWorld {
	t.Helper()
	sidecar, _, _ := newIdentityTestSidecar(t)
	identity := sidecar.Identity()
	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(identity.NetworkId, withTestRuns(t, sidecar, identity.NetworkId)); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonMailSendMethods(backends) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return &mailSendDaemonTestWorld{daemon: daemon, sidecar: sidecar, networkId: identity.NetworkId}
}

// One control request for method, its params params encoded, or as given where they are a string; its response.
func (self *mailSendDaemonTestWorld) call(t *testing.T, method string, params any) *daemonRpcResponse {
	t.Helper()
	return self.callFrom(t, os.Getpid(), method, params)
}

// call from the process pid, as the socket names it, 0 where it names none.
func (self *mailSendDaemonTestWorld) callFrom(t *testing.T, pid int, method string, params any) *daemonRpcResponse {
	t.Helper()
	request := &daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method}
	switch params := params.(type) {
	case nil:
	case string:
		request.Params = json.RawMessage(params)
	default:
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		request.Params = encoded
	}
	line, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return dispatchTestFrom(self.daemon, DaemonModeControl, string(line), pid)
}

// Fails unless response is a handler's refusal whose text names want.
func testMailSendDaemonRefused(t *testing.T, when string, response *daemonRpcResponse, want error) {
	t.Helper()
	if response.Error == nil || response.Error.Code != DaemonRpcFailed || !strings.Contains(response.Error.Message, want.Error()) {
		t.Errorf("%s: %+v, %s", when, response.Error, response.Result)
	}
}

// Ten methods on a network: six reads, two submissions the gate holds, and a person's two own acts, a cancel and mail
// off, the Confirm ones.
func TestDaemonMailSendMethodsAreReadsAndASubmission(t *testing.T) {
	names := []string{}
	for _, method := range DaemonMailSendMethods(nil) {
		names = append(names, method.Name)
		if !method.Network || method.Confirm != (method.Name == DaemonMethodMailCancelSend || method.Name == DaemonMethodMailDisable) || method.Handler == nil {
			t.Errorf("%s: network %t, confirm %t", method.Name, method.Network, method.Confirm)
		}
	}
	if !slices.Equal(names, []string{"mail.outside_sender", "mail.waiting_sends", "mail.other_receivers", "mail.disable", "mail.check_send", "mail.send_result", "mail.cancel_send", "mail.sends", "mail.agent_send", "mail.send"}) {
		t.Errorf("the methods %v", names)
	}
}

// A thread, a draft's id and its files come from the person's own app alone: a caller under a harness, and one nobody can
// name, is refused with them, and sends without them as before.
func TestDaemonMailSendTakesAThreadAndFilesFromThePerson(t *testing.T) {
	draftId := NewId()
	plain := DaemonMailDraftParams{From: "ann@acme.root.example", To: []string{"a@outside.example"}, Subject: "s", Text: "t"}
	for name, c := range map[string]struct {
		change  func(params *DaemonMailDraftParams)
		harness func(ctx context.Context, call *DaemonCall) bool
		refused bool
	}{
		"a harness's own words":    {change: func(params *DaemonMailDraftParams) {}, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: false},
		"a harness's answer":       {change: func(params *DaemonMailDraftParams) { params.InReplyTo = "a@x.example" }, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: true},
		"a harness's references":   {change: func(params *DaemonMailDraftParams) { params.References = []string{"a@x.example"} }, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: true},
		"a harness's thread":       {change: func(params *DaemonMailDraftParams) { params.ReplySubject = "Lease" }, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: true},
		"a harness's draft":        {change: func(params *DaemonMailDraftParams) { params.DraftId = &draftId }, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: true},
		"a harness's file":         {change: func(params *DaemonMailDraftParams) { params.Files = []*MailDraftFile{{Id: NewId()}} }, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: true},
		"a file of no draft":       {change: func(params *DaemonMailDraftParams) { params.Files = []*MailDraftFile{nil} }, harness: func(ctx context.Context, call *DaemonCall) bool { return true }, refused: true},
		"a caller nobody can name": {change: func(params *DaemonMailDraftParams) { params.InReplyTo = "a@x.example" }, harness: nil, refused: true},
		"the person's thread": {change: func(params *DaemonMailDraftParams) {
			params.InReplyTo, params.References, params.ReplySubject = "b@x.example", []string{"a@x.example"}, "Lease"
		}, harness: func(ctx context.Context, call *DaemonCall) bool { return false }, refused: false},
		"the person's draft's file": {change: func(params *DaemonMailDraftParams) {
			params.DraftId, params.Files = &draftId, []*MailDraftFile{{Id: NewId()}}
		}, harness: func(ctx context.Context, call *DaemonCall) bool { return false }, refused: false},
	} {
		checked, sent := []*MailSendArgs{}, []*MailSendArgs{}
		world := newMailSendDaemonTestWorld(t, &DaemonMailSendBackends{
			UnderHarness: c.harness,
			Check: func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*SmtpSendCheck, error) {
				checked = append(checked, args)
				return &SmtpSendCheck{}, nil
			},
			Send: func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*MailSendResult, error) {
				sent = append(sent, args)
				return &MailSendResult{SendId: NewId()}, nil
			},
		})
		params := plain
		params.Network = world.networkId.String()
		c.change(&params)
		for _, method := range []string{DaemonMethodMailCheckSend, DaemonMethodMailSend} {
			pid, refusal := os.Getpid(), ErrMailSendPersonOnly
			if c.harness == nil {
				// the socket names no process, and mail.send's row refuses such a caller before its handler reads the draft
				if pid = 0; method == DaemonMethodMailSend {
					refusal = ErrDaemonMethodPersonOnly
				}
			}
			response := world.callFrom(t, pid, method, &params)
			if c.refused {
				testMailSendDaemonRefused(t, name+" at "+method, response, refusal)
			} else if response.Error != nil {
				t.Errorf("%s at %s: %s", name, method, response.Error.Message)
			}
		}
		if want := map[bool]int{true: 0, false: 1}[c.refused]; len(checked) != want || len(sent) != want {
			t.Errorf("%s: %d checked and %d sent", name, len(checked), len(sent))
			continue
		}
		if !c.refused && (sent[0].InReplyTo != params.InReplyTo || sent[0].ReplySubject != params.ReplySubject || !slices.Equal(sent[0].References, params.References) || len(sent[0].Files) != len(params.Files)) {
			t.Errorf("%s was sent as %+v", name, sent[0])
		}
	}
}

// check_send hands the draft whole to the check and answers its domains in order, as JSON with the root's numbers and
// the delay in ms; a draft with no From or no recipient, or a field the method does not know, is refused before the
// check runs, and a check that answers nothing is no empty answer.
func TestDaemonMailCheckSendAnswersADraftsDomains(t *testing.T) {
	checked := []*MailSendArgs{}
	answerNothing := false
	world := newMailSendDaemonTestWorld(t, &DaemonMailSendBackends{
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool { return false },
		Check: func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*SmtpSendCheck, error) {
			checked = append(checked, args)
			if answerNothing {
				return nil, nil
			}
			return &SmtpSendCheck{Domains: []*SmtpDomainCheck{
				{Domain: "chunking.example", Mode: SmtpModeBdat, ByteCount: 2048, CapByteCount: 1024, ExpectedDelay: 30 * time.Second, Prediction: SmtpCheckOk, UploadByteCount: 3_000_000},
				nil,
				{Domain: "plain.example", Mode: SmtpModeData, ByteCount: 2048, CapByteCount: 1024, ExpectedDelay: 40 * time.Minute, Prediction: SmtpCheckTooLarge},
				{Domain: "new.example", ByteCount: 2048, Prediction: SmtpCheckUnknown},
			}}, nil
		},
	})
	params := &DaemonMailDraftParams{
		Network:   world.networkId.String(),
		From:      "ann@acme.root.example",
		To:        []string{"a@chunking.example"},
		Cc:        []string{"b@plain.example"},
		Bcc:       []string{"c@new.example"},
		Subject:   "Plans",
		Text:      "Dinner at eight.",
		InReplyTo: "b@x.example", References: []string{"a@x.example"},
	}
	response := world.call(t, DaemonMethodMailCheckSend, params)
	if response.Error != nil {
		t.Fatal(response.Error.Message)
	}
	want := `{"domains":[` +
		`{"domain":"chunking.example","mode":1,"byte_count":2048,"cap_byte_count":1024,"expected_delay_ms":30000,"prediction":1,"upload_byte_count":3000000},` +
		`{"domain":"plain.example","mode":2,"byte_count":2048,"cap_byte_count":1024,"expected_delay_ms":2400000,"prediction":2},` +
		`{"domain":"new.example","mode":0,"byte_count":2048,"cap_byte_count":0,"expected_delay_ms":0,"prediction":3}]}`
	if string(response.Result) != want {
		t.Errorf("the check answered %s", response.Result)
	}
	if len(checked) != 1 || checked[0].From != params.From || !slices.Equal(checked[0].To, params.To) || !slices.Equal(checked[0].Cc, params.Cc) ||
		!slices.Equal(checked[0].Bcc, params.Bcc) || checked[0].Subject != params.Subject || checked[0].Text != params.Text ||
		checked[0].InReplyTo != params.InReplyTo || !slices.Equal(checked[0].References, params.References) {
		t.Fatalf("the check took %+v", checked)
	}

	for name, bad := range map[string]any{
		"no recipient":             &DaemonMailDraftParams{From: "ann@acme.root.example"},
		"no From":                  &DaemonMailDraftParams{To: []string{"a@chunking.example"}},
		"a field it does not know": `{"from":"ann@acme.root.example","to":["a@chunking.example"],"body":"t"}`,
	} {
		testMailSendDaemonRefused(t, name, world.call(t, DaemonMethodMailCheckSend, bad), ErrMailSendInvalid)
	}
	if len(checked) != 1 {
		t.Fatalf("a refused draft reached the check: %d", len(checked))
	}
	answerNothing = true
	testMailSendDaemonRefused(t, "an empty check", world.call(t, DaemonMethodMailCheckSend, params), ErrMailSendUnavailable)
}

// send_result answers a known send's outcomes in order, as JSON in or/'s names and numbers, with no effect key; an
// unknown id is refused naming no id, and no send_id, the zero id or a field the method does not know is refused
// before the read runs.
func TestDaemonMailSendResultAnswersAKnownSendAndRefusesAnUnknownId(t *testing.T) {
	known := NewId()
	read := []Id{}
	updateTime := time.UnixMilli(1_700_000_000_000)
	world := newMailSendDaemonTestWorld(t, &DaemonMailSendBackends{
		Result: func(ctx context.Context, sidecar *Sidecar, sendId Id) (*SmtpSendResult, error) {
			read = append(read, sendId)
			if sendId != known {
				return nil, ErrMailSendUnknown
			}
			return &SmtpSendResult{EffectKey: []byte("synthetic effect key"), Domains: []*SmtpDomainOutcome{
				{Domain: "a.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, TlsLevel: SmtpTlsLevelUnauthenticated, UpdateTime: updateTime},
				{Domain: "b.example", Mode: SmtpModeData, Outcome: SmtpOutcomeDeferred, RetryAfter: 90 * time.Second, UpdateTime: updateTime},
				nil,
				{Domain: "c.example", Outcome: SmtpOutcomeRefused, ReplyCode: 550},
				{Domain: "d.example", Mode: SmtpModeData, Outcome: SmtpOutcomeTooLarge, ByteCount: 2048, CapByteCount: 1024, TlsLevel: SmtpTlsLevelDane},
				{Domain: "e.example", Outcome: SmtpOutcomeDeferred, RetryAfter: 90 * time.Second, DayLimit: &SmtpDayLimit{Key: SmtpDayLimitConnections, Count: 5}},
			}}, nil
		},
	})
	response := world.call(t, DaemonMethodMailSendResult, &DaemonMailSendResultParams{Network: world.networkId.String(), SendId: &known})
	if response.Error != nil {
		t.Fatal(response.Error.Message)
	}
	want := `{"domains":[` +
		`{"domain":"a.example","mode":1,"byte_count":0,"cap_byte_count":0,"outcome":1,"reply_code":0,"retry_after_ms":0,"update_time_ms":1700000000000,"tls_level":4},` +
		`{"domain":"b.example","mode":2,"byte_count":0,"cap_byte_count":0,"outcome":3,"reply_code":0,"retry_after_ms":90000,"update_time_ms":1700000000000,"tls_level":0},` +
		`{"domain":"c.example","mode":0,"byte_count":0,"cap_byte_count":0,"outcome":5,"reply_code":550,"retry_after_ms":0,"update_time_ms":0,"tls_level":0},` +
		`{"domain":"d.example","mode":2,"byte_count":2048,"cap_byte_count":1024,"outcome":4,"reply_code":0,"retry_after_ms":0,"update_time_ms":0,"tls_level":1},` +
		`{"domain":"e.example","mode":0,"byte_count":0,"cap_byte_count":0,"outcome":3,"reply_code":0,"retry_after_ms":90000,"update_time_ms":0,"tls_level":0,` +
		`"day_limit":{"key":"smtp_connections_per_day","count":5}}]}`
	if string(response.Result) != want {
		t.Errorf("the result answered %s", response.Result)
	}

	unknown := NewId()
	refused := world.call(t, DaemonMethodMailSendResult, &DaemonMailSendResultParams{SendId: &unknown})
	testMailSendDaemonRefused(t, "an unknown send", refused, ErrMailSendUnknown)
	if refused.Error != nil && strings.Contains(refused.Error.Message, unknown.String()) {
		t.Error("the refusal names the id")
	}
	if len(read) != 2 || read[1] != unknown {
		t.Fatalf("the reads took %v", read)
	}

	extra, err := json.Marshal(map[string]any{"send_id": known, "extra": 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]any{
		"no send_id":               &DaemonMailSendResultParams{},
		"the zero id":              &DaemonMailSendResultParams{SendId: &Id{}},
		"a field it does not know": string(extra),
	} {
		testMailSendDaemonRefused(t, name, world.call(t, DaemonMethodMailSendResult, bad), ErrMailSendInvalid)
	}
	if len(read) != 2 {
		t.Fatalf("a refused call reached the read: %d", len(read))
	}
}

// With the composition's backends every method takes the call's Sidecar's MailClient, so on a Sidecar whose mail binds
// nothing yet each answers ErrMailUnbound, which an app reads as MAIL_UNAVAILABLE.
func TestDaemonMailMethodsAnswerUnboundOnASidecarWithNoMail(t *testing.T) {
	world := newMailSendDaemonTestWorld(t, nil)
	draft := &DaemonMailDraftParams{From: "ann@acme.root.example", To: []string{"a@outside.example"}, Text: "t"}
	testMailSendDaemonRefused(t, "check_send", world.call(t, DaemonMethodMailCheckSend, draft), ErrMailUnbound)
	sendId := NewId()
	testMailSendDaemonRefused(t, "send_result", world.call(t, DaemonMethodMailSendResult, &DaemonMailSendResultParams{SendId: &sendId}), ErrMailUnbound)
	testMailSendDaemonRefused(t, "sends", world.call(t, DaemonMethodMailSends, &DaemonMailSendsParams{Open: true}), ErrMailUnbound)
	testMailSendDaemonRefused(t, "send", world.call(t, DaemonMethodMailSend, draft), ErrMailUnbound)
}

// sends hands the list its place and answers a page in order, each send with where it stands, its copy as mail.list
// shows one and its outcomes as send_result's JSON; a cursor no page named, or a field the method does not know, is
// refused before the list runs, and a list that answers nothing is no empty page.
func TestDaemonMailSendsAnswersAPageOfSends(t *testing.T) {
	listed := []*MailSendListArgs{}
	sendId, after := NewId(), &MailListCursor{Time: 1_700_000_000_000, Id: NewId()}
	answerNothing := false
	world := newMailSendDaemonTestWorld(t, &DaemonMailSendBackends{
		List: func(ctx context.Context, sidecar *Sidecar, args *MailSendListArgs) (*MailSendPage, error) {
			listed = append(listed, args)
			if answerNothing {
				return nil, nil
			}
			return &MailSendPage{NextCursor: "next", Untold: true, Unreadable: 2, Sends: []*MailSendEntry{
				{
					SendId: &sendId, State: MailSendStateAttention, TimeMillis: 7, Message: &MailInboxMessage{Id: "202611/x", Subject: "Plans", SendId: &sendId},
					Domains: []*SmtpDomainOutcome{{Domain: "c.example", Outcome: SmtpOutcomeRefused, ReplyCode: 550}},
				},
				nil,
				{TimeMillis: 5, Message: &MailInboxMessage{Id: "202611/y", Subject: "Inside"}},
			}}, nil
		},
	})
	params := &DaemonMailSendsParams{Network: world.networkId.String(), Cursor: MailListCursorText(after), Limit: 9}
	response := world.call(t, DaemonMethodMailSends, params)
	if response.Error != nil {
		t.Fatal(response.Error.Message)
	}
	if len(listed) != 1 || listed[0].Open || listed[0].Limit != 9 || listed[0].After == nil || *listed[0].After != *after {
		t.Fatalf("the list took %+v", listed)
	}
	reply := &DaemonMailSendsReply{}
	if err := json.Unmarshal(response.Result, reply); err != nil {
		t.Fatal(err)
	}
	if len(reply.Sends) != 2 || reply.NextCursor != "next" || !reply.Untold || reply.More || reply.Unreadable != 2 {
		t.Fatalf("sends answered %s", response.Result)
	}
	first, second := reply.Sends[0], reply.Sends[1]
	if first.SendId == nil || *first.SendId != sendId || first.State != "needs_attention" || first.Message.Subject != "Plans" ||
		len(first.Domains) != 1 || first.Domains[0].Outcome != uint32(SmtpOutcomeRefused) || first.Domains[0].ReplyCode != 550 {
		t.Errorf("the first send %+v", first)
	}
	if second.SendId != nil || second.State != "" || second.Message.Subject != "Inside" || !strings.Contains(string(response.Result), `"domains":[]`) {
		t.Errorf("the send with no outcome %+v in %s", second, response.Result)
	}

	testMailSendDaemonRefused(t, "a cursor no page named", world.call(t, DaemonMethodMailSends, &DaemonMailSendsParams{Cursor: "first"}), ErrMailClientInvalid)
	testMailSendDaemonRefused(t, "a field it does not know", world.call(t, DaemonMethodMailSends, `{"folder":"sent"}`), ErrMailSendInvalid)
	if len(listed) != 1 {
		t.Fatalf("a refused call reached the list: %d", len(listed))
	}
	answerNothing = true
	testMailSendDaemonRefused(t, "an empty answer", world.call(t, DaemonMethodMailSends, &DaemonMailSendsParams{Open: true}), ErrMailSendUnavailable)
	if len(listed) != 2 || !listed[1].Open {
		t.Errorf("the open list took %+v", listed)
	}
}

// End to end over the composition's backends, the Sidecar's mail on MAIL-M7-17's client world: check_send is the check
// of the message Send would make by the bound sender, as JSON; a send through the outbox reads queued by its send_id,
// then the outcomes a prover host wrote to or/, as JSON in or/'s numbers; and an id no send of the member has is
// refused as unknown.
func TestDaemonMailReadsOverTheSidecarsMailClient(t *testing.T) {
	mail := newMailSendResultTestWorld(t)
	checker := &testMailSendChecker{}
	binding, _, _ := mail.client.bound()
	copied := *binding
	copied.Sender = checker
	mail.client.Bind(&copied)
	world := newMailSendDaemonTestWorld(t, nil)
	world.sidecar.mail.Store(mail.client)

	check := world.call(t, DaemonMethodMailCheckSend, &DaemonMailDraftParams{
		Network: world.networkId.String(), From: testMailSendFrom, To: []string{testMailIngestRecipient, "someone@outside.example"}, Text: "Dinner at eight.",
	})
	if check.Error != nil {
		t.Fatal(check.Error.Message)
	}
	want := `{"domains":[{"domain":"outside.example","mode":1,"byte_count":1,"cap_byte_count":2,"expected_delay_ms":0,"prediction":1}]}`
	if string(check.Result) != want || len(checker.messages) != 1 || !slices.Equal(checker.messages[0].Recipients, []string{"someone@outside.example"}) {
		t.Errorf("check_send answered %s over %d checks", check.Result, len(checker.messages))
	}

	sent, err := mail.client.Send(context.Background(), testMailSubmitDraft())
	if err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		response := world.call(t, DaemonMethodMailSendResult, &DaemonMailSendResultParams{Network: world.networkId.String(), SendId: &sent.SendId})
		if response.Error != nil {
			t.Fatal(response.Error.Message)
		}
		return string(response.Result)
	}
	queued := read()
	if !strings.Contains(queued, `"domain":"outside.example","mode":0,"byte_count":0,"cap_byte_count":0,"outcome":2`) ||
		!strings.Contains(queued, `"domain":"elsewhere.example","mode":0,"byte_count":0,"cap_byte_count":0,"outcome":2`) {
		t.Errorf("before any host send_result answered %s", queued)
	}
	updateTime := time.UnixMilli(1_700_000_000_000)
	mail.writeOutcomes(sent.EffectKey,
		&SmtpDomainOutcome{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: updateTime, TlsLevel: SmtpTlsLevelDane},
		&SmtpDomainOutcome{Domain: "elsewhere.example", Outcome: SmtpOutcomeRefused, ReplyCode: 550, UpdateTime: updateTime},
	)
	want = `{"domains":[` +
		`{"domain":"outside.example","mode":1,"byte_count":0,"cap_byte_count":0,"outcome":1,"reply_code":0,"retry_after_ms":0,"update_time_ms":1700000000000,"tls_level":1},` +
		`{"domain":"elsewhere.example","mode":0,"byte_count":0,"cap_byte_count":0,"outcome":5,"reply_code":550,"retry_after_ms":0,"update_time_ms":1700000000000,"tls_level":0}]}`
	if got := read(); got != want {
		t.Errorf("send_result answered %s", got)
	}
	unknown := NewId()
	testMailSendDaemonRefused(t, "an unknown send", world.call(t, DaemonMethodMailSendResult, &DaemonMailSendResultParams{SendId: &unknown}), ErrMailSendUnknown)
}

// mail.send of a draft naming an outside recipient answers the approval the gate holds it for, and nothing is kept or
// deposited; once a decision passes it, the same draft answers its send_id and each recipient's outcome. Mail to the
// network's own addresses alone goes at once.
func TestDaemonMailSendWaitsOnTheGateAndSendsNothingWithoutIt(t *testing.T) {
	mail, parts, mailboxId := newMailSendTestWorld(t)
	world := newMailSendDaemonTestWorld(t, &DaemonMailSendBackends{
		Send: func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*MailSendResult, error) {
			return mail.client.SubmitSend(ctx, args)
		},
	})
	params := &DaemonMailDraftParams{
		Network: world.networkId.String(),
		From:    testMailSendFrom,
		To:      []string{testMailIngestRecipient, "someone@outside.example"},
		Bcc:     []string{"hidden@elsewhere.example"},
		Subject: "Plans",
		Text:    "Dinner at eight.",
	}

	testMailSubmitHold(mail.gate, true)
	held := world.call(t, DaemonMethodMailSend, params)
	if held.Error != nil {
		t.Fatal(held.Error.Message)
	}
	if want := `{"approval_id":` + string(mustJsonId(t, evsTestId("pending approval"))) + `}`; string(held.Result) != want {
		t.Fatalf("a held send answered %s", held.Result)
	}
	if len(parts.snapshot()) != 0 || testMailSendRead(t, mail, MailFolderSent, "Plans") != nil {
		t.Fatal("a held send deposited or kept a copy")
	}

	testMailSubmitHold(mail.gate, false)
	defer mail.gate.RegisterEffectLookup(SidecarActionMail, testMailSubmitLookup)()
	sent := world.call(t, DaemonMethodMailSend, params)
	if sent.Error != nil {
		t.Fatal(sent.Error.Message)
	}
	reply := &DaemonMailSendReply{}
	if err := json.Unmarshal(sent.Result, reply); err != nil {
		t.Fatal(err)
	}
	if reply.SendId == nil || reply.ApprovalId != nil || !reply.SentCopy {
		t.Fatalf("a passed send answered %s", sent.Result)
	}
	outcomes := []string{}
	for _, recipient := range reply.Recipients {
		outcomes = append(outcomes, recipient.Address+" "+recipient.Outcome)
	}
	if !slices.Equal(outcomes, []string{
		testMailIngestRecipient + " delivered", "someone@outside.example queued", "hidden@elsewhere.example queued",
	}) {
		t.Fatalf("outcomes %v", outcomes)
	}
	if deposits := parts.snapshot(); len(deposits) != 1 || deposits[0].repoId != mailboxId {
		t.Fatalf("%d deposits", len(deposits))
	}
	if sentCopy := testMailSendRead(t, mail, MailFolderSent, "Plans"); sentCopy == nil || mailEntryId(sentCopy.Entry) != *reply.SendId {
		t.Fatal("the send_id is not the sent copy's")
	}

	testMailSubmitHold(mail.gate, true)
	members := world.call(t, DaemonMethodMailSend, &DaemonMailDraftParams{From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Lunch", Text: "x"})
	membersReply := &DaemonMailSendReply{}
	if members.Error != nil || json.Unmarshal(members.Result, membersReply) != nil || membersReply.SendId == nil || membersReply.ApprovalId != nil {
		t.Fatalf("mail to members answered %+v, %s", members.Error, members.Result)
	}
	if len(parts.snapshot()) != 2 {
		t.Fatal("mail to members waited on the gate")
	}
}

// id as JSON encodes it.
func mustJsonId(t *testing.T, id Id) []byte {
	t.Helper()
	encoded, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A shell can only supply one bounded, ordered batch on its network.
func TestDaemonMailAgentFileParts(t *testing.T) {
	settings := DefaultMailDraftSettings()
	settings.FilesMaxByteCount = 5
	network := NewId()
	for _, change := range []string{"whole", "network", "name", "index", "offset", "length"} {
		upload := &daemonMailUpload{}
		part := &DaemonMailAgentPart{Name: "note.txt", Data: []byte("hel")}
		if err := upload.part(network, part, settings); err != nil {
			t.Fatal(err)
		}
		next := network
		part.Offset = 3
		part.Data = []byte("lo")
		part.Last = true
		switch change {
		case "network":
			next = NewId()
		case "name":
			part.Name = "other.txt"
		case "index":
			part.Index = 1
		case "offset":
			part.Offset = 0
		case "length":
			part.Data = []byte("longer")
		}
		err := upload.part(next, part, settings)
		if change == "whole" {
			if err != nil || !upload.complete || len(upload.files) != 1 || string(upload.files[0]) != "hello" {
				t.Fatal("incomplete upload", err)
			}
		} else if err == nil {
			t.Errorf("accepted different %s", change)
		}
	}
}
