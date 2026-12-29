//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

// connection_request (oauth_request.go; CONN-M13-10), through the Harness's tool-call path in a service world's run: the
// card is a ui_request of kind connect on the run, which only the person's confirmed answer on this device answers,
// never a run's ui_response; a connected answer holds to the member's connection of the card's service; with no person
// attached, or past RequestWait, the tool answers pending and the card stays answerable; a run has one card waiting and
// three a day; and nothing is shown for arguments the schema, the policy or the member's connections refuse.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A request for the mail feature on the Microsoft connection labeled work.
const testConnectionRequestMail = `{"service":"microsoft","features":["mail"],"connection":"work","reason":"to send the summary as you asked"}`

// One connection_request's end, from a call made on its own goroutine.
type testConnectionRequestReply struct {
	result *sidecar.HarnessToolResult
	err    error
}

// Makes one connection_request with args in world's run on its own goroutine, its end sent once.
func startTestConnectionRequest(ctx context.Context, world *sidecar.ServiceWorldForTest, args string) <-chan testConnectionRequestReply {
	replies := make(chan testConnectionRequestReply, 1)
	go func() {
		result, err := world.Request(ctx, args)
		replies <- testConnectionRequestReply{result: result, err: err}
	}()
	return replies
}

// The end replies carries, failing the test where none comes before ctx ends.
func awaitTestConnectionRequest(t *testing.T, ctx context.Context, replies <-chan testConnectionRequestReply) testConnectionRequestReply {
	t.Helper()
	select {
	case reply := <-replies:
		return reply
	case <-ctx.Done():
		t.Fatal("the request did not end")
		return testConnectionRequestReply{}
	}
}

// The model's answer a request's result holds, failing the test on an error or an answer the model may not trust.
func testConnectionRequestResult(t *testing.T, result *sidecar.HarnessToolResult, err error) *sidecar.ConnectionRequestResult {
	t.Helper()
	if err != nil {
		t.Fatalf("the request: %v", err)
	}
	answer := &sidecar.ConnectionRequestResult{}
	if err := json.Unmarshal(result.Details, answer); err != nil || result.Trust != sidecar.HarnessToolTrusted || result.Text != string(result.Details) ||
		answer.Kind != sidecar.ServiceToolConnectionRequest {
		t.Fatalf("the request answered %s (%v): %v", result.Text, result.Trust, err)
	}
	return answer
}

// The card the next ui event of world's run shows, failing the test where it is no connection_request card.
func nextTestConnectionRequestCard(t *testing.T, ctx context.Context, world *sidecar.ServiceWorldForTest) (*sidecar.HarnessUiRequest, *sidecar.ConnectionRequestCard) {
	t.Helper()
	event := world.NextUiEvent(ctx)
	if event == nil || event.Type != sidecar.HarnessEventUiRequest {
		t.Fatalf("no card was shown: %v", event)
	}
	request := event.UiRequest()
	card := &sidecar.ConnectionRequestCard{}
	if request == nil || request.Method != sidecar.HarnessUiConnect || json.Unmarshal(request.Connect, card) != nil || card.RequestId != request.Id ||
		card.Kind != "request" {
		t.Fatalf("the card %+v", request)
	}
	return request, card
}

// The id and value the next ui event of world's run closes a card with, failing the test where it closes none.
func nextTestConnectionRequestClose(t *testing.T, ctx context.Context, world *sidecar.ServiceWorldForTest) (string, string) {
	t.Helper()
	event := world.NextUiEvent(ctx)
	if event == nil || event.Type != sidecar.HarnessEventUiResponse {
		t.Fatalf("no card was closed: %v", event)
	}
	data, err := event.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	closed := &struct {
		Id    string `json:"id"`
		Value string `json:"value"`
	}{}
	if err := json.Unmarshal(data, closed); err != nil {
		t.Fatal(err)
	}
	return closed.Id, closed.Value
}

// The person's answer, refused with want.
func requireTestConnectionRequestRefused(t *testing.T, ctx context.Context, world *sidecar.ServiceWorldForTest, origin sidecar.SidecarActOrigin, requestId string, answer *sidecar.ConnectionRequestAnswer, want error) {
	t.Helper()
	if err := world.Component.AnswerConnectionRequest(ctx, origin, requestId, answer); !errors.Is(err, want) {
		t.Fatalf("the answer %+v as %v: %v, want %v", answer, origin, err, want)
	}
}

// A request in a tainted run shows the person its card, which says the run is tainted: the service, each feature with
// its words and scopes, and the agent's reason as its claim. A run's ui_response finds no dialog to answer; an answer
// that is not the person's confirmed act, or that names a connection without what the card asked, is refused and the
// card still waits. The person connects Google and answers: the call answers connected with the label, the card closes
// in every view, and the card is answered once.
func TestConnectionRequestOnlyPersonAnswers(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	ctx := testConnectContext(t)
	world := newTestConnectionRequestAttached(t, calls.desktop)
	world.Taint()
	replies := startTestConnectionRequest(ctx, world, testConnectionRequestGoogle)
	request, card := nextTestConnectionRequestCard(t, ctx, world)
	if card.Service != "google" || card.Name != "Google" || len(card.Features) != 1 || card.Features[0].Name != "calendar" ||
		card.Features[0].Words == "" || len(card.Features[0].Scopes) == 0 || card.Connection != "" ||
		card.Reason != "to add the dentist visit to your calendar" || !card.Tainted || !strings.Contains(request.Title, "Google") {
		t.Fatalf("the card %+v", card)
	}

	// the Harness's broker holds no dialog by the card's id, so a run's ui_response, or one over an attach link, answers
	// nothing
	broker := sidecar.NewHarnessUiBroker(&sidecar.HarnessUiBrokerArgs{Emit: func(agentId sidecar.Id, event *sidecar.HarnessEvent) error { return nil }})
	connected := string(sidecar.ConnectionRequestConnected)
	if err := broker.Respond(&sidecar.HarnessUiResponse{Id: request.Id, Value: &connected}); err == nil {
		t.Fatal("a ui_response answered a connection request")
	}
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActUnconfirmed, sidecar.SidecarActMcp, sidecar.SidecarActHook} {
		requireTestConnectionRequestRefused(t, ctx, world, origin, card.RequestId,
			&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestDeclined}, sidecar.ErrConnectionRequestAnswer)
	}
	for _, answer := range []*sidecar.ConnectionRequestAnswer{
		{Answer: sidecar.ConnectionRequestConnected, Label: "work"},
		{Answer: sidecar.ConnectionRequestConnected, Label: "personal"},
		{Answer: sidecar.ConnectionRequestConnected},
		{Answer: "maybe"},
		{Answer: sidecar.ConnectionRequestPending},
	} {
		requireTestConnectionRequestRefused(t, ctx, world, sidecar.SidecarActConfirmed, card.RequestId, answer, sidecar.ErrConnectionRequestAnswer)
	}
	requireTestConnectionRequestRefused(t, ctx, world, sidecar.SidecarActConfirmed, sidecar.NewId().String(),
		&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestDeclined}, sidecar.ErrConnectionRequestNotFound)
	if world.UiEventWaiting() {
		t.Fatal("a refused answer closed the card")
	}

	calls.connectGoogle(calls.desktop, "personal")
	if err := world.Component.AnswerConnectionRequest(ctx, sidecar.SidecarActConfirmed, card.RequestId,
		&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestConnected, Label: "personal"}); err != nil {
		t.Fatal(err)
	}
	reply := awaitTestConnectionRequest(t, ctx, replies)
	answer := testConnectionRequestResult(t, reply.result, reply.err)
	if answer.Status != sidecar.ConnectionRequestConnected || answer.Connection != "personal" {
		t.Fatalf("the request answered %+v", answer)
	}
	if id, value := nextTestConnectionRequestClose(t, ctx, world); id != card.RequestId || value != connected {
		t.Fatalf("the card closed as %s %s", id, value)
	}
	requireTestConnectionRequestRefused(t, ctx, world, sidecar.SidecarActConfirmed, card.RequestId,
		&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestDeclined}, sidecar.ErrConnectionRequestNotFound)
}

// With no person attached the tool answers pending at once and the card stays: the run's next request is rate_limited
// while it waits, and the person's later answer closes it. A run asks three a day, the fourth rate_limited until the day
// passes. With a person attached the call waits RequestWait, answers pending, and the card stays answerable.
func TestConnectionRequestPendingAndLimits(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	ctx := testConnectContext(t)
	settings := sidecar.DefaultOauthSettings()
	world := calls.world
	decline := func(card *sidecar.ConnectionRequestCard) {
		t.Helper()
		if err := world.Component.AnswerConnectionRequest(ctx, sidecar.SidecarActConfirmed, card.RequestId,
			&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestDeclined}); err != nil {
			t.Fatal(err)
		}
		if id, value := nextTestConnectionRequestClose(t, ctx, world); id != card.RequestId || value != string(sidecar.ConnectionRequestDeclined) {
			t.Fatalf("the card closed as %s %s", id, value)
		}
	}
	limited := func(retry bool) {
		t.Helper()
		_, err := world.Request(ctx, testConnectionRequestMail)
		told := &sidecar.ServiceToolError{}
		if !errors.As(err, &told) || told.Code != sidecar.ServiceCodeRateLimited || retry != (0 < told.RetryAfter) {
			t.Fatalf("past a limit: %v", err)
		}
		if world.UiEventWaiting() {
			t.Fatal("a limited request showed a card")
		}
	}

	result, err := world.Request(ctx, testConnectionRequestMail)
	if answer := testConnectionRequestResult(t, result, err); answer.Status != sidecar.ConnectionRequestPending || answer.Connection != "" {
		t.Fatalf("with no person: %+v", answer)
	}
	_, card := nextTestConnectionRequestCard(t, ctx, world)
	if card.Service != "microsoft" || card.Connection != "work" || card.Tainted || len(card.Features) != 1 || card.Features[0].Name != "mail" {
		t.Fatalf("the card %+v", card)
	}
	limited(false)
	decline(card)
	for asked := 1; asked < settings.RunRequestDayMaxCount; asked += 1 {
		result, err := world.Request(ctx, testConnectionRequestMail)
		if answer := testConnectionRequestResult(t, result, err); answer.Status != sidecar.ConnectionRequestPending {
			t.Fatalf("request %d: %+v", asked+1, answer)
		}
		_, card := nextTestConnectionRequestCard(t, ctx, world)
		decline(card)
	}
	limited(true)
	calls.testConnect.world.Advance(settings.RunRequestDayWindow)
	result, err = world.Request(ctx, testConnectionRequestMail)
	if answer := testConnectionRequestResult(t, result, err); answer.Status != sidecar.ConnectionRequestPending {
		t.Fatalf("a day later: %+v", answer)
	}
	nextTestConnectionRequestCard(t, ctx, world)

	attached := newTestConnectionRequestAttached(t, calls.desktop)
	replies := startTestConnectionRequest(ctx, attached, testConnectionRequestMail)
	_, waiting := nextTestConnectionRequestCard(t, ctx, attached)
	calls.testConnect.world.Advance(settings.RequestWait)
	reply := awaitTestConnectionRequest(t, ctx, replies)
	if answer := testConnectionRequestResult(t, reply.result, reply.err); answer.Status != sidecar.ConnectionRequestPending {
		t.Fatalf("past the wait: %+v", answer)
	}
	if attached.UiEventWaiting() {
		t.Fatal("the wait's end closed the card")
	}
	if err := attached.Component.AnswerConnectionRequest(ctx, sidecar.SidecarActConfirmed, waiting.RequestId,
		&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestDisclosureRequired}); err != nil {
		t.Fatal(err)
	}
	if id, value := nextTestConnectionRequestClose(t, ctx, attached); id != waiting.RequestId || value != string(sidecar.ConnectionRequestDisclosureRequired) {
		t.Fatalf("the late answer closed %s %s", id, value)
	}
}

// Arguments the schema refuses, a service the network's policy does not list, and a connection the member does not
// hold of the service are refused before any card is shown, and nothing is counted against the run.
func TestConnectionRequestRefusesBeforeACard(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	ctx := testConnectContext(t)
	settings := sidecar.DefaultOauthSettings()
	world := calls.world
	for _, c := range []struct {
		args string
		code sidecar.ServiceErrorCode
	}{
		{args: `{"service":"google","features":["photos"],"reason":"to see your photos"}`},
		{args: `{"service":"google","features":["calendar","calendar"],"reason":"to read your calendar"}`},
		{args: `{"service":"google","features":[],"reason":"to read your calendar"}`},
		{args: `{"service":"google","features":["calendar"]}`},
		{args: `{"service":"google","features":["calendar"],"reason":"   "}`},
		{args: `{"service":"google","features":["calendar"],"reason":"first line\nsecond line"}`},
		{args: `{"service":"google","features":["calendar"],"reason":"` + strings.Repeat("a", settings.RequestReasonMaxCharacterCount+1) + `"}`},
		{args: `{"service":"google","features":["calendar"],"reason":"to read your calendar","password":"hunter2"}`},
		{args: `{"service":"google","features":"calendar","reason":"to read your calendar"}`},
		{args: `{"service":"dropbox","features":["files"],"reason":"to read your files"}`, code: sidecar.ServiceCodeRefused},
		{args: `{"service":"microsoft","features":["mail"],"connection":"personal","reason":"to send mail"}`, code: sidecar.ServiceCodeNoConnection},
		{args: `{"service":"google","features":["calendar"],"connection":"work","reason":"to read your calendar"}`, code: sidecar.ServiceCodeNoConnection},
	} {
		_, err := world.Request(ctx, c.args)
		if c.code == "" && !errors.Is(err, sidecar.ErrServiceToolArgs) || c.code != "" && sidecar.ServiceErrorCodeOf(err) != c.code {
			t.Errorf("%s: %v", c.args, err)
		}
	}
	calls.setPolicy(&sidecar.AclComputeBlock{Connect: &sidecar.AclComputeConnect{Services: []string{"microsoft"}}})
	if _, err := world.Request(ctx, testConnectionRequestGoogle); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Errorf("a service the policy does not list: %v", err)
	}
	if world.UiEventWaiting() {
		t.Fatal("a refused request showed a card")
	}
	// none of them was counted: the run still asks its three
	calls.setPolicy(nil)
	for asked := 0; asked < settings.RunRequestDayMaxCount; asked += 1 {
		result, err := world.Request(ctx, `{"service":"google","features":["calendar"],"reason":"`+strings.Repeat("a", settings.RequestReasonMaxCharacterCount)+`"}`)
		if answer := testConnectionRequestResult(t, result, err); answer.Status != sidecar.ConnectionRequestPending {
			t.Fatalf("request %d: %+v", asked+1, answer)
		}
		_, card := nextTestConnectionRequestCard(t, ctx, world)
		if err := world.Component.AnswerConnectionRequest(ctx, sidecar.SidecarActConfirmed, card.RequestId,
			&sidecar.ConnectionRequestAnswer{Answer: sidecar.ConnectionRequestDeclined}); err != nil {
			t.Fatal(err)
		}
		nextTestConnectionRequestClose(t, ctx, world)
	}
}

// The tool is §25.9's: its name, description and schema, the reason bounded by settings; R, beside the other tools; and
// registered for the local profile alone, so an enclave's run cannot call it.
func TestConnectionRequestSchemaAndProfile(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	tool := calls.world.RequestTool()
	parameters := `{"type": "object", "required": ["service", "features", "reason"], "properties": {
   "service":    {"type": "string", "description": "a service id, as connections_list names it"},
   "features":   {"type": "array", "minItems": 1, "items": {"type": "string"}, "description": "features of that service, as connections_list names them"},
   "connection": {"type": "string", "description": "a connection's label, to add the features to it"},
   "reason":     {"type": "string", "maxLength": 300, "description": "one sentence on why, shown to the person as your words"}}}`
	var schema, want any
	if err := json.Unmarshal(tool.Schema(), &schema); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(parameters), &want); err != nil {
		t.Fatal(err)
	}
	if tool.Name() != "connection_request" || !reflect.DeepEqual(schema, want) || tool.Tier() != sidecar.HarnessToolTierRead ||
		tool.Mode() != sidecar.HarnessToolParallel || tool.Description() != "Ask the person to connect a service, or to add a feature to a connection, when a task needs it. The person decides on their own device; you learn only whether it was connected and its label. Never ask the person for a password, code or token." {
		t.Fatalf("%s %s %s %s", tool.Description(), tool.Tier(), tool.Mode(), tool.Schema())
	}
	if profiles := sidecar.HarnessToolProfilesForTest("connection_request"); !reflect.DeepEqual(profiles, []sidecar.HarnessProfile{sidecar.HarnessProfileLocal}) {
		t.Fatalf("connection_request serves %v", profiles)
	}
	enclave := sidecar.NewServiceWorldForTest(t, calls.desktop, &sidecar.ServiceWorldArgsForTest{Profile: sidecar.HarnessProfileEnclave})
	if _, err := enclave.Request(testConnectContext(t), testConnectionRequestGoogle); !errors.Is(err, sidecar.ErrHarnessToolOutsideProfile) {
		t.Fatalf("an enclave's run: %v", err)
	}
	if enclave.UiEventWaiting() {
		t.Fatal("an enclave's run showed a card")
	}
}

// Another program's statement may move the network's head before any one of the policy reads an agent's tool makes: the
// list, a call of a service and a request for a connection each wait that moment out at each of them, and answer.
func TestServiceToolsWaitForTheHeadsPolicyAtEachRead(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	calls.api.answer(http.StatusOK, "application/json", `{"id":"1","title":"synthetic note"}`)
	ctx := testConnectContext(t)
	for _, tool := range []struct {
		name string
		run  func(world *sidecar.ServiceWorldForTest) error
	}{
		{name: "the list", run: func(world *sidecar.ServiceWorldForTest) error {
			_, err := world.Call(ctx, sidecar.ServiceToolConnectionsList, `{}`)
			return err
		}},
		{name: "a call", run: func(world *sidecar.ServiceWorldForTest) error {
			_, err := world.Call(ctx, sidecar.ServiceToolCall, `{"connection":"work","method":"GET","path":"/v1.0/me/notes/1"}`)
			return err
		}},
		{name: "a request", run: func(world *sidecar.ServiceWorldForTest) error {
			_, err := world.Request(ctx, testConnectionRequestMail)
			return err
		}},
	} {
		for unread := 1; ; unread += 1 {
			world := sidecar.NewServiceWorldForTest(t, calls.desktop, nil)
			reads := world.MovePolicyAtRead(unread)
			if err := tool.run(world); err != nil {
				t.Errorf("%s whose policy read %d met a statement: %v", tool.name, unread, err)
			}
			if reads() < unread {
				if unread == 1 {
					t.Errorf("%s read no policy", tool.name)
				}
				break
			}
		}
	}
}

// The person's sign-in answers the request it was asked for: the call answers connected with the label and the card closes.
// A sign-in without what the card asks, or for another service, leaves it waiting.
func TestConnectionRequestEndsWithTheSignIn(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	ctx := testConnectContext(t)
	world := newTestConnectionRequestAttached(t, calls.desktop)
	defer world.AnswerSignIns(ctx)()
	replies := startTestConnectionRequest(ctx, world, testConnectionRequestGoogle)
	_, card := nextTestConnectionRequestCard(t, ctx, world)
	calls.connectMicrosoft("office", "mail")
	if world.UiEventWaiting() {
		t.Fatal("a sign-in to another service answered the request")
	}
	calls.connectGoogle(calls.desktop, "personal")
	reply := awaitTestConnectionRequest(t, ctx, replies)
	answer := testConnectionRequestResult(t, reply.result, reply.err)
	if answer.Status != sidecar.ConnectionRequestConnected || answer.Connection != "personal" {
		t.Fatalf("the request answered %+v", answer)
	}
	if id, value := nextTestConnectionRequestClose(t, ctx, world); id != card.RequestId || value != string(sidecar.ConnectionRequestConnected) {
		t.Fatalf("the card closed as %s %s", id, value)
	}
}
