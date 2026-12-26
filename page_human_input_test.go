//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The human input dialog in a browser (page_human_input.go).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// What the agent wrote where the person's password goes.
const testPageHumanStandIn = humanOpen + "ask:password:Site password" + humanClose

// A page's private input over an enrolled browser: its approver world, presence channel, browser and frame port.
type testPageHumanWorld struct {
	*testApproverWorld
	channel *PageApprovalChannel
	browser *testPageBrowser
	port    *harnessTestPagePort
	page    *PageHumanInput
	input   *HumanInput
	views   []*PageHumanInputView
	// what the run's record says of each request, in order
	records chan *HarnessHumanInput
}

// A page with a person at it, their key enrolled where enroll says so, and its channel to the approver's device.
func newTestPageHumanWorld(t *testing.T, enroll bool) *testPageHumanWorld {
	t.Helper()
	world := &testPageHumanWorld{testApproverWorld: newTestApproverWorld(t), browser: newTestPageBrowser(t), port: newHarnessTestPagePort(),
		records: make(chan *HarnessHumanInput, 16)}
	world.channel = newTestPresencePageChannel(t, world.testApproverWorld)
	if enroll {
		enrollTestPageKey(t, world.testApproverWorld, world.channel, world.browser)
	}
	page, err := NewPageHumanInput(&PageHumanInputArgs{Port: world.port,
		Approvals: func() (*PageApprovalChannel, error) { return world.channel, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(page.Close)
	// the world's enrollment is a test authority's, which opens no vault
	page.newInput = func(owner *Sidecar, host HumanInputHost) (*HumanInput, error) {
		settings := DefaultHumanInputSettings()
		settings.Host, settings.DeviceId, settings.Clock = host, owner.currentIdentity().SidecarId, owner.clock
		settings.Record = func(_ context.Context, _ Id, input *HarnessHumanInput) error {
			world.records <- input
			return nil
		}
		return NewHumanInput(settings)
	}
	world.page = page
	if world.input = page.HumanInputFor(world.sidecar); world.input == nil {
		t.Fatal("an enrolled page has no private input")
	}
	if page.HumanInputFor(world.sidecar) != world.input {
		t.Fatal("the same enrollment made a second broker")
	}
	return world
}

// The next view the frame is posted for which wanted holds.
func (self *testPageHumanWorld) await(t *testing.T, wanted func(view *PageHumanInputView) bool) *PageHumanInputView {
	t.Helper()
	guard := time.After(testScaled(60 * time.Second))
	for {
		select {
		case message := <-self.port.messages:
			posted := &struct {
				Kind string              `json:"kind"`
				View *PageHumanInputView `json:"view"`
			}{}
			if err := json.Unmarshal(message, posted); err != nil || posted.Kind != PageHumanInputMessageKind || posted.View == nil {
				t.Fatalf("the frame was posted %s: %v", message, err)
			}
			self.views = append(self.views, posted.View)
			if wanted(posted.View) {
				return posted.View
			}
		case <-guard:
			t.Fatal("the frame was posted no such view")
		}
	}
}

// Whether the view shows a dialog that still waits for its person.
func testPageHumanAsking(view *PageHumanInputView) bool {
	return view.Dialog != nil && view.Dialog.State == PageHumanInputStateAsking
}

// The frame's request and the page Worker's reply.
func (self *testPageHumanWorld) call(t *testing.T, request map[string]any) *pageHumanInputReply {
	t.Helper()
	request["id"] = "h1"
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	raw := self.page.HandleJson(t.Context(), encoded)
	reply := &pageHumanInputReply{}
	if err := json.Unmarshal(raw, reply); err != nil || reply.Id != "h1" {
		t.Fatalf("answered %s: %v", raw, err)
	}
	return reply
}

// What a call that asks the person came back with.
type testPageHumanResult struct {
	values *humanValues
	err    error
}

// Starts a call that needs fields' values, as a page's tool does, of a run that read outside content when tainted.
func (self *testPageHumanWorld) resolve(t *testing.T, ctx context.Context, runId Id, tainted bool, fields ...HumanInputField) <-chan testPageHumanResult {
	t.Helper()
	results := make(chan testPageHumanResult, 1)
	request := HumanInputRequest{RunId: runId, AgentId: NewId(), AgentName: "build-helper", Tool: "service_call",
		Task: "Publish the page", Call: "POST https://demo.example/login\n" + testPageHumanStandIn,
		Destination: HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId(), Warning: "Check this host."},
		Tainted:     tainted}
	go func() {
		values, err := self.input.resolve(ctx, request, fields)
		results <- testPageHumanResult{values: values, err: err}
	}()
	return results
}

// The whole path: the frame shows the exact request with no value in it, the person's bytes reach the call only after
// the browser's own key countersigned it on a click, and neither the frame's views nor any reply carries them.
func TestPageHumanInputNeedsTheBrowsersPresence(t *testing.T) {
	world := newTestPageHumanWorld(t, true)
	if !world.input.ready() {
		t.Fatal("a browser that holds a live presence key cannot ask")
	}
	field := HumanInputField{Kind: "password", Label: "Site password"}
	code := HumanInputField{Kind: "code", Label: "Sign-in code"}
	results := world.resolve(t, t.Context(), NewId(), true, field, code)
	view := world.await(t, testPageHumanAsking)
	dialog := view.Dialog
	if dialog.AgentName != "build-helper" || dialog.Task != "Publish the page" || !dialog.Tainted || dialog.Tool != "service_call" ||
		dialog.Call != "POST https://demo.example/login\n"+testPageHumanStandIn ||
		dialog.Destination.Origin != "https://demo.example:443" || dialog.Destination.Warning == "" || dialog.NotAfterMs == 0 {
		t.Fatalf("the dialog: %+v", dialog)
	}
	if len(dialog.Fields) != 2 || dialog.Fields[0].CanUseForRun || !dialog.Fields[0].CanSave || dialog.Fields[1].CanUseForRun || dialog.Fields[1].CanSave {
		t.Fatalf("the fields: %+v", dialog.Fields)
	}
	if late := world.call(t, map[string]any{"op": PageHumanInputOpView}); !late.Ok || late.HumanInput.Dialog == nil || late.HumanInput.Dialog.Request != dialog.Request {
		t.Fatalf("a frame that reads late: %+v", late)
	}
	secret, digits := "synthetic-page-secret", "493201"
	answers := []map[string]any{{"value": []byte(secret)}, {"value": []byte(digits)}}
	for name, request := range map[string]map[string]any{
		"another dialog":      {"op": PageHumanInputOpAnswer, "request": NewId().String(), "answers": answers},
		"a missing field":     {"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": answers[:1]},
		"an empty field":      {"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": []map[string]any{{}, {}}},
		"a code kept for use": {"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": []map[string]any{answers[0], {"value": []byte(digits), "use": HumanInputUseRun}}},
		"a tainted run's use": {"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": []map[string]any{{"value": []byte(secret), "use": HumanInputUseRun}, answers[1]}},
		"another field":       {"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": answers, "confirmed": true},
	} {
		if reply := world.call(t, request); reply.Ok || reply.PresenceStep != nil ||
			reply.Code != pageHumanInputCodeInvalid && reply.Code != pageHumanInputCodeChanged {
			t.Errorf("%s: %+v", name, reply)
		}
	}
	world.browser.operations = nil
	submitted := world.call(t, map[string]any{"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": answers})
	if !submitted.Ok || submitted.PresenceStep == nil || submitted.PresenceStep.Ceremony == nil ||
		submitted.PresenceStep.Ceremony.Operation != PagePresenceDecide {
		t.Fatalf("submit asked no presence: %+v", submitted)
	}
	select {
	case result := <-results:
		t.Fatalf("the call went on before the person's presence: %v", result.err)
	default:
	}
	if again := world.call(t, map[string]any{"op": PageHumanInputOpAnswer, "request": dialog.Request, "answers": answers}); again.Ok {
		t.Fatal("one dialog took two answers")
	}
	if step, err := world.browser.complete(world.channel, submitted.PresenceStep); err != nil || !step.Done {
		t.Fatalf("the ceremony: %+v %v", step, err)
	}
	result := <-results
	if result.err != nil {
		t.Fatal(result.err)
	}
	defer result.values.close()
	if string(result.values.byField[field]) != secret || string(result.values.byField[code]) != digits {
		t.Fatal("the call did not get what the person typed")
	}
	if !slices.Equal(world.browser.operations, []string{PagePresenceDecide}) || world.decisionCount() != 0 {
		t.Fatalf("ceremonies %v, decisions %d", world.browser.operations, world.decisionCount())
	}
	world.await(t, func(view *PageHumanInputView) bool { return view.Dialog == nil && view.Waiting == 0 })
	posted, err := json.Marshal(world.views)
	if err != nil || strings.Contains(string(posted), secret) || strings.Contains(string(posted), digits) {
		t.Fatal("a value was posted to the frame")
	}
	for i := 1; i < len(world.views); i += 1 {
		if world.views[i].Revision <= world.views[i-1].Revision {
			t.Fatal("the views' revisions do not rise")
		}
	}
}

// The dialog offers to keep a value for the run only where the answer may: in a run that read no outside content (§37.18).
func TestPageHumanInputKeepsAValueForAnUntaintedRun(t *testing.T) {
	world := newTestPageHumanWorld(t, true)
	field := HumanInputField{Kind: "password", Label: "Site password"}
	runId, secret := NewId(), "synthetic-page-secret"
	results := world.resolve(t, t.Context(), runId, false, field)
	dialog := world.await(t, testPageHumanAsking).Dialog
	if dialog.Tainted || len(dialog.Fields) != 1 || !dialog.Fields[0].CanUseForRun {
		t.Fatalf("the dialog: %+v", dialog)
	}
	submitted := world.call(t, map[string]any{"op": PageHumanInputOpAnswer, "request": dialog.Request,
		"answers": []map[string]any{{"value": []byte(secret), "use": HumanInputUseRun}}})
	if !submitted.Ok || submitted.PresenceStep == nil {
		t.Fatalf("submit asked no presence: %+v", submitted)
	}
	if step, err := world.browser.complete(world.channel, submitted.PresenceStep); err != nil || !step.Done {
		t.Fatalf("the ceremony: %+v %v", step, err)
	}
	result := <-results
	if result.err != nil {
		t.Fatal(result.err)
	}
	defer result.values.close()
	if string(result.values.byField[field]) != secret {
		t.Fatal("the call did not get what the person typed")
	}
}

// A decline fails its own call and supplies nothing; a second call waits its turn behind the first, and its dialog is then
// its own.
func TestPageHumanInputDeclinesOneCall(t *testing.T) {
	world := newTestPageHumanWorld(t, true)
	field := HumanInputField{Kind: "password", Label: "Site password"}
	first := world.resolve(t, t.Context(), NewId(), true, field)
	shown := world.await(t, testPageHumanAsking)
	second := world.resolve(t, t.Context(), NewId(), true, field)
	waiting := world.await(t, func(view *PageHumanInputView) bool { return view.Waiting == 2 })
	if waiting.Dialog == nil || waiting.Dialog.Request != shown.Dialog.Request {
		t.Fatalf("a second call replaced the dialog: %+v", waiting)
	}
	if reply := world.call(t, map[string]any{"op": PageHumanInputOpDecline, "request": shown.Dialog.Request}); !reply.Ok {
		t.Fatalf("decline: %+v", reply)
	}
	if result := <-first; !errors.Is(result.err, ErrHumanInputDeclined) {
		t.Fatalf("the declined call: %v", result.err)
	}
	next := world.await(t, func(view *PageHumanInputView) bool {
		return testPageHumanAsking(view) && view.Dialog.Request != shown.Dialog.Request
	})
	if reply := world.call(t, map[string]any{"op": PageHumanInputOpDecline, "request": shown.Dialog.Request}); reply.Ok || reply.Code != pageHumanInputCodeChanged {
		t.Fatalf("the closed dialog declined the next: %+v", reply)
	}
	if reply := world.call(t, map[string]any{"op": PageHumanInputOpDecline, "request": next.Dialog.Request}); !reply.Ok {
		t.Fatalf("decline the second: %+v", reply)
	}
	if result := <-second; !errors.Is(result.err, ErrHumanInputDeclined) || result.values != nil {
		t.Fatalf("the second declined call: %+v", result)
	}
}

// A ceremony that fails sends nothing and declines nothing (§37.15): the dialog asks again, however often, and takes the
// next answer. Cancel alone declines, and wins over a ceremony still under way, whose answer then signs nothing.
func TestPageHumanInputAsksAgainAfterAFailedCeremony(t *testing.T) {
	world := newTestPageHumanWorld(t, true)
	field := HumanInputField{Kind: "password", Label: "Site password"}
	runId := NewId()
	submit := func(request string, value string) *PagePresenceStep {
		t.Helper()
		reply := world.call(t, map[string]any{"op": PageHumanInputOpAnswer, "request": request,
			"answers": []map[string]any{{"value": []byte(value)}}})
		if !reply.Ok || reply.PresenceStep == nil || reply.PresenceStep.Ceremony == nil {
			t.Fatalf("submit: %+v", reply)
		}
		return reply.PresenceStep
	}
	results := world.resolve(t, t.Context(), runId, true, field)
	dialog := world.await(t, testPageHumanAsking).Dialog
	if dialog.Unconfirmed {
		t.Fatal("a new dialog says an answer was not confirmed")
	}
	// past the declines after which a run stops asking
	for try := range DefaultHumanInputSettings().DeclineCount + 1 {
		step := submit(dialog.Request, "synthetic-first-secret")
		if err := world.channel.CancelPresence(t.Context(), step.SessionId); err != nil {
			t.Fatal(err)
		}
		again := world.await(t, func(view *PageHumanInputView) bool { return testPageHumanAsking(view) && view.Dialog.Unconfirmed })
		if again.Dialog.Request != dialog.Request || again.Waiting != 1 {
			t.Fatalf("after failed ceremony %d the frame shows %+v", try, again)
		}
	}
	select {
	case result := <-results:
		t.Fatalf("a failed ceremony ended the call: %v", result.err)
	default:
	}
	if step, err := world.browser.complete(world.channel, submit(dialog.Request, "synthetic-second-secret")); err != nil || !step.Done {
		t.Fatalf("the ceremony: %+v %v", step, err)
	}
	result := <-results
	if result.err != nil || string(result.values.byField[field]) != "synthetic-second-secret" {
		t.Fatalf("the confirmed answer did not reach its call: %v", result.err)
	}
	result.values.close()

	results = world.resolve(t, t.Context(), runId, true, field)
	dialog = world.await(t, func(view *PageHumanInputView) bool {
		return testPageHumanAsking(view) && view.Dialog.Request != dialog.Request
	}).Dialog
	step := submit(dialog.Request, "synthetic-third-secret")
	decline := map[string]any{"op": PageHumanInputOpDecline, "request": dialog.Request}
	if reply := world.call(t, decline); !reply.Ok {
		t.Fatalf("Cancel over a ceremony: %+v", reply)
	}
	if result := <-results; !errors.Is(result.err, ErrHumanInputDeclined) || result.values != nil {
		t.Fatalf("a call cancelled over its ceremony: %+v", result)
	}
	// one record a call: the ceremony that failed left none, and Cancel is the person's own decline
	answered, declined := <-world.records, <-world.records
	if answered.State != HarnessHumanInputAnswered || declined.State != HarnessHumanInputDeclined || declined.Why != harnessHumanWhyDeclined || len(world.records) != 0 {
		t.Fatalf("the record says %+v, then %+v, and %d more", answered, declined, len(world.records))
	}
	if _, err := world.browser.complete(world.channel, step); err == nil {
		t.Fatal("the ceremony of a cancelled call went on")
	}
	if reply := world.call(t, decline); reply.Ok || reply.Code != pageHumanInputCodeChanged {
		t.Fatalf("a second Cancel: %+v", reply)
	}
}

// What ends without the person is no decline of theirs (§37.17): the page's end, and the end of this device's own
// standing, each with a dialog open. The values its runs held go with the enrollment.
func TestPageHumanInputEndsWithItsDevice(t *testing.T) {
	field := HumanInputField{Kind: "password", Label: "Site password"}
	for name, end := range map[string]func(world *testPageHumanWorld){
		"the page closed": func(world *testPageHumanWorld) { world.page.Close() },
		"the device was revoked": func(world *testPageHumanWorld) {
			world.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventState, State: SidecarStateRevoked})
		},
	} {
		world := newTestPageHumanWorld(t, true)
		runId := NewId()
		results := world.resolve(t, t.Context(), runId, true, field)
		world.await(t, testPageHumanAsking)
		// what the person sees of a device that only went offline does not change
		world.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventState, State: SidecarStateOffline})
		if view := world.call(t, map[string]any{"op": PageHumanInputOpView}); view.HumanInput.Dialog == nil {
			t.Fatalf("%s: an offline page closed the dialog", name)
		}
		end(world)
		select {
		case result := <-results:
			if result.err == nil || result.values != nil {
				t.Fatalf("%s: %+v", name, result)
			}
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("%s: the call still waits for its person", name)
		}
		if record := <-world.records; record.State != HarnessHumanInputDeclined || record.Why != harnessHumanWhyEnded {
			t.Fatalf("%s: the record says %s, %q", name, record.State, record.Why)
		}
		world.await(t, func(view *PageHumanInputView) bool { return view.Dialog == nil && view.Waiting == 0 })
	}

	for name, end := range map[string]func(world *testPageHumanWorld){
		"the page closed": func(world *testPageHumanWorld) { world.page.Close() },
		"the device enrolled anew": func(world *testPageHumanWorld) {
			func() {
				world.sidecar.stateLock.Lock()
				defer world.sidecar.stateLock.Unlock()
				world.sidecar.identity = world.sidecar.identity.clone()
				world.sidecar.identity.Generation += 1
			}()
			if input := world.page.HumanInputFor(world.sidecar); input == nil || input == world.input {
				t.Fatal("a new enrollment took over the last one's broker")
			}
		},
	} {
		world := newTestPageHumanWorld(t, true)
		runId := NewId()
		results := world.resolve(t, t.Context(), runId, false, field)
		dialog := world.await(t, testPageHumanAsking).Dialog
		submitted := world.call(t, map[string]any{"op": PageHumanInputOpAnswer, "request": dialog.Request,
			"answers": []map[string]any{{"value": []byte("synthetic-page-secret"), "use": HumanInputUseRun}}})
		if step, err := world.browser.complete(world.channel, submitted.PresenceStep); err != nil || !step.Done {
			t.Fatalf("the ceremony: %+v %v", step, err)
		}
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		result.values.close()
		held := func() []*humanInputHeld {
			world.input.stateLock.Lock()
			defer world.input.stateLock.Unlock()
			kept := []*humanInputHeld{}
			for _, run := range world.input.runs {
				for _, value := range run.held {
					kept = append(kept, value)
				}
			}
			return kept
		}
		kept := held()
		if len(kept) != 1 {
			t.Fatalf("the run holds %d values", len(kept))
		}
		end(world)
		if len(held()) != 0 || slices.ContainsFunc(kept[0].sealed, func(value byte) bool { return value != 0 }) {
			t.Fatalf("%s: the run's value is still held", name)
		}
	}
}

// No dialog opens where this browser cannot confirm it: with no presence key, or once the page lost its standing. A
// page that closes ends what waits, supplying nothing.
func TestPageHumanInputNotReadyOpensNoDialog(t *testing.T) {
	world := newTestPageHumanWorld(t, false)
	if world.input.ready() {
		t.Fatal("a browser with no presence key says it can ask")
	}
	if _, err := NewPageHumanInput(&PageHumanInputArgs{Port: world.port}); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatalf("private input with no approval channel: %v", err)
	}

	world = newTestPageHumanWorld(t, true)
	field := HumanInputField{Kind: "password", Label: "Site password"}
	results := world.resolve(t, t.Context(), NewId(), true, field)
	shown := world.await(t, testPageHumanAsking)
	// another ceremony of the page's holds its one session, so the dialog stays for another try
	status, err := world.channel.PresenceStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	step, err := world.channel.EnrollPresence(t.Context(), status.Confirmation)
	if err != nil {
		t.Fatal(err)
	}
	answer := map[string]any{"op": PageHumanInputOpAnswer, "request": shown.Dialog.Request,
		"answers": []map[string]any{{"value": []byte("synthetic-page-secret")}}}
	if reply := world.call(t, answer); reply.Ok || reply.Code != pageHumanInputCodeUnavailable {
		t.Fatalf("an answer beside another ceremony: %+v", reply)
	}
	if view := world.call(t, map[string]any{"op": PageHumanInputOpView}); view.HumanInput.Dialog == nil || view.HumanInput.Dialog.State != PageHumanInputStateAsking {
		t.Fatalf("the dialog did not stay: %+v", view.HumanInput)
	}
	if err := world.channel.CancelPresence(t.Context(), step.SessionId); err != nil {
		t.Fatal(err)
	}
	world.page.Close()
	if result := <-results; result.err == nil || result.values != nil {
		t.Fatalf("a closed page supplied a value: %+v", result)
	}
	if world.input.ready() || world.page.HumanInputFor(world.sidecar) != nil {
		t.Fatal("a closed page still asks")
	}
}
