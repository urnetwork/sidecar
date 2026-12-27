//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A conversation's looks at its import's installation.

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// A conversation with an import looks at its installation when a link opens, before each act and before anything is
// shown, however many frames that takes. Once a look fails, nothing more is done or shown.
func TestImportTalkLooksBeforeEachAct(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	list, targets, source, err := core.remoteHarnessListFor(t.Context(), core.CaptureMemberTeamScope, name, Id{})
	if err != nil || len(list.Harnesses) != 1 {
		t.Fatal(list, err)
	}
	looks := 0
	var ended error
	pack := &programImportAttachment{core: core, source: source, target: targets[name], session: devices.agent.run.Id(), look: func(context.Context) error {
		looks++
		return ended
	}}
	step := func(what string, want int) {
		t.Helper()
		if looks != want {
			t.Fatalf("%s: %d looks, not %d", what, looks, want)
		}
		looks = 0
	}
	link, err := pack.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	step("the management link", 1)
	if _, err := link.Agents(t.Context()); err != nil {
		t.Fatal(err)
	}
	step("frames on the management link", 0)
	session, err := pack.open(t.Context(), pack.session)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	step("the session", 1)
	row, err := session.SessionAgent(t.Context())
	if err != nil || row == nil {
		t.Fatal(row, err)
	}
	step("frames on the session", 0)
	pack.binding.AgentId, pack.request.Input, pack.model = row.Id, row.Name, row.Model

	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	view := &harnessRemoteControlView{control: control, id: NewId(), name: name, pack: pack, link: link, session: session, attached: row.Id,
		stop: func() {}, dialogs: map[string]*harnessRemoteDialog{}, questions: map[Id]*HarnessQuestionRequest{}}
	watch := &HarnessRemoteParams{Harness: name, Operation: "watch", Body: json.RawMessage(`{"agents":["` + row.Id.String() + `"],"level":"all"}`)}
	events := &HarnessRemoteParams{Harness: name, Operation: "events", Body: json.RawMessage(`{}`)}
	if _, err := view.call(t.Context(), watch); err != nil {
		t.Fatal(err)
	}
	step("a watch", 1)
	if reply, err := view.call(t.Context(), events); err != nil || len(reply.Events) != 0 {
		t.Fatal(reply, err)
	}
	step("a poll that shows nothing", 0)
	deliver := func() {
		event := NewHarnessUiRequestEvent(&HarnessUiRequest{Id: NewId().String(), Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2})
		event.Seq, event.Agent, event.Enclave = 1, row.Id.String(), name
		view.deliver(session, event)
	}
	deliver()
	if reply, err := view.call(t.Context(), events); err != nil || len(reply.Events) != 1 {
		t.Fatal(reply, err)
	}
	step("a poll that shows an event", 1)

	ended = errors.New("the import was stopped")
	deliver()
	if reply, err := view.call(t.Context(), events); reply != nil || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a conversation that ended shows %+v: %v", reply, err)
	}
	if _, err := view.call(t.Context(), watch); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a conversation that ended watches on: %v", err)
	}
	if _, err := pack.open(t.Context(), pack.session); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a conversation that ended opens again: %v", err)
	}
	step("three refusals", 3)
}
