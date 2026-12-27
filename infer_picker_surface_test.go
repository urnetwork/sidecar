//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The picker on ur.io's page (infer_picker_surface.go).

import (
	"encoding/json"
	"errors"
	"testing"
)

// A device whose router lists the fixture manifest's local models and whose person's picks are kept in a vault of its
// own, for the surfaces that read the picker from it.
func newTestPickerSurface(t *testing.T) (*Sidecar, InferRouter) {
	t.Helper()
	router := newTestInferRouterWorld(t, nil).router
	config := newTestMemberConfigWorld(t)
	core := &Sidecar{settings: DefaultSidecarSettings()}
	models := &sidecarModels{sidecar: core, settings: config.settings, infer: config.infer, store: config.store}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: computeInferComponentName}, component: &sidecarInfer{router: router}},
		{registration: &sidecarComputeRegistration{name: sidecarModelsComponentName}, component: models},
	}})
	return core, router
}

// The picker's own first row and another local one, which is no recommendation of the catalog's.
func testPickerLocalRows(t *testing.T, picker *InferPicker) (own string, other string) {
	t.Helper()
	for _, row := range picker.Rows {
		if row.Worker == nil || row.Worker.Kind != InferCatalogKindLocal || row.Disabled != "" || row.Mentor != nil {
			continue
		}
		if row.Own {
			own = row.Id
		} else if other == "" {
			other = row.Id
		}
	}
	if own == "" || other == "" || picker.Rows[0].Id != own {
		t.Fatalf("the picker's local rows: own %q, another %q, first %q", own, other, picker.Rows[0].Id)
	}
	return own, other
}

// PICK-17. ur.io's page reads the Worker's own picker and keeps the person's pick where every device of theirs reads
// it, and a new agent of that type of work runs the pick. Nothing else a page can put in these requests passes.
func TestPageHostPickerAndPick(t *testing.T) {
	core, router := newTestPickerSurface(t)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: router})
	host, err := NewHarnessPageHost(&HarnessPageHostArgs{Harness: world.harness, Port: newHarnessTestPagePort(),
		Picker: core.InferTaskPicker, SetPick: core.SetInferTaskPick})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	read := func() *InferPicker {
		t.Helper()
		picker := &InferPicker{}
		if reply := harnessTestPageCall(t, host, `{"id":"m1","op":"harness_models","task":"chat","all":true}`, picker); !reply.Ok {
			t.Fatalf("harness_models: %+v", reply)
		}
		return picker
	}
	before := read()
	if before.Task != PickerChat || before.Pick != "" {
		t.Fatalf("the picker before a pick: task %q, pick %q", before.Task, before.Pick)
	}
	_, other := testPickerLocalRows(t, before)

	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_pick","task":"chat","combination":"`+other+`"}`, nil); !reply.Ok {
		t.Fatalf("harness_pick: %+v", reply)
	}
	if after := read(); after.Pick != other {
		t.Fatalf("the page's picker shows the pick %q, want %q", after.Pick, other)
	}
	settings, err := core.InferModelsSettings(t.Context())
	if err != nil || settings.Picks[string(PickerChat)] != other {
		t.Fatalf("the person's vault holds %+v, %v", settings, err)
	}
	// a type of work alone is the person's pick for it
	picks := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: router}).harness
	picks.network = &harnessSidecarNetwork{sidecar: core}
	if spec, err := picks.resolveTask(t.Context(), &HarnessAgentSpec{Name: "web", Task: string(PickerChat)}); err != nil || spec.Model != other {
		t.Fatalf("a new chat runs %+v, %v, want the pick %s", spec, err, other)
	}
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","name":"web","task":"files","model":"`+other+`"}`, agent); !reply.Ok || agent.Model != other || !agent.Created {
		t.Fatalf("the page's new agent is %+v, %+v", agent, reply)
	}
	for _, opened := range world.harness.Agents() {
		if task := HarnessAgentTask(opened); task != string(PickerFiles) {
			t.Errorf("the page's agent for files works on %q", task)
		}
	}

	for _, refused := range []struct{ request, code string }{
		{request: `{"id":"r1","op":"harness_models"}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r2","op":"harness_models","task":"poetry"}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r3","op":"harness_models","task":"chat","combination":""}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r4","op":"harness_models","task":"chat","model":"` + other + `"}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r5","op":"harness_pick","task":"chat"}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r6","op":"harness_pick","task":"chat","combination":"","all":true}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r7","op":"harness_pick","task":"chat","combination":"local-not-here-none"}`, code: harnessPageCodeUnavailable},
		{request: `{"id":"r8","op":"harness_pick","task":"chat","combination":"` + other + `+mentor:` + other + `"}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r9","op":"harness_agents","task":"chat"}`, code: harnessPageCodeInvalid},
		// reading a second model's disclosure is no page's to say
		{request: `{"id":"r10","op":"harness_pick","task":"chat","combination":"` + other + `","acknowledged":true}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r12","op":"harness_agent","name":"verse","task":"poetry"}`, code: harnessPageCodeInvalid},
		{request: `{"id":"r11","op":"harness_agent","agent":"` + agent.Agent + `","task":"chat"}`, code: harnessPageCodeInvalid},
	} {
		if reply := harnessTestPageCall(t, host, refused.request, nil); reply.Ok || reply.Code != refused.code {
			t.Errorf("%s answered %+v, want %s", refused.request, reply, refused.code)
		}
	}
	if after := read(); after.Pick != other {
		t.Fatalf("a refused request changed the pick to %q", after.Pick)
	}
	if reply := harnessTestPageCall(t, host, `{"id":"p2","op":"harness_pick","task":"chat","combination":""}`, nil); !reply.Ok {
		t.Fatalf("forget the pick: %+v", reply)
	}
	if after := read(); after.Pick != "" {
		t.Fatalf("the forgotten pick is still %q", after.Pick)
	}
}

// A page whose Worker gives it no picker answers unavailable, never another surface's.
func TestPageHostPickerUnavailable(t *testing.T) {
	host, _ := newHarnessTestPageHost(t, newHarnessTestWorld(t, nil, nil, nil))
	for _, request := range []string{
		`{"id":"m1","op":"harness_models","task":"chat"}`,
		`{"id":"p1","op":"harness_pick","task":"chat","combination":""}`,
	} {
		if reply := harnessTestPageCall(t, host, request, nil); reply.Ok || reply.Code != harnessPageCodeUnavailable {
			t.Errorf("%s answered %+v", request, reply)
		}
	}
}

// PICK-17. The person's other device reads the picker of the host it manages: that host's own local model first and
// that host's pick, never the reading device's. A host with no models of its own refuses.
func TestHarnessRemoteControlModels(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	held, _ := newTestPickerSurface(t)
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	view, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	models := func(body string) (*InferPicker, error) {
		reply, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "models", Harness: name, View: view.View, Body: json.RawMessage(body)})
		if err != nil {
			return nil, err
		}
		return reply.Picker, nil
	}
	if _, err := models(`{"task":"chat","all":true}`); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a host with no models of its own answered %v", err)
	}
	host.harness.network = &harnessSidecarNetwork{sidecar: held}
	picker, err := models(`{"task":"chat","all":true}`)
	if err != nil || picker == nil {
		t.Fatalf("the host's picker: %v", err)
	}
	own, other := testPickerLocalRows(t, picker)
	if err := held.SetInferTaskPick(t.Context(), string(PickerChat), other); err != nil {
		t.Fatal(err)
	}
	if picker, err = models(`{"task":"chat"}`); err != nil || picker.Pick != other || picker.Rows[0].Id != own {
		t.Fatalf("the host's picker after a pick there: %+v, %v", picker, err)
	}
	for _, body := range []string{`{}`, `{"task":"poetry"}`, `{"task":"chat","origin":"person"}`, `{"task":"chat","task":"files"}`} {
		if _, err := models(body); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Errorf("the host answered %s: %v", body, err)
		}
	}
}
