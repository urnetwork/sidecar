//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// A person at one device asks the tuning of another over the link they opened to it. What the tuning says, or why it
// refused, comes back as it was given, and an error's text stays there.
func TestHarnessTuneOnAnotherDevice(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	var handler HarnessTuneHandler
	devices.server.target.tune = func() HarnessTuneHandler { return handler }
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	view, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(body string) (*HarnessTuneReply, error) {
		reply, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: HarnessRemoteTune, Harness: name, View: view.View, Body: json.RawMessage(body)})
		if err != nil {
			return nil, err
		}
		return reply.Tune, nil
	}
	const start = `{"method":"tune.start","params":{"id":"10000000-0000-4000-8000-000000000001","limit":{"nano_usd":8000000000}}}`
	if reply, err := ask(start); err != nil || reply.Refusal != HarnessTuneRefusalNone || reply.Answer != nil {
		t.Fatalf("a device that runs no tuning: %+v, %v", reply, err)
	}
	asked := []*HarnessTuneCall{}
	var answer *HarnessTuneReply
	var failure error
	handler = func(ctx context.Context, call *HarnessTuneCall) (*HarnessTuneReply, error) {
		asked = append(asked, call)
		return answer, failure
	}
	answer = &HarnessTuneReply{Answer: json.RawMessage(`{"revision":3}`)}
	if reply, err := ask(start); err != nil || string(reply.Answer) != `{"revision":3}` || reply.Refusal != "" {
		t.Fatalf("%+v, %v", reply, err)
	}
	if len(asked) != 1 || asked[0].Method != "tune.start" || string(asked[0].Params) != `{"id":"10000000-0000-4000-8000-000000000001","limit":{"nano_usd":8000000000}}` {
		t.Fatalf("%+v", asked)
	}
	answer = &HarnessTuneReply{Refusal: "busy"}
	if reply, err := ask(`{"method":"tune.models"}`); err != nil || reply.Refusal != "busy" || reply.Answer != nil || asked[1].Params != nil {
		t.Fatalf("%+v, %v", reply, err)
	}
	for _, none := range []*HarnessTuneReply{nil, {}, {Answer: json.RawMessage(`{}`), Refusal: "busy"}} {
		answer = none
		if reply, err := ask(start); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("%+v answered %+v, %v", none, reply, err)
		}
	}
	answer, failure = nil, errors.New("the key acme ran out")
	if _, err := ask(start); !errors.Is(err, ErrHarnessRpcRefused) || err.Error() != ErrHarnessRpcRefused.Error() {
		t.Fatal(err)
	}
	count := len(asked)
	for _, body := range []string{`null`, `{}`, `{"method":""}`, `{"method":"tune.start","origin":"person"}`} {
		if _, err := ask(body); !errors.Is(err, ErrHarnessRpcRefused) || len(asked) != count {
			t.Fatalf("%s: %v", body, err)
		}
	}
}

// Another member who may write to an agent here has no part in the tuning, whatever their device sends.
func TestHarnessTuneIsThePersonsAlone(t *testing.T) {
	world, _, sign := testSshRequested(t)
	testHarnessManagementHost(t, world, true)
	asked := false
	world.server.target.tune = func() HarnessTuneHandler {
		asked = true
		return nil
	}
	ctx, conn, _ := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := session.Tune(ctx, &HarnessTuneCall{Method: "tune.models"}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal(err)
	}
	cmd := NewHarnessRpcCommand("sent-anyway", HarnessRpcTune)
	if err := cmd.SetField("method", "tune.models"); err != nil {
		t.Fatal(err)
	}
	if response, err := session.call(ctx, cmd, HarnessRpcTune); err == nil && response.Success || asked {
		t.Fatalf("%+v, %v, asked %v", response, err, asked)
	}
}

// A receiver from before the tuning says that it doesn't know the command, which is told apart from a refusal.
func TestHarnessTuneOfAnOlderDevice(t *testing.T) {
	before := NewHarnessRpcCommand("1", "ur_from_later")
	fault := harnessRpcCommandFault(HarnessRpcModeManage, before)
	if _, err := harnessTuneReplyOf(NewHarnessRpcFailure(before.Id, before.Type, fault)); !errors.Is(err, ErrHarnessTuneOutdated) {
		t.Fatalf("%q: %v", fault, err)
	}
	if _, err := harnessTuneReplyOf(NewHarnessRpcFailure("1", HarnessRpcTune, harnessRpcManageRefusal)); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal(err)
	}
}
