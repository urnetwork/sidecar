//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An act of deviceId that nothing is known of, since it was away.
func newTestAwayAct(deviceId Id) *harnessOpenAct {
	return &harnessOpenAct{id: NewId(), deviceId: deviceId, evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY}
}

// The person names the request they saw. What the session heard of that device afterwards, and any other device, is still asked about, and a
// standing grant counts again only once nothing is left.
func TestHarnessStopAskingShownIsOfOneRequest(t *testing.T) {
	world := newTestActWorld(t)
	keeper, phoneId, laptopId := world.keeper.(*harnessAgent), world.approval.spend.phone, NewId()
	hear := func(act *harnessOpenAct) {
		t.Helper()
		if err := keeper.carryActs(t.Context(), []*harnessOpenAct{act}); err != nil {
			t.Fatal(err)
		}
	}
	// the newest request, which is the want-th and tells of deviceId
	request := func(want int, deviceId Id) Id {
		t.Helper()
		evsTestAwait(t, "the request that tells of the next device", func() bool { return want <= len(world.requests()) })
		requests := world.requests()
		earlier := approvalEarlierActOf(requests[len(requests)-1].Request)
		if len(requests) != want || earlier == nil || earlier.SidecarId != deviceId {
			t.Fatalf("%d requests, want %d, and the last one tells of %+v", len(requests), want, earlier)
		}
		return requests[len(requests)-1].ApprovalId()
	}
	stop := func(approvalId Id, left ...Id) {
		t.Helper()
		// the answer to the first may have been lost, so the person says it again
		for range 2 {
			if err := keeper.harness.StopAskingAwayShown(t.Context(), approvalId); err != nil {
				t.Fatal(err)
			}
		}
		ids := []Id{}
		for _, act := range keeper.run.openActs.awayActs() {
			ids = append(ids, act.id)
		}
		if !slices.Equal(ids, left) {
			t.Fatalf("%v are still asked about, want %v", ids, left)
		}
	}
	hear(newTestAwayAct(phoneId))
	world.ask("ada@example.test")
	shown := request(1, phoneId)
	later, other := newTestAwayAct(phoneId), newTestAwayAct(laptopId)
	hear(later)
	hear(other)
	if err := keeper.harness.StopAskingAwayShown(t.Context(), NewId()); !errors.Is(err, ErrHarnessAwayNotShown) || len(keeper.run.openActs.awayActs()) != 3 {
		t.Fatalf("a request that nobody filed: %v", err)
	}
	stop(shown, later.id, other.id)
	shown = request(2, laptopId)
	world.wantSent(0, "another device may have done it")
	stop(shown, later.id)
	// the first request says the same as a new one would, so the call waits on it again, and it stands for what came later
	shown = world.requests()[0].ApprovalId()
	evsTestAwait(t, "the phone's later act is asked about", func() bool {
		ids, _ := keeper.run.openActs.shownBy(shown)
		return slices.Contains(ids, later.id)
	})
	world.wantSent(0, "the phone was away once more")
	stop(shown)
	evsTestAwait(t, "the mail goes out under the standing grant", func() bool { return world.sent() == 1 })
	request(2, laptopId)
}

// A person on ur.io, or at another device, tells the session of a device to stop asking, over the link they opened to it.
func TestHarnessStopAskingOnAnotherDevice(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	target, openActs := devices.server.target, &devices.agent.run.openActs
	target.journal, devices.agent.spec, devices.agent.run.harness = newHarnessTestJournal(t), &HarnessAgentSpec{}, target
	shown, later, approvalId := newTestAwayAct(NewId()), newTestAwayAct(NewId()), NewId()
	openActs.add(shown)
	openActs.show(approvalId, []Id{shown.id})
	openActs.add(later)
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	view, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	say := func(ctx context.Context, body string) error {
		_, err := control.Call(ctx, &HarnessRemoteParams{Operation: HarnessRemoteStopAsking, Harness: name, View: view.View, Body: json.RawMessage(body)})
		return err
	}
	body := `{"approval":"` + approvalId.String() + `"}`
	for _, refused := range []string{`null`, `{}`, `{"approval":""}`, `{"approval":"` + NewId().String() + `"}`,
		`{"approval":"` + approvalId.String() + `","agent":"` + devices.agent.id.String() + `"}`} {
		if err := say(t.Context(), refused); !errors.Is(err, ErrHarnessRpcRefused) || len(openActs.awayActs()) != 2 {
			t.Fatalf("%s: %v", refused, err)
		}
	}
	if err := say(harnessCallContext(t.Context(), &HarnessCall{}), body); !errors.Is(err, ErrHarnessRpcRefused) || len(openActs.awayActs()) != 2 {
		t.Fatalf("an agent's call: %v", err)
	}
	for range 2 {
		if err := say(t.Context(), body); err != nil {
			t.Fatal(err)
		}
		if left := openActs.awayActs(); len(left) != 1 || left[0].id != later.id {
			t.Fatalf("%d are still asked about, want the one that the request didn't tell of", len(left))
		}
	}
}

// Another member who may write to an agent here can't end the question, whatever their device sends.
func TestHarnessStopAskingFromAnotherMember(t *testing.T) {
	world, _, sign := testSshRequested(t)
	testHarnessManagementHost(t, world, true)
	openActs, approvalId := &world.agent.run.openActs, NewId()
	act := newTestAwayAct(NewId())
	openActs.add(act)
	openActs.show(approvalId, []Id{act.id})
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
	if err := session.StopAsking(ctx, &HarnessStopAskingCall{Approval: approvalId.String()}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal(err)
	}
	cmd := NewHarnessRpcCommand("sent-anyway", HarnessRpcStopAsking)
	if err := cmd.SetField("approval", approvalId.String()); err != nil {
		t.Fatal(err)
	}
	if response, err := session.call(ctx, cmd, HarnessRpcStopAsking); err == nil && response.Success || len(openActs.awayActs()) != 1 {
		t.Fatalf("%+v, %v", response, err)
	}
}

// A device from before the command says that it doesn't know it, which is told apart from a refusal.
func TestHarnessStopAskingOfAnOlderDevice(t *testing.T) {
	before := NewHarnessRpcCommand("1", "ur_from_later")
	fault := harnessRpcCommandFault(HarnessRpcModeManage, before)
	if err := harnessStopAskingErrorOf(NewHarnessRpcFailure(before.Id, before.Type, fault)); !errors.Is(err, ErrHarnessStopAskingOutdated) {
		t.Fatalf("%q: %v", fault, err)
	}
	if err := harnessStopAskingErrorOf(NewHarnessRpcFailure("1", HarnessRpcStopAsking, harnessRpcManageRefusal)); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal(err)
	}
}
