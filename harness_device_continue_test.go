//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise QD-1415 resolution, local consent, refusal and durable replay
// on synthetic registrations and the real management codec.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A spelling can identify only one canonical device in the current roster.
func TestHarnessDeviceSelector(t *testing.T) {
	a, b := NewId(), NewId()
	first := &RemoteHarnessView{Id: "device:" + a.String(), Name: "desk", Kind: "device"}
	second := &RemoteHarnessView{Id: "device:" + b.String(), Name: "lab", Kind: "device"}
	rows := []*RemoteHarnessView{first, second}
	for _, sample := range []struct {
		selector string
		id       Id
	}{
		{selector: "desk", id: a}, {selector: b.String(), id: b}, {selector: ToolIdDigits(b.String()), id: b}, {selector: strings.ToUpper(a.String()), id: a},
		{selector: "desk "}, {selector: ""}, {selector: b.String()[:8]}, {selector: "device:" + a.String()}, {selector: "unknown"},
	} {
		id, err := harnessChooseDevice(rows, sample.selector)
		if id != sample.id || (err == nil) != (sample.id != (Id{})) {
			t.Fatalf("selector %q returned %s %v", sample.selector, id, err)
		}
	}
	second.Name = "desk"
	if _, err := harnessChooseDevice(rows, "desk"); err == nil {
		t.Fatal("ambiguous name")
	}
	second.Name = a.String()
	for _, selector := range []string{a.String(), ToolIdDigits(a.String())} {
		if _, err := harnessChooseDevice(rows, selector); err == nil {
			t.Fatal("id and name collision")
		}
	}
	second.Kind = "enclave"
	if _, err := harnessChooseDevice(rows, b.String()); err == nil {
		t.Fatal("another role")
	}
}

// The real signed roster resolves once without dialing, excludes stale
// observations, then opens only the confirmed device on its private link.
func TestHarnessDeviceControl(t *testing.T) {
	core, _, name, count, _ := testHarnessRemoteControl(t)
	ctx := t.Context()
	blocked := false
	server := newHarnessDaemonRemote(func(_ context.Context, call *DaemonCall) bool { return call.Confirmed && !blocked }, nil, nil)
	testHarnessDaemonLinks(server)
	read := server.deviceReadMethod(&harnessDaemonSource{underHarness: func(context.Context, *DaemonCall) bool { return blocked }})
	write := server.method()
	done := make(chan struct{})
	defer close(done)
	call := &DaemonCall{Sidecar: core, Network: "example", NetworkId: *core.NetworkId(), SessionDone: done, Hello: &DaemonHello{PeerPid: 12, Mode: DaemonModeControl}}
	raw := strings.TrimPrefix(name, "device:")
	request := &HarnessDeviceRequest{Selector: raw}
	run := func(method *DaemonMethod, operation string) (any, error) {
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		call.Params, err = json.Marshal(&HarnessRemoteParams{Network: call.Network, Operation: operation, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		return method.Handler(ctx, call)
	}
	value, err := run(read, HarnessDeviceSelect)
	if err != nil || count.Load() != 0 {
		t.Fatal("preview", err, count.Load())
	}
	target := *value.(*HarnessDeviceTarget)
	if target.Device.String() != raw {
		t.Fatal("wrong identity")
	}
	list, err := run(read, HarnessDeviceList)
	if err != nil || len(list.(*RemoteHarnessList).Harnesses) != 1 || list.(*RemoteHarnessList).Harnesses[0].Id != name || count.Load() != 0 {
		t.Fatal("roster", err)
	}
	request.Target = &target
	if _, err := run(read, HarnessDeviceManage); err == nil {
		t.Fatal("management through preview")
	}
	if _, err := run(write, HarnessDeviceManage); err == nil {
		t.Fatal("unconfirmed management")
	}
	call.Confirmed = true
	blocked = true
	if _, err := run(write, HarnessDeviceManage); err == nil {
		t.Fatal("run caller")
	}
	blocked = false
	saved := target
	target.Caller = NewId()
	if _, err := run(write, HarnessDeviceManage); err == nil || count.Load() != 0 {
		t.Fatal("caller substitution")
	}
	target = saved
	if _, err := run(write, HarnessDeviceManage); err == nil || count.Load() != 0 {
		t.Fatal("reused interrupted decision")
	}
	call.Confirmed = false
	request.Target = nil
	if _, err := run(read, HarnessDeviceSelect); err != nil {
		t.Fatal("fresh preview", err)
	}
	request.Target = &target
	call.Confirmed = true
	foreign := make(chan struct{})
	defer close(foreign)
	call.SessionDone = foreign
	if _, err := run(write, HarnessDeviceManage); err == nil || count.Load() != 0 {
		t.Fatal("cross-session decision")
	}
	call.SessionDone = done
	view, err := run(write, HarnessDeviceManage)
	if err != nil || view.(*HarnessRemoteReply).View == "" || count.Load() != 1 {
		t.Fatal("confirmed view", err, count.Load())
	}
	if _, err := run(write, HarnessDeviceManage); err == nil || count.Load() != 1 {
		t.Fatal("replayed view")
	}
	request.Target = nil
	if _, err := run(read, HarnessDeviceSelect); err == nil {
		t.Fatal("confirmed preview")
	}
	call.Confirmed = false
	request.Live = true
	// a link of its own: the person's permission is for their connection's views alone
	if list, err := run(read, HarnessDeviceList); err != nil || !list.(*RemoteHarnessList).Harnesses[0].Live || count.Load() != 2 {
		t.Fatal("restricted live read", err)
	}
}

// No nested caller scope can be smuggled into the preview or a selector.
func TestHarnessDeviceRejectsMixed(t *testing.T) {
	for _, body := range []string{
		`{"selector":"desk","selector":"lab"}`, `{"selector":"desk","target":null}`,
		`{"selector":"desk","spec":{"run":null}}`, `{"selector":"desk","grant":"admin"}`,
		`{"selector":"desk","live":true}`, `{"Selector":"desk"}`,
	} {
		if _, err := harnessDeviceRequest(&HarnessRemoteParams{Operation: HarnessDeviceSelect, Body: json.RawMessage(body)}); err == nil {
			t.Fatal(body)
		}
	}
}

// A projected plan binds the complete device identity and marks. Only
// the sender's local catalog bit is ignored by the receiver.
func TestHarnessDeviceReviewStamp(t *testing.T) {
	review := HarnessDeviceReview{Target: HarnessDeviceTarget{Network: NewId(), Member: NewId(), Caller: NewId(), Device: NewId(), Name: "desk"},
		ConfirmationId: NewId(), AgentName: "writer", Plan: SessionContinuePlan{Act: SessionContinueActContinue, AgentId: NewId(),
			RunId: NewId(), NodeId: NewId(), EntryId: NewId(), Model: "synthetic", Private: true, Tainted: true}}
	stamp, err := review.stamp()
	if err != nil {
		t.Fatal(err)
	}
	review.Plan.PreviousModelHere = true
	if second, err := review.stamp(); err != nil || second != stamp {
		t.Fatal("catalog divergence")
	}
	cmd, err := harnessContinueSelectors(stamp, review.Plan, review.AgentName)
	if err != nil {
		t.Fatal(err)
	}
	data, err := cmd.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"id":"ignored"`, `"origin":"ignored","origin":"person"`, `"model":"other"`} {
		duplicate := []byte("{" + field + "," + string(data[1:]))
		if _, _, err := ParseHarnessRpcCommand(duplicate); err == nil {
			t.Fatalf("repeated field %s", field)
		}
	}
	decoded, _, err := ParseHarnessRpcCommand(data)
	if err != nil {
		t.Fatal(err)
	}
	decoded.Origin = &HarnessOrigin{Kind: HarnessOriginPerson}
	if _, _, err := harnessContinuationSpec(decoded); err == nil {
		t.Fatal("legacy enclave endpoint accepted a device review")
	}
	if spec, id, err := harnessReadContinuation(decoded, harnessDeviceContinuePrefix); err != nil || id != review.ConfirmationId || spec.RunId != review.Plan.RunId || spec.Name != review.AgentName {
		t.Fatal("selector mismatch", err)
	}
	for i, edit := range []func(*HarnessDeviceReview){
		func(r *HarnessDeviceReview) { r.Target.Member = NewId() }, func(r *HarnessDeviceReview) { r.Target.Device = NewId() },
		func(r *HarnessDeviceReview) { r.Target.Caller = NewId() }, func(r *HarnessDeviceReview) { r.Target.Network = NewId() },
		func(r *HarnessDeviceReview) { r.Target.Name = "replacement" }, func(r *HarnessDeviceReview) { r.Plan.Private = false },
		func(r *HarnessDeviceReview) { r.Plan.Tainted = false }, func(r *HarnessDeviceReview) { r.Plan.NodeId = NewId() },
		func(r *HarnessDeviceReview) { r.ConfirmationId = NewId() }, func(r *HarnessDeviceReview) { r.Plan.Enclave = &SessionEnclaveReview{} },
	} {
		copy := review
		edit(&copy)
		if changed, err := copy.stamp(); err == nil && changed == stamp {
			t.Fatalf("unchanged review after substitution %d", i)
		}
	}
}

// A start interrupted just after the committed spend must never replay.
func TestHarnessDeviceReviewRestart(t *testing.T) {
	store := newTestAgentsStore()
	id := NewId()
	if err := (&Harness{}).claimDeviceContinuation(store, id); err != nil {
		t.Fatal(err)
	}
	if err := (&Harness{}).claimDeviceContinuation(store, id); !errors.Is(err, ErrSessionEnclaveReplay) {
		t.Fatal("restarted replay", err)
	}
	if err := (&Harness{}).claimDeviceContinuation(nil, id); err == nil {
		t.Fatal("absent replay store")
	}
}
