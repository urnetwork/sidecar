//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A request to manage another person's run, from asking to its end (harness_remote_request.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One owner's device, with the answers the test gives for it.
type testHarnessManagementOwner struct {
	source    *harnessManagementSource
	filed     *harnessManagementFiled
	status    ApprovalStatusState
	until     int64
	landed    bool
	bySession bool
	answer    error
	expires   []time.Time
}

// An owner whose approval is pending, the source over it.
func newTestHarnessManagementOwner() *testHarnessManagementOwner {
	owner := &testHarnessManagementOwner{status: ApprovalStatusPending}
	owner.source = &harnessManagementSource{
		turn:      make(chan struct{}, 1),
		granted:   func() int64 { return owner.until },
		landed:    func([]byte) bool { return owner.landed },
		filed:     func() *harnessManagementFiled { return owner.filed },
		bySession: func() bool { return owner.bySession },
		status: func(context.Context, Id) (*ApprovalStatus, error) {
			return &ApprovalStatus{ApprovalId: owner.filed.approvalId, State: owner.status}, nil
		},
		request: func(ctx context.Context, expires time.Time) error {
			owner.expires = append(owner.expires, expires)
			return owner.answer
		},
	}
	return owner
}

// One request from asking to its end: its owner is asked once however often
// the person looks or asks again, an approval is spent on the request it
// answers, and only the grant itself reads as granted.
func TestHarnessManagementRequestStands(t *testing.T) {
	owner := newTestHarnessManagementOwner()
	first, second := time.UnixMilli(1_800_000_000_000), time.UnixMilli(1_800_000_900_000)
	stand := func(expires time.Time, state string, requests int) *HarnessManagementRequest {
		t.Helper()
		result, err := owner.source.stand(t.Context(), expires)
		if err != nil {
			t.Fatal(err)
		}
		if result.State != state || len(owner.expires) != requests {
			t.Fatalf("the request reads %+v after %d requests, want %s after %d", result, len(owner.expires), state, requests)
		}
		return result
	}
	stand(time.Time{}, HarnessManagementNone, 0)
	id := testConfigId("approval")
	owner.answer = &ApprovalPendingError{ApprovalId: id}
	if asked := stand(first, HarnessManagementWaiting, 1); asked.ApprovalId != id.String() || asked.ExpiresMs != first.UnixMilli() {
		t.Fatalf("the new request reads %+v", asked)
	}
	owner.filed = &harnessManagementFiled{approvalId: id, expiresMs: first.UnixMilli()}
	stand(time.Time{}, HarnessManagementWaiting, 1)
	if again := stand(second, HarnessManagementWaiting, 1); again.ExpiresMs != first.UnixMilli() {
		t.Fatalf("a request asked again reads %+v", again)
	}
	owner.status, owner.answer = ApprovalStatusApproved, nil
	stand(second, HarnessManagementApproved, 2)
	if !owner.expires[1].Equal(first) {
		t.Fatalf("the approval of %s was spent on %s", first, owner.expires[1])
	}
	owner.status = ApprovalStatusSpent
	stand(second, HarnessManagementApproved, 2)
	owner.until, owner.landed = first.UnixMilli(), true
	if granted := stand(second, HarnessManagementGranted, 2); granted.ExpiresMs != first.UnixMilli() {
		t.Fatalf("the grant reads %+v", granted)
	}
	// its owner takes it back: nothing stands, and asking again is a new request
	owner.until, owner.answer = 0, &ApprovalPendingError{ApprovalId: testConfigId("second approval")}
	stand(time.Time{}, HarnessManagementNone, 2)
	stand(second, HarnessManagementWaiting, 3)
}

// An owner's no stands until the end that was asked for: asking again files
// nothing. A network whose rules let nobody ask says so, and any other failure
// is one.
func TestHarnessManagementRequestRefused(t *testing.T) {
	expires := time.UnixMilli(1_800_000_000_000)
	owner := newTestHarnessManagementOwner()
	for _, over := range []bool{false, true} {
		until := expires.Add(time.Minute).UnixMilli()
		owner.filed, owner.status = &harnessManagementFiled{approvalId: testConfigId("approval"), expiresMs: expires.UnixMilli(), over: over, refusedMs: until}, ApprovalStatusDenied
		if result, err := owner.source.stand(t.Context(), expires.Add(time.Hour)); err != nil || result.State != HarnessManagementRefused || result.ExpiresMs != until || len(owner.expires) != 0 {
			t.Fatalf("a refused request reads %+v, %v after %d requests", result, err, len(owner.expires))
		}
	}
	// nothing but a no outlives the end asked for
	for _, status := range []ApprovalStatusState{ApprovalStatusPending, ApprovalStatusApproved, ApprovalStatusUncertain, ApprovalStatusSpent} {
		owner := newTestHarnessManagementOwner()
		owner.filed, owner.status = &harnessManagementFiled{approvalId: testConfigId("approval"), expiresMs: expires.UnixMilli(), over: true}, status
		if result, err := owner.source.stand(t.Context(), time.Time{}); err != nil || result.State != HarnessManagementNone || len(owner.expires) != 0 {
			t.Fatalf("a request that is %s past its end reads %+v, %v", status, result, err)
		}
	}
	for _, status := range []ApprovalStatusState{ApprovalStatusCancelled, ApprovalStatusExpired} {
		owner := newTestHarnessManagementOwner()
		owner.filed, owner.status = &harnessManagementFiled{approvalId: testConfigId("approval"), expiresMs: expires.UnixMilli()}, status
		if result, err := owner.source.stand(t.Context(), time.Time{}); err != nil || result.State != HarnessManagementNone {
			t.Fatalf("a request that is %s reads %+v, %v", status, result, err)
		}
	}
	for _, test := range []struct {
		answer error
		state  string
	}{
		{answer: fmt.Errorf("%w: no rule", ErrAclGrantFile), state: HarnessManagementNoRule},
		{answer: fmt.Errorf("%w: approval", ErrApprovalDenied), state: HarnessManagementRefused},
	} {
		owner := newTestHarnessManagementOwner()
		owner.answer = test.answer
		if result, err := owner.source.stand(t.Context(), expires); err != nil || result.State != test.state {
			t.Fatalf("%v reads %+v, %v", test.answer, result, err)
		}
	}
	owner = newTestHarnessManagementOwner()
	owner.answer = ErrHarnessRpcRefused
	if result, err := owner.source.stand(t.Context(), expires); !errors.Is(err, ErrHarnessRpcRefused) || result != nil {
		t.Fatalf("a failed request reads %+v, %v", result, err)
	}
}

// Where a device's sessions are asked for one at a time, nothing is asked for
// all of it, with an end or only looked at. What was asked before that is still
// read as it stands.
func TestHarnessManagementAskedBySession(t *testing.T) {
	expires := time.UnixMilli(1_800_000_000_000)
	owner := newTestHarnessManagementOwner()
	owner.bySession = true
	for _, end := range []time.Time{{}, expires} {
		if result, err := owner.source.stand(t.Context(), end); err != nil || result.State != HarnessManagementBySession || result.ApprovalId != "" || len(owner.expires) != 0 {
			t.Fatalf("with the end %s it reads %+v, %v after %d requests", end, result, err, len(owner.expires))
		}
	}
	owner.filed, owner.status = &harnessManagementFiled{approvalId: testConfigId("approval"), expiresMs: expires.UnixMilli(), refusedMs: expires.UnixMilli()}, ApprovalStatusDenied
	if result, err := owner.source.stand(t.Context(), expires); err != nil || result.State != HarnessManagementRefused || len(owner.expires) != 0 {
		t.Fatalf("a refusal from before reads %+v, %v after %d requests", result, err, len(owner.expires))
	}
}

// While one ask is read and filed a second waits for it, and looks for the
// request only then.
func TestHarnessManagementAsksInTurn(t *testing.T) {
	owner := newTestHarnessManagementOwner()
	owner.answer = &ApprovalPendingError{ApprovalId: testConfigId("approval")}
	request := owner.source.request
	owner.source.request = func(ctx context.Context, expires time.Time) error {
		select {
		case owner.source.turn <- struct{}{}:
			t.Error("another ask took its turn before this one was filed")
			<-owner.source.turn
		default:
		}
		return request(ctx, expires)
	}
	expires := time.UnixMilli(1_800_000_000_000)
	owner.source.turn <- struct{}{}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := owner.source.stand(gone, expires); !errors.Is(err, context.Canceled) || len(owner.expires) != 0 {
		t.Fatalf("an ask beside another reads %+v, %v after %d requests", result, err, len(owner.expires))
	}
	<-owner.source.turn
	for range 2 {
		result, err := owner.source.stand(t.Context(), expires)
		if err != nil || result.State != HarnessManagementWaiting || len(owner.expires) != 1 {
			t.Fatalf("the request reads %+v, %v after %d requests", result, err, len(owner.expires))
		}
		owner.filed = &harnessManagementFiled{approvalId: testConfigId("approval"), expiresMs: expires.UnixMilli()}
	}
}

// Only this device's own request for exactly that device, its end ahead, is
// the one that stands, and of two the newer.
func TestHarnessManagementNewest(t *testing.T) {
	// every request here was asked for an hour ago, by its id
	now := time.UnixMilli(time.Now().Add(time.Hour).UnixMilli())
	device, target := testConfigId("asking device"), testConfigId("asked device")
	request := func(subject, target Id, expires time.Time) *StoredApprovalRequest {
		t.Helper()
		action, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAccessRequest), Version: canonicalActionVersionHarnessGrant,
			Subject: subject.Bytes(), GrantDst: []string{aclTestDst(target)}, GrantAllow: []string{"ssh"}, RuleId: testConfigId("rule").Bytes(), ExpiresMillis: expires.UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		return &StoredApprovalRequest{Request: &protocol.ApprovalRequest{ApprovalId: NewId().Bytes()}, Action: action}
	}
	newest := func(requests []*StoredApprovalRequest) *harnessManagementFiled {
		return harnessManagementNewest(requests, device, target, now, 0)
	}
	newer, older := request(device, target, now.Add(time.Minute)), request(device, target, now.Add(time.Hour))
	others := []*StoredApprovalRequest{
		request(testConfigId("another device"), target, now.Add(time.Hour)),
		request(device, testConfigId("another target"), now.Add(time.Hour)),
		request(device, target, now),
	}
	if found := newest(others); found != nil {
		t.Fatalf("found %+v", found)
	}
	found := newest(slices.Concat(others, []*StoredApprovalRequest{newer, older}))
	want := AclGrantId(newer.ApprovalId(), newer.Action.PayloadSha256())
	if found == nil || found.approvalId != newer.ApprovalId() || found.expiresMs != now.Add(time.Minute).UnixMilli() || !slices.Equal(found.grantId, want[:]) || found.over {
		t.Fatalf("found %+v", found)
	}
	// a request with a moment's end is remembered for its refusal
	asked := time.Now()
	short := request(device, target, asked.Add(-time.Second))
	found = harnessManagementNewest([]*StoredApprovalRequest{short}, device, target, asked.Add(time.Minute), time.Hour)
	if found == nil || !found.over || found.refusedMs < asked.Add(time.Hour-time.Minute).UnixMilli() || asked.Add(time.Hour+time.Minute).UnixMilli() < found.refusedMs {
		t.Fatalf("a minute after it was asked for: %+v", found)
	}
	if found := harnessManagementNewest([]*StoredApprovalRequest{short}, device, target, asked.Add(2*time.Hour), time.Hour); found != nil {
		t.Fatalf("two hours after it was asked for: %+v", found)
	}
}

// The operation is the person's own, names one device in its one spelling, and
// takes no view, harness or other field. A device that isn't enrolled for it
// asks nobody.
func TestHarnessRemoteRequestManageClosed(t *testing.T) {
	core, _, _, transport := newTestSshRegistration(t)
	testSshComponent(t, core)
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	target := testConfigId("asked device")
	body := func(ask any) json.RawMessage {
		raw, err := json.Marshal(ask)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := body(&HarnessManagementAsk{Device: target.String(), ExpiresMs: 1_900_000_000_000})
	for name, params := range map[string]*HarnessRemoteParams{
		"a view":           {Body: good, View: NewId().String()},
		"a harness":        {Body: good, Harness: "device:" + target.String()},
		"no device":        {Body: body(map[string]any{"expires_ms": 1})},
		"a name":           {Body: body(map[string]any{"device": "desktop"})},
		"another spelling": {Body: body(map[string]any{"device": "device:" + target.String()})},
		"an end before":    {Body: body(map[string]any{"device": target.String(), "expires_ms": -1})},
		"another field":    {Body: body(map[string]any{"device": target.String(), "users": []string{"root"}})},
		"this device":      {Body: body(&HarnessManagementAsk{Device: core.Identity().SidecarId.String()})},
		"no registration":  {Body: good},
	} {
		params.Operation = HarnessRemoteRequestManage
		if reply, err := control.Call(t.Context(), params); err == nil {
			t.Fatalf("%s: answered %+v", name, reply)
		}
	}
	if _, err := core.AskHarnessManagement(harnessCallContext(t.Context(), &HarnessCall{}), target, time.Time{}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("an agent's call answered %v", err)
	}
	if len(transport.posts) != 0 {
		t.Fatalf("%d statements were filed", len(transport.posts))
	}
}

// Two surfaces of one device that ask at once take turns, though each asks through a source of its own: the second finds
// the first one's request filed and asks the owner nothing more.
func TestHarnessManagementAsksOfOneDeviceTakeTurns(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	registrations := slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations), func(registration *sidecarComputeRegistration) bool {
		return registration.name != sshKeysComponentName && registration.name != remoteHarnessComponentName
	})
	components := newSidecarComputeComponents(device, registrations)
	device.compute.Store(components)
	defer components.close()
	keys, err := device.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	laptop := net.admitRemoteHarnessDevice("laptop")
	if err := transport.publish(); err != nil {
		t.Fatal(err)
	}
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	client.position = NewMonitorValue(net.n)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	defer device.InstallGate(newTestApprovalWorld(t).gate)()
	component, err := sidecarComputeComponent[remoteHarnessComponent](device, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	component.askTurn <- struct{}{}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	asked := make(chan error, 1)
	go func() {
		_, err := device.AskHarnessManagement(ctx, laptop.sidecarId, time.Time{})
		asked <- err
	}()
	awaitTestParked(t, "an ask beside another surface's", "select", "sidecar.(*harnessManagementSource).stand", asked)
	leave()
	if err := <-asked; !errors.Is(err, context.Canceled) {
		t.Fatalf("an ask whose surface left answered %v", err)
	}
}
