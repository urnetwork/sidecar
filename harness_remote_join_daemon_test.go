//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !sidecar_page

package sidecar

import (
	"context"
	"encoding/json"
	"testing"
)

// The real daemon handler rechecks person, session and network on every
// request. A Join view cannot be upgraded to the selected run's Attach.
func TestHarnessJoinConfirmedDaemon(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	testJoinLease(t, devices)
	person := true
	remote := newHarnessDaemonRemote(func(context.Context, *DaemonCall) bool { return person }, nil, nil)
	testHarnessDaemonLinks(remote)
	method := remote.method()
	done := make(chan struct{})
	defer close(done)
	call := &DaemonCall{Sidecar: core, Network: "example", NetworkId: *core.NetworkId(), SessionDone: done, Hello: &DaemonHello{PeerPid: 12, Mode: DaemonModeControl}}
	request := testJoinParams(t, name, "", "join", map[string]string{"session": devices.agent.run.Id().String()})
	request.Network = call.Network
	execute := func() (*HarnessRemoteReply, error) {
		t.Helper()
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		call.Params = raw
		response, err := method.Handler(t.Context(), call)
		if err != nil {
			return nil, err
		}
		return response.(*HarnessRemoteReply), nil
	}
	if _, err := execute(); err == nil || count.Load() != 0 {
		t.Fatal("unconfirmed join")
	}
	call.Confirmed = true
	result, err := execute()
	if err != nil || result == nil || !result.Joined || result.Agent != devices.agent.id.String() || count.Load() != 1 {
		t.Fatal("confirmed daemon", err)
	}
	request.View = result.View
	request.Operation = "attach"
	if _, err := execute(); err == nil {
		t.Fatal("attached via join")
	}
	request.Operation = "join"
	person = false
	if _, err := execute(); err == nil {
		t.Fatal("lost caller authority")
	}
	person = true
	replacement := make(chan struct{})
	defer close(replacement)
	call.SessionDone = replacement
	if _, err := execute(); err == nil {
		t.Fatal("inherited view on another connection")
	}
	call.SessionDone = done
	request.Operation, request.Body = "unmanage", nil
	if _, err := execute(); err != nil || count.Load() != 1 {
		t.Fatal("close", err)
	}
}
