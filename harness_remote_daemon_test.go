//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Exercise the actual daemon method, including the hosted-networks
// ancestor check. A session or pid change invalidates the view handle.
func TestHarnessRemoteDaemonSession(t *testing.T) {
	core, _, name, count, _ := testHarnessRemoteControl(t)
	network := *core.NetworkId()
	otherId := NewId()
	other := &Sidecar{networkId: &otherId}
	underOther := false
	hosted := func() []DaemonNetwork {
		return []DaemonNetwork{{Sidecar: core, NetworkId: network}, {Sidecar: other, NetworkId: otherId}}
	}
	person, record := &testLinkPerson{}, &testLinkRecord{}
	methods := harnessDaemonMethods(&harnessDaemonSource{askLink: func() harnessLinkAsk { return person.ask }, linkRecord: record.writer, underHarness: func(ctx context.Context, call *DaemonCall) bool {
		return harnessDaemonHostedAncestor(ctx, call, hosted, func(candidate *Sidecar, _ context.Context, pid int) bool {
			return candidate == other && underOther || pid != 12
		})
	}})
	var method *DaemonMethod
	for _, candidate := range methods {
		if candidate.Name == HarnessDaemonMethodRemote {
			method = candidate
		}
	}
	if method == nil || !method.Network || !method.Confirm {
		t.Fatal("remote registration")
	}
	done := make(chan struct{})
	call := &DaemonCall{Sidecar: core, Network: "example", NetworkId: network, SessionDone: done, Confirmed: true, Hello: &DaemonHello{PeerPid: 12, Mode: DaemonModeControl}}
	request := &HarnessRemoteParams{Network: "example", Operation: "manage", Harness: name}
	run := func() (*HarnessRemoteReply, error) {
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		call.Params = raw
		result, err := method.Handler(t.Context(), call)
		if err != nil {
			return nil, err
		}
		return result.(*HarnessRemoteReply), nil
	}
	call.Confirmed = false
	if _, err := run(); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatal("unconfirmed", err)
	}
	call.Confirmed = true
	call.Hello.PeerPid = 0
	if _, err := run(); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatal("missing pid", err)
	}
	call.Hello.PeerPid = 12
	underOther = true
	if _, err := run(); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatal("cross-network ancestry", err)
	}
	underOther = false
	request.Network = "other"
	if _, err := run(); !errors.Is(err, errHarnessDaemonParams) || count.Load() != 0 {
		t.Fatal("wrong network", err)
	}
	request.Network = "example"
	reply, err := run()
	if err != nil || reply.View == "" || count.Load() != 1 {
		t.Fatal("no live management", err)
	}
	request.Operation, request.View = "events", reply.View
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	underOther = true
	if _, err := run(); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatal("stale authority", err)
	}
	underOther = false
	replacement := make(chan struct{})
	call.SessionDone = replacement
	if _, err := run(); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("transferred view", err)
	}
	close(replacement)
	call.SessionDone = done
	request.Operation = "unmanage"
	if _, err := run(); err != nil {
		t.Fatal(err)
	}
	close(done)
	if _, err := run(); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatal("closed session", err)
	}
}

// A person's act on a host whose link is down and that can't be dialed reaches their terminal as reconnecting, by
// name: a refusal there would say that the act isn't theirs.
func TestHarnessRemoteDaemonSaysReconnecting(t *testing.T) {
	core, _, name, _, _ := testHarnessRemoteControl(t)
	network := *core.NetworkId()
	remote := newHarnessDaemonRemote(func(context.Context, *DaemonCall) bool { return true }, nil, func() []DaemonNetwork {
		return []DaemonNetwork{{Sidecar: core, NetworkId: network}}
	})
	// the person gave this computer's unlock for links to the host
	person, record := &testLinkPerson{}, &testLinkRecord{}
	remote.askLink, remote.linkRecord = func() harnessLinkAsk { return person.ask }, record.writer
	done := make(chan struct{})
	defer close(done)
	call := &DaemonCall{Sidecar: core, Network: "example", NetworkId: network, SessionDone: done, Confirmed: true, Hello: &DaemonHello{PeerPid: 12, Mode: DaemonModeControl}}
	act := func(operation, view string) (*HarnessRemoteReply, error) {
		t.Helper()
		raw, err := json.Marshal(&HarnessRemoteParams{Network: "example", Operation: operation, Harness: name, View: view, Body: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		call.Params = raw
		result, err := remote.handle(t.Context(), call)
		if err != nil {
			return nil, err
		}
		return result.(*HarnessRemoteReply), nil
	}
	opened, err := act("manage", "")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := harnessWatchId(opened.View)
	host := remote.control(call).views[id].link.host
	host.lock.Lock()
	link := host.link
	host.open = func(context.Context, string) (*HarnessRemoteSession, error) { return nil, errors.New("no route to it") }
	host.lock.Unlock()
	link.Close()
	if _, err := act("manage", opened.View); !errors.Is(err, ErrHarnessRemoteReconnecting) {
		t.Fatalf("an act on a host that can't be reached: %v", err)
	}
}

// A preview cannot escape its original peer process and connection.
// Re-evaluate the person gate after review and before every filing.
func TestHarnessRemoteDaemonKey(t *testing.T) {
	core, _, _, transport := newTestSshRegistration(t)
	testSshComponent(t, core)
	allowed := true
	method := newHarnessDaemonRemote(func(context.Context, *DaemonCall) bool { return allowed }, nil, nil).method()
	done := make(chan struct{})
	defer close(done)
	call := &DaemonCall{Sidecar: core, Network: "example", NetworkId: *core.NetworkId(), SessionDone: done, Confirmed: true, Hello: &DaemonHello{PeerPid: 18}}
	run := func(operation string, decision *HarnessRemoteKeyConfirmation) (*HarnessRemoteReply, error) {
		request := &HarnessRemoteParams{Operation: operation, Network: "example"}
		if decision != nil {
			data, err := json.Marshal(decision)
			if err != nil {
				t.Fatal(err)
			}
			request.Body = data
		}
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		call.Params = data
		reply, err := method.Handler(t.Context(), call)
		if err != nil {
			return nil, err
		}
		return reply.(*HarnessRemoteReply), nil
	}
	preview, err := run("register_key_preview", nil)
	if err != nil || preview.Key == nil {
		t.Fatalf("missing preview: %v", err)
	}
	confirm := &HarnessRemoteKeyConfirmation{Reference: preview.Key.Reference, Confirmed: true}
	call.Hello.PeerPid++
	if _, err := run("register_key", confirm); err == nil {
		t.Fatal("other peer accepted")
	}
	call.Hello.PeerPid--
	allowed = false
	if _, err := run("register_key", confirm); err == nil {
		t.Fatal("former person accepted")
	}
	allowed = true
	call.Confirmed = false
	if _, err := run("register_key", confirm); err == nil || len(transport.posts) != 0 {
		t.Fatal("unconfirmed registration")
	}
	call.Confirmed = true
	if _, err := run("register_key", confirm); err != nil || len(transport.posts) != 1 {
		t.Fatalf("registration failed %v", err)
	}
}
