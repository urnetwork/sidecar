//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's session_page and session_part (session_page_daemon.go) answer the person's app alone, on the network that
// asked, and refuse a param they do not know: a daemon that dropped one could answer another range than was asked.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestSessionPageDaemonMethodsAnswerThePersonsAppAlone(t *testing.T) {
	underHarness := false
	methods := HarnessSessionPageDaemonMethods(func(context.Context, *DaemonCall) bool { return underHarness })
	names := []string{}
	for _, method := range methods {
		names = append(names, method.Name)
		if !method.Network || !method.Confirm {
			t.Errorf("%s asks for no network or no confirmed control", method.Name)
		}
	}
	if len(names) != 2 || names[0] != "harness.session_page" || names[1] != "harness.session_part" {
		t.Fatalf("the methods are %q", names)
	}
	disk := evsTestDiskStore(t).(*sealedStore)
	host := &Sidecar{
		ctx: t.Context(), done: make(chan struct{}), settings: DefaultSidecarSettings(), log: NewNoopLogger(),
		instance: disk.instance, networkId: disk.networkId,
		identity: &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: NewId()},
	}
	t.Cleanup(host.closeRecordPinSession)
	runId := NewId()
	call := func(change func(call *DaemonCall)) *DaemonCall {
		params, err := json.Marshal(&HarnessSessionPageParams{Network: disk.networkId.String(), SessionPageArgs: SessionPageArgs{RunId: runId}})
		if err != nil {
			t.Fatal(err)
		}
		made := &DaemonCall{
			Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 17}, Confirmed: true, Sidecar: host, NetworkId: *disk.networkId, Params: params,
		}
		change(made)
		return made
	}
	for _, method := range methods {
		for what, change := range map[string]func(call *DaemonCall){
			"no hello":       func(call *DaemonCall) { call.Hello = nil },
			"a read session": func(call *DaemonCall) { call.Hello.Mode = "read" },
			"no peer":        func(call *DaemonCall) { call.Hello.PeerPid = 0 },
			"not confirmed":  func(call *DaemonCall) { call.Confirmed = false },
			"no sidecar":     func(call *DaemonCall) { call.Sidecar = nil },
		} {
			if _, err := method.Handler(t.Context(), call(change)); !errors.Is(err, ErrHarnessPersonOnly) {
				t.Errorf("%s with %s: %v", method.Name, what, err)
			}
		}
		underHarness = true
		if _, err := method.Handler(t.Context(), call(func(*DaemonCall) {})); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Errorf("%s under a harness: %v", method.Name, err)
		}
		underHarness = false
		if _, err := method.Handler(t.Context(), call(func(call *DaemonCall) { call.NetworkId = NewId() })); !errors.Is(err, errSessionSearchVault) {
			t.Errorf("%s of another network: %v", method.Name, err)
		}
		if _, err := method.Handler(t.Context(), call(func(call *DaemonCall) { call.Params = []byte(`{"run":"x","unknown":1}`) })); err == nil {
			t.Errorf("%s took a param it does not know", method.Name)
		}
	}
	// a nil check of the caller's ancestors is no permission
	for _, method := range HarnessSessionPageDaemonMethods(nil) {
		if _, err := method.Handler(t.Context(), call(func(*DaemonCall) {})); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Errorf("%s with no check of the caller: %v", method.Name, err)
		}
	}
}
