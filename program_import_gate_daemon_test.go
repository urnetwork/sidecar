//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A confirmed control call cannot bypass the harness exclusion.

package sidecar

import (
	"context"
	"strings"
	"testing"
)

// A harness has no access even to detection or the list of installed packs.
func TestProgramImportDaemonHarnessRefused(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	methods := programPackDaemonMethods(func(context.Context, *DaemonCall) bool { return true }, func(*DaemonCall, string) (*ProgramSettings, error) {
		t.Fatal("unexpected access to member")
		return nil, nil
	})
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{DaemonModeControl, DaemonModeMcp, DaemonModeHook} {
			response := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":1,"method":"`+method.Name+`","params":{"input":"fixtures/folding"},"ur_confirmed":true}`)
			if response.Error == nil || mode == DaemonModeControl && !strings.Contains(response.Error.Message, "person_act") {
				t.Fatal(method.Name, mode, response)
			}
		}
	}
}

// A duplicated or differently cased key must not route a decision to a
// different enrollment, even though the last value is well formed.
func TestProgramPackControlFields(t *testing.T) {
	s, f := testImportLive(t, nil)
	r := testImportAction(t, s, "stop")
	n := 0
	methods := programPackDaemonMethods(func(context.Context, *DaemonCall) bool { return false }, func(_ *DaemonCall, network string) (*ProgramSettings, error) {
		n++
		if network != "example" {
			t.Fatal("network changed")
		}
		return s, nil
	})
	for _, m := range methods {
		if m.Name != DaemonMethodPackControl {
			continue
		}
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true}
		body := "\"network\":\"example\",\"action\":\"stop\",\"input\":\"" + r.Input + "\",\"review\":\"" + r.Review.String() + "\"}"
		for _, prefix := range []string{"{\"network\":\"old\",", "{\"action\":\"retry\",", "{\"input\":\"other\",", "{\"REVIEW\":\"" + r.Review.String() + "\","} {
			call.Params = []byte(prefix + body)
			if _, err := m.Handler(t.Context(), call); err == nil || n != 0 || f.applied != 0 {
				t.Fatal("ambiguous control reached owner", err)
			}
		}
		call.Params = []byte("{" + body)
		if _, err := m.Handler(t.Context(), call); err != nil || n != 1 || f.applied != 1 {
			t.Fatal("single reviewed action refused", err)
		}
		return
	}
	t.Fatal("missing import control")
}
