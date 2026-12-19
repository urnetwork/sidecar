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
