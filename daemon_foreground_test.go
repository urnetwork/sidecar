//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A daemon lifecycle report and a grant require an explicit, confirmed control call for the selected network.

package sidecar

import (
	"fmt"
	"testing"
)

// The daemon has one continuous role. Hook sessions and unconfirmed control calls cannot report or grant time.
func TestDaemonForegroundMethodsRequireConfirmedControl(t *testing.T) {
	desktop, _, _, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{})
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	if err := daemon.AddSidecar(*desktop.NetworkId(), desktop); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonSidecarForegroundMethods() {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	request := func(mode, method, arguments string, confirmed bool) *daemonRpcResponse {
		line := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"ur_confirmed":%t,"params":{"network":%q%s}}`,
			method, confirmed, desktop.NetworkId().String(), arguments)
		return dispatchTest(daemon, mode, line)
	}
	for _, method := range []string{DaemonMethodSidecarForeground, DaemonMethodSidecarRunWindow} {
		if response := request(DaemonModeControl, method, "", false); response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
			t.Fatalf("unconfirmed %s: %+v", method, response.Error)
		}
		if response := request(DaemonModeHook, method, "", true); response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
			t.Fatalf("hook %s: %+v", method, response.Error)
		}
	}
	if response := request(DaemonModeHook, DaemonMethodSidecarPaused, "", true); response.Error == nil {
		t.Fatal("hook read the application lifecycle")
	}
	if response := request(DaemonModeControl, DaemonMethodSidecarForeground, `,"on":false`, true); response.Error != nil {
		t.Fatalf("desktop foreground report: %+v", response.Error)
	}
	if response := request(DaemonModeControl, DaemonMethodSidecarRunWindow, `,"kind":"fill","budget_millis":100`, true); response.Error != nil {
		t.Fatalf("desktop grant: %+v", response.Error)
	}
	if response := request(DaemonModeControl, DaemonMethodSidecarPaused, "", false); response.Error != nil || string(response.Result) != `{"paused":false}` {
		t.Fatalf("desktop read: %+v %s", response.Error, response.Result)
	}
	if response := request(DaemonModeControl, DaemonMethodSidecarForeground, "", true); response.Error == nil {
		t.Fatal("the daemon accepted a report with no on value")
	}
	if response := request(DaemonModeControl, DaemonMethodSidecarRunWindow, `,"kind":"fill","budget_millis":0`, true); response.Error == nil {
		t.Fatal("the daemon accepted a grant with no budget")
	}
}
