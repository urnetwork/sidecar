//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// Dispatches one approvals.settings request through the daemon's network resolution.
func testDaemonApprovalSettingsCall(t *testing.T, daemon *Daemon, mode string, params string, confirmed bool) *daemonRpcResponse {
	t.Helper()
	line, err := json.Marshal(&daemonRpcRequest{
		JsonRpc: "2.0", Id: json.RawMessage("1"), Method: DaemonMethodApprovalsSettings,
		Params: json.RawMessage(params), UrConfirmed: confirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dispatchTest(daemon, mode, string(line))
}

// Reads the selected Sidecar's verified member vault and leaves its head intact.
func TestDaemonApprovalSettingsReadsSelectedVault(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`)
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	method := DaemonSafetyApprovalSettingsMethod()
	if !method.Network || method.Confirm {
		t.Fatalf("the settings method has network %t and confirm %t", method.Network, method.Confirm)
	}
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	head, chain := world.vault.head()
	const want = `{"mode":"ask","disclosure_version":1,"acknowledged":true}`
	for _, params := range []string{"", `{}`, `{"network":""}`} {
		if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, params, false); response.Error != nil || string(response.Result) != want {
			t.Fatalf("the only hosted network with params %q answered %s, %v", params, response.Result, response.Error)
		}
	}
	otherId := NewId()
	if err := daemon.AddSidecar(otherId, &Sidecar{}); err != nil {
		t.Fatal(err)
	}
	selected := `{"network":"` + world.config.networkId.String() + `"}`
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, selected, false); response.Error != nil || string(response.Result) != want {
		t.Fatalf("the explicitly selected network answered %s, %v", response.Result, response.Error)
	}
	reads := world.vault.reads
	if reads == 0 {
		t.Fatal("the settings read never reached the vault")
	}
	other := `{"network":"` + otherId.String() + `"}`
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, other, false); response.Error == nil ||
		!strings.HasPrefix(response.Error.Message, ErrComputeComponentUnavailable.Error()+":") || len(response.Result) != 0 {
		t.Fatalf("the other network answered %s, %v", response.Result, response.Error)
	}
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, `{}`, false); response.Error == nil ||
		response.Error.Code != DaemonRpcFailedPrecondition || len(response.Result) != 0 {
		t.Fatalf("the ambiguous selection answered %s, %v", response.Result, response.Error)
	}
	world.core.InstallAuthority(nil)
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, selected, false); response.Error == nil ||
		response.Error.Message != ErrHarnessConfigUnavailable.Error() || len(response.Result) != 0 {
		t.Fatalf("the unavailable vault answered %s, %v", response.Result, response.Error)
	}
	if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || world.vault.reads != reads {
		t.Fatal("a refused selection reached the vault, or the settings route changed its head")
	}
}

// Refuses other modes and params before reading any settings.
func TestDaemonApprovalSettingsRefusesOtherModesAndParams(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1}`)
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	if err := daemon.RegisterMethod(DaemonSafetyApprovalSettingsMethod()); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	head, chain := world.vault.head()
	for _, mode := range []string{DaemonModeHook, DaemonModeMcp} {
		response := testDaemonApprovalSettingsCall(t, daemon, mode, `{}`, true)
		if response.Error == nil || response.Error.Code != DaemonRpcFailed || len(response.Result) != 0 {
			t.Errorf("mode %q answered %s, %v", mode, response.Result, response.Error)
		}
	}
	for _, params := range []string{
		`{"mode":"auto"}`, `{"network":"","mode":"ask"}`, `{"Network":""}`, `{"network":"","network":""}`,
		`{"network":null}`, `{"network":3}`, `[]`, `null`,
	} {
		response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, params, false)
		if response.Error == nil || response.Error.Code != DaemonRpcFailed || len(response.Result) != 0 {
			t.Errorf("params %s answered %s, %v", params, response.Result, response.Error)
		}
	}
	if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || world.vault.reads != 0 {
		t.Fatal("a refused settings call touched the vault")
	}
}
