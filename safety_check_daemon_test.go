//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

// The daemon says where the check stands in a control session alone, and takes "this should have been asked" only on the
// person's confirmed act, outside every harness process, with an approval's id. A mark of an act that no check approved ends in
// an error, and nothing reaches the vault.
func TestDaemonCheckAndMarkRefuse(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"compute":{"disclosures":{"approvals:auto":1}}}`)
	server := newEvsTestPushServer(t, world.vault)
	server.know(MemberHarnessConfigPath)
	evs := world.core.EvsClient()
	evs.args.Gkm = newEvsTestWriteGkm()
	evs.args.Sign = world.core.Sign
	evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})

	names := []string{}
	for _, method := range DaemonSafetyCheckMethods() {
		if !method.Network || method.Confirm != (method.Name == DaemonMethodApprovalsMark) {
			t.Errorf("%s has network %t and confirm %t", method.Name, method.Network, method.Confirm)
		}
		names = append(names, method.Name)
	}
	if want := "approvals.check approvals.check_get approvals.check_cancel approvals.mark"; strings.Join(names, " ") != want {
		t.Fatalf("the methods are %q, not %q", names, want)
	}
	var underHarness atomic.Bool
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	for _, method := range []*DaemonMethod{
		daemonSafetyCheckMethod(DaemonMethodApprovalsCheck, nil),
		daemonSafetyMarkMethod(func(context.Context, *DaemonCall) bool { return underHarness.Load() }),
	} {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	component, err := newSafetyComponent(world.core)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	testAddComputeEntries(world.core, &sidecarComputeEntry{registration: &sidecarComputeRegistration{name: safetyComponentName}, component: component})
	record, err := world.core.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(nil, func() RecordAuthView { return NewRecordAuthView(world.config.log.State()) })
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	call := func(mode string, method string, params string, confirmed bool) *daemonRpcResponse {
		t.Helper()
		line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("2"), Method: method, Params: json.RawMessage(params), UrConfirmed: confirmed})
		if err != nil {
			t.Fatal(err)
		}
		return dispatchTest(daemon, mode, string(line))
	}
	head, chain := world.vault.head()
	refused := func(name string, mode string, method string, params string, confirmed bool, says string) {
		t.Helper()
		response := call(mode, method, params, confirmed)
		if response.Error == nil || len(response.Result) != 0 || !strings.Contains(response.Error.Message, says) {
			t.Fatalf("%s answered %s, %v", name, response.Result, response.Error)
		}
		if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || len(server.postedStatements) != 0 {
			t.Fatalf("%s reached the vault", name)
		}
	}

	response := call(DaemonModeControl, DaemonMethodApprovalsCheck, `{}`, false)
	check := &SafetyCheck{}
	if response.Error != nil {
		t.Fatalf("the check answered %v", response.Error)
	}
	if err := json.Unmarshal(response.Result, check); err != nil || check.State == "" {
		t.Fatalf("the check answered %s, %v", response.Result, err)
	}
	refused("the check's unknown param", DaemonModeControl, DaemonMethodApprovalsCheck, `{"all":true}`, false, "optional network")

	named := `{"approval_id":"` + NewId().String() + `"}`
	for _, mode := range []string{DaemonModeHook, DaemonModeMcp} {
		refused("the check in mode "+mode, mode, DaemonMethodApprovalsCheck, `{}`, false, "")
		refused("a mark in mode "+mode, mode, DaemonMethodApprovalsMark, named, true, "")
	}
	refused("an unconfirmed mark", DaemonModeControl, DaemonMethodApprovalsMark, named, false, "")
	for _, params := range []string{``, `{}`, `{"approval_id":null}`, `{"approval_id":"x"}`, `{"approval_id":3}`, `{"approval_id":"` + NewId().String() + `","all":true}`, `[]`} {
		refused("a mark of "+params, DaemonModeControl, DaemonMethodApprovalsMark, params, true, "")
	}
	underHarness.Store(true)
	refused("an agent's mark", DaemonModeControl, DaemonMethodApprovalsMark, named, true, "")
	underHarness.Store(false)
	refused("a mark of what no check approved", DaemonModeControl, DaemonMethodApprovalsMark, named, true, "")
}
