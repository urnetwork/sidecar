//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A remote-mode app's request methods (MCP-M8-01; §16.6's host table, D-SDK-9) on the dispatcher with no socket, over
// the approver tests' world: the list shows another sidecar's request on channel device with approve and deny and the
// daemon's own for the person to withdraw; a confirmed decision on another's request signs it by the identity key and
// files it; an approval of the daemon's own is refused, whatever is sent; an unconfirmed call, or one from mcp or a hook, runs nothing; and params
// the method does not take are refused.

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The approver world's sidecar on a daemon serving the app methods, its approver log the world's.
func newTestApprovalsAppDaemon(t *testing.T, world *testApproverWorld) *Daemon {
	t.Helper()
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	daemon, networkId := newDispatchTestDaemon(t), world.sidecar.currentIdentity().NetworkId
	if err := daemon.AddSidecar(networkId, withTestRuns(t, world.sidecar, networkId)); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonApprovalsAppMethods() {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	return daemon
}

// One call in mode: its reply decoded into reply, or the rpc's error.
func testApprovalsAppCall(t *testing.T, daemon *Daemon, mode string, method string, params any, confirmed bool, reply any) *DaemonRpcError {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method, Params: encoded, UrConfirmed: confirmed})
	if err != nil {
		t.Fatal(err)
	}
	response := dispatchTest(daemon, mode, string(line))
	if response.Error != nil {
		return response.Error
	}
	if reply != nil {
		if err := json.Unmarshal(response.Result, reply); err != nil {
			t.Fatal(err)
		}
	}
	return nil
}

// The app's decision over the daemon's control channel names the request its item showed: a request changed under the
// same id between the list and the call, and a call that names none, are refused with that reason and sign nothing.
func TestApprovalsAppMethodsNameTheRequestShown(t *testing.T) {
	world := newTestApproverWorld(t)
	daemon := newTestApprovalsAppDaemon(t, world)
	shown := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	list := func() *DaemonApprovalsAppItem {
		reply := &DaemonApprovalsAppReply{}
		if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequests, &DaemonApprovalsAppParams{}, false, reply); refusal != nil {
			t.Fatal(refusal)
		}
		if len(reply.Items) != 1 || reply.Items[0].RequestSha256 == "" {
			t.Fatalf("the list: %+v", reply.Items)
		}
		return reply.Items[0]
	}
	item := list()
	changed := world.replace(shown.ApprovalId(), testApproverDnsSet(t, "198.51.100.8"))
	for _, params := range []any{
		&DaemonApprovalsAppDecideParams{ApprovalId: shown.ApprovalId(), RequestSha256: item.RequestSha256, Decision: SidecarDecisionApprove},
		&DaemonApprovalsAppDecideParams{ApprovalId: shown.ApprovalId(), Decision: SidecarDecisionApprove},
		map[string]any{"approval_id": shown.ApprovalId(), "decision": SidecarDecisionApprove},
	} {
		refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequest, params, true, nil)
		if refusal == nil || !strings.Contains(refusal.Message, ErrApprovalNotShown.Error()) {
			t.Errorf("params %+v: %+v", params, refusal)
		}
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	approve := &DaemonApprovalsAppDecideParams{ApprovalId: shown.ApprovalId(), RequestSha256: list().RequestSha256, Decision: SidecarDecisionApprove}
	if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequest, approve, true, nil); refusal != nil {
		t.Fatal(refusal)
	}
	if !world.lastDecision().Binds(changed) {
		t.Error("the app's approval binds another request")
	}
}

// The list and the decisions as the remote-mode row gives them.
func TestApprovalsAppMethodsDecideAsTheRemoteRow(t *testing.T) {
	world := newTestApproverWorld(t)
	daemon := newTestApprovalsAppDaemon(t, world)
	identity := world.sidecar.currentIdentity()
	own := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.7"), "agent words")
	other := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")

	reply := &DaemonApprovalsAppReply{}
	if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequests, &DaemonApprovalsAppParams{}, false, reply); refusal != nil {
		t.Fatal(refusal)
	}
	if len(reply.Items) != 2 {
		t.Fatalf("%d items", len(reply.Items))
	}
	for _, item := range reply.Items {
		if item.ApprovalId == nil || item.SidecarId == nil || item.Kind != "dns_set" || item.Text == "" {
			t.Fatalf("an item: %+v", item)
		}
		switch *item.ApprovalId {
		case own.ApprovalId():
			if *item.SidecarId != identity.SidecarId || item.Channel != "" || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || item.Review != "" ||
				!strings.Contains(item.Text, "agent words") {
				t.Errorf("the daemon's own request: %+v", item)
			}
		case other.ApprovalId():
			if item.RunId == nil || !bytes.Equal(item.RunId.Bytes(), other.Request.GetRunId()) || item.AgentId != nil || item.Tainted {
				t.Errorf("who asks: %+v", item)
			}
			if *item.SidecarId != world.requesterId || item.Channel != "device" || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
				t.Errorf("another sidecar's request: %+v", item)
			}
		}
	}

	decide := func(mode string, confirmed bool, params any) *DaemonRpcError {
		return testApprovalsAppCall(t, daemon, mode, DaemonMethodApprovalsAppRequest, params, confirmed, nil)
	}
	approveOther := &DaemonApprovalsAppDecideParams{ApprovalId: other.ApprovalId(), RequestSha256: other.Sha256Hex(), Decision: SidecarDecisionApprove}
	for _, call := range []struct {
		mode      string
		confirmed bool
	}{{mode: DaemonModeControl, confirmed: false}, {mode: DaemonModeMcp, confirmed: true}, {mode: DaemonModeHook, confirmed: true}} {
		if refusal := decide(call.mode, call.confirmed, approveOther); refusal == nil || refusal.Code != DaemonRpcConfirmationRequired {
			t.Errorf("mode %s, confirmed %t: %+v", call.mode, call.confirmed, refusal)
		}
	}
	for _, params := range []any{
		map[string]any{"approval_id": other.ApprovalId(), "decision": "approve", "uses": 2},
		&DaemonApprovalsAppDecideParams{ApprovalId: other.ApprovalId(), RequestSha256: other.Sha256Hex(), Decision: SidecarDecisionRevoke},
		&DaemonApprovalsAppDecideParams{Decision: SidecarDecisionApprove},
	} {
		if refusal := decide(DaemonModeControl, true, params); refusal == nil || refusal.Code != DaemonRpcFailed {
			t.Errorf("params %+v: %+v", params, refusal)
		}
	}
	if refusal := decide(DaemonModeControl, true, &DaemonApprovalsAppDecideParams{ApprovalId: own.ApprovalId(), RequestSha256: own.Sha256Hex(), Decision: SidecarDecisionApprove}); refusal == nil || !strings.Contains(refusal.Message, ErrSidecarApprovalNotEligible.Error()) {
		t.Errorf("the app's approval of the daemon's own request: %+v", refusal)
	}
	if refusal := decide(DaemonModeControl, true, &DaemonApprovalsAppDecideParams{ApprovalId: own.ApprovalId(), RequestSha256: own.Sha256Hex(), Decision: SidecarDecisionDeny}); refusal != nil || len(world.log.cancels) != 1 {
		t.Errorf("the app withdrew the daemon's own request: %+v, %d cancels", refusal, len(world.log.cancels))
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	if refusal := decide(DaemonModeControl, true, approveOther); refusal != nil {
		t.Fatal(refusal)
	}
	decision := world.lastDecision()
	if decision.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE) || !decision.Binds(other) || world.decisionCount() != 1 {
		t.Errorf("the app's decision: %+v", decision.Decision)
	}
}

// What the render says in words of its own reaches the app by id beside the text, on the reply's page: a warning of hidden
// characters, and why the device takes no approval.
func TestApprovalsAppMethodsCarryThePage(t *testing.T) {
	world := newTestApproverWorld(t)
	daemon := newTestApprovalsAppDaemon(t, world)
	world.put(world.requesterId, testComputeBuilt(t, testComputeSendAction(t, func(action *protocol.CanonicalAction) {
		action.Send.Text = strings.Repeat("a", DefaultApprovalComputeRenderSettings().TextMaxByteCount) + "\u200b"
		action.Send.Cwd = "/wo\u200brk"
	}), nil), "send it")

	reply := &DaemonApprovalsAppReply{}
	if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequests, &DaemonApprovalsAppParams{}, false, reply); refusal != nil {
		t.Fatal(refusal)
	}
	if len(reply.Items) != 1 || reply.Items[0].Page == nil || !slices.Equal(reply.Items[0].Decisions, []string{SidecarDecisionDeny}) {
		t.Fatalf("the items: %+v", reply.Items)
	}
	if raised := world.log.pending[0].RaisedAt; raised.IsZero() || reply.Items[0].RaisedMillis != raised.UnixMilli() {
		t.Errorf("filed at %d, not %s", reply.Items[0].RaisedMillis, raised)
	}
	page := reply.Items[0].Page
	if len(page.Reasons) != 1 || page.Reasons[0].Id != ApprovalNoteRequestLong || len(page.Warnings) != 1 || page.Warnings[0].Id != ApprovalNoteRequestHidden {
		t.Errorf("the page: %v and %v", approvalNoteTexts(page.Reasons), approvalNoteTexts(page.Warnings))
	}
}

// Requests the daemon can't read now are told apart from none, so that the app never shows an unread list as an empty one;
// a device that is no reader of the record has none.
func TestApprovalsAppMethodsSayThatTheRequestsAreUnread(t *testing.T) {
	world := newTestApproverWorld(t)
	daemon := newTestApprovalsAppDaemon(t, world)
	world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	for _, pendingErr := range []error{context.DeadlineExceeded, ErrRecordNotReader, nil} {
		world.log.stateLock.Lock()
		world.log.pendingErr = pendingErr
		world.log.stateLock.Unlock()
		reply := &DaemonApprovalsAppReply{}
		if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequests, &DaemonApprovalsAppParams{}, false, reply); refusal != nil {
			t.Fatal(refusal)
		}
		if reply.Unread != (pendingErr == context.DeadlineExceeded) || (pendingErr == nil) != (len(reply.Items) == 1) {
			t.Errorf("read with %v: %d items, unread %t", pendingErr, len(reply.Items), reply.Unread)
		}
	}
}

// A template whose request names 3 uses (QD-1010) lists with its count, approve and deny, and its render saying so,
// and the app's approval, which carries no count, signs the 3 shown; a version-1 template, whose request names none,
// lists with no count and deny alone.
func TestApprovalsAppMethodsApproveATemplateAsRequested(t *testing.T) {
	world := newTestApproverWorld(t)
	daemon := newTestApprovalsAppDaemon(t, world)
	templated := world.putUses(world.requesterId, testApproverDnsTemplate(t), 3)
	unnamed := world.put(world.requesterId, testApproverDnsTemplate(t), "")

	reply := &DaemonApprovalsAppReply{}
	if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequests, &DaemonApprovalsAppParams{}, false, reply); refusal != nil {
		t.Fatal(refusal)
	}
	if len(reply.Items) != 2 {
		t.Fatalf("%d items", len(reply.Items))
	}
	for _, item := range reply.Items {
		switch {
		case item.ApprovalId == nil:
			t.Fatalf("an item shown refused: %+v", item)
		case *item.ApprovalId == templated.ApprovalId():
			if !item.Template || item.Uses != 3 || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) ||
				!strings.Contains(item.Text, "up to 3 uses") {
				t.Errorf("the template for 3: %+v", item)
			}
		case *item.ApprovalId == unnamed.ApprovalId():
			if !item.Template || item.Uses != 0 || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) {
				t.Errorf("the version-1 template: %+v", item)
			}
		}
	}
	approve := &DaemonApprovalsAppDecideParams{ApprovalId: templated.ApprovalId(), RequestSha256: templated.Sha256Hex(), Decision: SidecarDecisionApprove}
	if refusal := testApprovalsAppCall(t, daemon, DaemonModeControl, DaemonMethodApprovalsAppRequest, approve, true, nil); refusal != nil {
		t.Fatal(refusal)
	}
	if decision := world.lastDecision(); decision.Decision.GetUses() != 3 || !decision.Binds(templated) {
		t.Errorf("the app's approval of the template: %+v", decision.Decision)
	}
}
