//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Bind the synthetic vault's signer to the desktop named by the verified
// SSH device roster. Both the SSH handshake and the sealed writes are real.
func testJoinLease(t *testing.T, devices *testSshDevices) *harnessSessionLease {
	t.Helper()
	runId := devices.agent.run.Id()
	writer, first, _ := testSessionClaimPair(t, runId)
	device := devices.desktop.sidecarId
	writer.world.signer.sidecarId = device
	writer.world.config.identityKeys[device] = writer.world.signer.publicKey()
	writer.world.config.writers[0] = device
	writer.world.config.readers[0] = device
	writer.test.client.args.Identity().SidecarId = device
	vault, err := first.open()
	if err != nil {
		t.Fatal(err)
	}
	vault.device = device
	lease, err := first.acquire(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.release)
	devices.agent.lease = lease
	return lease
}

// Serialize only the arguments a locally confirmed person may supply.
func testJoinParams(t *testing.T, harness, view, operation string, args any) *HarnessRemoteParams {
	t.Helper()
	request := &HarnessRemoteParams{Harness: harness, View: view, Operation: operation}
	if args != nil {
		data, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		request.Body = data
	}
	return request
}

// A restricted channel uses one dial, addresses only the current agent,
// and queues a busy prompt without acquiring the person's approval role.
func TestHarnessJoinOnlyHeldSession(t *testing.T) {
	core, devices, name, dials, _ := testHarnessRemoteControl(t)
	lease := testJoinLease(t, devices)
	devices.agent.running = true
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	control := core.NewHarnessRemoteControl(ctx)
	defer control.Close()
	run := devices.agent.run.Id()
	agent := devices.agent.id.String()
	session := map[string]string{"session": run.String()}
	result, err := control.Call(ctx, testJoinParams(t, name, "", "join", session))
	if err != nil || result == nil || result.Agent != agent || len(result.Agents) != 1 || result.Agents[0].Run != run || dials.Load() != 1 {
		t.Fatalf("join rejected or opened a second connection %v %d", err, dials.Load())
	}
	view := result.View
	call := func(operation string, args any) (*HarnessRemoteReply, error) {
		return control.Call(ctx, testJoinParams(t, name, view, operation, args))
	}
	if _, err := call("join", session); err != nil || dials.Load() != 1 {
		t.Fatal("refresh", err)
	}
	refuse := func(op string, args any) {
		t.Helper()
		if reply, err := call(op, args); err == nil || reply != nil {
			t.Fatalf("accepted %s", op)
		}
	}
	refuse("manage", nil)
	refuse("attach", session)
	refuse("join", map[string]string{"session": NewId().String()})
	refuse("respond_ui", map[string]any{"id": "fake", "confirmed": true})
	refuse("launch", &HarnessRemoteLaunch{Name: "other", Model: "local", Instructions: "task"})
	refuse("watch", &HarnessWatchOptions{Agents: []string{NewId().String()}})
	refuse("watch", &HarnessWatchOptions{From: map[string]uint64{NewId().String(): 1}})
	refuse("command", &HarnessRemoteCommand{Agent: NewId().String(), Mode: HarnessRpcPrompt, Text: "wrong"})
	for _, mode := range []string{HarnessRpcAbort, HarnessRpcFollowUp, HarnessRpcSteer, HarnessRpcContinue, HarnessRpcUiResponse, "edit"} {
		refuse("command", &HarnessRemoteCommand{Agent: agent, Mode: mode, Text: "denied"})
	}
	if _, err := call("watch", &HarnessWatchOptions{Agents: []string{agent}}); err != nil {
		t.Fatal("watch", err)
	}
	prompt := &HarnessRemoteCommand{Agent: agent, Mode: HarnessRpcPrompt, Text: "review when ready"}
	if _, err := call("command", prompt); err != nil {
		t.Fatal("prompt", err)
	}
	if steering, follow := devices.agent.queues(); len(steering) != 0 || !slices.Equal(follow, []string{prompt.Text}) {
		t.Fatal("busy prompt entered the wrong queue")
	}
	for {
		reply, err := call("events", nil)
		if err != nil {
			t.Fatal("events", err)
		}
		if len(reply.Events) > 0 {
			var event HarnessEvent
			if json.Unmarshal(reply.Events[0], &event) != nil || event.Agent != agent || event.Enclave != name || event.UiRequest() != nil {
				t.Fatal("wrong event")
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		default:
		}
	}
	lease.cancel()
	<-lease.done
	refuse("command", prompt)
	refuse("events", nil)
	if dials.Load() != 1 {
		t.Fatal("attempted fallback")
	}
}

// Invalid arguments never dial. A missing lease cannot be turned into a
// normal Attach, and revoking the enrolled key invalidates a joined view.
func TestHarnessJoinCurrentGrantOnly(t *testing.T) {
	core, devices, name, dials, _ := testHarnessRemoteControl(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	control := core.NewHarnessRemoteControl(ctx)
	defer control.Close()
	run := devices.agent.run.Id().String()
	for _, body := range []string{"{}", `{"session":"` + run + `","session":"` + run + `"}`, `{"session":"` + run + `","manage":true}`, `{"session":"bad"}`} {
		if _, err := control.Call(ctx, &HarnessRemoteParams{Operation: "join", Harness: name, Body: json.RawMessage(body)}); err == nil || dials.Load() != 0 {
			t.Fatal("accepted malformed join")
		}
	}
	request := testJoinParams(t, name, "", "join", map[string]string{"session": run})
	if _, err := control.Call(ctx, request); err == nil || dials.Load() != 1 {
		t.Fatal("unheld session opened")
	}
	testJoinLease(t, devices)
	result, err := control.Call(ctx, request)
	if err != nil || dials.Load() != 2 {
		t.Fatal("verified session refused", err)
	}
	devices.net.mustPost(devices.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: devices.net.header(), KeyId: testConfigId("desktop ssh").Bytes()})
	request.View = result.View
	if _, err := control.Call(ctx, request); err == nil || dials.Load() != 2 {
		t.Fatal("revoked identity used prior view or fallback")
	}
}
