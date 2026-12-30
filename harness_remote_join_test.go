//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"encoding/json"
	"math"
	"runtime"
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
	device := devices.server.local.device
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
	// the conversation went on before any view was open, so its Harness keeps none of these events
	for range 2 {
		if err := devices.server.target.Emit(devices.agent.id, NewHarnessEvent(HarnessEventMessageUpdate)); err != nil {
			t.Fatal(err)
		}
	}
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
	// an event nobody was told of yet is no place to begin at, and the event after the first is gone, which one who saw the
	// first is told
	refuse("watch", &HarnessWatchOptions{Agents: []string{agent}, From: map[string]uint64{agent: math.MaxUint64}})
	refuse("watch", &HarnessWatchOptions{Agents: []string{agent}, From: map[string]uint64{agent: 1}})
	// from 0 is from the oldest kept, and the answer says that what came before it is gone
	if watched, err := call("watch", &HarnessWatchOptions{Agents: []string{agent}, From: map[string]uint64{agent: 0}}); err != nil || watched.Starts[agent] != 2 {
		t.Fatalf("a watch from 0: %+v %v", watched, err)
	}
	// one watch holds the connection, and a second doesn't take its place
	refuse("watch", &HarnessWatchOptions{Agents: []string{agent}})
	prompt := &HarnessRemoteCommand{Agent: agent, Mode: HarnessRpcPrompt, Text: "review when ready"}
	id, _ := ParseId(view)
	live := control.views[id]
	if !live.joinedCurrent(ctx) {
		t.Fatal("watch lost authorization")
	}
	if _, err := call("command", prompt); err != nil {
		steering, follow := devices.agent.queues()
		t.Fatalf("prompt %v, queued %d/%d, lease %v, permission %v, stream %v", err, len(steering), len(follow), lease.live(), live.joinedCurrent(ctx), live.session.codec.endedErr())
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
			runtime.Gosched()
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

// Test the queue independently of transport setup. A prompt following
// an interrupted lease must be refused even on a previously open run.
func TestHarnessJoinPromptLease(t *testing.T) {
	devices := newTestSshDevices(t)
	testHarnessManagementHost(t, devices, false)
	lease := testJoinLease(t, devices)
	agent := devices.agent
	agent.running = true
	command := NewHarnessRpcCommand("one", HarnessRpcPrompt)
	command.Origin = HarnessPersonOrigin()
	if err := command.SetField("message", "later"); err != nil {
		t.Fatal(err)
	}
	reply, err := agent.joinedPrompt(t.Context(), agent.run.Id(), command)
	if err != nil || reply == nil || !reply.Success {
		t.Fatal("joined prompt failed", err)
	}
	if steer, follow := agent.queues(); len(steer) != 0 || !slices.Equal(follow, []string{"later"}) {
		t.Fatal("incorrect queue")
	}
	lease.cancel()
	<-lease.done
	if _, err := agent.joinedPrompt(t.Context(), agent.run.Id(), command); err == nil {
		t.Fatal("stale prompt")
	}
}

// Prompt through one authenticated channel before a watch is attached.
func TestHarnessJoinSessionPrompt(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	lease := testJoinLease(t, devices)
	devices.agent.running = true
	ctx := t.Context()
	control := core.NewHarnessRemoteControl(ctx)
	defer control.Close()
	run := devices.agent.run.Id()
	result, err := control.Call(ctx, testJoinParams(t, name, "", "join", map[string]string{"session": run.String()}))
	if err != nil || result == nil || count.Load() != 1 {
		t.Fatal("join", err)
	}
	id, _ := ParseId(result.View)
	view := control.views[id]
	cmd := NewHarnessRpcCommand("first", HarnessRpcPrompt)
	if err := cmd.SetField("message", "later"); err != nil {
		t.Fatal(err)
	}
	response, err := view.session.Call(ctx, cmd)
	if err != nil || response == nil || !response.Success {
		t.Fatalf("single session prompt %v, reply %v, lease %v, current %v", err, response != nil, lease.live(), view.joinedCurrent(ctx))
	}
}

// Only the attested instance, its exact lease and this already enrolled
// member's SSH session can identify the interactive run behind a tag.
func TestHarnessJoinEnclave(t *testing.T) {
	if sample, err := new(HarnessRemoteSession).Hosts(t.Context()); sample != nil || err != ErrHarnessRpcRefused {
		t.Fatal("an unopened session exposed a host sample", err)
	}
	devices, world, host := testSshIncarnation(t)
	testHarnessManagementHost(t, devices, false)
	testJoinLease(t, devices)
	agent := devices.agent
	run := agent.run.Id()
	ctx, conn, done := devices.connect(t)
	ctx = context.WithValue(ctx, sshJoinTarget{}, run)
	args, err := devices.local.openAttachChannel(ctx, conn, host.device, run, devices.sign, HarnessPersonOrigin(), false, host, world.verifier)
	if err != nil || args == nil || args.enclaveEntry || args.fileGuest != (Id{}) || !sshJoinLink(args.Link, run) || sshAgentManagement(args.Link) {
		t.Fatal("admitted enclave failed or acquired unrelated rights", err)
	}
	args.sessionId = run
	args.targetName = "device:" + host.device.String()
	target := RemoteHarnessTarget{NetworkId: host.network, CallerId: devices.local.device, EnclaveId: host.id, Incarnation: host.incarnation, writer: host.device}
	if !sshJoinTargetMatches(args.Link, target) {
		t.Fatal("wrong enclave target")
	}
	for _, kind := range []string{"incarnation", "writer", "network", "caller", "device", "host"} {
		invalid := target
		switch kind {
		case "incarnation":
			invalid.Incarnation++
		case "writer":
			invalid.writer = NewId()
		case "network":
			invalid.NetworkId = NewId()
		case "caller":
			invalid.CallerId = NewId()
		case "device":
			invalid.DeviceId = host.device
		case "host":
			invalid.EnclaveId = NewId()
		}
		if sshJoinTargetMatches(args.Link, invalid) {
			t.Fatal("changed", kind)
		}
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeSession)
	if err != nil {
		t.Fatal(err)
	}
	if sample, err := session.Hosts(ctx); sample != nil || err != ErrHarnessRpcRefused || session.allowedInMode(ctx, HarnessRpcModeManage) {
		session.Close()
		t.Fatal("Join exposed host samples or management", err)
	}
	row, err := session.SessionAgent(ctx)
	session.Close()
	if err != nil || row == nil || row.Id != agent.id || row.Run != run {
		t.Fatal("unverified session", err)
	}
	if err := <-done; err != nil || len(devices.receipts) != 2 {
		t.Fatal("missing paired receipts", err)
	}
}
