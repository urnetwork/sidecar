//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person at one device asks another of theirs about its public names over the link they opened to it. The answer or
// the refusal comes back as it was given. An agent and a program that acts as itself ask nothing, and a device that was
// removed from the network is refused before anything is done.
func TestHarnessNamesOnAnotherDevice(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	var handler HarnessNamesHandler
	devices.server.target.names = func() HarnessNamesHandler { return handler }
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	view, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(ctx context.Context, body string) (*HarnessNamesReply, error) {
		reply, err := control.Call(ctx, &HarnessRemoteParams{Operation: HarnessRemoteNames, Harness: name, View: view.View, Body: json.RawMessage(body)})
		if err != nil {
			return nil, err
		}
		return reply.Names, nil
	}
	const publish = `{"method":"tls.name_publish","params":{"port":8080,"name":"demo"}}`
	if reply, err := ask(t.Context(), publish); err != nil || reply.Refusal != HarnessNamesRefusalNone || reply.Answer != nil {
		t.Fatalf("a device that publishes nothing: %+v, %v", reply, err)
	}
	asked := []*HarnessNamesCall{}
	answer, failure := &HarnessNamesReply{Answer: json.RawMessage(`{"problem":"taken"}`)}, error(nil)
	handler = func(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error) {
		asked = append(asked, call)
		return answer, failure
	}
	if reply, err := ask(t.Context(), publish); err != nil || string(reply.Answer) != `{"problem":"taken"}` || len(asked) != 1 ||
		asked[0].Method != TlsMethodNamePublish || string(asked[0].Params) != `{"port":8080,"name":"demo"}` {
		t.Fatalf("%+v, %v, asked %+v", reply, err, asked)
	}
	answer, failure = nil, errors.New("the key acme ran out")
	if _, err := ask(t.Context(), publish); !errors.Is(err, ErrHarnessRpcRefused) || err.Error() != ErrHarnessRpcRefused.Error() {
		t.Fatal(err)
	}
	count := len(asked)
	for _, body := range []string{`null`, `{}`, `{"method":""}`, `{"method":"tls.names","origin":"person"}`} {
		if _, err := ask(t.Context(), body); !errors.Is(err, ErrHarnessRpcRefused) || len(asked) != count {
			t.Fatalf("%s: %v", body, err)
		}
	}
	if _, err := ask(withSidecarProgramCaller(t.Context()), publish); err == nil || len(asked) != count {
		t.Fatalf("a program asked: %v", err)
	}
	if _, err := ask(harnessCallContext(t.Context(), &HarnessCall{}), publish); err == nil || len(asked) != count {
		t.Fatalf("an agent asked: %v", err)
	}
	// the phone is removed: the desktop reads its grant again before it does anything
	answer, failure = &HarnessNamesReply{Answer: json.RawMessage(`{}`)}, nil
	devices.net.mustPost(devices.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		devices.net.revocation(devices.net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if reply, err := ask(t.Context(), publish); err == nil || len(asked) != count {
		t.Fatalf("a removed device was answered %+v", reply)
	}
}

// Another member who may write to an agent here has no part in the names, whatever their device sends.
func TestHarnessNamesAreThePersonsAlone(t *testing.T) {
	world, _, sign := testSshRequested(t)
	testHarnessManagementHost(t, world, true)
	asked := false
	world.server.target.names = func() HarnessNamesHandler {
		asked = true
		return nil
	}
	ctx, conn, _ := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := session.Names(ctx, &HarnessNamesCall{Method: TlsMethodNames}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal(err)
	}
	cmd := NewHarnessRpcCommand("sent-anyway", HarnessRpcNames)
	if err := cmd.SetField("method", TlsMethodNames); err != nil {
		t.Fatal(err)
	}
	if response, err := session.call(ctx, cmd, HarnessRpcNames); err == nil && response.Success || asked {
		t.Fatalf("%+v, %v, asked %v", response, err, asked)
	}
}

// Only a person's own link to a device or a cloud computer of theirs carries the names. One with a login and one that
// another member asked for do not, at either end.
func TestHarnessNamesOverAnOwnLinkAlone(t *testing.T) {
	for name, over := range map[string]struct {
		edit   func(link *sshDeviceLink)
		served bool
	}{
		"an ordinary device": {edit: func(link *sshDeviceLink) {}, served: true},
		"an enclave":         {edit: func(link *sshDeviceLink) { link.grant.enclave = &sshEnclaveInstance{} }, served: true},
		"a login":            {edit: func(link *sshDeviceLink) { link.grant.login = "someone" }},
		"another member's":   {edit: func(link *sshDeviceLink) { link.grant.requested = []byte("activation") }},
	} {
		world := newTestSshDevices(t)
		testHarnessManagementHost(t, world, false)
		asked := 0
		world.server.target.names = func() HarnessNamesHandler {
			return func(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error) {
				asked += 1
				return &HarnessNamesReply{Answer: json.RawMessage(`{}`)}, nil
			}
		}
		lines := make(chan []byte, 8)
		caller, host := net.Pipe()
		t.Cleanup(func() { caller.Close() })
		link := &sshDeviceLink{
			channel: &testLineChannel{ctx: t.Context(), lines: lines}, conn: host, stop: func() bool { return true },
			grant:  &sshDeviceGrant{source: AclSidecarSubject(world.local.device), target: world.server.local.device, local: world.server.local},
			header: HarnessAttachHeader{SidecarId: world.local.device, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
		}
		over.edit(link)
		server, err := NewHarnessRpcServer(world.server.target, func(context.Context, HarnessAttachLink, Id, *Harness) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		codec := NewHarnessRpcCodec(link, HarnessRpcReceiver, world.server.target.settings)
		cmd := NewHarnessRpcCommand("one", HarnessRpcNames)
		cmd.Origin = HarnessPersonOrigin()
		if err := cmd.SetField("method", TlsMethodNames); err != nil {
			t.Fatal(err)
		}
		if err := server.serveNames(t.Context(), codec, world.local.device, cmd); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		response := &HarnessRpcResponse{}
		if err := json.Unmarshal(<-lines, response); err != nil || response.Success != over.served || (asked == 1) != over.served {
			t.Errorf("%s: %+v, %v, asked %d", name, response, err, asked)
		}
		if over.served {
			continue
		}
		// and nothing is sent over one
		session := &HarnessRemoteSession{codec: &HarnessRpcCodec{link: link, mode: HarnessRpcModeManage}}
		if _, err := session.Names(t.Context(), &HarnessNamesCall{Method: TlsMethodNames}); !errors.Is(err, ErrHarnessRpcRefused) || len(lines) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A receiver from before the names says that it doesn't know the command, which is told apart from a refusal. A field
// sent twice ends the command.
func TestHarnessNamesOfAnOlderDevice(t *testing.T) {
	before := NewHarnessRpcCommand("1", "ur_from_later")
	fault := harnessRpcCommandFault(HarnessRpcModeManage, before)
	if _, err := harnessNamesReplyOf(NewHarnessRpcFailure(before.Id, before.Type, fault)); !errors.Is(err, ErrHarnessNamesOutdated) {
		t.Fatalf("%q: %v", fault, err)
	}
	if _, err := harnessNamesReplyOf(NewHarnessRpcFailure("1", HarnessRpcNames, harnessRpcManageRefusal)); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal(err)
	}
	for _, line := range []string{
		`{"id":"1","type":"ur_names","method":"tls.names","method":"tls.name_publish"}`,
		`{"id":"1","type":"ur_names","method":"tls.name_publish","params":{"port":80,"port":81}}`,
	} {
		if _, _, err := ParseHarnessRpcCommand([]byte(line)); !errors.Is(err, ErrHarnessRpcMalformed) {
			t.Errorf("%s: %v", line, err)
		}
	}
}
