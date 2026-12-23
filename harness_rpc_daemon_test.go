//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The caller's end of a harness-rpc session over the daemon's socket, as ur harness rpc relays it.
type testHarnessRpcDaemonLink struct {
	DaemonSessionStream
	client *DaemonClient
}

// A carried session's caller writes no origin: the daemon reads the session's.
func (self *testHarnessRpcDaemonLink) Header() *HarnessAttachHeader {
	return HarnessAttachUnknownHeader(Id{})
}

// Ends the session.
func (self *testHarnessRpcDaemonLink) Close() error {
	return self.client.Close()
}

// A daemon serving harness-rpc over resolve, recording each hello resolve was asked for.
func startTestHarnessRpcDaemon(t *testing.T, resolve harnessRpcDaemonResolve) (*testDaemon, chan *DaemonHello) {
	t.Helper()
	started := startTestDaemon(t, nil)
	resolved := make(chan *DaemonHello, 16)
	handler := newHarnessRpcDaemonMode(func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
		resolved <- hello
		return resolve(ctx, hello)
	})
	if err := started.daemon.RegisterMode(DaemonModeHarnessRpc, handler); err != nil {
		t.Fatal(err)
	}
	return started, resolved
}

// A session of the hello ur harness rpc --manage sends, edited, and the caller's codec on it.
func dialTestHarnessRpc(t *testing.T, started *testDaemon, edit func(hello *DaemonHello)) (*HarnessRpcCodec, *testHarnessRpcDaemonLink) {
	t.Helper()
	hello := &DaemonHello{
		Mode: DaemonModeHarnessRpc, Version: testDaemonVersion, Pid: 100,
		RpcMode: string(HarnessRpcModeManage), RpcHarness: HarnessRpcHarnessUr, Confirmed: true,
	}
	if edit != nil {
		edit(hello)
	}
	client, err := DialDaemon(context.Background(), started.socketPath, hello)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	link := &testHarnessRpcDaemonLink{DaemonSessionStream: client.Stream(), client: client}
	return NewHarnessRpcCodec(link, HarnessRpcCaller, nil), link
}

// The first path (HARN-M14-02): ur harness rpc --manage's session on the daemon's socket reaches the network's Harness
// and lists the agents the person opened through the daemon's own harness methods, each with its model, run and
// status; the relay's end of input ends the session.
func TestHarnessRpcDaemonManageListsAgentsOverTheSocket(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	methods := newTestHarnessDaemonMethods(world, nil)
	person := &testHarnessCaller{pid: 100, confirmed: true}
	builder, builderReply := testHarnessDaemonAgent(t, world, methods, person, &HarnessAgentParams{Name: "builder", Model: harnessTestModel})
	tester, testerReply := testHarnessDaemonAgent(t, world, methods, person, &HarnessAgentParams{Name: "tester", Model: harnessTestModel})
	if !builderReply.Created || !testerReply.Created {
		t.Fatalf("agents %+v %+v", builderReply, testerReply)
	}
	ownSidecarId := Id{9}
	started, resolved := startTestHarnessRpcDaemon(t, func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
		return &harnessRpcDaemonTarget{harness: world.harness, sidecarId: ownSidecarId, current: func() bool { return true }}, nil
	})
	caller, link := dialTestHarnessRpc(t, started, nil)
	if _, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); err != nil {
		t.Fatal(err)
	}
	if hello := <-resolved; hello.PeerPid <= 0 || !hello.Confirmed || hello.RpcMode != string(HarnessRpcModeManage) {
		t.Fatalf("the mode resolved %+v", hello)
	}
	want := []HarnessManageAgent{
		{Name: "builder", Id: builder.Id(), Model: harnessTestModel, Run: builder.Run().Id(), Status: AgentStateIdle},
		{Name: "tester", Id: tester.Id(), Model: harnessTestModel, Run: tester.Run().Id(), Status: AgentStateIdle},
	}
	if got := testHarnessManageList(t, caller, "list-1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("listing %+v, want %+v", got, want)
	}
	// a Pi command, or one the draft does not serve yet, is answered failed and the session goes on
	command := NewHarnessRpcCommand("prompt-1", HarnessRpcPrompt)
	if err := command.SetField("agent", builder.Id().String()); err != nil {
		t.Fatal(err)
	}
	if err := command.SetField("message", "not served yet"); err != nil {
		t.Fatal(err)
	}
	if response := testHarnessManageResponse(t, caller, command); response.Success || response.Data != nil {
		t.Fatalf("an unserved command answered %+v", response)
	}
	if got := testHarnessManageList(t, caller, "list-2"); len(got) != 2 {
		t.Fatalf("the session did not go on: %+v", got)
	}
	if err := link.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := caller.ReadRecord(); !errors.Is(err, ErrHarnessRpcClosed) {
		t.Fatalf("the session did not end with its input: %v", err)
	}
}

// The daemon reads the session's origin, never a line: a session ur did not confirm, or one under a harness process,
// is an unknown run's, and the management mode answers its handshake refused, with nothing of the Harness.
func TestHarnessRpcDaemonUnconfirmedOrUnderHarnessRefused(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "private-name", "fixture/example")
	h.agents[agent.id] = agent
	for _, test := range []struct {
		name         string
		confirmed    bool
		underHarness bool
	}{
		{name: "piped", confirmed: false},
		{name: "under a harness", confirmed: true, underHarness: true},
	} {
		started, _ := startTestHarnessRpcDaemon(t, func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
			return &harnessRpcDaemonTarget{harness: h, sidecarId: Id{9}, underHarness: test.underHarness, current: func() bool { return true }}, nil
		})
		caller, _ := dialTestHarnessRpc(t, started, func(hello *DaemonHello) { hello.Confirmed = test.confirmed })
		_, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr))
		if !errors.Is(err, ErrHarnessRpcHandshake) || !strings.Contains(err.Error(), harnessRpcManageRefusal) ||
			strings.Contains(err.Error(), "private-name") {
			t.Fatalf("%s: the handshake returned %v", test.name, err)
		}
	}
}

// A link mode there is none of, a harness but ur and a network that reaches no Harness are refused in the link's
// protocol, the first two before any network is resolved. pig is no such harness, as any other name is (HIMP-12).
func TestHarnessRpcDaemonRefusesOtherModeOtherHarnessAndUnresolved(t *testing.T) {
	unresolved := errors.New("fixture: no Harness runs for that network")
	started, resolved := startTestHarnessRpcDaemon(t, func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
		return nil, unresolved
	})
	for _, test := range []struct {
		name    string
		edit    func(hello *DaemonHello)
		hello   *HarnessRpcHelloArgs
		refusal string
	}{
		{
			name:    "another mode",
			edit:    func(hello *DaemonHello) { hello.RpcMode = "all" },
			hello:   NewHarnessRpcHelloArgs(HarnessRpcModeSession, HarnessRpcHarnessUr),
			refusal: "no such link mode",
		},
		{
			name:    "pig",
			edit:    func(hello *DaemonHello) { hello.RpcHarness = "pig" },
			hello:   NewHarnessRpcHelloArgs(HarnessRpcModeManage, "pig"),
			refusal: "no such harness",
		},
		{
			name:    "unknown harness",
			edit:    func(hello *DaemonHello) { hello.RpcHarness = "other" },
			hello:   NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr),
			refusal: "no such harness",
		},
		{
			name:    "unresolved",
			hello:   NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr),
			refusal: unresolved.Error(),
		},
	} {
		caller, _ := dialTestHarnessRpc(t, started, test.edit)
		if _, err := caller.Hello(test.hello); !errors.Is(err, ErrHarnessRpcHandshake) || !strings.Contains(err.Error(), test.refusal) {
			t.Fatalf("%s: the handshake returned %v", test.name, err)
		}
	}
	if count := len(resolved); count != 1 {
		t.Fatalf("%d sessions were resolved, want only the one that passed the link's checks", count)
	}
}

// The session is admitted while the daemon hosts its Harness: once it does not, the next list is withheld.
func TestHarnessRpcDaemonAdmissionEndsWithTheHosting(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "worker", "fixture/example")
	h.agents[agent.id] = agent
	hosted := make(chan bool, 1)
	hosted <- true
	started, _ := startTestHarnessRpcDaemon(t, func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
		return &harnessRpcDaemonTarget{harness: h, sidecarId: Id{9}, current: func() bool {
			current := <-hosted
			hosted <- current
			return current
		}}, nil
	})
	caller, _ := dialTestHarnessRpc(t, started, nil)
	if _, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); err != nil {
		t.Fatal(err)
	}
	if got := testHarnessManageList(t, caller, "hosted"); len(got) != 1 || got[0].Name != "worker" {
		t.Fatalf("listing %+v", got)
	}
	<-hosted
	hosted <- false
	response := testHarnessManageResponse(t, caller, NewHarnessRpcCommand("unhosted", HarnessRpcListAgents))
	if response.Success || response.Data != nil || response.Error != "the agent list is not authorized" {
		t.Fatalf("a Harness the daemon no longer hosts answered %+v", response)
	}
}

// ur daemon's own mode: a network the daemon does not host, or whose Sidecar runs no Harness, reaches none, and the
// session is refused with the reason.
func TestHarnessRpcDaemonModeRefusesWhereNoHarnessRuns(t *testing.T) {
	started := startTestDaemon(t, nil)
	if err := started.daemon.RegisterMode(DaemonModeHarnessRpc, NewHarnessRpcDaemonMode(started.daemon)); err != nil {
		t.Fatal(err)
	}
	caller, _ := dialTestHarnessRpc(t, started, nil)
	if _, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); !errors.Is(err, ErrHarnessRpcHandshake) {
		t.Fatalf("a daemon hosting no network answered %v", err)
	}
	hosted, _, _ := newIdentityTestSidecar(t)
	identity := hosted.Identity()
	if err := started.daemon.AddSidecar(identity.NetworkId, hosted); err != nil {
		t.Fatal(err)
	}
	if _, err := hosted.Harness(); err == nil {
		t.Fatal("the identity fixture runs a Harness, so this case no longer reaches a Sidecar without one")
	}
	caller, _ = dialTestHarnessRpc(t, started, func(hello *DaemonHello) { hello.Network = identity.NetworkId.String() })
	if _, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)); !errors.Is(err, ErrHarnessRpcHandshake) {
		t.Fatalf("a Sidecar with no Harness answered %v", err)
	}
}

// The hello's harness-rpc fields belong to its mode alone, which needs its link's mode and harness.
func TestDaemonHelloHarnessRpcFields(t *testing.T) {
	bound := DefaultSidecarSettings().LocalSettings.HelloByteCount
	for _, line := range []string{
		`{"ur_local":1,"mode":"control","version":"synthetic-version","rpc_mode":"manage"}`,
		`{"ur_local":1,"mode":"mcp","version":"synthetic-version","ur_confirmed":true}`,
		`{"ur_local":1,"mode":"control","version":"synthetic-version","network":"k7q2m9"}`,
		`{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_harness":"ur"}`,
		`{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_mode":"manage"}`,
		`{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_mode":"manage","rpc_harness":"ur","repo":"k7q2m9/repo"}`,
		// a session's id belongs to the session mode, and is an id
		`{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_mode":"manage","rpc_harness":"ur","rpc_session":"01010101-0101-0101-0101-010101010101"}`,
		`{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_mode":"session","rpc_harness":"ur","rpc_session":"newest"}`,
		`{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_mode":"session","rpc_harness":"ur","rpc_session":"00000000-0000-0000-0000-000000000000"}`,
		`{"ur_local":1,"mode":"control","version":"synthetic-version","rpc_session":"01010101-0101-0101-0101-010101010101"}`,
	} {
		if hello, code, err := parseDaemonHello([]byte(line), "synthetic-version", bound); err == nil || hello != nil || code != DaemonHelloErrorMalformed {
			t.Errorf("accepted %s: %+v %q", line, hello, code)
		}
	}
	line := `{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","network":"k7q2m9","rpc_mode":"manage","rpc_harness":"ur","ur_confirmed":true}`
	hello, _, err := parseDaemonHello([]byte(line), "synthetic-version", bound)
	if err != nil || hello.Network != "k7q2m9" || hello.RpcMode != "manage" || hello.RpcHarness != "ur" || !hello.Confirmed {
		t.Fatalf("refused or misread %s: %+v %v", line, hello, err)
	}
	line = `{"ur_local":1,"mode":"harness-rpc","version":"synthetic-version","rpc_mode":"session","rpc_harness":"ur","rpc_session":"01010101-0101-0101-0101-010101010101"}`
	hello, _, err = parseDaemonHello([]byte(line), "synthetic-version", bound)
	if err != nil || hello.RpcSession != "01010101-0101-0101-0101-010101010101" {
		t.Fatalf("refused or misread %s: %+v %v", line, hello, err)
	}
}
