//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// Whose a command is, by the process that sent it (daemon_human_bash.go).

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
)

// A core's host that counts the commands it is given, and says whose each is.
type testHumanBashHost struct {
	SidecarHost
	input    *HumanInput
	requests []HumanInputRequest
	// how many commands reached the enclave
	ran int
	// what happens elsewhere while a command runs; nil for nothing
	running func()
}

// The core's one human input.
func (self *testHumanBashHost) HumanInputFor(*Sidecar) *HumanInput { return self.input }

// Records the request; the host is its own session.
func (self *testHumanBashHost) Begin(ctx context.Context, request HumanInputRequest, enclave string) (HumanEnclaveSession, error) {
	self.requests = append(self.requests, request)
	return self, nil
}

// A fixed enclave for the dialog to name.
func (self *testHumanBashHost) Destination() HumanDestination {
	return HumanDestination{EnclaveId: Id{1}, IncarnationId: Id{2}, Origin: "demo", Provider: "synthetic", Label: "A1", Egress: "none"}
}

// Counts the command and answers fixed output.
func (self *testHumanBashHost) Run(ctx context.Context, command string, descriptors []io.Reader) ([]byte, []byte, int, error) {
	self.ran += 1
	if self.running != nil {
		self.running()
	}
	return []byte("ran"), nil, 0, nil
}

// Nothing to end: the session is the host itself.
func (self *testHumanBashHost) Close() {}

// The daemon reads whose a command is from the process that sent it. The person's own that shows no dialog waits for
// their terminal; an agent's is its run's, tainted before it runs, and takes no confirmation; an unreadable caller's
// does not run.
func TestHumanBashCaller(t *testing.T) {
	network := testNetworkId
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	host := &testHumanBashHost{input: newTestHuman(t, &testHumanHost{text: "synthetic plum"})}
	core := &Sidecar{settings: DefaultSidecarSettings(), networkId: &network, instance: instance, host: host}
	runs, err := core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	table := testProcessTable{}
	table.add(40, 30, 400, "ur")
	table.add(30, 20, 300, "sh")
	table.add(20, 1, 200, "test harness")
	var bound *Id
	label, relay := "", false
	server := &humanBashDaemon{agent: func(pid int) (string, bool) { return label, relay }, sshRunDaemon: &sshRunDaemon{hosted: func() []DaemonNetwork { return []DaemonNetwork{{Sidecar: core, NetworkId: network}} }, table: table, depth: 5,
		bound: func(ctx context.Context, s *Sidecar, pid int) (*Id, error) { return bound, nil }}}
	call := func(params string, confirmed bool) *DaemonCall {
		return &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40, Pid: 80}, NetworkId: network, Sidecar: core, SessionDone: make(chan struct{}),
			Params: []byte(params), Confirmed: confirmed}
	}
	const plain, asking = `{"command":"echo hi"}`, `{"command":"read < ⟦ask:text:Demo⟧"}`
	ctx := t.Context()

	reply, err := server.humanBash(ctx, call(plain, false))
	if err != nil || !reply.(*DaemonHumanBashReply).NeedsTerminal || len(host.requests) != 0 {
		t.Fatalf("an unconfirmed command: %+v, %v, %d sent", reply, err, len(host.requests))
	}
	for i, sent := range []*DaemonCall{call(plain, true), call(asking, false)} {
		reply, err := server.humanBash(ctx, sent)
		if err != nil || reply.(*DaemonHumanBashReply).NeedsTerminal || reply.(*DaemonHumanBashReply).Stdout != "ran" || len(host.requests) != i+1 ||
			host.requests[i].Tool != "ur bash" || host.requests[i].AgentId != (Id{}) {
			t.Fatalf("the person's command %d: %+v, %v", i, reply, err)
		}
	}
	for _, params := range []string{`{}`, `{"command":"echo","run_id":"x"}`, `{"command":"echo","agent":"x"}`, `{"command":null}`, `{"command":"echo","network":"other"}`} {
		if reply, err := server.humanBash(ctx, call(params, true)); err == nil || reply != nil || len(host.requests) != 2 {
			t.Errorf("%s ran: %+v, %v", params, reply, err)
		}
	}
	// a saved secret this device doesn't have is known only once the enclave is, and still nothing runs
	if reply, err := server.humanBash(ctx, call(`{"command":"echo ⟦secret:Demo⟧"}`, true)); !errors.Is(err, ErrHumanInputUnavailable) || reply != nil || host.ran != 2 {
		t.Errorf("a secret nobody saved: %+v, %v, %d ran", reply, err, host.ran)
	}
	host.requests = host.requests[:2]
	// a harness whose relay is open and whose run nothing recorded: the command can be its agent's, so it is nobody's
	relay = true
	for _, sent := range []*DaemonCall{call(plain, false), call(plain, true), call(asking, false)} {
		if reply, err := server.humanBash(ctx, sent); !errors.Is(err, errHumanBashCaller) || reply != nil || len(host.requests) != 2 {
			t.Fatalf("a command from under an unrecorded harness: %+v, %v", reply, err)
		}
	}

	run, agent := NewId(), NewId()
	if err := runs.Create(ctx, &RunFile{RunId: run, Harness: "example", ProcessId: 20, ProcessStartMillis: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.humanBash(ctx, call(plain, true)); !errors.Is(err, errHumanBashCaller) || len(host.requests) != 2 {
		t.Fatalf("a run its binder does not know: %v", err)
	}
	bound = &run
	if _, err := server.humanBash(ctx, call(plain, true)); !errors.Is(err, errHumanBashAgent) || len(host.requests) != 2 {
		t.Fatalf("a run with no agent: %v", err)
	}
	attached := call(plain, false)
	attached.Agent = &SidecarAgent{Id: &agent}
	reply, err = server.humanBash(ctx, attached)
	if err != nil || reply.(*DaemonHumanBashReply).NeedsTerminal || len(host.requests) != 3 {
		t.Fatalf("the agent's command: %+v, %v", reply, err)
	}
	if sent := host.requests[2]; sent.RunId != run || sent.AgentId != agent || sent.Tool != "enclave_exec" || !sent.Tainted {
		t.Fatalf("whose the agent's command was: %+v", sent)
	}
	// one that ran, though its run could no longer be told once it had, is never told as one that did not run
	ranBefore := host.ran
	host.running = func() { bound = nil }
	if reply, err := server.humanBash(ctx, attached); err != error(errHumanBashKept) || reply != nil || host.ran != ranBefore+1 {
		t.Fatalf("a command whose run was lost as it ran: %+v, %v, %d ran", reply, err, host.ran-ranBefore)
	}
	host.running, bound = nil, &run
	host.requests = host.requests[:3]
	// a session that names no agent takes its harness's relay's, by a label this network can register, or runs nothing
	for _, refused := range []string{"not a label!", "claude-laptop"} {
		label = refused
		if _, err := server.humanBash(ctx, call(plain, false)); !errors.Is(err, errHumanBashAgent) || len(host.requests) != 3 {
			t.Fatalf("an agent named %q: %v", refused, err)
		}
	}
	if name := core.humanAgentName(ctx, run, agent); name != "example" {
		t.Fatalf("the dialog names %q for an agent with no registered name", name)
	}
	registered, _ := newAgentRegistryTestSidecar(t, NewSidecarMemoryBackend(), newFakeKeyStore(), true)
	core.coreSecrets, core.identity = registered.coreSecrets, registered.identity
	relayed, err := registered.ResolveAgentId(label)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.humanBash(ctx, call(plain, false)); err != nil || len(host.requests) != 4 || host.requests[3].AgentId != relayed || host.requests[3].RunId != run {
		t.Fatalf("the relay's agent's command: %+v, %v", host.requests, err)
	}
	if file, err := runs.Get(run); err != nil || !file.Tainted || !slices.Contains(file.TaintReasons, RunTaintUntrustedData) {
		t.Fatalf("the run that reads the output: %+v, %v", file, err)
	}
}
