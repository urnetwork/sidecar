//go:build !js && !ios && !android && !sdk_mobile_bind

// Exercise both enclave command forms through the real registration
// and session binder. Neither synthetic host runs a command.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Building the whole catalog catches a second registration before
// testing the schemas actually published to clients.
func TestMcpEnclaveExecCatalog(t *testing.T) {
	server := newTestMcpServer(newFakeMcpDaemon(), sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	catalog := NewDaemonMcpCatalog(server, nil)
	count := 0
	for _, name := range catalog.Names() {
		if name == "enclave_exec" {
			count++
		}
	}
	entry := catalog.tools["enclave_exec"]
	if count != 1 || entry == nil || entry.tier != McpTierWrite || !entry.mayAct || entry.multiUse || entry.release {
		t.Fatal("expected one write-tier enclave command with outward review")
	}
	hints := entry.tool.Annotations
	if hints == nil || hints.ReadOnlyHint || hints.OpenWorldHint == nil || !*hints.OpenWorldHint {
		t.Fatal("lost command reach")
	}
	input := entry.tool.InputSchema.(*jsonschema.Schema)
	resolved, err := input.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The same presence checks apply to explicitly supplied empty
	// strings. No SSH option is silently dropped for a default call.
	for _, args := range []string{
		`{"command":"pwd"}`,
		`{"enclave":"studio","command":"cat ⟦ask:password:Code⟧"}`,
		`{"name":"studio","command":"cat","stdin":"hello","cwd":"/tmp","timeout":3,"network":"work"}`,
	} {
		in, _, err := mcpDecodeInput[mcpEnclaveCommand](resolved, []byte(args), false)
		if err != nil || in.Command == "" {
			t.Fatalf("valid command refused %v", err)
		}
		if in.Command == "cat" && (in.Name != "studio" || in.Stdin != "hello" || in.Cwd != "/tmp" || in.Timeout == nil || *in.Timeout != 3) {
			t.Fatal("lost SSH command options")
		}
	}
	for _, args := range []string{
		`{}`, `{"command":null}`, `{"command":""}`, `{"command":"pwd","name":""}`,
		`{"command":"pwd","name":null}`, `{"command":"pwd","enclave":null}`, `{"command":"pwd","enclave":""}`,
		`{"command":"pwd","name":"studio","enclave":"studio"}`, `{"command":"pwd","name":"","enclave":"studio"}`,
		`{"command":"pwd","stdin":""}`, `{"command":"pwd","enclave":"studio","cwd":""}`,
		`{"command":"pwd","timeout":1}`, `{"command":"pwd","name":"studio","timeout":0}`,
		`{"command":"pwd","name":"studio","timeout":null}`, `{"command":"pwd","name":"studio","timeout":1.5}`,
		`{"command":"cat ⟦secret:Code⟧","name":"studio"}`, `{"command":"pwd","agent_id":"other"}`,
		`{"command":"pwd","user":"root"}`, `{"command":"pwd","uses":2}`,
	} {
		if _, _, err := mcpDecodeInput[mcpEnclaveCommand](resolved, []byte(args), false); err == nil {
			t.Fatalf("accepted ambiguous command %s", args)
		}
	}
	output := entry.tool.OutputSchema.(*jsonschema.Schema)
	data, err := output.Properties["data"].Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"stdout":"out","stderr":"err","exit_code":-1}`,
		`{"stdout":"out","stderr":"err","exit_code":0,"truncated":false}`,
		`{"stdout":"out","stderr":"err","exit_code":1,"truncated":true,"timed_out":true}`,
	} {
		var value any
		if json.Unmarshal([]byte(raw), &value) != nil || data.Validate(value) != nil {
			t.Fatal("lost an existing result form")
		}
	}
}

// A fake session with both command hosts. One rejects every command.
// Neither may retry the other host after a refusal.
type testMcpEnclaveCommandNetwork struct {
	*fakeMcpToolNetwork
	id        sidecar.Id
	stateLock sync.Mutex
	commands  []sidecar.HumanBashParams
	run       sidecar.Id
	tainted   bool
	ssh       int
}

// The binder must verify the actual network.
func (self *testMcpEnclaveCommandNetwork) NetworkId() *sidecar.Id {
	return &self.id
}

// Stop at the private native gate. The caller may never try bash next.
func (self *testMcpEnclaveCommandNetwork) EnclaveTools(ctx context.Context, run, agent sidecar.Id, live func(context.Context) bool, taint func(context.Context, sidecar.RunTaintReason) error) (*sidecar.EnclaveTools, error) {
	if !live(ctx) {
		return nil, sidecar.ErrSidecarGateDenied
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ssh++
	return nil, sidecar.ErrSidecarGateDenied
}

// Observe write-ahead taint before the isolated runner sees the command.
func (self *testMcpEnclaveCommandNetwork) HumanBash(ctx context.Context, params *sidecar.HumanBashParams, run, agent sidecar.Id) (*sidecar.HumanBashResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commands = append(self.commands, *params)
	self.run = run
	self.tainted = self.runs.Tainted(run)
	if params.Command == "decline" {
		return nil, errors.New("private synthetic refusal")
	}
	if params.Command == "lose" {
		return nil, sidecar.ErrHumanBashLost
	}
	return &sidecar.HumanBashResult{Stdout: "out", Stderr: "err", ExitCode: 7}, ctx.Err()
}

// Check the exact number of calls only after reading the wire reply.
func (self *testMcpEnclaveCommandNetwork) check(t *testing.T, run sidecar.Id, bash, ssh int, want sidecar.HumanBashParams) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.commands) != bash || self.ssh != ssh || bash > 0 && (!self.tainted || self.run != run || self.commands[bash-1] != want) {
		t.Fatalf("wrong route, run or taint after %d isolated and %d SSH calls", len(self.commands), self.ssh)
	}
}

// Only an authenticated live command can touch the isolated runner.
// Preserve stand-ins for it and fence both streams separately.
func TestMcpEnclaveExecDispatch(t *testing.T) {
	env := newTestToolEnvWith(t, addEnclaveTools)
	host := &testMcpEnclaveCommandNetwork{fakeMcpToolNetwork: env.tools, id: env.networkId}
	env.daemon.hostNetwork(env.networkId, host)
	const version = "2026-07-28"
	conn := env.conn(version)
	for _, args := range []map[string]any{
		{"command": "pwd", "name": "studio", "enclave": "studio"},
		{"command": "pwd", "enclave": "studio", "timeout": nil},
		{"command": "cat ⟦secret:One⟧", "name": "studio"},
		{"command": "cat ⟦ask:wrong:One⟧"},
		{"command": "cat", "name": "studio", "stdin": "⟦secret:One⟧"},
		{"command": "pwd", "enclave": "⟦secret:One⟧"},
	} {
		reply := env.callTool(conn, version, "enclave_exec", args)
		if reply.Error == nil || reply.Error.Code != McpCodeInvalidArguments {
			t.Fatal("invalid shape reached a runner", reply.Error)
		}
	}
	host.check(t, env.runId, 0, 0, sidecar.HumanBashParams{})
	reply := env.callTool(conn, version, "enclave_exec", map[string]any{"name": "studio", "command": "cat", "cwd": "/tmp", "stdin": "text", "timeout": 3})
	if reply.Error == nil {
		t.Fatal("a refused SSH command reached the isolated runner")
	}
	host.check(t, env.runId, 0, 1, sidecar.HumanBashParams{})
	for i, in := range []sidecar.HumanBashParams{{Command: "pwd"}, {Enclave: "studio", Command: "cat ⟦ask:password:Code⟧"}, {Enclave: "studio", Command: "cat ⟦secret:Code⟧"}} {
		answer := env.callTool(conn, version, "enclave_exec", in)
		envelope := testEnvelopeOf(t, answer)
		var out mcpEnclaveCommandResult
		if json.Unmarshal(envelope.Data, &out) != nil || envelope.Trust != McpTrustUntrusted || out.ExitCode != 7 || out.Truncated != nil ||
			out.Stdout != McpUntrustedBegin+"\nout\n"+McpUntrustedEnd || out.Stderr != McpUntrustedBegin+"\nerr\n"+McpUntrustedEnd {
			t.Fatal("untrusted streams or isolated exit code lost")
		}
		host.check(t, env.runId, i+1, 1, in)
	}
	refusal := sidecar.HumanBashParams{Command: "decline"}
	reply = env.callTool(conn, version, "enclave_exec", refusal)
	if reply.Error == nil || reply.Error.Code != McpCodeUnavailable || strings.Contains(reply.Error.Message, "private synthetic refusal") {
		t.Fatal("unmasked or ignored host refusal")
	}
	host.check(t, env.runId, 4, 1, refusal)
	// a command that started is not told as one that was declined, which its agent would send again
	lost := sidecar.HumanBashParams{Command: "lose"}
	reply = env.callTool(conn, version, "enclave_exec", lost)
	if reply.Error == nil || reply.Error.Code != McpCodeUnavailable || !strings.Contains(reply.Error.Message, sidecar.ErrHumanBashLost.Error()) {
		t.Fatalf("a lost command answered %+v", reply.Error)
	}
	host.check(t, env.runId, 5, 1, lost)
}

// Raw duplicates must be refused before normal map decoding. Cover
// escaped aliases that decode to the same field name.
func TestMcpEnclaveExecDuplicateSelector(t *testing.T) {
	env := newTestToolEnvWith(t, addEnclaveTools)
	session := env.server.newSession(env.claude.RelayHello("builder"))
	call := env.hookTestEnv.call(session)
	host := &testMcpEnclaveCommandNetwork{fakeMcpToolNetwork: env.tools, id: env.networkId}
	call.Network = host
	for _, raw := range []string{
		`{"name":"studio","name":"other","command":"pwd"}`,
		`{"enclave":"studio","encl\u0061ve":"other","command":"pwd"}`,
		`{"command":"first","command":"second"}`,
	} {
		if _, err := testToolHandle(t, env.catalog, call, "enclave_exec", []byte(raw)); err == nil {
			t.Fatal("duplicate selection reached a host")
		}
	}
	host.check(t, env.runId, 0, 0, sidecar.HumanBashParams{})
}
