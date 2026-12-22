//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// GPLAN-1..10 fixtures. The subprocess is this test binary in a restricted
// fixture mode. It speaks ACP over pipes and never starts a real agy,
// reads a home directory or contacts any issuer.
package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A separate process with exactly the stdin/out pipes owned by the daemon.
type testGooglePipe struct {
	io.ReadCloser
	io.WriteCloser
	cmd *exec.Cmd
}

// End this fixture without waiting for another prompt.
func (self *testGooglePipe) Close() error {
	self.WriteCloser.Close()
	self.ReadCloser.Close()
	return self.cmd.Wait()
}

// Fake ACP version 1. Reject a changed model, an extra message, a second
// tool server, a different mode or an "always" answer in the process.
func TestGooglePlanAcpBinary(t *testing.T) {
	if os.Getenv("SIDECAR_GOOGLE_PLAN_FIXTURE") != "acp" {
		return
	}
	writer := json.NewEncoder(os.Stdout)
	reader := bufio.NewScanner(os.Stdin)
	reply := func(id uint64, result any) {
		if writer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}) != nil {
			t.Fatal("write")
		}
	}
	sessions := map[string]bool{}
	prompts := map[uint64]string{}
	for reader.Scan() {
		frame := &googleAcpFrame{}
		if json.Unmarshal(reader.Bytes(), frame) != nil || frame.Version != "2.0" {
			t.Fatal("bad frame")
		}
		var id uint64
		if frame.Id != nil {
			id = *frame.Id
		}
		var params struct {
			Session string `json:"sessionId"`
			Cwd     string `json:"cwd"`
			Servers []struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
			} `json:"mcpServers"`
			Mode   string              `json:"modeId"`
			Config string              `json:"configId"`
			Value  string              `json:"value"`
			Prompt []map[string]string `json:"prompt"`
		}
		if len(frame.Params) > 0 && json.Unmarshal(frame.Params, &params) != nil {
			t.Fatal("bad params")
		}
		switch frame.Method {
		case "initialize":
			reply(id, map[string]int{"protocolVersion": 1})
		case "session/new", "session/load":
			if !strings.HasPrefix(params.Cwd, "/fixture/tasks/") || len(params.Servers) != 1 || params.Servers[0].Command != "ur" ||
				!slices.Equal(params.Servers[0].Args, []string{"mcp", "--harness", "agy", "--run", strings.TrimPrefix(params.Cwd, "/fixture/tasks/")}) {
				t.Fatal("session scope")
			}
			session := params.Cwd
			sessions[session] = true
			reply(id, map[string]string{"sessionId": session})
		case "session/set_mode":
			if !sessions[params.Session] || params.Mode != "default" && params.Mode != "accept-edits" {
				t.Fatal("mode")
			}
			reply(id, struct{}{})
		case "session/set_config_option":
			if !sessions[params.Session] || params.Config == "model" && params.Value != "gemini-4-carbon" ||
				params.Config == "thinking" && params.Value != "high" {
				t.Fatal("model")
			}
			reply(id, struct{}{})
		case "session/prompt":
			var fields map[string]any
			if json.Unmarshal(frame.Params, &fields) != nil || len(fields) != 2 || len(params.Prompt) != 1 || len(params.Prompt[0]) != 2 || params.Prompt[0]["type"] != "text" || !sessions[params.Session] {
				t.Fatal("prompt")
			}
			text := params.Prompt[0]["text"]
			if !strings.HasPrefix(text, "from your phone, asked by you\n") {
				t.Fatal("origin")
			}
			if strings.HasSuffix(text, "\nquota") {
				reply(id, map[string]string{"stopReason": "quota_exceeded"})
				continue
			}
			if strings.HasSuffix(text, "\npermission") {
				prompts[id] = params.Session
				writer.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": "session/request_permission", "params": map[string]any{
					"sessionId": params.Session, "toolCall": map[string]string{"title": "edit synthetic-secret"},
					"options": []map[string]string{{"optionId": "always", "kind": "allow_always"}, {"optionId": "ok", "kind": "allow_once"}, {"optionId": "no", "kind": "reject_once"}},
				}})
				continue
			}
			writer.Encode(map[string]any{"jsonrpc": "2.0", "method": "session/update", "params": map[string]any{"sessionId": params.Session, "update": map[string]any{
				"sessionUpdate": "agent_message_chunk", "content": map[string]string{"type": "text", "text": "answer synthetic-secret"},
			}}})
			reply(id, map[string]any{"stopReason": "end_turn", "usage": map[string]int{"inputTokens": 7, "outputTokens": 3}})
		case "":
			var selected struct {
				Outcome map[string]string `json:"outcome"`
			}
			if json.Unmarshal(frame.Result, &selected) != nil {
				t.Fatal("bad permission")
			}
			if prompts[id] == "" {
				// a stopped run's request is answered too, before or after its cancel
				if selected.Outcome["outcome"] != "cancelled" {
					t.Fatal("missing permission")
				}
				continue
			}
			option := selected.Outcome["optionId"]
			if option != "ok" && option != "no" && selected.Outcome["outcome"] != "cancelled" {
				t.Fatal("permanent approval")
			}
			delete(prompts, id)
			reason := "end_turn"
			if option != "ok" {
				reason = "cancelled"
			}
			reply(id, map[string]string{"stopReason": reason})
		case "session/cancel":
			for prompt, session := range prompts {
				if session == params.Session {
					delete(prompts, prompt)
				}
			}
		case "session/close":
			delete(sessions, params.Session)
			reply(id, struct{}{})
		default:
			t.Fatal("unknown request")
		}
	}
}

// A recorded personal login and a fake Google sign-in page, with no token.
type testGoogleLogin struct{}

// The pinned host is required even for a synthetic sign-in.
const testGooglePlanSignIn = "https://" + googlePlanSignInHost + "/fixture"

// The challenge is an inert string. No HTTP client opens it.
func (self *testGoogleLogin) Address() string {
	return testGooglePlanSignIn + "?state=address-canary"
}

// Only this one synthetic code can connect the machine.
func (self *testGoogleLogin) Send(ctx context.Context, code string) (*GooglePlanAccount, error) {
	if code != "code-canary" {
		return nil, ErrPlanSigninRefused
	}
	return testGoogleAccount(), nil
}

// No credential is ever kept.
func (self *testGoogleLogin) Close() {}

// The recorded account's model option.
func testGoogleAccount() *GooglePlanAccount {
	return &GooglePlanAccount{Account: "fixture@example.invalid", Plan: "AI", Workspace: true, Models: []GooglePlanModel{{
		Id: "gemini-4-carbon", Name: "Gemini 4 Carbon", By: "session", Efforts: []InferEffort{InferEffortLow, InferEffortHigh},
	}}}
}

// The host's synthetic release and authenticated Device and Member ids.
type testGoogleWorld struct {
	t                     *testing.T
	clock                 *harnessTestClock
	machine               *GooglePlanMachine
	owner, phone, desktop Id
	grant                 GooglePlanGrant
	release               GooglePlanRelease
	answer                SidecarActOrigin
	ask                   chan struct{}
	resume                chan struct{}
	stateLock             sync.Mutex
	records               []GooglePlanEvent
	last                  *GooglePlanOffer
	starts                int
	installed, deleted    bool
	sandboxWrites         []bool
	discovery             GooglePlanDiscovery
}

// Three connected identities: a computer and phone of one member and
// the member's machine as an optional private agents' enclave.
func newTestGoogleWorld(t *testing.T, enclave bool) *testGoogleWorld {
	t.Helper()
	world := &testGoogleWorld{t: t, clock: newHarnessTestClock(), owner: NewId(), phone: NewId(), desktop: NewId(), answer: SidecarActConfirmed,
		release: GooglePlanRelease{Version: "1.5.24", Acp: true}}
	on := true
	world.grant = GooglePlanGrant{Owner: world.owner, Device: world.phone, Origin: SidecarActConfirmed, OriginLine: "from your phone, asked by you",
		Disclosure: true, Policy: &PlanDefinition{Id: PlanIdGoogle, Text: GooglePlanSession, Runtime: "agy", On: &on, LeastVersion: "1.5.22"}}
	args := &GooglePlanMachineArgs{MachineId: world.desktop, Host: "laptop", Owner: world.owner, Clock: world.clock, Runtime: world, Enclave: enclave,
		StoreSandbox: func(ctx context.Context, enabled bool) error {
			world.sandboxWrites = append(world.sandboxWrites, enabled)
			return nil
		},
		Discovery: func(ctx context.Context) (GooglePlanDiscovery, error) { return world.discovery, nil },
		Admit: func(ctx context.Context, device, run Id) (*GooglePlanGrant, error) {
			if device != world.phone && device != world.desktop {
				return nil, ErrGooglePlanOwner
			}
			grant := world.grant
			grant.Device = device
			return &grant, nil
		},
		Publish: func(ctx context.Context, offer *GooglePlanOffer) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.last = offer
			return nil
		},
		Redact: func(text string) string { return strings.ReplaceAll(text, "synthetic-secret", "[private]") },
		Record: func(ctx context.Context, device Id, event *GooglePlanEvent) error {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.records = append(world.records, *event)
			return nil
		},
		Notify: func(device Id, event *GooglePlanEvent) {},
		Ask: func(ctx context.Context, device Id, event *GooglePlanEvent) (SidecarActOrigin, bool, error) {
			if device != world.phone || event.Text != "edit [private]" {
				return SidecarActUnconfirmed, false, ErrGooglePlanPermission
			}
			if world.ask != nil {
				select {
				case world.ask <- struct{}{}:
				case <-ctx.Done():
					return SidecarActUnconfirmed, false, ctx.Err()
				}
				select {
				case <-world.resume:
				case <-ctx.Done():
					return SidecarActUnconfirmed, false, ctx.Err()
				}
			}
			return world.answer, true, nil
		},
	}
	if enclave {
		args.Incarnation = NewId()
	}
	machine, err := newGooglePlanMachine(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	world.machine = machine
	t.Cleanup(machine.Close)
	return world
}

// The machine never runs an installer on a desktop.
func (self *testGoogleWorld) InstallPlanContainer(ctx context.Context, minimum int64) error {
	self.installed = minimum >= 5<<28
	if !self.installed {
		return ErrGooglePlanMachine
	}
	return nil
}

// The isolated plan's private storage is destroyed.
func (self *testGoogleWorld) DeletePlanContainer(context.Context) error {
	self.deleted = true
	return nil
}

// Return a pinned, recorded release.
func (self *testGoogleWorld) Probe(context.Context) (GooglePlanRelease, error) {
	return self.release, nil
}

// An in-place sign-in keeps the login entirely inside agy.
func (self *testGoogleWorld) LocalSignIn(context.Context) (*GooglePlanAccount, error) {
	return testGoogleAccount(), nil
}

// A remote sign-in binds only the sign-in command.
func (self *testGoogleWorld) LoginTerminal(ctx context.Context, args []string) (GooglePlanLogin, error) {
	if !slices.Equal(args, []string{"acp", "--login"}) {
		return nil, ErrGooglePlanProtocol
	}
	return &testGoogleLogin{}, nil
}

// No balance or token counts, just the two published shares.
func (self *testGoogleWorld) Usage(ctx context.Context, args []string) ([]byte, error) {
	if !slices.Equal(args, []string{"usage", "--json"}) {
		return nil, ErrGooglePlanProtocol
	}
	return []byte(`{"useG1Credits":true,"limits":[{"group":"gemini","window":"5h","left":0.2,"resets":"2026-12-20T00:00:00Z"},{"group":"gemini","window":"weekly","left":0.6,"resets":"2026-12-24T00:00:00Z"}]}`), nil
}

// The process has no user configuration, credential or executable search path.
func (self *testGoogleWorld) Start(ctx context.Context, args []string) (io.ReadWriteCloser, error) {
	if !slices.Equal(args, []string{"acp", "--sandbox"}) {
		return nil, ErrGooglePlanProtocol
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestGooglePlanAcpBinary$")
	cmd.Env = []string{"SIDECAR_GOOGLE_PLAN_FIXTURE=acp"}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.starts++
	self.stateLock.Unlock()
	return &testGooglePipe{ReadCloser: out, WriteCloser: in, cmd: cmd}, nil
}

// The fallback has no command or write mode.
func (self *testGoogleWorld) ReadOnlyTask(ctx context.Context, args []string, folder, text string) (string, error) {
	if !slices.Equal(args, []string{"-p", "--output-format", "stream-json", "--input-format", "stream-json", "--mode", "plan", "--sandbox"}) {
		return "", errors.New("not a plan")
	}
	return "read only", nil
}

// No folder escapes this run's root.
func (self *testGoogleWorld) Folder(ctx context.Context, run Id, folder string) (string, error) {
	if folder != "" {
		return "", ErrGooglePlanMachine
	}
	return "/fixture/tasks/" + run.String(), nil
}

// Complete the two messages from the originating device.
func (self *testGoogleWorld) connect() {
	self.t.Helper()
	question, err := self.machine.Begin(self.t.Context(), self.phone, self.machine.args.Enclave)
	if err != nil || !question.NeedsCode || question.Url == "" {
		self.t.Fatal("missing sign-in step", err)
	}
	if err := self.machine.SendCode(self.t.Context(), self.phone, "code-canary"); err != nil {
		self.t.Fatal(err)
	}
}

// A complete synthetic task on this machine.
func (self *testGoogleWorld) task(text string) *GooglePlanTask {
	return &GooglePlanTask{RunId: NewId(), MachineId: self.desktop, Model: "gemini-4-carbon", Effort: InferEffortHigh, Task: text}
}
