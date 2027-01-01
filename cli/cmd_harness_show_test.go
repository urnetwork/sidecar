// ur harness show (CTXH-M11-04; DESIGN-COMPUTE §24.6): the daemon taints each run its caller's ancestry binds before it
// reads anything, a refused taint reading nothing; a run's text prints only to a terminal, off one the daemon is asked
// for stubs and the view prints each node's and message's place and size alone; and --call names a call from 1.

package cli

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon target that answers a run as a test sets it, recording each taint and show in order.
type testUrHarnessShowTarget struct {
	testUrDaemonTarget
	stateLock sync.Mutex
	// "taint <pid>" and "show <run> <call> <terminal>", in order
	steps []string
	// the taint's answer
	taintErr error
}

func (self *testUrHarnessShowTarget) harnessShowTaint(ctx context.Context, network string, pid int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steps = append(self.steps, "taint "+strconv.Itoa(pid))
	return self.taintErr
}

func (self *testUrHarnessShowTarget) harnessShow(ctx context.Context, params *urHarnessShowParams) (*urHarnessShowReply, error) {
	self.stateLock.Lock()
	self.steps = append(self.steps, "show "+params.Run+" "+strconv.Itoa(params.Call)+" "+map[bool]string{true: "terminal", false: "stubs"}[params.Terminal])
	self.stateLock.Unlock()
	reply := &urHarnessShowReply{RunId: params.Run, CallCount: 1, Stubbed: !params.Terminal}
	if params.Call == 0 {
		node := &urHarnessShowNode{NodeId: strings.Repeat("ab", 16), Type: "message", State: "live", ByteCount: 42}
		if params.Terminal {
			node.Item = `{"message":{"content":"a secret plan","role":"user"}}`
		}
		reply.Nodes = []*urHarnessShowNode{node}
		return reply, nil
	}
	message := &urHarnessShowMessage{Role: "user", ByteCount: 13}
	if params.Terminal {
		message.Text = "a secret plan"
	}
	reply.Call = &urHarnessShowCall{N: params.Call, Check: "verified", Renderer: "harness-1", Exact: true, Messages: []*urHarnessShowMessage{message}}
	return reply, nil
}

// The steps so far.
func (self *testUrHarnessShowTarget) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.steps...)
}

// Off a terminal the daemon is asked for stubs, and neither the tree nor a call prints any of the run's text: each
// node and message prints its place and size alone. On one, the text prints.
func TestUrHarnessShowStubsOffTerminal(t *testing.T) {
	target := &testUrHarnessShowTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	runId := sidecar.NewId().String()
	for _, args := range [][]string{{"ur", "harness", "show", runId}, {"ur", "harness", "show", runId, "--call=1"}} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), args); code != urExitOk {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
		if strings.Contains(stdout.String(), "a secret plan") || !strings.Contains(stdout.String(), "only to a terminal") {
			t.Fatalf("off a terminal, %v printed %q", args, stdout.String())
		}
		cli, stdout, stderr = newTestUrCli(daemon.socketPath)
		cli.stdoutIsTerminal = func() bool { return true }
		if code := cli.main(context.Background(), args); code != urExitOk {
			t.Fatalf("%v on a terminal: exit %d: %s", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "a secret plan") {
			t.Fatalf("on a terminal, %v printed %q", args, stdout.String())
		}
	}
	steps := target.taken()
	if len(steps) != 8 || !strings.HasSuffix(steps[1], " 0 stubs") || !strings.HasSuffix(steps[3], " 0 terminal") || !strings.HasSuffix(steps[5], " 1 stubs") {
		t.Fatalf("steps %v", steps)
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "harness", "show", runId, "--call=0"}); code == urExitOk {
		t.Fatal("--call=0 was taken")
	}
}

// The daemon taints the caller's ancestry's runs, with the caller's pid, before it reads the run; a taint that fails
// reads nothing and fails the call.
func TestUrHarnessShowTaintsAncestorRuns(t *testing.T) {
	target := &testUrHarnessShowTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	runId := sidecar.NewId().String()
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "harness", "show", runId}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	steps := target.taken()
	if len(steps) != 2 || steps[0] != "taint "+strconv.Itoa(os.Getpid()) || !strings.HasPrefix(steps[1], "show "+runId) {
		t.Fatalf("steps %v", steps)
	}
	target.taintErr = errors.New("the run file did not take its taint")
	cli, _, _ = newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "harness", "show", runId}); code == urExitOk {
		t.Fatal("a show ran past a failed taint")
	}
	if steps := target.taken(); len(steps) != 3 || !strings.HasPrefix(steps[2], "taint ") {
		t.Fatalf("after a failed taint: %v", steps)
	}
}

// A run's own recorded choice is displayed even off terminal. An invalid or foreign node cannot override it.
func TestUrHarnessShowRecordedStrength(t *testing.T) {
	node := func(item string) *sidecar.SessionReadNode {
		return &sidecar.SessionReadNode{Body: &protocol.SessionEntryBody{Type: uint32(sidecar.SessionNodeModelChange), Item: []byte(item)}}
	}
	for _, row := range []struct {
		item string
		want sidecar.HarnessStrength
	}{
		{`{"harnessStrength":"weak"}`, sidecar.HarnessStrengthWeak},
		{`{"harnessStrength":"strong"}`, sidecar.HarnessStrengthStrong},
		{`{"harnessMode":"lean"}`, sidecar.HarnessStrengthWeak},
		{`{"harnessMode":"guided"}`, sidecar.HarnessStrengthStrong},
		{`{}`, sidecar.HarnessStrengthStrong},
	} {
		foreign := node(`{"harnessStrength":"weak"}`)
		foreign.Untrusted = true
		invalid := node(`{"harnessStrength":"strong"}`)
		invalid.Invalid = errors.New("invalid")
		mixed := node(`{"harnessStrength":"weak","harnessMode":"guided"}`)
		view := &sidecar.SessionRunView{RunId: sidecar.NewId(), Nodes: []*sidecar.SessionReadNode{node(row.item), foreign, invalid, mixed}}
		reply := sidecar.HarnessShowReplyOf(view, &urHarnessShowParams{}, nil)
		if reply.Strength != row.want || reply.Nodes[0].Item != "" {
			t.Errorf("record %s returned %+v", row.item, reply)
		}
	}
}

// HSTR-19. A later model selection leaves the original model's measured row in the run view.
// A foreign row cannot replace a trusted one, even where it appears first.
func TestUrHarnessShowRecordedSettings(t *testing.T) {
	node := func(item string) *sidecar.SessionReadNode {
		return &sidecar.SessionReadNode{Body: &protocol.SessionEntryBody{Type: uint32(sidecar.SessionNodeModelChange), Item: []byte(item)}}
	}
	foreign := node(`{"harnessStrength":"weak","harnessSettings":{"measured_on":"2026-12-12","parse_gates":true}}`)
	foreign.Untrusted = true
	initial := node(`{"harnessStrength":"weak","harnessSettings":{"measured_on":"2026-12-15","parse_gates":false,"command_syntax":true,"no_progress_turns":34}}`)
	changed := node(`{"harnessStrength":"weak"}`)
	view := &sidecar.SessionRunView{RunId: sidecar.NewId(), Nodes: []*sidecar.SessionReadNode{foreign, initial, changed}}
	reply := sidecar.HarnessShowReplyOf(view, &urHarnessShowParams{}, nil)
	if got := urHarnessSettingsLine(reply.Settings); got != "settings measured 2026-12-15: check a command's syntax first: on, stop after turns with no progress: 34, refuse edits that break a file: off" {
		t.Fatalf("recorded settings %q", got)
	}
}

// Every measured setting has its own words, none twice, so no field's name reaches a person.
func TestUrHarnessSettingsEachHaveWords(t *testing.T) {
	settings, said := reflect.TypeFor[sidecar.HarnessModelSettings](), map[string]bool{}
	for i := range settings.NumField() {
		name, _, _ := strings.Cut(settings.Field(i).Tag.Get("json"), ",")
		if name == "measured_on" || name == "first_token_p95_ms" {
			continue
		}
		words := urHarnessSettingWords[name]
		if words == "" || strings.Contains(words, "_") || said[words] {
			t.Errorf("%s is called %q", name, words)
		}
		said[words] = true
	}
}

// Where nobody can tell what runs ur harness show or export, the person reads what to do, not the system's word for it.
// A run whose taint does not write is another matter, and keeps its reason.
func TestUrHarnessSaysThatItsCallerIsUntold(t *testing.T) {
	if urHarnessTaintError(nil) != nil {
		t.Error("a taint that took is refused")
	}
	for _, err := range []error{sidecar.ErrProcessUnknown, sidecar.ErrProcessAncestryUntold} {
		if got := urHarnessTaintError(err); got != errUrHarnessCallerUntold || !strings.Contains(got.Error(), "terminal window you opened yourself") {
			t.Errorf("%v reads %q", err, got)
		}
	}
	unwritten := errors.New("the run file does not write")
	if got := urHarnessTaintError(unwritten); !errors.Is(got, unwritten) || errors.Is(got, errUrHarnessCallerUntold) {
		t.Errorf("a taint that does not write reads %q", got)
	}
}

// HSTR-4. The record names each call's model with the effort it was asked for, and the view says both, off a terminal
// too, for the tree and for one call. A call whose body is not held says neither.
func TestUrHarnessShowRecordedEffort(t *testing.T) {
	view := &sidecar.SessionRunView{RunId: sidecar.NewId(), Calls: []*sidecar.SessionReadCall{
		{Body: &protocol.ModelCallBody{Model: "chatgpt-gpt-6-luna-medium"}},
		{Body: &protocol.ModelCallBody{Model: "chutes-qwen3.8-27b-tee-off"}},
		{},
	}}
	printed := func(reply *urHarnessShowReply) string {
		cli, stdout, _ := newTestUrCli("")
		printUrHarnessShow(cli, reply)
		return stdout.String()
	}
	tree := printed(sidecar.HarnessShowReplyOf(view, &urHarnessShowParams{}, nil))
	if !strings.Contains(tree, "\ncall 1: chatgpt-gpt-6-luna-medium, effort medium\ncall 2: chutes-qwen3.8-27b-tee-off, effort off\n[the run's text") {
		t.Errorf("the tree printed %q", tree)
	}
	for n, want := range map[int]string{1: "\nchatgpt-gpt-6-luna-medium, effort medium\n", 2: "\nchutes-qwen3.8-27b-tee-off, effort off\n", 3: ""} {
		call := printed(sidecar.HarnessShowReplyOf(view, &urHarnessShowParams{Call: n}, &sidecar.SessionRebuilt{Check: sidecar.SessionCheckVerified, Renderer: "harness-1", Exact: true}))
		if (want == "" && strings.Contains(call, "effort")) || !strings.Contains(call, want) {
			t.Errorf("call %d printed %q, want %q", n, call, want)
		}
	}
}
