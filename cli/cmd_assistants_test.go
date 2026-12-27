package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon with one computer's outside assistants. An act changes here as the daemon's does, unless refused says otherwise.
type testUrAssistants struct {
	here    sidecar.AssistantServerStatus
	reading *sidecar.StandingApprovalsReading
	refused string
	// the acts, in order
	acts []string
}

func startTestUrAssistants(t *testing.T, assistants *testUrAssistants) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		register := func(name string, confirm bool, act func()) {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if confirm {
					assistants.acts = append(assistants.acts, name)
				}
				if assistants.refused == "" {
					act()
				}
				here := assistants.here
				return &sidecar.DaemonAssistantsReply{View: &sidecar.AssistantsView{Here: &here, Computers: []*sidecar.AssistantComputer{
					{SidecarId: sidecar.NewId(), Name: "desk", Address: "https://assistant-b.net.example/mcp"}}}, Refused: assistants.refused}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
		register(sidecar.DaemonMethodAssistantsStatus, false, func() {})
		register(sidecar.DaemonMethodAssistantsTurnOn, true, func() {
			assistants.here = sidecar.AssistantServerStatus{On: true, Reachable: true, Address: "https://assistant-a.net.example/mcp", WindowEndMs: 1_800_000_000_000}
		})
		register(sidecar.DaemonMethodAssistantsConnect, true, func() { assistants.here.WindowEndMs = 1_800_000_000_000 })
		register(sidecar.DaemonMethodAssistantsTurnOff, true, func() { assistants.here = sidecar.AssistantServerStatus{} })
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodApprovalsStanding, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.DaemonStandingApprovalsReply{Reading: assistants.reading}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
}

// It is turned on and off by a yes on the terminal alone. Without one, and without a terminal, nothing is sent.
func TestUrAssistantsTurnsWithAYesAlone(t *testing.T) {
	on := sidecar.AssistantServerStatus{On: true, Reachable: true, Address: "https://assistant-a.net.example/mcp"}
	for _, test := range []struct {
		name    string
		verb    string
		here    sidecar.AssistantServerStatus
		refused string
		answer  string
		code    int
		says    string
		asks    bool
		act     string
	}{
		{name: "yes", verb: "on", answer: "yes", says: "Address: https://assistant-a.net.example/mcp\n", asks: true, act: sidecar.DaemonMethodAssistantsTurnOn},
		{name: "no", verb: "on", answer: "no", says: "nothing changed\n", asks: true},
		{name: "no terminal", verb: "on", code: urExitFailed, says: "terminal"},
		{name: "on already", verb: "on", here: on, says: "On. To let in another assistant: ur assistants connect\n"},
		{name: "a cloud computer", verb: "on", here: sidecar.AssistantServerStatus{Refusal: sidecar.AssistantServeRefusedEnclave}, answer: "yes", code: urExitFailed, says: "This is a cloud computer."},
		{name: "off", verb: "off", here: on, answer: "yes", says: "Every assistant of this computer was removed.\n", asks: true, act: sidecar.DaemonMethodAssistantsTurnOff},
		{name: "off, not kept", verb: "off", here: on, refused: sidecar.AssistantsRefusedNotKept, answer: "yes", code: urExitFailed, says: "run ur assistants off again", asks: true, act: sidecar.DaemonMethodAssistantsTurnOff},
		{name: "connect", verb: "connect", here: on, says: "Then approve it: ur approve\n", act: sidecar.DaemonMethodAssistantsConnect},
		{name: "connect while off", verb: "connect", refused: sidecar.AssistantsRefusedOff, code: urExitFailed, says: "turn it on first with ur assistants on", act: sidecar.DaemonMethodAssistantsConnect},
	} {
		assistants := &testUrAssistants{here: test.here, refused: test.refused, reading: &sidecar.StandingApprovalsReading{}}
		cli, stdout, stderr := newTestUrCli(startTestUrAssistants(t, assistants).socketPath)
		tty := &testTty{lines: []string{test.answer}}
		if test.answer != "" {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(t.Context(), []string{"ur", "assistants", test.verb})
		if printed := stdout.String() + stderr.String(); code != test.code || !strings.Contains(printed, test.says) {
			t.Errorf("%s: exit %d, printed %q", test.name, code, printed)
		}
		acts := []string{}
		if test.act != "" {
			acts = append(acts, test.act)
		}
		if !slices.Equal(assistants.acts, acts) {
			t.Errorf("%s: sent %q", test.name, assistants.acts)
		}
		if shown := tty.written.String(); test.asks != (shown != "") {
			t.Errorf("%s: the terminal showed %q", test.name, shown)
		}
	}
}

// The list holds the assistants alone, by number, with what each may do, until when, and what the other computers serve.
func TestUrAssistantsLists(t *testing.T) {
	deskId := sidecar.NewId()
	assistants := &testUrAssistants{here: sidecar.AssistantServerStatus{Waiting: 2, On: true, Reachable: true, Address: "https://assistant-a.net.example/mcp"},
		reading: &sidecar.StandingApprovalsReading{CanTakeBack: true, Approvals: []*sidecar.StandingApproval{
			{Id: "repository:one", Kind: sidecar.StandingApprovalRepository, Name: "git.example/a"},
			{Id: "assistant:two", Kind: sidecar.StandingApprovalAssistant, Name: "Claude\u202e", SidecarId: deskId, SidecarName: "desk", ExpiresMs: 1_800_000_000_000,
				Assistant: &sidecar.AssistantUse{Site: "claude.example", Areas: []sidecar.AssistantArea{sidecar.AssistantAreaFiles, sidecar.AssistantAreaMail}, Change: true}},
		}}}
	cli, stdout, stderr := newTestUrCli(startTestUrAssistants(t, assistants).socketPath)
	if code := cli.main(t.Context(), []string{"ur", "assistants"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr)
	}
	out := stdout.String()
	for _, line := range []string{
		"Requests that wait for you: 2. To answer them: ur approve\n",
		"On another computer, desk: https://assistant-b.net.example/mcp\n",
		"1  Claude\n   reads files and repositories, mail and calendar, and also changes things\n   returns to claude.example\n",
		"To remove one: ur assistants remove <n>\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("no %q in:\n%s", line, out)
		}
	}
	if strings.Contains(out, "git.example") {
		t.Errorf("a repository is among the assistants:\n%s", out)
	}
	for _, number := range []string{"0", "2", "x"} {
		if code := cli.main(t.Context(), []string{"ur", "assistants", "remove", number}); code == urExitOk || len(assistants.acts) != 0 {
			t.Errorf("assistant %s is removed: exit %d, %q", number, code, assistants.acts)
		}
	}
}

// The person's cloud computer, which another device of theirs asks over a link: what each method answers, and what was sent.
type testUrAssistantsCloud struct {
	provider string
	reply    sidecar.DaemonAssistantsReply
	refusal  string
	sent     []string
}

func startTestUrAssistantsCloud(t *testing.T, cloud *testUrAssistantsCloud) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := []*sidecar.DaemonMethod{
			{Name: urEnclaveSummaryMethod, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urEnclaveSummaryReply{Cards: []*sidecar.EnclaveSummary{
					{EnclaveId: sidecar.NewId(), Name: "workshop", State: "running", Role: "agents", Provider: cloud.provider},
					{EnclaveId: sidecar.NewId(), Name: "asleep", State: "stopped", Role: "agents"},
					{EnclaveId: sidecar.NewId(), Name: "search", State: "running", Role: "indexer"},
				}}, nil
			}},
			{Name: sidecar.HarnessDaemonMethodRemote, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.HarnessRemoteParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if params.Harness != "enclave:workshop" {
					t.Errorf("%s is asked", params.Harness)
				}
				if params.Operation != sidecar.HarnessRemoteNames {
					return &sidecar.HarnessRemoteReply{View: sidecar.NewId().String()}, nil
				}
				names := &sidecar.HarnessNamesCall{}
				if err := json.Unmarshal(params.Body, names); err != nil {
					return nil, err
				}
				cloud.sent = append(cloud.sent, names.Method)
				answer, err := json.Marshal(&cloud.reply)
				if cloud.refusal != "" {
					answer = nil
				}
				return &sidecar.HarnessRemoteReply{Names: &sidecar.HarnessNamesReply{Answer: answer, Refusal: cloud.refusal}}, err
			}},
		}
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A cloud computer is asked over the link alone, after a yes on the terminal, which says who could read there. It is on once
// the person approved its request, and not before.
func TestUrAssistantsTurnsACloudComputer(t *testing.T) {
	on := sidecar.AssistantServerStatus{On: true, Reachable: true, Address: "https://assistant-a.net.example/mcp"}
	asked := sidecar.AssistantServerStatus{Asked: true}
	for _, test := range []struct {
		name     string
		args     []string
		here     sidecar.AssistantServerStatus
		refused  string
		refusal  string
		provider string
		answer   string
		code     int
		says     string
		asks     string
		sent     string
	}{
		{name: "yes", args: []string{"on", "--enclave=workshop"}, here: asked, answer: "yes", says: "waits for your approval", asks: "through this cloud computer", sent: sidecar.DaemonMethodAssistantsTurnOn},
		{name: "on Cathedral", args: []string{"on", "--enclave=workshop"}, here: asked, provider: sidecar.EnclaveProviderCathedral, answer: "yes", says: "ur approve", asks: "Cathedral's staff", sent: sidecar.DaemonMethodAssistantsTurnOn},
		{name: "no", args: []string{"on", "--enclave=workshop"}, answer: "no", says: "nothing changed\n", asks: "through this cloud computer"},
		{name: "no terminal", args: []string{"on", "--enclave=workshop"}, code: urExitFailed, says: "terminal"},
		{name: "without internet access", args: []string{"on", "--enclave=workshop"}, here: sidecar.AssistantServerStatus{Refusal: sidecar.AssistantServeRefusedInternet}, refused: sidecar.AssistantsRefusedDevice, answer: "yes", code: urExitFailed, says: "no internet access", asks: "cloud computer", sent: sidecar.DaemonMethodAssistantsTurnOn},
		{name: "off", args: []string{"off", "--enclave=workshop"}, answer: "yes", says: "Every assistant of this cloud computer was removed.\n", asks: "removed at once", sent: sidecar.DaemonMethodAssistantsTurnOff},
		{name: "how it stands", args: []string{"--enclave=workshop"}, here: on, says: "Address: https://assistant-a.net.example/mcp\n", sent: sidecar.DaemonMethodAssistantsStatus},
		{name: "off, how it stands", args: []string{"--enclave=workshop"}, says: "To turn it on: ur assistants on --enclave=workshop\n", sent: sidecar.DaemonMethodAssistantsStatus},
		{name: "connect while off", args: []string{"connect", "--enclave=workshop"}, refused: sidecar.AssistantsRefusedOff, code: urExitFailed, says: "turn it on first", sent: sidecar.DaemonMethodAssistantsConnect},
		{name: "one that doesn't answer", args: []string{"--enclave=workshop"}, refusal: sidecar.HarnessNamesRefusalNone, code: urExitFailed, says: "didn't answer", sent: sidecar.DaemonMethodAssistantsStatus},
		{name: "one that is stopped", args: []string{"on", "--enclave=asleep"}, answer: "yes", code: urExitFailed, says: "no cloud computer with this name runs now"},
		{name: "an indexer", args: []string{"on", "--enclave=search"}, answer: "yes", code: urExitFailed, says: "no cloud computer with this name runs now"},
	} {
		cloud := &testUrAssistantsCloud{provider: test.provider, refusal: test.refusal,
			reply: sidecar.DaemonAssistantsReply{View: &sidecar.AssistantsView{Here: &test.here}, Refused: test.refused}}
		cli, stdout, stderr := newTestUrCli(startTestUrAssistantsCloud(t, cloud).socketPath)
		tty := &testTty{lines: []string{test.answer}}
		if test.answer != "" {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(t.Context(), append([]string{"ur", "assistants"}, test.args...))
		if printed := stdout.String() + stderr.String(); code != test.code || !strings.Contains(printed, test.says) {
			t.Errorf("%s: exit %d, printed %q", test.name, code, printed)
		}
		if sent := strings.Join(cloud.sent, " "); sent != test.sent {
			t.Errorf("%s: sent %q", test.name, sent)
		}
		if shown := tty.written.String(); test.asks == "" && shown != "" || !strings.Contains(shown, test.asks) {
			t.Errorf("%s: the terminal showed %q", test.name, shown)
		}
	}
}
