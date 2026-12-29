package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Only the synthetic control endpoint supplies list data in these tests.
type testUrHarnessListTarget struct {
	testUrDaemonTarget
	requests chan urHarnessListRequest
	// an empty list, and what keeps the devices out of it
	devicesDeniedBy string
}

// Include untrusted display text and one local agent without opening a link.
func (self *testUrHarnessListTarget) harnessList(ctx context.Context, call *sidecar.DaemonCall, request *urHarnessListRequest) (*sidecar.RemoteHarnessList, error) {
	select {
	case self.requests <- *request:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if self.devicesDeniedBy != "" {
		return &sidecar.RemoteHarnessList{Harnesses: []*sidecar.RemoteHarnessListEntry{}, NotBuilt: []string{}, DevicesDeniedBy: self.devicesDeniedBy}, nil
	}
	work := sidecar.Id{1}
	return &sidecar.RemoteHarnessList{Harnesses: []*sidecar.RemoteHarnessListEntry{{
		RemoteHarnessView: sidecar.RemoteHarnessView{Id: "enclave:studio", Name: "studio", Kind: "enclave", State: "running", Reach: "allowed"},
		Agents: []sidecar.HarnessManageAgent{{Name: "work\x1b[2J", Model: "fixture/model", Id: work, Status: sidecar.AgentStateIdle},
			{Name: "helper", Model: "fixture/model", Id: sidecar.Id{2}, Parent: &work, Status: sidecar.AgentStateWorking},
			{Name: "other", Model: "fixture/model", Id: sidecar.Id{3}, Status: sidecar.AgentStateIdle}},
		Live: request.Live,
	}}}, nil
}

// Verify option forwarding through the local daemon. Terminal display
// escapes a control byte while a JSON caller can recover its exact value.
func TestUrHarnessListCurrentAndLive(t *testing.T) {
	target := &testUrHarnessListTarget{requests: make(chan urHarnessListRequest, 2)}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "harness", "ls", "--enclave=studio"}); code != urExitOk {
		t.Fatal(code, stderr.String())
	}
	if request := <-target.requests; request != (urHarnessListRequest{Enclave: "studio"}) || strings.Contains(stdout.String(), "\x1b") || !strings.Contains(stdout.String(), "fixture/model") || !strings.Contains(stdout.String(), "local view") {
		t.Fatal(request, stdout.String())
	}
	// a session is one line, with what the busiest of its agents does; a helper has none of its own
	if shown := stdout.String(); !strings.Contains(shown, "local view  2 sessions\n") || strings.Count(shown, "\n  ") != 2 || strings.Contains(shown, "helper") ||
		!strings.Contains(shown, `status "working"  2 agents  run`) || !strings.Contains(shown, `"other"  model "fixture/model"  status "idle"  1 agent  run`) {
		t.Fatal(shown)
	}
	cli, stdout, stderr = newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "harness", "ls", "--network=team", "--enclave=studio", "--live", "--json"}); code != urExitOk {
		t.Fatal(code, stderr.String())
	}
	if request := <-target.requests; request != (urHarnessListRequest{Network: "team", Enclave: "studio", Live: true}) {
		t.Fatal(request)
	}
	var result sidecar.RemoteHarnessList
	if json.Unmarshal(stdout.Bytes(), &result) != nil || len(result.Harnesses) != 1 || !result.Harnesses[0].Live || len(result.Harnesses[0].Agents) != 3 || result.Harnesses[0].Agents[0].Name != "work\x1b[2J" {
		t.Fatal(stdout.String())
	}
}

// An empty list says which setting of the network keeps the member's devices out of it, where one does.
func TestUrHarnessListSaysWhatKeepsDevicesApart(t *testing.T) {
	for _, deniedBy := range []string{sidecar.RemoteHarnessDeniedByFeature, sidecar.RemoteHarnessDeniedByPolicy, sidecar.HarnessLinkUnlockUnsupported, "a later reason"} {
		target := &testUrHarnessListTarget{requests: make(chan urHarnessListRequest, 1), devicesDeniedBy: deniedBy}
		cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
		if code := cli.main(t.Context(), []string{"ur", "harness", "ls", "--live"}); code != urExitOk {
			t.Fatal(code, stderr.String())
		}
		words := urHarnessLinkReason(deniedBy)
		if says := strings.Contains(stdout.String(), "can't be opened from here"); says != (words != "") || says != (deniedBy != "a later reason") ||
			!strings.Contains(stdout.String(), words) {
			t.Errorf("%s: %q", deniedBy, stdout.String())
		}
	}
}

// Every reason that a computer's unlock can have reads as a sentence here, of a device and not of a login.
func TestUrHarnessLinkHasWordsForEveryUnlockReason(t *testing.T) {
	for reason := range urUnlockReasonWords {
		words := urHarnessLinkReason(sidecar.HarnessLinkUnlockPrefix + string(reason))
		if words == "" || strings.Contains(words, "login") || strings.Contains(words, "password is shown") || strings.Contains(words, "shows nothing") {
			t.Errorf("%s reads %q", reason, words)
		}
	}
}

// The hook interface cannot request the person's metadata.
func TestUrHarnessListRefusesHook(t *testing.T) {
	target := &testUrHarnessListTarget{requests: make(chan urHarnessListRequest, 1)}
	method := urHarnessListMethods(target)[0]
	call := &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook}, Params: json.RawMessage(`{"live":true}`)}
	if _, err := method.Handler(t.Context(), call); !errors.Is(err, sidecar.ErrRemoteHarnessUnavailable) || len(target.requests) != 0 {
		t.Fatal(err)
	}
}

// ur harness ls answers nothing of the person's other devices to a process of an agent that ur knows, on whichever of
// its networks the agent runs, and nothing of the agents in the person's own enclaves.
func TestUrHarnessListRefusedToAnAgentsTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	listed, err := world.AddSidecarIn("listed", sidecar.Id{0x42}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := world.AddSidecarIn("other-run", sidecar.Id{0x43}, nil)
	if err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range append(daemon.HarnessMethods(), urHarnessListMethods(&urDaemonNetwork{daemon: daemon})...) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
		for _, device := range []*sidecartest.TestSidecar{listed, other} {
			if err := daemon.AddSidecar(device.NetworkId(), device.Sidecar()); err != nil {
				t.Fatal(err)
			}
		}
	})
	list := func(flags ...string) (int, string) {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		return cli.main(ctx, append([]string{"ur", "harness", "ls", "--network=" + listed.NetworkId().String()}, flags...)), stderr.String()
	}
	// this world's devices follow no signed configuration, so a person is refused for that and not for who asks
	if code, said := list(); code == urExitOk || strings.Contains(said, sidecar.ErrHarnessPersonOnly.Error()) {
		t.Fatalf("a person's call: exit %d, %s", code, said)
	}
	enclave := []string{"--enclave=build1", "--live"}
	code, person := list(enclave...)
	if code == urExitOk || strings.Contains(person, sidecar.ErrRemoteHarnessUnavailable.Error()) {
		t.Fatalf("a person's call for an enclave: exit %d, %s", code, person)
	}

	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := other.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(ctx, &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "fixture", ProcessId: os.Getpid(),
		ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	if code, said := list(); code == urExitOk || !strings.Contains(said, sidecar.ErrHarnessPersonOnly.Error()) {
		t.Errorf("an agent's tool: exit %d, %s", code, said)
	}
	for _, flags := range [][]string{enclave, {"--live"}} {
		if code, said := list(flags...); code == urExitOk || !strings.Contains(said, sidecar.ErrRemoteHarnessUnavailable.Error()) {
			t.Errorf("an agent's tool with %v: exit %d, %s", flags, code, said)
		}
	}
}
