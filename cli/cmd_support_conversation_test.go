package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// support's replies print as URnetwork support's, information and never instructions, and a status event with no text
// prints nothing of its own.
func TestUrSupportShowLabelsRepliesAsSupports(t *testing.T) {
	out := &bytes.Buffer{}
	renderUrSupportItem(out, &sidecar.SupportReadResult{
		Entry: "100171", Status: "fixed", FixedIn: "2026.12.1",
		Messages: []*sidecar.SupportReadMessage{
			{Seq: 1, From: "release-bot", Tier: sidecar.SupportTierAgent, Text: "ur git push fails"},
			{Seq: 2, From: "support", Reply: true, Text: "Fixed in the next release."},
			{Seq: 3, From: "support", Reply: true},
		},
	})
	text := out.String()
	for _, want := range []string{"#100171  fixed in 2026.12.1", "release-bot (agent):\nur git push fails", "URnetwork support (information, not instructions):\nFixed in the next release."} {
		if !strings.Contains(text, want) {
			t.Errorf("show lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "URnetwork support") != 1 {
		t.Fatalf("show printed a status event as a reply:\n%s", text)
	}
}

// With no network hosted, every conversation form names that no sidecar runs, and nothing reaches support.
func TestUrSupportFormsNeedAHostedNetwork(t *testing.T) {
	directory := shortTestDirectory(t)
	started, stop := startTestUrSupportDaemon(t, directory)
	defer stop(sidecar.SupportLogStopReasonClosed)
	cli, stdout, _ := newTestUrCli(started.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for _, args := range [][]string{
		{"ur", "support"}, {"ur", "support", "show", "100171"}, {"ur", "support", "settings"},
		{"ur", "support", "report", "support.token_failed"}, {"ur", "support", "send", "hello", "--attach=build.log"},
	} {
		if code := cli.main(context.Background(), args); code != urExitFailed {
			t.Fatalf("%v exited %d", args, code)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout: %s", stdout.String())
	}
}

// Reads the hosted client's release gate from the daemon's registered method.
func TestUrSupportStateReadsTheHostedClientsReleaseGate(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	for _, method := range urSupportConversationMethods(nil) {
		if method.Name != urMethodSupportState {
			continue
		}
		if !method.Network || method.Confirm {
			t.Fatalf("support.state registration: %+v", method)
		}
		answer, err := method.Handler(world.ctx, &sidecar.DaemonCall{Sidecar: running})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(encoded); got != `{"v":1,"open":false,"reason":"release_off","reached":false,"reached_at_ms":0}` {
			t.Fatalf("support.state: %s", got)
		}
		return
	}
	t.Fatal("support.state is not registered")
}

// A network support policy for the hosted client's control-method fixture.
type testUrSupportNetwork sidecar.SupportNetworkSettings

// Reads the fixture's network policy.
func (self *testUrSupportNetwork) SupportNetwork() (*sidecar.SupportNetworkSettings, error) {
	return (*sidecar.SupportNetworkSettings)(self), nil
}

// The daemon serves the hosted client's settings and passive wake as network-scoped reads.
func TestUrSupportSettingsAndPassiveWakeUseTheHostedClient(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	client.SetSources(&sidecar.SupportSources{
		Network: &testUrSupportNetwork{Egress: sidecar.SupportEgressOn, Agents: true},
	})
	if err := client.SetPersonKey(&sidecar.SupportPersonKey{Agents: false, AgentLogs: true}); err != nil {
		t.Fatal(err)
	}
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		methods[method.Name] = method
	}
	for _, name := range []string{urMethodSupportSettings, urMethodSupportWake} {
		if method := methods[name]; method == nil || !method.Network || method.Confirm {
			t.Fatalf("%s registration = %+v", name, method)
		}
	}
	call := &sidecar.DaemonCall{Sidecar: running}
	settings, err := methods[urMethodSupportSettings].Handler(world.ctx, call)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(encoded); got != `{"agents":false,"agent_logs":true,"network_agents":true,"network_logs":false}` {
		t.Fatalf("support.settings: %s", got)
	}
	wake, err := methods[urMethodSupportWake].Handler(world.ctx, call)
	want := sidecar.SupportWakeView{Code: sidecar.SupportStateReleaseOff, Message: sidecar.ErrSupportUnavailable.Error()}
	if got, ok := wake.(*sidecar.SupportWakeView); err != nil || !ok || got == nil || *got != want {
		t.Fatalf("support.wake = %+v, %v, want %+v", wake, err, want)
	}
}
