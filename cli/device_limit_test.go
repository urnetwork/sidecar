package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ur status says why a computer isn't connected where its network has as many devices connected as its plan allows,
// what helps, and when it tries again by itself; a connected one says nothing of it.
func TestUrStatusSaysThatTheDeviceLimitHoldsThisComputerOff(t *testing.T) {
	retryTime := time.Date(2026, 12, 27, 15, 4, 0, 0, time.Local)
	reply := &urStatusReply{Instance: "test", KeyStore: "memory", Networks: []urNetworkStatus{
		{NetworkId: sidecar.NewId(), State: "offline", DeviceLimitRetryMs: retryTime.UnixMilli()},
		{NetworkId: sidecar.NewId(), State: "online"},
	}}
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &urStatusReply{}
	if err := json.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	cli, out, _ := newTestUrCli("")
	printUrStatus(cli, decoded)
	want := "  devices:  " + urDeviceLimitHeld + ", and tries again by itself at 15:04\n"
	if !strings.Contains(out.String(), want) || strings.Count(out.String(), "  devices:") != 1 {
		t.Errorf("ur status printed:\n%s\nwithout %q once", out.String(), want)
	}
}

// Both commands that set up a computer say a limit's refusal in the refusal's own words, and never as the daemon's
// error.
func TestLoginAndConnectSayTheLimitThatRefusedThisComputer(t *testing.T) {
	const words = "Devices connected: 4 of 4. Disconnect URnetwork on another device."
	refusal := fmt.Errorf("%w. %s", errUrAtLimit, words)
	daemon := startTestControlDaemon(t, &testUrRefusingTarget{err: refusal}, nil)
	for _, command := range []string{"login", "connect --token=ur-authkey-synthetic"} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			return "ur-authkey-synthetic", func() {}, nil
		}
		if code := cli.main(t.Context(), append([]string{"ur"}, strings.Fields(command)...)); code != urExitFailed {
			t.Fatalf("ur %s: exit %d", command, code)
		}
		said := stderr.String()
		if !strings.Contains(said, refusal.Error()) || strings.Contains(said, "rpc") || strings.Contains(said, "ur-authkey-") {
			t.Errorf("ur %s said %q", command, said)
		}
	}
	if !errors.Is(refusal, errUrAtLimit) {
		t.Error("the refusal lost what it is")
	}
}
