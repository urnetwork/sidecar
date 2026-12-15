package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon serves one network-scoped read from the CLI's extension.
func TestUrDaemonRegistersApprovalSettingsRead(t *testing.T) {
	count := 0
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{}, osKeyStoreKeyFile, nil) {
		if method.Name == sidecar.DaemonMethodApprovalsSettings {
			count += 1
			if !method.Network || method.Confirm {
				t.Fatalf("the settings method has network %t and confirm %t", method.Network, method.Confirm)
			}
		}
	}
	if count != 1 || slices.Contains(nativeHostRelayedMethods, sidecar.DaemonMethodApprovalsSettings) {
		t.Fatalf("the settings method is registered %d times, or is relayed to the native host", count)
	}
}

// The CLI presents only the stored settings, through an unconfirmed control read.
func TestUrApprovalsPrintsStoredSettings(t *testing.T) {
	calls := make(chan *sidecar.DaemonCall, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodApprovalsSettings,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				calls <- call
				switch string(call.Params) {
				case `{}`:
					return &sidecar.SafetyApprovalSettings{Preference: "auto", DisclosureVersion: 3, Acknowledged: false}, nil
				case `{"network":"synthetic-net"}`:
					return &sidecar.SafetyApprovalSettings{Preference: "ask", DisclosureVersion: 3, Acknowledged: true}, nil
				case `{"network":"incomplete-net"}`:
					return json.RawMessage(`{"mode":"auto","disclosure_version":3}`), nil
				case `{"network":"null-ack-net"}`:
					return json.RawMessage(`{"mode":"auto","disclosure_version":3,"acknowledged":null}`), nil
				default:
					return nil, errors.New("the member's settings are unavailable")
				}
			},
		}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	for _, current := range []struct {
		flags  []string
		params string
		output string
	}{
		{params: `{}`, output: "Stored approval preference  auto\nPersonal acknowledgment of approvals:auto (version 3)  not acknowledged\n"},
		{flags: []string{"--network=synthetic-net"}, params: `{"network":"synthetic-net"}`, output: "Stored approval preference  ask\nPersonal acknowledgment of approvals:auto (version 3)  acknowledged\n"},
		{flags: []string{"--json", "--network=synthetic-net"}, params: `{"network":"synthetic-net"}`, output: "{\"mode\":\"ask\",\"disclosure_version\":3,\"acknowledged\":true}\n"},
	} {
		stdout.Reset()
		stderr.Reset()
		code := cli.main(t.Context(), append([]string{"ur", "approvals"}, current.flags...))
		if code != urExitOk || stdout.String() != current.output || stderr.Len() != 0 {
			t.Fatalf("approvals %v exited %d with stdout %q and stderr %q", current.flags, code, stdout, stderr)
		}
		select {
		case call := <-calls:
			if call.Hello.Mode != sidecar.DaemonModeControl || call.Confirmed || string(call.Params) != current.params {
				t.Fatalf("approvals %v sent %s with mode %s and confirm %t", current.flags, call.Params, call.Hello.Mode, call.Confirmed)
			}
		default:
			t.Fatal("the command sent no request")
		}
	}
	for _, current := range []struct {
		network string
		message string
	}{
		{network: "missing-net", message: "the member's settings are unavailable"},
		{network: "incomplete-net", message: "incomplete approval settings"},
		{network: "null-ack-net", message: "incomplete approval settings"},
	} {
		stdout.Reset()
		stderr.Reset()
		code := cli.main(t.Context(), []string{"ur", "approvals", "--json", "--network=" + current.network})
		if code != urExitFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), current.message) {
			t.Fatalf("network %s exited %d with stdout %q and stderr %q", current.network, code, stdout, stderr)
		}
		select {
		case <-calls:
		default:
			t.Fatal("the failing read sent no request")
		}
	}
	for _, args := range [][]string{{"mode", "ask"}, {"--auto"}} {
		if code := cli.main(t.Context(), append([]string{"ur", "approvals"}, args...)); code != urExitUsage {
			t.Errorf("unregistered approvals arguments %v exited %d", args, code)
		}
	}
	select {
	case call := <-calls:
		t.Fatalf("unregistered arguments sent %s", call.Params)
	default:
	}
}
