package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon serves one network-scoped read and one network-scoped Confirm write from the CLI's extension, neither
// relayed to the native host.
func TestUrDaemonRegistersApprovalSettingsRead(t *testing.T) {
	counts := map[string]int{}
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{}, osKeyStoreKeyFile, nil) {
		switch method.Name {
		case sidecar.DaemonMethodApprovalsSettings:
			counts[method.Name] += 1
			if !method.Network || method.Confirm {
				t.Fatalf("the settings method has network %t and confirm %t", method.Network, method.Confirm)
			}
		case sidecar.DaemonMethodApprovalsMode:
			counts[method.Name] += 1
			if !method.Network || !method.Confirm {
				t.Fatalf("the mode method has network %t and confirm %t", method.Network, method.Confirm)
			}
		case sidecar.DaemonMethodApprovalsHistory:
			counts[method.Name] += 1
			if !method.Network || method.Confirm {
				t.Fatalf("the history method has network %t and confirm %t", method.Network, method.Confirm)
			}
		}
	}
	for _, name := range []string{sidecar.DaemonMethodApprovalsSettings, sidecar.DaemonMethodApprovalsMode, sidecar.DaemonMethodApprovalsHistory} {
		if counts[name] != 1 || slices.Contains(nativeHostRelayedMethods, name) {
			t.Fatalf("%s is registered %d times, or is relayed to the native host", name, counts[name])
		}
	}
}

// The CLI presents only the stored settings, through an unconfirmed control read.
func TestUrApprovalsPrintsStoredSettings(t *testing.T) {
	calls := make(chan *sidecar.DaemonCall, 4)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodApprovalsSettings,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				// the daemon fills a call's params once its handler is done
				kept := *call
				kept.Params = slices.Clone(call.Params)
				calls <- &kept
				switch string(call.Params) {
				case `{}`:
					return &sidecar.SafetyApprovalSettings{Preference: "auto", DisclosureVersion: 3, Acknowledged: false}, nil
				case `{"network":"synthetic-net"}`:
					return &sidecar.SafetyApprovalSettings{Preference: "ask", DisclosureVersion: 3, Acknowledged: true}, nil
				case `{"network":"overview-net"}`:
					allows, count := false, 4
					return &sidecar.SafetyApprovalOverview{
						SafetyApprovalSettings: sidecar.SafetyApprovalSettings{Preference: "auto", DisclosureVersion: 3, Acknowledged: true},
						NetworkAllows:          &allows, TodayCount: &count, Summary: "An automatic check decides.",
					}, nil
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
		{flags: []string{"--network=overview-net"}, params: `{"network":"overview-net"}`, output: "Stored approval preference  auto\n" +
			"Personal acknowledgment of approvals:auto (version 3)  acknowledged\n" +
			"The network lets the check decide  no: every taint-driven approval goes to you\n" +
			"Automatic approvals today on this device  4\n" +
			"approvals:auto: An automatic check decides.\n"},
		{flags: []string{"--json", "--network=overview-net"}, params: `{"network":"overview-net"}`,
			output: "{\"mode\":\"auto\",\"disclosure_version\":3,\"acknowledged\":true,\"network_allows\":false,\"today_count\":4,\"summary\":\"An automatic check decides.\"}\n"},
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
	for _, args := range [][]string{{"mode"}, {"mode", "sometimes"}, {"mode", "auto", "ask"}, {"mode", "ask", "--json"}, {"--auto", "mode", "ask"}} {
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

// ur approvals mode shows the change on /dev/tty, sends the Confirm method only on a yes there, and prints the settings
// as written; without a terminal, or on any other answer, nothing is sent.
func TestUrApprovalsModeConfirmsOnTty(t *testing.T) {
	type sent struct {
		method    string
		params    string
		confirmed bool
		mode      string
	}
	calls := make(chan *sent, 8)
	var storedLock sync.Mutex
	stored := "auto"
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{sidecar.DaemonMethodApprovalsSettings, sidecar.DaemonMethodApprovalsMode} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
				Name:    name,
				Confirm: name == sidecar.DaemonMethodApprovalsMode,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					calls <- &sent{method: name, params: string(call.Params), confirmed: call.Confirmed, mode: call.Hello.Mode}
					storedLock.Lock()
					defer storedLock.Unlock()
					if name == sidecar.DaemonMethodApprovalsMode {
						params := &sidecar.DaemonApprovalsModeParams{}
						if err := json.Unmarshal(call.Params, params); err != nil {
							return nil, err
						}
						stored = params.Mode
					}
					return &sidecar.SafetyApprovalSettings{Preference: stored, DisclosureVersion: 2, Acknowledged: false}, nil
				},
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	take := func() *sent {
		select {
		case call := <-calls:
			return call
		default:
			return nil
		}
	}

	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	code := cli.main(t.Context(), []string{"ur", "approvals", "mode", "ask", "--network=synthetic-net"})
	if code != urExitOk || stderr.Len() != 0 ||
		stdout.String() != "Stored approval preference  ask\nPersonal acknowledgment of approvals:auto (version 2)  not acknowledged\n" {
		t.Fatalf("mode ask exited %d with stdout %q and stderr %q", code, stdout, stderr)
	}
	if shown := tty.written.String(); !strings.Contains(shown, "automatic approvals  auto -> ask\n") ||
		!strings.Contains(shown, "set automatic approvals to ask? [y/N]") {
		t.Fatalf("the terminal showed %q", shown)
	}
	read, write := take(), take()
	if read == nil || read.method != sidecar.DaemonMethodApprovalsSettings || read.confirmed || read.params != `{"network":"synthetic-net"}` {
		t.Fatalf("the command read %+v first", read)
	}
	if write == nil || write.method != sidecar.DaemonMethodApprovalsMode || !write.confirmed ||
		write.mode != sidecar.DaemonModeControl || write.params != `{"network":"synthetic-net","mode":"ask"}` {
		t.Fatalf("the command wrote %+v", write)
	}

	stdout.Reset()
	stderr.Reset()
	tty = &testTty{lines: []string{"y"}}
	code = cli.main(t.Context(), []string{"ur", "approvals", "mode", "auto"})
	if code != urExitOk || !strings.Contains(tty.written.String(), "until you acknowledge approvals:auto (version 2)") {
		t.Fatalf("mode auto exited %d with stderr %q and terminal %q", code, stderr, tty.written.String())
	}
	if read, write := take(), take(); read == nil || write == nil || write.params != `{"mode":"auto"}` || !write.confirmed {
		t.Fatalf("mode auto sent %+v then %+v", read, write)
	}

	for _, answer := range []string{"no", ""} {
		stdout.Reset()
		stderr.Reset()
		tty = &testTty{lines: []string{answer}}
		code = cli.main(t.Context(), []string{"ur", "approvals", "mode", "ask"})
		if code != urExitOk || stdout.String() != "nothing changed\n" {
			t.Fatalf("answer %q exited %d with stdout %q and stderr %q", answer, code, stdout, stderr)
		}
		if read, write := take(), take(); read == nil || read.method != sidecar.DaemonMethodApprovalsSettings || write != nil {
			t.Fatalf("answer %q sent %+v then %+v", answer, read, write)
		}
	}

	stdout.Reset()
	stderr.Reset()
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	code = cli.main(t.Context(), []string{"ur", "approvals", "mode", "ask"})
	if code != urExitFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), errUrNoTty.Error()) {
		t.Fatalf("without a terminal exited %d with stdout %q and stderr %q", code, stdout, stderr)
	}
	if read, write := take(), take(); write != nil || (read != nil && read.method != sidecar.DaemonMethodApprovalsSettings) {
		t.Fatalf("without a terminal sent %+v then %+v", read, write)
	}
}

// ur approvals --auto prints the history the daemon's approvals.history answers through an unconfirmed control read:
// each decision as the device's check's, naming the device and the model and never the person, what the record holds
// of its inputs, the summary line, and a partial read said; --json passes the history through.
func TestUrApprovalsAutoPrintsTheHistory(t *testing.T) {
	deviceId, entryId, runId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	calls := make(chan *sidecar.DaemonCall, 4)
	history := &sidecar.SafetyHistory{
		Items: []*sidecar.SafetyHistoryItem{{
			ApprovalId: sidecar.NewId(), TimeMillis: 1765700000000, Kind: "fetch_unlisted_url", RunId: &runId,
			Note: &sidecar.SafetyDecisionNote{
				Text: sidecar.SafetyAutoDecisionText, DeviceId: deviceId, Model: "prompt-guard-86m", Reason: "clean",
				ScoreBasisPoints: 120, ThresholdBasisPoints: 2000,
			},
			RunCount: 1, DayCount: 3, Verdict: "held",
			Inputs: []*sidecar.SafetyHistoryInput{
				{EntryId: &entryId, Sha256: "ab", ByteCount: 1000, ScoreBasisPoints: 120, Held: "stub", Why: "a web search's results are kept as a stub, never stored"},
				{Sha256: "cd", ByteCount: 23, ScoreBasisPoints: 90, Held: "whole", Opens: true},
			},
			Review: "the record holds 1 of the 2 things the check read as it read them; the rest are named with their size",
		}},
		Summary:  "An automatic check decides some actions.",
		Complete: false,
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodApprovalsHistory,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				// the daemon fills a call's params once its handler is done
				kept := *call
				kept.Params = slices.Clone(call.Params)
				calls <- &kept
				return history, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	code := cli.main(t.Context(), []string{"ur", "approvals", "--auto", "--network=synthetic-net", "--since=2025-12-14T00:00:00Z"})
	if code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("approvals --auto exited %d with stderr %q", code, stderr)
	}
	want := "2025-12-14T08:13:20Z  fetch_unlisted_url  approval " + history.Items[0].ApprovalId.String() + "\n" +
		"  approved automatically by this device's check: device " + deviceId.String() + ", model prompt-guard-86m, clean at 120 of 2000 basis points\n" +
		"  run " + runId.String() + "; 1 in the run, 3 that day on the device\n" +
		"  the record holds 1 of the 2 things the check read as it read them; the rest are named with their size\n" +
		"    entry " + entryId.String() + ", 1000 bytes, sha256 ab, score 120, held stub: a web search's results are kept as a stub, never stored\n" +
		"    the action's text, 23 bytes, sha256 cd, score 90, held whole\n" +
		"approvals:auto: An automatic check decides some actions.\n" +
		"this device has not read the whole vault yet, so the history may lack decisions\n"
	if stdout.String() != want {
		t.Fatalf("approvals --auto printed\n%s\nwant\n%s", stdout, want)
	}
	call := <-calls
	if call.Confirmed || call.Hello.Mode != sidecar.DaemonModeControl || string(call.Params) != `{"network":"synthetic-net","since_ms":1765670400000}` {
		t.Fatalf("approvals --auto sent %s confirmed %t", call.Params, call.Confirmed)
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "approvals", "--auto", "--json"}); code != urExitOk {
		t.Fatalf("approvals --auto --json exited %d with stderr %q", code, stderr)
	}
	decoded := &sidecar.SafetyHistory{}
	if err := json.Unmarshal(stdout.Bytes(), decoded); err != nil || len(decoded.Items) != 1 || decoded.Items[0].Note.DeviceId != deviceId {
		t.Fatalf("approvals --auto --json printed %s: %v", stdout, err)
	}
	if call := <-calls; string(call.Params) != `{}` {
		t.Fatalf("approvals --auto --json sent %s", call.Params)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "approvals", "--auto", "--since=yesterday"}); code == urExitOk || !strings.Contains(stderr.String(), "RFC 3339") {
		t.Fatalf("a bad --since exited %d with stderr %q", code, stderr)
	}
}
