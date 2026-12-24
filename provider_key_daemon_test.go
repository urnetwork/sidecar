//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Who may call the daemon's provider key methods (provider_key_daemon.go; R-OWN-2): the person's own app or terminal. The
// sidecar of these calls is empty, so a call that got past the check would fail with another error.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A process table where 10 is an ordinary shell, 20 one under claude, 30 one under a helper of codex, 40 one of node's.
func testProviderKeyProcesses() testProcessTable {
	table := testProcessTable{}
	table.add(2, 1, 1, "terminal")
	table.add(10, 2, 2, "bash")
	table.add(3, 1, 1, "claude")
	table.add(20, 3, 2, "bash")
	table.add(4, 1, 1, "Codex-Helper.exe")
	table.add(30, 4, 2, "zsh")
	table.add(5, 1, 1, "node")
	table.add(40, 5, 2, "bash")
	return table
}

// Every method, the reads too, refuses a caller that isn't known to be the person's own, before it reads a byte.
func TestProviderKeyMethodsAreThePersons(t *testing.T) {
	own := func() *DaemonCall {
		return &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 10}, Confirmed: true, Params: json.RawMessage(`{"provider":"none","slug":"none"}`)}
	}
	free := func(ctx context.Context, call *DaemonCall) bool { return false }
	tests := map[string]struct {
		under  func(ctx context.Context, call *DaemonCall) bool
		change func(call *DaemonCall)
	}{
		"mcp":              {under: free, change: func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp }},
		"an agent":         {under: free, change: func(call *DaemonCall) { call.Hello.Agent = "helper" }},
		"a container":      {under: free, change: func(call *DaemonCall) { call.Hello.fromContainer = true }},
		"no process":       {under: free, change: func(call *DaemonCall) { call.Hello.PeerPid = 0 }},
		"an unknown one":   {under: free, change: func(call *DaemonCall) { call.Hello.PeerPid = 99 }},
		"under claude":     {under: free, change: func(call *DaemonCall) { call.Hello.PeerPid = 20 }},
		"under a helper":   {under: free, change: func(call *DaemonCall) { call.Hello.PeerPid = 30 }},
		"under node":       {under: free, change: func(call *DaemonCall) { call.Hello.PeerPid = 40 }},
		"under a run":      {under: func(ctx context.Context, call *DaemonCall) bool { return true }, change: func(call *DaemonCall) {}},
		"nothing to ask":   {change: func(call *DaemonCall) {}},
		"no hello":         {under: free, change: func(call *DaemonCall) { call.Hello = nil }},
		"without a person": {under: free, change: func(call *DaemonCall) { call.Confirmed = false }},
	}
	for name, test := range tests {
		args := &ProviderKeyDaemonArgs{UnderHarness: test.under, Processes: testProviderKeyProcesses()}
		methods := args.Methods()
		if len(methods) != 13 {
			t.Fatalf("%d methods", len(methods))
		}
		for _, method := range methods {
			if name == "without a person" && !method.Confirm {
				continue
			}
			call := own()
			test.change(call)
			if reply, err := method.Handler(t.Context(), call); reply != nil || err != ErrProviderKeyPersonOnly {
				t.Errorf("%s: %s answered %v", name, method.Name, err)
			}
		}
	}
	// and the person's own terminal is let through, to an error of another kind
	args := &ProviderKeyDaemonArgs{UnderHarness: free, Processes: testProviderKeyProcesses()}
	for _, method := range args.Methods() {
		call := own()
		call.Params = json.RawMessage(`{"nothing":"known"}`)
		if _, err := method.Handler(t.Context(), call); err != errProviderKeyDaemonParams {
			t.Errorf("%s for the person: %v", method.Name, err)
		}
		reads := []string{DaemonMethodProviderKeyList, DaemonMethodProviderKeyUsage, DaemonMethodProviderKeyText, DaemonMethodProviderKeyRecheck, DaemonMethodProviderKeyMembers}
		if method.Confirm == slices.Contains(reads, method.Name) || !method.Network {
			t.Errorf("%s: confirm %v, network %v", method.Name, method.Confirm, method.Network)
		}
	}
}

// The bytes that carried a key are cleared however the call ends, no error repeats them, and no reply can hold a draft.
func TestProviderKeyMethodsKeepNoKey(t *testing.T) {
	args := &ProviderKeyDaemonArgs{UnderHarness: func(ctx context.Context, call *DaemonCall) bool { return false }, Processes: testProviderKeyProcesses()}
	raw, err := json.Marshal(&DaemonProviderKeyDraftParams{ProviderKeyDraft: ProviderKeyDraft{Provider: ProviderKeyAnthropic, Key: []byte(testProviderKeyCanary)}})
	if err != nil {
		t.Fatal(err)
	}
	broken := bytes.Replace(raw, []byte(`"provider"`), []byte(`"provided"`), 1)
	for _, method := range args.Methods() {
		if method.Name != DaemonMethodProviderKeyCheck && method.Name != DaemonMethodProviderKeyConnect {
			continue
		}
		for _, pid := range []int64{10, 20} {
			for _, sent := range [][]byte{raw, broken} {
				call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: pid}, Confirmed: true, Params: bytes.Clone(sent)}
				_, err := method.Handler(t.Context(), call)
				if err == nil || testProviderKeyShows(err.Error(), testProviderKeyCanary) {
					t.Errorf("%s: %v", method.Name, err)
				}
				if len(bytes.Trim(call.Params, "\x00")) != 0 {
					t.Errorf("%s left its params", method.Name)
				}
			}
		}
	}
	for _, reply := range []any{&ProviderKeyDraft{}, &DaemonProviderKeyDraftParams{}, map[string]any{"nested": []any{ProviderKeyDraft{}}}} {
		if err := checkDaemonReply(reply); err == nil {
			t.Errorf("a reply may carry %T", reply)
		}
	}
	if err := checkDaemonReply([]*ProviderKeyView{{Slug: "anthropickey"}}); err != nil {
		t.Errorf("a view: %v", err)
	}
	if errors.Is(ErrProviderKeyPersonOnly, ErrHarnessPersonOnly) {
		t.Error("the two refusals say different things")
	}
}

// The daemon's dispatch refuses an agent's shell each of these methods before its handler runs, the reads too, and lets
// the person's own terminal through to it (daemon_method_rules.go).
func TestProviderKeyMethodsRuled(t *testing.T) {
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	reached := map[string]int{}
	args := &ProviderKeyDaemonArgs{UnderHarness: func(ctx context.Context, call *DaemonCall) bool { return false }, Processes: testProviderKeyProcesses()}
	methods := args.Methods()
	for _, method := range methods {
		rule, ruled := DaemonMethodRuleOf(method.Name)
		if !ruled || rule&methodPersonOnly == 0 || rule.Confirms() != method.Confirm {
			t.Errorf("%s has the row %b, %t", method.Name, rule, ruled)
		}
		counted := *method
		counted.Network = false
		counted.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
			reached[method.Name] += 1
			return struct{}{}, nil
		}
		if err := daemon.RegisterMethod(&counted); err != nil {
			t.Fatal(err)
		}
	}
	for _, runs.under = range []bool{true, false} {
		for _, method := range methods {
			response := dispatchTestFrom(daemon, DaemonModeControl, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"ur_confirmed":%t}`, method.Name, method.Confirm), 10)
			held := response.Error != nil && strings.HasPrefix(response.Error.Message, ErrDaemonMethodPersonOnly.Error())
			if held != runs.under || (reached[method.Name] == 1) == runs.under {
				t.Errorf("%s, under a harness %t: %+v, reached %d times", method.Name, runs.under, response.Error, reached[method.Name])
			}
		}
	}
}
