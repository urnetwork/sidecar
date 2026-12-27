//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// QD-1617 on the daemon's control methods (daemon_search.go's sign-in row): `ur search`, which an agent's shell runs as
// the person's terminal does, withholds a hit that shows sign-in mail unless the network's switch reads allow, the
// Sidecar's own switch by default, which a Sidecar that reads no models key answers withhold; and over every network
// the daemon hosts (daemon_search_all.go), each network's hits by its own switch.

package sidecar

import (
	"context"
	"encoding/json"
	"testing"
)

// One control search on a daemon session, its result.
func testSignInDaemonSearch(t *testing.T, daemon *Daemon, params map[string]any) *SearchToolResult {
	t.Helper()
	line, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": DaemonMethodSearch, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	response := daemon.dispatch(line, &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, PeerPid: 4242}, done: done}, runUnbounded)
	result := &SearchToolResult{}
	if response.Error != nil || json.Unmarshal(response.Result, result) != nil {
		t.Fatalf("a search: %+v %s", response.Error, response.Result)
	}
	return result
}

// On one network: withheld by the Sidecar's own switch, which reads no models key here, and by a switch reading
// withhold; whole by one reading allow.
func TestDaemonSearchWithholdsSignInMail(t *testing.T) {
	search := newTestSignInSearch(t, false)
	for _, c := range []struct {
		signInMail func(*Sidecar) HarnessSignInMail
		whole      bool
	}{
		{signInMail: nil},
		{signInMail: func(*Sidecar) HarnessSignInMail { return HarnessSignInMailWithhold }},
		{signInMail: func(*Sidecar) HarnessSignInMail { return HarnessSignInMailAllow }, whole: true},
	} {
		daemon := newDispatchTestDaemon(t)
		if err := daemon.AddSidecar(NewId(), newSidecarBase(nil, cheapKeychainSettings())); err != nil {
			t.Fatal(err)
		}
		backends := &DaemonSearchBackends{
			Tools:  func(*Sidecar) (*SearchTools, error) { return search.tools, nil },
			Secret: func(*Sidecar) (func([]byte) bool, error) { return func([]byte) bool { return false }, nil },
		}
		if c.signInMail != nil {
			signInMail := c.signInMail
			backends.SignInMail = func(ctx context.Context, sidecar *Sidecar) HarnessSignInMail { return signInMail(sidecar) }
		}
		for _, method := range DaemonSearchMethods(backends) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
		result := testSignInDaemonSearch(t, daemon, map[string]any{"query": "lisbon"})
		code := testSignInHits(result)[search.codeKey]
		if len(result.Hits) != 3 || code == nil || search.shows(t, result) == !c.whole ||
			(code.Snippet == "a sign-in code from accounts.example (withheld)") == c.whole {
			t.Fatalf("whole %v: %+v", c.whole, result.Hits)
		}
	}
}

// Over every network the daemon hosts, each network's sign-in hits follow its own switch: one network's withheld, the
// other's whole, in one result.
func TestDaemonSearchAllWithholdsSignInMailByEachNetwork(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	hosted := map[*Sidecar]*SearchTools{}
	modes := map[*Sidecar]HarnessSignInMail{}
	networkModes := map[string]HarnessSignInMail{}
	var search *testSignInSearch
	for _, mode := range []HarnessSignInMail{HarnessSignInMailWithhold, HarnessSignInMailAllow} {
		search = newTestSignInSearch(t, false)
		networkId := evsTestId(string(mode) + " network")
		shell := newSidecarBase(nil, cheapKeychainSettings())
		if err := daemon.AddSidecar(networkId, shell); err != nil {
			t.Fatal(err)
		}
		tools, err := NewSearchTools(search.tools.engine, networkId, testTrustReader, nil)
		if err != nil {
			t.Fatal(err)
		}
		hosted[shell], modes[shell], networkModes[networkId.String()] = tools, mode, mode
	}
	for _, method := range DaemonSearchMethods(&DaemonSearchBackends{
		Tools:      func(shell *Sidecar) (*SearchTools, error) { return hosted[shell], nil },
		Secret:     func(*Sidecar) (func([]byte) bool, error) { return func([]byte) bool { return false }, nil },
		SignInMail: func(ctx context.Context, shell *Sidecar) HarnessSignInMail { return modes[shell] },
		// the switch holds in a person's own terminal too
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	result := testSignInDaemonSearch(t, daemon, map[string]any{"query": "lisbon", "scope": "all", "limit": 10})
	seen := map[HarnessSignInMail]bool{}
	for _, hit := range result.Hits {
		if hit.Doc.Key != search.codeKey {
			continue
		}
		mode := networkModes[hit.Network]
		seen[mode] = true
		if (hit.Snippet == "a sign-in code from accounts.example (withheld)") != (mode == HarnessSignInMailWithhold) {
			t.Fatalf("network %s, %s: %+v", hit.Network, mode, hit)
		}
	}
	if len(result.Hits) != 6 || !seen[HarnessSignInMailWithhold] || !seen[HarnessSignInMailAllow] {
		t.Fatalf("%d hits, the networks %v", len(result.Hits), seen)
	}
}

// A mail hit names its message to a control caller, sign-in mail that is withheld too, since nothing else of the reply
// opens it. An agent's session gets no path, and a stub none in either.
func TestDaemonSearchNamesAMailHitsMessage(t *testing.T) {
	month := MailYearMonth(202611)
	for _, outside := range []bool{false, true} {
		search := newTestSignInSearch(t, outside)
		daemon := newTestSearchDaemon(t, &testSearchBackends{tools: search.tools})
		result := testSignInDaemonSearch(t, daemon, map[string]any{"query": "lisbon"})
		named := map[string]bool{}
		for _, hit := range result.Hits {
			path, ok := hit.Fields["path"]
			if hit.Stub != outside || ok == hit.Stub {
				t.Fatalf("outside %v: stub %v, path %q", outside, hit.Stub, path)
			}
			if hitMonth, messageId, ok := ParseMailMessagePath(path); ok && hitMonth == month {
				named[messageId.String()] = true
			}
		}
		wanted := 3
		if outside {
			wanted = 0
		}
		if len(result.Hits) != 3 || len(named) != wanted {
			t.Fatalf("outside %v: %d hits name %v", outside, len(result.Hits), named)
		}
	}

	search := newTestSignInSearch(t, false)
	daemon := newTestSearchDaemon(t, &testSearchBackends{tools: search.tools})
	session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeMcp, PeerPid: 4242}}
	reply := daemon.dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"search","params":{"query":"lisbon"}}`), session, runUnbounded)
	result := &SearchToolResult{}
	if reply.Error != nil || json.Unmarshal(reply.Result, result) != nil || len(result.Hits) != 3 {
		t.Fatalf("an agent's search: %+v %s", reply.Error, reply.Result)
	}
	for _, hit := range result.Hits {
		if path, ok := hit.Fields["path"]; ok {
			t.Errorf("an agent's hit has the path %q", path)
		}
	}
}
