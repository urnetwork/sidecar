//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"
)

// Exercise process binding against a sealed store. A run match
// requires the same pid and start, a complete ancestry and the same
// synchronized registration, including after the first observation.
func TestSshRunOnlyVerifiedAncestry(t *testing.T) {
	network := testNetworkId
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	core := &Sidecar{settings: DefaultSidecarSettings(), networkId: &network, instance: instance}
	runs, err := core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	table := testProcessTable{}
	table.add(40, 30, 400, "ur")
	table.add(30, 20, 300, "sh")
	table.add(20, 1, 200, "test harness")
	done := make(chan struct{})
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 40, Pid: 80}, NetworkId: network, Sidecar: core, SessionDone: done,
		Params: []byte(`{"tool":"ur ssh","host":"guest","command":"synthetic"}`)}
	var bound *Id
	hosted := []DaemonNetwork{{Sidecar: core, NetworkId: network}}
	server := &sshRunDaemon{hosted: func() []DaemonNetwork { return hosted }, table: table, depth: 5,
		bound: func(ctx context.Context, s *Sidecar, pid int) (*Id, error) {
			if s != core || pid != 40 {
				t.Fatal("unverified peer")
			}
			return bound, nil
		}}
	chain := sshProcessChain(table, 40, server.depth)
	ctx := t.Context()
	reply, err := server.handle(ctx, call)
	if err != nil || !reply.(*DaemonSshRunReply).NeedsTerminal {
		t.Fatal("person needs independent review", err)
	}
	if sshProcessChain(table, 40, 2) != nil {
		t.Fatal("partial ancestry accepted")
	}
	launch := func(store *RunStore, pid int, start int64) Id {
		id := NewId()
		if err := store.Create(ctx, &RunFile{RunId: id, Harness: "example", ProcessId: pid, ProcessStartMillis: start}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	launch(runs, 20, 50)
	id := launch(runs, 20, 200)
	refuse := func() {
		t.Helper()
		if _, ok := server.actor(ctx, call, chain); ok {
			t.Fatal("accepted unproven caller")
		}
	}
	refuse()
	bound = &id
	if selected, ok := server.actor(ctx, call, chain); !ok || selected != id {
		t.Fatal("missing run")
	}
	if got, err := server.handle(ctx, call); err == nil || got != nil {
		t.Fatal("no registered agent")
	}
	call.Confirmed = true
	refuse()
	call.Confirmed = false
	call.Hello.fromContainer = true
	refuse()
	call.Hello.fromContainer = false
	table[20].Identity.StartMillis++
	refuse()
	table[20].Identity.StartMillis--
	table[20].ParentPid = 10
	refuse()
	table[20].ParentPid = 1
	otherId := NewId()
	otherInstance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	enrollTestNetwork(t, otherInstance, otherId)
	other := &Sidecar{networkId: &otherId, settings: DefaultSidecarSettings(), instance: otherInstance}
	otherStore, err := other.Runs()
	if err != nil {
		t.Fatal(err)
	}
	launch(otherStore, 30, 300)
	hosted = append(hosted, DaemonNetwork{NetworkId: otherId, Sidecar: other})
	refuse()
	hosted = hosted[:1]
	if got, ok := server.actor(ctx, call, chain); !ok || got != id {
		t.Fatal("wrong restored scope")
	}
	close(done)
	refuse()
	call.SessionDone = make(chan struct{})
	launch(runs, 20, 200)
	refuse()
}

// The private operation cannot carry a claimed user, run, origin,
// terminal, approval or a second interpretation of the command.
func TestSshRunRefusesAuthFields(t *testing.T) {
	for _, extra := range []string{`"user":"root"`, `"origin":"person"`, `"run":"different"`, `"cols":80`, `"confirmed":true`, `"command":"other"`, `"Host":"alias"`, `"network":null`} {
		var in DaemonSshRunParams
		raw := []byte(`{"tool":"ur ssh","host":"guest","command":"synthetic",` + extra + "}")
		if sshControlFields(raw, &in, "network", "host", "command", "tool") {
			t.Fatal(extra)
		}
	}
}
