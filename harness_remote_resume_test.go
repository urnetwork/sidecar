//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// OPEN-9. A view attached to a run on another host reads that run's files over a session of its own. Where the host goes
// away and comes back, the view gets both links back, and nothing is dialed again once the right to the host ended.
func TestHarnessRemoteControlResumesItsSession(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	host.router.script(harnessTextCall("Standing by."))
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	call := func(operation, view string, body any) (*HarnessRemoteReply, error) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return control.Call(t.Context(), &HarnessRemoteParams{Operation: operation, Harness: name, View: view, Body: data})
	}
	managed, err := call("manage", "", struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	launched, err := call("launch", managed.View, &HarnessRemoteLaunch{Name: "stand-by", Model: harnessTestModel, Instructions: "You work for Dana."})
	if err != nil {
		t.Fatal(err)
	}
	agentId, _ := ParseId(launched.Agent)
	agent, ok := host.harness.agentOf(agentId)
	if !ok {
		t.Fatal("the launched agent is not on its host")
	}
	if err := errors.Join(agent.Prompt(t.Context(), "Stand by.", nil), agent.WaitForIdle(t.Context())); err != nil {
		t.Fatal(err)
	}
	attached, err := call("attach", "", map[string]string{"session": agent.Run().Id().String()})
	if err != nil {
		t.Fatal(err)
	}
	viewId, _ := ParseId(attached.View)
	view := control.views[viewId]
	files := func(when string, standing bool) {
		t.Helper()
		if _, err := core.fileSession(name); (err == nil) != standing {
			t.Fatalf("%s, the run's files are reached %t: %v", when, err == nil, err)
		}
	}
	events := func(when string, reconnecting bool, dials int32) {
		t.Helper()
		reply, err := call("events", attached.View, struct{}{})
		if err != nil || reply.Reconnecting != reconnecting || count.Load() != dials {
			t.Fatalf("%s, the view reads %+v, %v after %d dials, want %d", when, reply, err, count.Load(), dials)
		}
	}
	files("once attached", true)
	events("once attached", false, 2)

	// the view's own link is lost, which its next use finds
	held := view.heldSession()
	held.codec.link.Close()
	if row, err := held.SessionAgent(t.Context()); err == nil {
		t.Fatalf("a lost link answered %+v", row)
	}
	files("with its own link lost", false)
	events("with its own link lost", false, 3)
	files("dialed again", true)
	if view.heldSession() == held {
		t.Fatal("the view kept its lost session")
	}

	// the host goes away with the shared link, and nobody has used the view's own meanwhile
	view.link.host.lock.Lock()
	shared := view.link.host.link
	view.link.host.lock.Unlock()
	shared.Close()
	events("with its host away", true, 3)
	files("with its host away", false)
	if again, err := call("manage", managed.View, struct{}{}); err != nil || len(again.Agents) != 1 || count.Load() != 4 {
		t.Fatalf("the host that is back lists %+v, %v after %d dials", again, err, count.Load())
	}
	events("with its host back", false, 5)
	files("with its host back", true)

	// She opens the agent again while the view has not found its lost links yet, and has it as before.
	again := func(when string, dials int32) {
		t.Helper()
		reply, err := call("attach", attached.View, map[string]string{"session": agent.Run().Id().String()})
		if err != nil || reply.View != attached.View || reply.Agent != attached.Agent || count.Load() != dials {
			t.Fatalf("%s, opened again: %+v, %v after %d dials, want %d", when, reply, err, count.Load(), dials)
		}
	}
	again("with its links up", 5)
	view.heldSession().codec.link.Close()
	again("with its own link lost", 6)
	end := func() {
		view.link.host.lock.Lock()
		defer view.link.host.lock.Unlock()
		view.link.host.link.Close()
		view.heldSession().Close()
	}
	end()
	again("with both links lost", 8)
	end()
	if _, err := call("watch", attached.View, struct{}{}); err != nil || count.Load() != 10 {
		t.Fatalf("watched again with both links lost: %v after %d dials", err, count.Load())
	}

	// where the host can't be dialed, she is told so and not that it refused her
	view.link.host.lock.Lock()
	open := view.link.host.open
	view.link.host.open = func(context.Context, string) (*HarnessRemoteSession, error) { return nil, errors.New("no route to it") }
	view.link.host.lock.Unlock()
	end()
	if reply, err := call("attach", attached.View, map[string]string{"session": agent.Run().Id().String()}); !errors.Is(err, ErrHarnessRemoteReconnecting) || count.Load() != 10 {
		t.Fatalf("opened again on a host that can't be dialed: %+v, %v after %d dials", reply, err, count.Load())
	}
	view.link.host.lock.Lock()
	view.link.host.open = open
	view.link.host.lock.Unlock()
	again("with its host back", 12)

	// An answer her host gave stands though both links end after it, as an answer to a view that only manages does.
	end()
	if !view.answered(t.Context()) || count.Load() != 12 {
		t.Fatalf("an answer was taken back because the links ended after it, after %d dials", count.Load())
	}
	again("with both links lost after an answer", 14)

	// Her view finds its own link lost first, while the shared one still looks up, and its host can't be reached: she is
	// told that it is dialed again, whether the way there failed or gave no answer in time.
	component, err := sidecarComputeComponent[remoteHarnessComponent](core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	dial, evidenceTimeout := component.current().Open, core.settings.Ssh.EvidenceTimeout
	for _, c := range []struct {
		when    string
		timeout time.Duration
		open    func(context.Context) error
	}{
		{when: "with no route to its host", timeout: evidenceTimeout, open: func(context.Context) error { return errors.New("no route to it") }},
		{when: "with a host that never answers", timeout: time.Millisecond, open: func(ctx context.Context) error {
			<-ctx.Done()
			return ErrSshDeviceKeyRefused
		}},
	} {
		tries := 0
		component.current().Open = func(ctx context.Context, _ RemoteHarnessTarget, _ Id) (*HarnessRemoteSessionArgs, error) {
			tries++
			return nil, c.open(ctx)
		}
		core.settings.Ssh.EvidenceTimeout = c.timeout
		dials := count.Load()
		view.heldSession().codec.link.Close()
		if reply, err := call("attach", attached.View, map[string]string{"session": agent.Run().Id().String()}); !errors.Is(err, ErrHarnessRemoteReconnecting) || 1 < tries {
			t.Fatalf("%s, opened again: %+v, %v after %d tries", c.when, reply, err, tries)
		}
		events(c.when, true, dials)
		if _, err := call("watch", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRemoteReconnecting) {
			t.Fatalf("%s, watched again: %v", c.when, err)
		}
		component.current().Open, core.settings.Ssh.EvidenceTimeout = dial, evidenceTimeout
		events("with its host back after that", false, dials+1)
	}

	// a host that answers and refuses is no absence, and a refusal after an absence ends the wait for it
	refusal := errors.New("no route to it")
	component.current().Open = func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error) { return nil, refusal }
	view.heldSession().codec.link.Close()
	events("with its host away once more", true, 16)
	refusal = ErrHarnessRpcRefused
	if reply, err := call("events", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a view whose host refuses its session reads %+v, %v", reply, err)
	}
	component.current().Open = dial
	again("with its host taking it again", 17)

	// a right that ended is not dialed for again
	view.heldSession().codec.link.Close()
	devices.roster.mustPost(devices.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
		Header: devices.roster.header(), KeyId: testConfigId("desktop ssh").Bytes(),
	})
	if reply, err := call("events", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRpcRefused) || count.Load() != 17 || view.answered(t.Context()) {
		t.Fatalf("a view of a host with no live key reads %+v, %v after %d dials", reply, err, count.Load())
	}
}
