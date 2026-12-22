//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"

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

	// a right that ended is not dialed for again
	view.heldSession().codec.link.Close()
	devices.roster.mustPost(devices.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
		Header: devices.roster.header(), KeyId: testConfigId("desktop ssh").Bytes(),
	})
	if reply, err := call("events", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRpcRefused) || count.Load() != 5 {
		t.Fatalf("a view of a host with no live key reads %+v, %v after %d dials", reply, err, count.Load())
	}
}
