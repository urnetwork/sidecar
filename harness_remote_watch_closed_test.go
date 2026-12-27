//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Keeps what a receiver answers.
type testWatchChannel struct {
	ssh.Channel
	lock    sync.Mutex
	written bytes.Buffer
}

func (self *testWatchChannel) Write(data []byte) (int, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.written.Write(data)
}

func (self *testWatchChannel) text() string {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.written.String()
}

// A watch of every agent goes on past one that closed only for a caller that may read the harness's agents at that moment
// and has all of what it said. To any other caller, one that closed, one of another harness and one that never was are the
// same answer, byte for byte, whenever the caller's right ends.
func TestHarnessWatchOfAnAgentThatClosed(t *testing.T) {
	newHarness := func() (h *Harness, openId Id, closedId Id) {
		h = &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}, stamper: newHarnessEventStamper()}
		agent := testHarnessManageAgent(h, NewId(), NewId(), "open", "local-gemma")
		h.agents[agent.id] = agent
		closedId = NewId()
		view := h.viewLog()
		view.open(closedId, 0)
		for seq := uint64(1); seq <= 5; seq += 1 {
			event := NewHarnessAgentStartEvent()
			event.Agent, event.Seq = closedId.String(), seq
			view.add(closedId, event)
		}
		h.viewClosed(closedId)
		return h, agent.id, closedId
	}
	h, openId, closedId := newHarness()
	_, _, otherId := newHarness()

	// what one watch is answered where the caller may read for the first allowedCount times that it is asked, and whether
	// the watch began
	watch := func(agents []string, id Id, after uint64, allowedCount int) (answer string, isWatching bool, err error) {
		caller, host := net.Pipe()
		defer caller.Close()
		channel := &testWatchChannel{}
		callerId := NewId()
		link := &sshDeviceLink{
			channel: channel, conn: host, stop: func() bool { return true },
			grant:  &sshDeviceGrant{local: &sshDeviceIdentity{}, source: AclSidecarSubject(callerId)},
			header: HarnessAttachHeader{SidecarId: callerId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
		}
		if !sshAgentManagement(link) {
			t.Fatal("not the link of a person that manages")
		}
		var lock sync.Mutex
		askedCount := 0
		sender := &harnessWatchSender{codec: NewHarnessRpcCodec(link, HarnessRpcReceiver, h.settings), harness: h, authorize: func(context.Context) bool {
			lock.Lock()
			defer lock.Unlock()
			askedCount += 1
			return askedCount <= allowedCount
		}}
		defer sender.close()
		cmd := NewHarnessRpcCommand("watch", HarnessRpcManageSubscribe)
		cmd.Origin = HarnessPersonOrigin()
		if 0 < len(agents) {
			cmd.SetField("agents", agents)
		}
		cmd.SetField("from", map[string]uint64{id.String(): after})
		err = sender.subscribe(t.Context(), cmd)
		return channel.text(), sender.cancel != nil && err == nil, err
	}

	refusal, isWatching, err := watch(nil, NewId(), 5, 1000)
	if err != nil || isWatching || refusal == "" {
		t.Fatalf("an agent that never was: %q %t %v", refusal, isWatching, err)
	}
	if _, isWatching, err := watch(nil, openId, 0, 1000); err != nil || !isWatching {
		t.Fatalf("an open agent: %t %v", isWatching, err)
	}
	answer, isWatching, err := watch(nil, closedId, 5, 1000)
	if err != nil || !isWatching || answer == refusal {
		t.Fatalf("one that closed, by a caller that has all of it: %q %t %v", answer, isWatching, err)
	}
	for name, refused := range map[string]struct {
		agents []string
		id     Id
		after  uint64
	}{
		"closed, with more to say":       {id: closedId, after: 4},
		"closed, from the first":         {id: closedId, after: 0},
		"closed, past its end":           {id: closedId, after: 6},
		"closed, watched by itself":      {agents: []string{closedId.String()}, id: closedId, after: 5},
		"another harness's":              {id: otherId, after: 5},
		"another harness's, by itself":   {agents: []string{otherId.String()}, id: otherId, after: 5},
		"one that never was, by itself":  {agents: []string{NewId().String()}, id: NewId(), after: 5},
		"one that never was, from first": {id: NewId(), after: 0},
	} {
		if answer, isWatching, err := watch(refused.agents, refused.id, refused.after, 1000); err != nil || isWatching || answer != refusal {
			t.Errorf("%s: %q %t %v", name, answer, isWatching, err)
		}
	}
	// The right ends before the answer. A watch asks for it four times until then, the second time as it looks at the cursor,
	// the last as it answers: a caller that loses it only there is told nothing at all.
	for allowedCount := range 4 {
		for name, id := range map[string]Id{"closed": closedId, "another harness's": otherId, "never was": NewId()} {
			answer, isWatching, err := watch(nil, id, 5, allowedCount)
			if isWatching {
				t.Errorf("%s: a watch began with the right gone after %d", name, allowedCount)
			}
			if answer != refusal && !(id == closedId && answer == "" && err != nil) {
				t.Errorf("%s, with the right gone after %d: %q %v", name, allowedCount, answer, err)
			}
			if allowedCount < 3 && (answer != refusal || err != nil) {
				t.Errorf("%s, with the right gone after %d, is told apart: %q %v", name, allowedCount, answer, err)
			}
		}
	}
}
