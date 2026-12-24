//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A person's config write while the network's config moves on: it starts over under the config that stands, once, and
// past its wait says what it waited for.

package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The writes of a person's own settings, each with what the file then holds.
var testHarnessConfigActs = []struct {
	name  string
	write func(world *testSafetyApprovalWorld) error
	holds string
}{
	{name: "the standing instructions", holds: `"instructions":"Say crates."`, write: func(world *testSafetyApprovalWorld) error {
		return world.core.SetHarnessInstructions(world.core.ctx, testMemberConfigConfirmed, world.vault.repoId, "", "Say crates.")
	}},
	{name: "the parallel defaults", holds: `"when_busy":"queue"`, write: func(world *testSafetyApprovalWorld) error {
		read, err := world.core.HarnessInstructions(world.core.ctx)
		if err != nil {
			return err
		}
		next := *read.Parallel
		next.WhenBusy = HarnessWhenBusyQueue
		return world.core.SetHarnessParallelDefaults(world.core.ctx, testMemberConfigConfirmed, world.vault.repoId, *read.Parallel, next)
	}},
	{name: "the approvals mode", holds: `"mode":"ask"`, write: func(world *testSafetyApprovalWorld) error {
		return world.core.SetSafetyApprovalSettings(world.core.ctx, testMemberConfigConfirmed, `{"mode":"ask"}`)
	}},
}

// The harness config as a device reads it now, and its version.
func testHarnessConfigText(t *testing.T, world *testSafetyApprovalWorld) (string, uint64) {
	t.Helper()
	store, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return string(read.data), read.Version
}

// A statement of another device lands once the write is signed and before it is sent, as a wrap of the vault's key does
// while a phone's owner saves: the push signed under the old config never leaves, and the write lands under the new one.
func TestHarnessConfigActConfigMovesOn(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		client := world.core.MemberReplica().evs
		sign, moved := client.args.Sign, 0
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			signed, err := sign(purpose, kind, body, agentId)
			if moved == 0 && err == nil {
				moved += 1
				world.config.admitMemberDevice("a device admitted while " + act.name + " were saved")
			}
			return signed, err
		}
		_, base := testHarnessConfigText(t, world)
		if err := act.write(world); err != nil {
			t.Errorf("%s while the config moved on: %v", act.name, err)
			continue
		}
		text, version := testHarnessConfigText(t, world)
		if moved != 1 || version != base+1 || len(server.postedStatements) != 1 || !strings.Contains(text, act.holds) {
			t.Errorf("%s: moved %d times, version %d after %d by %d pushes: %s", act.name, moved, version, base, len(server.postedStatements), text)
		}
	}
}

// The config moves on after the push landed and its answer was lost. The write that starts over finds its own edit in
// the file: the person's save holds, written once, and is never told that another device changed the text.
func TestHarnessConfigActLandedUnanswered(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		server.dropAnswers = 1
		moved := 0
		server.onPush = func(statement *EvsStatement) {
			if moved == 0 {
				moved += 1
				world.config.admitMemberDevice("a device admitted while " + act.name + " landed")
			}
		}
		_, base := testHarnessConfigText(t, world)
		if err := act.write(world); err != nil {
			t.Errorf("%s landed unanswered: %v", act.name, err)
			continue
		}
		text, version := testHarnessConfigText(t, world)
		if moved != 1 || version != base+1 || len(server.postedStatements) != 1 || !strings.Contains(text, act.holds) {
			t.Errorf("%s: moved %d times, version %d after %d by %d pushes: %s", act.name, moved, version, base, len(server.postedStatements), text)
		}
	}
}

// A config that never rests ends the write at its bound, with nothing sent and what it waited for in a person's words.
func TestHarnessConfigActBound(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		settings := *world.core.settings.ModelsKey
		settings.ConfigWriteMovedTimeout, settings.ConfigWriteMovedInterval = 20*time.Millisecond, time.Millisecond
		world.core.settings.ModelsKey = &settings
		client := world.core.MemberReplica().evs
		sign, moved := client.args.Sign, 0
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			signed, err := sign(purpose, kind, body, agentId)
			moved += 1
			world.config.admitMemberDevice(fmt.Sprintf("device %d admitted while %s were saved", moved, act.name))
			return signed, err
		}
		err := act.write(world)
		if !errors.Is(err, ErrHarnessConfigMoving) || !errors.Is(err, ErrHarnessConfigUnavailable) ||
			!strings.HasPrefix(err.Error(), "this device is still taking in a change to your network, try again in a moment") {
			t.Errorf("%s under a config that never rests: %v", act.name, err)
		}
		if moved < 2 || len(server.postedStatements) != 0 {
			t.Errorf("%s: %d tries, %d pushes", act.name, moved, len(server.postedStatements))
		}
	}
}
