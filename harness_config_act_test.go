//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A person's config write while the network's config moves on: it starts over under the config that stands, once, and
// past its wait says what it waited for.

package sidecar

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What each of the acts below begins on.
const testHarnessConfigStart = `{"version":1}`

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
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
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
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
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
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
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

// The statement that moves the config on takes the person's right with it: their device is removed while they save. The
// write that starts over is judged by the config that stands, so it ends there and sends nothing.
func TestHarnessConfigActRightEnds(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
		net := world.config
		laptop := net.device("the same member's laptop", net.owner.memberId)
		net.admitDevice(net.owner, laptop, 0)
		client := world.core.MemberReplica().evs
		sign, signs := client.args.Sign, 0
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			signed, err := sign(purpose, kind, body, agentId)
			signs += 1
			if signs == 1 {
				net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
			}
			return signed, err
		}
		before, _ := world.vault.head()
		err := act.write(world)
		if !errors.Is(err, ErrHarnessConfigRefused) || errors.Is(err, ErrHarnessConfigMoving) {
			t.Errorf("%s by a device removed meanwhile: %v", act.name, err)
		}
		if version, _ := world.vault.head(); version != before || signs != 1 || len(server.postedStatements) != 0 {
			t.Errorf("%s by a device removed meanwhile: signed %d times, %d pushes, version %d after %d", act.name, signs, len(server.postedStatements), version, before)
		}
	}
}

// The push lands, its answer is lost and the config moves on, and before the write starts over the person's other device
// takes the change back. The file reads as it did when they saved, yet the newer edit is the other device's: it stands.
func TestHarnessConfigActTakenBackMeanwhile(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
		server.dropAnswers = 1
		landed := false
		client := world.core.MemberReplica().evs
		client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			server.ServeHTTP(writer, request)
			if !landed && len(server.postedStatements) == 1 {
				landed = true
				if text, _ := testHarnessConfigText(t, world); !strings.Contains(text, act.holds) {
					t.Errorf("%s did not land: %s", act.name, text)
				}
				world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(testHarnessConfigStart)})
				world.config.admitMemberDevice("a device admitted once " + act.name + " were taken back")
			}
		})})
		_, base := testHarnessConfigText(t, world)
		err := act.write(world)
		if !errors.Is(err, ErrHarnessInstructionsChanged) && !errors.Is(err, ErrSafetyApprovalSettingsChanged) {
			t.Errorf("%s taken back meanwhile: %v", act.name, err)
		}
		if text, version := testHarnessConfigText(t, world); !landed || version != base+2 || len(server.postedStatements) != 1 || text != testHarnessConfigStart {
			t.Errorf("%s: landed %t, version %d after %d by %d pushes: %s", act.name, landed, version, base, len(server.postedStatements), text)
		}
	}
}

// The config moves on before the push leaves, and two other settings of the file are written before the write starts
// over. Nothing of the attempt could land, so nothing newer is taken back: the person's save goes through beside both.
func TestHarnessConfigActUnsentBesideOthers(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
		client := world.core.MemberReplica().evs
		sign, moved := client.args.Sign, 0
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			signed, err := sign(purpose, kind, body, agentId)
			if moved == 0 && err == nil {
				moved += 1
				for _, model := range []string{"local:one", "local:two"} {
					world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"allow":["` + model + `"]}}`)})
				}
				world.config.admitMemberDevice("a device admitted while " + act.name + " were saved")
			}
			return signed, err
		}
		_, base := testHarnessConfigText(t, world)
		if err := act.write(world); err != nil {
			t.Errorf("%s beside two other settings: %v", act.name, err)
			continue
		}
		text, version := testHarnessConfigText(t, world)
		if moved != 1 || version != base+3 || len(server.postedStatements) != 1 || !strings.Contains(text, act.holds) || !strings.Contains(text, "local:two") {
			t.Errorf("%s: moved %d times, version %d after %d by %d pushes: %s", act.name, moved, version, base, len(server.postedStatements), text)
		}
	}
}

// Two other settings of the file land just before the push, which the store refuses for them, and the config moves on. The
// answer says that nothing of the push landed: the write that starts over goes through beside both, as if it was never sent.
func TestHarnessConfigActRefusedBesideOthers(t *testing.T) {
	for _, act := range testHarnessConfigActs {
		world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
		moved := 0
		server.onPush = func(statement *EvsStatement) {
			if moved == 0 {
				moved += 1
				for _, model := range []string{"local:one", "local:two"} {
					world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"allow":["` + model + `"]}}`)})
				}
				world.config.admitMemberDevice("a device admitted while " + act.name + " were refused")
			}
		}
		_, base := testHarnessConfigText(t, world)
		if err := act.write(world); err != nil {
			t.Errorf("%s refused beside two other settings: %v", act.name, err)
			continue
		}
		text, version := testHarnessConfigText(t, world)
		if moved != 1 || version != base+3 || len(server.postedStatements) != 2 || !strings.Contains(text, act.holds) || !strings.Contains(text, "local:two") {
			t.Errorf("%s: moved %d times, version %d after %d by %d pushes: %s", act.name, moved, version, base, len(server.postedStatements), text)
		}
	}
}

// What an attempt's end says of the pushes sent under a guard: only a refusal of its one request, or of its push id for
// good, says that nothing landed, and not after an earlier push whose end is unknown.
func TestEvsFileWriteGuardHearsWhatWasRefused(t *testing.T) {
	pushId := NewEvsPushId()
	conflict := &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, PushId: &pushId}
	recorded := &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, PushId: &pushId, Recorded: true}
	unknown := &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, PushId: &pushId, OutcomeUnknown: true}
	type end struct {
		sends int64
		err   error
	}
	for _, test := range []struct {
		name  string
		ends  []end
		heard int
	}{
		{name: "never sent", ends: []end{{err: ErrHarnessConfigUnavailable}}},
		{name: "refused", ends: []end{{sends: 1, err: conflict}}, heard: 1},
		{name: "refused twice", ends: []end{{sends: 1, err: conflict}, {sends: 1, err: conflict}}, heard: 2},
		{name: "refused at its second send", ends: []end{{sends: 2, err: conflict}}},
		{name: "refused for good at its second send", ends: []end{{sends: 2, err: recorded}}, heard: 1},
		{name: "unknown", ends: []end{{sends: 1, err: unknown}}},
		{name: "no answer", ends: []end{{sends: 1, err: errors.New("the connection was cut")}}},
		{name: "refused after one with no answer", ends: []end{{sends: 1, err: unknown}, {sends: 1, err: conflict}}},
		{name: "landed", ends: []end{{sends: 1}}},
	} {
		heard := 0
		guard := &evsFileWriteGuard{refused: func() { heard += 1 }}
		for _, end := range test.ends {
			attempt := &evsPushAttempt{pushId: pushId}
			attempt.sends.Store(end.sends)
			guard.ended(attempt, end.err)
		}
		if heard != test.heard {
			t.Errorf("%s: heard %d times that nothing landed, not %d", test.name, heard, test.heard)
		}
	}
}

// The app is another network's by the time the write starts over. The person made the change in the network it began in,
// so nothing is written in the other: the approvals mode names no vault that would tell.
func TestHarnessConfigActOtherNetwork(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, testHarnessConfigStart)
	takes := 0
	takeScope := func() (safetyApprovalScope, error) {
		takes += 1
		scope, err := world.core.safetyApprovalScope()
		if err != nil || takes == 1 {
			return safetyApprovalScope{}, errors.Join(err, ErrHarnessConfigUnavailable)
		}
		scope.identity = scope.identity.clone()
		scope.identity.NetworkId = testConfigId("another network")
		return scope, nil
	}
	err := world.core.setSafetyApprovalSettingsFrom(t.Context(), testMemberConfigConfirmed, `{"mode":"ask"}`, takeScope, nil, world.core.checkSafetyApprovalScope)
	if !errors.Is(err, ErrHarnessConfigRefused) || takes != 2 || len(server.postedStatements) != 0 {
		t.Errorf("a write that found the device in another network: %v after %d looks, %d pushes", err, takes, len(server.postedStatements))
	}
}
