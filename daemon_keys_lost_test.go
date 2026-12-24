//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Lost keys over ur daemon (daemon_keys_lost.go), through a real socket: the person's code opens the computer's keys
// again, and a start over ends with the app's next pairing as a new device; an agent's program, which the daemon's
// dispatch refuses (agents-guard), a hook, an unconfirmed call and another member's app do neither, and change nothing.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// ur's Sidecar of network on instance, whose keychain is closed.
func newTestLostHostSidecar(instance *SidecarInstance, networkId Id, log Logger) *Sidecar {
	settings := cheapKeychainSettings()
	settings.Instance, settings.Log = "default", log
	host := newSidecarBase(nil, settings)
	host.instance, host.networkId, host.log = instance, &networkId, log
	return host
}

// A daemon that serves the lost-keys methods, hosting host and a healthy network whose runs know their agents.
func startTestKeysLostDaemon(t *testing.T, networkId Id, host *Sidecar, log Logger) (*testDaemon, *Sidecar) {
	t.Helper()
	started := startTestDaemon(t, func(settings *DaemonSettings) { settings.Log = log })
	for _, method := range started.daemon.KeysLostMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := started.daemon.AddSidecar(networkId, host); err != nil {
		t.Fatal(err)
	}
	healthy := newPairTestWorld(t)
	if err := started.daemon.AddSidecar(healthy.api.networkId, healthy.sidecar); err != nil {
		t.Fatal(err)
	}
	return started, healthy.sidecar
}

func TestDaemonOpensLostKeysByCode(t *testing.T) {
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	record.MemberId = testRecoveryMemberId
	if err := first.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	first.Close()
	keyStore.lose()
	before := backendSnapshot(t, backend)
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); !errors.Is(err, ErrSidecarKeystoreLost) {
		t.Fatalf("the ordinary unlock: %v", err)
	}
	logged := &testLineLogger{}
	started, _ := startTestKeysLostDaemon(t, record.NetworkId, newTestLostHostSidecar(instance, record.NetworkId, logged), logged)
	client := dialTestDaemon(t, started, DaemonModeControl)
	said := []string{}
	call := func(client *DaemonClient, memberId Id, words string, confirmed bool) error {
		t.Helper()
		reply := &DaemonKeychainRecoverReply{}
		err := client.Call(t.Context(), DaemonMethodKeychainRecover, &DaemonKeychainRecoverParams{
			DaemonRecoveryScope: DaemonRecoveryScope{Network: record.NetworkId.String(), ExpectedMemberId: memberId.String()}, Words: []byte(words),
		}, confirmed, reply)
		if err != nil {
			said = append(said, err.Error())
		}
		return err
	}
	other := recoverTestWords(t, 0x41)
	if err := call(client, testRecoveryMemberId, words, false); err == nil {
		t.Error("an unconfirmed call opened the keys")
	}
	if err := call(dialTestDaemon(t, started, DaemonModeHook), testRecoveryMemberId, words, true); err == nil {
		t.Error("a hook opened the keys")
	}
	requireTestDaemonRefusal(t, call(client, NewId(), words, true), ErrSidecarOtherMember)
	requireTestDaemonRefusal(t, call(client, Id{}, words, true), ErrSidecarOtherMember)
	requireTestDaemonRefusal(t, call(client, testRecoveryMemberId, "sausage "+words, true), ErrRecoveryCodeWords)
	if !maps.EqualFunc(before, backendSnapshot(t, backend), bytes.Equal) {
		t.Fatal("a refused call wrote")
	}
	// a wrong code is counted on the disk, and says nothing more
	requireTestDaemonRefusal(t, call(client, testRecoveryMemberId, other, true), ErrRecoveryCopyKey)

	if err := call(client, testRecoveryMemberId, words, true); err != nil {
		t.Fatal(err)
	}
	requireState(t, instance, SidecarInstanceOpen)
	requireRecoveryUnlockIdentity(t, instance, record)
	requireTestDaemonRefusal(t, call(client, testRecoveryMemberId, words, true), ErrSidecarRecoveryUnlockUnavailable)
	for _, word := range strings.Fields(words + " " + other) {
		// a shorter word is in ordinary text
		if 5 < len(word) && strings.Contains(strings.Join(append(said, logged.text()), "\n"), word) {
			t.Errorf("the daemon said %q", word)
		}
	}
}

// A record of an earlier build names no member. The code that fits then says whose the network is: another member's app
// hears what a wrong code hears, on the same count, and the person's own gets in.
func TestDaemonOpensLostKeysOfARecordThatNamesNobody(t *testing.T) {
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	first.Close()
	keyStore.lose()
	instance := newInstanceOn(t, backend, keyStore)
	requireError(t, instance.Unlock(nil), ErrSidecarKeystoreLost)
	log := NewNoopLogger()
	started, _ := startTestKeysLostDaemon(t, record.NetworkId, newTestLostHostSidecar(instance, record.NetworkId, log), log)
	client := dialTestDaemon(t, started, DaemonModeControl)
	call := func(memberId Id) error {
		return client.Call(t.Context(), DaemonMethodKeychainRecover, &DaemonKeychainRecoverParams{
			DaemonRecoveryScope: DaemonRecoveryScope{Network: record.NetworkId.String(), ExpectedMemberId: memberId.String()}, Words: []byte(words),
		}, true, nil)
	}
	requireTestDaemonRefusal(t, call(NewId()), ErrRecoveryCopyKey)
	if tries := len(instance.currentDocument().PassAttemptMillis); tries != 1 {
		t.Errorf("%d tries counted", tries)
	}
	if err := call(testRecoveryMemberId); err != nil {
		t.Fatal(err)
	}
	requireRecoveryUnlockIdentity(t, instance, record)
}

// A desktop app can only pair, so its next pairing is the new device a start over waits for: regression test for a pairing
// that answered ErrSidecarStartOverPending for ever.
func TestDaemonStartsOverAndPairsAsANewDevice(t *testing.T) {
	world := newStartOverTestWorld(t)
	networkId, memberId := world.api.networkId, world.signIn().MemberId
	started, _ := startTestKeysLostDaemon(t, networkId, world.sidecar, &testLineLogger{})
	client := dialTestDaemon(t, started, DaemonModeControl)
	call := func(client *DaemonClient, memberId string, confirmed bool) (*DaemonKeychainStartOverReply, error) {
		reply := &DaemonKeychainStartOverReply{}
		return reply, client.Call(t.Context(), DaemonMethodKeychainStartOver, &DaemonKeychainStartOverParams{
			DaemonRecoveryScope: DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: memberId}}, confirmed, reply)
	}
	if _, err := call(client, memberId.String(), false); err == nil {
		t.Error("an unconfirmed call started over")
	}
	if _, err := call(dialTestDaemon(t, started, DaemonModeHook), memberId.String(), true); err == nil {
		t.Error("a hook started over")
	}
	for _, named := range []string{"", NewId().String()} {
		_, err := call(client, named, true)
		requireTestDaemonRefusal(t, err, ErrSidecarOtherMember)
	}
	if status := world.sidecar.Status(); !startOverTestLost(status) {
		t.Fatalf("after the refused calls: %+v", status)
	}
	reply, err := call(client, memberId.String(), true)
	if err != nil || reply.NetworkId != networkId || reply.OldSidecarId != world.oldSidecarId {
		t.Fatalf("starting over: %+v, %v", reply, err)
	}
	world.requireRetained(t)

	otherClient := NewId()
	stranger := testPairChildTokenMarked(networkId, otherClient, fmt.Sprintf(`"strict_exp":true,"admin_refused":true,"member_id":%q`, NewId()))
	if err := world.sidecar.Pair(t.Context(), stranger); !errors.Is(err, ErrSidecarOtherMember) {
		t.Fatalf("another member's pairing: %v", err)
	}
	world.api.stateLock.Lock()
	removed := slices.Contains(world.api.removed, otherClient)
	world.api.stateLock.Unlock()
	if !removed {
		t.Error("the refused child stayed")
	}
	world.requireRetained(t)
	child := NewId()
	if err := world.sidecar.Pair(t.Context(), testPairChildToken(networkId, child, true)); err != nil {
		t.Fatal(err)
	}
	// the run loop moves to what a pairing bound
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.Identity()
	if identity == nil || identity.SidecarId == world.oldSidecarId || identity.ClientId != child || identity.Generation != 1 || !world.sidecar.Paired() {
		t.Fatalf("the new device: %+v", identity)
	}
	world.requireRemoved(t)
}

// A caller that another network of this computer knows as an agent's gets into neither, though the lost network can't
// tell, and hears the dispatch's refusal whatever it sends.
func TestDaemonLostKeysAreThePersonsAlone(t *testing.T) {
	world := newStartOverTestWorld(t)
	networkId, memberId := world.api.networkId, world.signIn().MemberId
	started, healthy := startTestKeysLostDaemon(t, networkId, world.sidecar, &testLineLogger{})
	client := dialTestDaemon(t, started, DaemonModeControl)
	runTestAgentHere(t, healthy)
	for _, named := range []string{memberId.String(), NewId().String()} {
		scope := DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: named}
		for name, err := range map[string]error{
			"recover":    client.Call(t.Context(), DaemonMethodKeychainRecover, &DaemonKeychainRecoverParams{DaemonRecoveryScope: scope, Words: []byte(recoverTestWords(t, 0x42))}, true, nil),
			"start over": client.Call(t.Context(), DaemonMethodKeychainStartOver, &DaemonKeychainStartOverParams{DaemonRecoveryScope: scope}, true, nil),
		} {
			if err == nil || strings.Contains(err.Error(), ErrSidecarOtherMember.Error()) || strings.Contains(err.Error(), ErrSidecarRecoveryUnlockUnavailable.Error()) {
				t.Errorf("%s, asked by an agent for %s: %v", name, named, err)
			}
		}
	}
	if status := world.sidecar.Status(); !startOverTestLost(status) {
		t.Fatalf("after an agent's calls: %+v", status)
	}
}
