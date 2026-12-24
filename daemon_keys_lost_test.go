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

// A daemon that serves the lost-keys methods, hosting host and a healthy network whose runs know their agents. reopen
// answers the Sidecar that takes a closed one's place, nil in a test that closes none.
func startTestKeysLostDaemon(t *testing.T, networkId Id, host *Sidecar, log Logger, reopen func() *Sidecar) (*testDaemon, *Sidecar) {
	t.Helper()
	started := startTestDaemon(t, func(settings *DaemonSettings) { settings.Log = log })
	for _, method := range started.daemon.KeysLostMethods(func(networkId Id) (*Sidecar, error) {
		if reopen == nil {
			return nil, errors.New("this test closes no network")
		}
		started.daemon.RemoveSidecar(networkId)
		reopened := reopen()
		return reopened, started.daemon.AddSidecar(networkId, reopened)
	}) {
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
	first.Close()
	keyStore.lose()
	before := backendSnapshot(t, backend)
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); !errors.Is(err, ErrSidecarKeystoreLost) {
		t.Fatalf("the ordinary unlock: %v", err)
	}
	logged := &testLineLogger{}
	started, _ := startTestKeysLostDaemon(t, record.NetworkId, newTestLostHostSidecar(instance, record.NetworkId, logged), logged, nil)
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

// The daemon's refusal carries no code: ur and the apps know each by its error's text (urKeysLostError, and the sdk's
// sidecarKeysLostDaemonErrs), so each has to cross the socket unchanged.
func TestDaemonNamesEachRefusalOfLostKeys(t *testing.T) {
	type refusedTestNetwork struct {
		// changes what the network is before its keys are lost, and answers the words to type
		spoil func(instance *SidecarInstance, backend SidecarStoreBackend, record SidecarNetworkRecord, words string) string
		// changes the key store once they are
		after    func(keyStore *fakeKeyStore)
		keepItem bool
		tries    int
		want     error
	}
	wrong := recoverTestWords(t, 0x43)
	log, unusedId := NewNoopLogger(), NewId()
	unused := newTestLostHostSidecar(newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore()), unusedId, log)
	daemon, _ := startTestKeysLostDaemon(t, unusedId, unused, log)
	client := dialTestDaemon(t, daemon, DaemonModeControl)
	for name, network := range map[string]refusedTestNetwork{
		"no words": {want: ErrRecoveryCodeWords, spoil: func(*SidecarInstance, SidecarStoreBackend, SidecarNetworkRecord, string) string { return "synthetic" }},
		"words in another order": {want: ErrRecoveryCodeChecksum, spoil: func(*SidecarInstance, SidecarStoreBackend, SidecarNetworkRecord, string) string {
			return strings.Repeat("abandon ", recoveryCodeWordCount)
		}},
		"another code":   {want: ErrRecoveryCopyKey, spoil: func(*SidecarInstance, SidecarStoreBackend, SidecarNetworkRecord, string) string { return wrong }},
		"too many tries": {want: ErrSidecarPassLimited, tries: cheapKeychainSettings().KeychainSettings.PassAttemptCount},
		"no code was made": {want: ErrRecoveryCopyAbsent, spoil: func(instance *SidecarInstance, _ SidecarStoreBackend, record SidecarNetworkRecord, words string) string {
			if err := instance.sealRecoveryCopy(record.NetworkId, nil, nil); err != nil {
				t.Fatal(err)
			}
			return words
		}},
		"no keychain file": {want: ErrSidecarKeystoreLost, spoil: func(_ *SidecarInstance, backend SidecarStoreBackend, record SidecarNetworkRecord, words string) string {
			if err := backend.Remove(keychainWrapPath(record.NetworkId)); err != nil {
				t.Fatal(err)
			}
			return words
		}},
		"copied files": {want: ErrSidecarRestored, spoil: func(instance *SidecarInstance, _ SidecarStoreBackend, record SidecarNetworkRecord, words string) string {
			record.ReplaceRequired = true
			if err := instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			return words
		}},
		"a locked key store": {want: ErrSidecarStoreLocked, after: func(keyStore *fakeKeyStore) { keyStore.answer(SidecarKeyStoreLocked) }},
		"nothing lost":       {want: ErrSidecarRecoveryUnlockUnavailable, keepItem: true},
	} {
		backend, keyStore, networkId := NewSidecarMemoryBackend(), newFakeKeyStore(), NewId()
		first := newInstanceOn(t, backend, keyStore)
		if err := first.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		record, words := recordRecoveryUnlockTestNetwork(t, first, networkId, 0x10)
		if network.spoil != nil {
			words = network.spoil(first, backend, record, words)
		}
		first.Close()
		if !network.keepItem {
			keyStore.lose()
		}
		if network.after != nil {
			network.after(keyStore)
		}
		host := newTestLostHostSidecar(newInstanceOn(t, backend, keyStore), networkId, log)
		if err := daemon.daemon.AddSidecar(networkId, host); err != nil {
			t.Fatal(err)
		}
		call := func(words string) error {
			return client.Call(t.Context(), DaemonMethodKeychainRecover, &DaemonKeychainRecoverParams{
				DaemonRecoveryScope: DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: testRecoveryMemberId.String()}, Words: []byte(words),
			}, true, nil)
		}
		for range network.tries {
			requireTestDaemonRefusal(t, call(wrong), ErrRecoveryCopyKey)
		}
		refusal := &DaemonRpcError{}
		if err := call(words); !errors.As(err, &refusal) || refusal.Message != network.want.Error() {
			t.Errorf("%s: answered %v, want %q", name, err, network.want)
		}
	}
}

// A desktop app can only pair, so its next pairing is the new device a start over waits for: regression test for a pairing
// that answered ErrSidecarStartOverPending for ever.
func TestDaemonStartsOverAndPairsAsANewDevice(t *testing.T) {
	world := newStartOverTestWorld(t)
	networkId, memberId := world.api.networkId, world.signIn().MemberId
	started, _ := startTestKeysLostDaemon(t, networkId, world.sidecar, &testLineLogger{}, nil)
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
	_, err = call(client, memberId.String(), true)
	requireTestDaemonRefusal(t, err, ErrSidecarStartOverNothingLost)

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
	identity := world.sidecar.Identity()
	if identity == nil || identity.SidecarId == world.oldSidecarId || identity.ClientId != child || identity.Generation != 1 || !world.sidecar.Paired() {
		t.Fatalf("the new device: %+v", identity)
	}
	world.requireRemovedOnceAdmitted(t)
}

// The person takes a start over back from a desktop app. The daemon says beforehand what it kept and what opens that, and
// hosts the network again as the old device. Nobody else does it, and no wrong code or pass is said again.
func TestDaemonTakesAStartOverBack(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	networkId, memberId := world.api.networkId, world.signIn().MemberId
	authority := world.install(t)
	logged := &testLineLogger{}
	started, _ := startTestKeysLostDaemon(t, networkId, world.sidecar, logged, func() *Sidecar {
		closeStartOverTestSidecar(t, world.sidecar)
		world.sidecar = world.newSidecar(t, &networkId, world.api)
		return world.sidecar
	})
	client := dialTestDaemon(t, started, DaemonModeControl)
	said := []string{}
	call := func(client *DaemonClient, memberId Id, words string, pass string, confirmed bool) (*DaemonKeychainTakeBackReply, error) {
		t.Helper()
		reply := &DaemonKeychainTakeBackReply{}
		err := client.Call(t.Context(), DaemonMethodKeychainTakeBack, &DaemonKeychainTakeBackParams{
			DaemonRecoveryScope: DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: memberId.String()}, Words: []byte(words), Pass: []byte(pass),
		}, confirmed, reply)
		if err != nil {
			said = append(said, err.Error())
		}
		return reply, err
	}
	refused := func(want error, memberId Id, words string, pass string) {
		t.Helper()
		_, err := call(client, memberId, words, pass, true)
		requireTestDaemonRefusal(t, err, want)
	}
	newSidecarId, pass, otherWords, otherPass := world.sidecar.Identity().SidecarId, string(testPass), recoveryUnlockTestWords(t, 0x55), "another synthetic pass"
	if kept := world.sidecar.DaemonKeptDevices(); len(kept) != 1 || kept[0].SidecarId != world.oldSidecarId || !kept[0].CodeOpens || !kept[0].PassOpens {
		t.Fatalf("status says %+v", kept)
	}
	if _, err := call(client, memberId, world.words, "", false); err == nil {
		t.Error("an unconfirmed call took the start over back")
	}
	if _, err := call(dialTestDaemon(t, started, DaemonModeHook), memberId, world.words, "", true); err == nil {
		t.Error("a hook took the start over back")
	}
	for _, c := range [][2]string{{"", ""}, {world.words, pass}} {
		if _, err := call(client, memberId, c[0], c[1], true); err == nil {
			t.Error("neither or both of the code and the pass were taken")
		}
	}
	refused(ErrSidecarOtherMember, NewId(), world.words, "")
	refused(ErrSidecarOtherMember, Id{}, "", pass)
	refused(ErrRecoveryCopyKey, memberId, otherWords, "")
	refused(ErrSidecarPassRefused, memberId, "", otherPass)
	fault := errors.New("the log is not reachable")
	authority.fault.Store(&fault)
	refused(ErrSidecarStartOverUnchecked, memberId, world.words, "")
	authority.fault.Store(nil)
	world.requireStillReplaced(t, newSidecarId)

	reply, err := call(client, memberId, "", pass, true)
	if err != nil || reply.NetworkId != networkId || reply.SidecarId != world.oldSidecarId || reply.State == "" {
		t.Fatalf("taking it back: %+v, %v", reply, err)
	}
	world.requireBack(t)
	world.requireClientsRemoved(t, world.clientId(1))
	if hosted, ok := started.daemon.SidecarForNetwork(networkId); !ok || hosted != world.sidecar {
		t.Error("the daemon hosts another Sidecar")
	}
	refused(ErrSidecarStartOverNothingKept, memberId, world.words, "")
	text := strings.Join(append(said, logged.text()), "\n")
	for _, secret := range append(strings.Fields(world.words+" "+otherWords), pass, otherPass) {
		// a shorter word is in ordinary text
		if 5 < len(secret) && strings.Contains(text, secret) {
			t.Errorf("the daemon said %q", secret)
		}
	}
}

// A caller that another network of this computer knows as an agent's gets into neither, though the lost network can't
// tell, and hears the dispatch's refusal whatever it sends.
func TestDaemonLostKeysAreThePersonsAlone(t *testing.T) {
	world := newStartOverTestWorld(t)
	networkId, memberId := world.api.networkId, world.signIn().MemberId
	started, healthy := startTestKeysLostDaemon(t, networkId, world.sidecar, &testLineLogger{}, nil)
	client := dialTestDaemon(t, started, DaemonModeControl)
	runTestAgentHere(t, healthy)
	for _, named := range []string{memberId.String(), NewId().String()} {
		scope := DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: named}
		for name, err := range map[string]error{
			"recover":    client.Call(t.Context(), DaemonMethodKeychainRecover, &DaemonKeychainRecoverParams{DaemonRecoveryScope: scope, Words: []byte(recoverTestWords(t, 0x42))}, true, nil),
			"take back":  client.Call(t.Context(), DaemonMethodKeychainTakeBack, &DaemonKeychainTakeBackParams{DaemonRecoveryScope: scope, Words: []byte(recoverTestWords(t, 0x42))}, true, nil),
			"start over": client.Call(t.Context(), DaemonMethodKeychainStartOver, &DaemonKeychainStartOverParams{DaemonRecoveryScope: scope}, true, nil),
		} {
			if err == nil || strings.Contains(err.Error(), ErrSidecarOtherMember.Error()) || strings.Contains(err.Error(), ErrSidecarRecoveryUnlockUnavailable.Error()) ||
				strings.Contains(err.Error(), ErrSidecarStartOverNothingKept.Error()) {
				t.Errorf("%s, asked by an agent for %s: %v", name, named, err)
			}
		}
	}
	if status := world.sidecar.Status(); !startOverTestLost(status) {
		t.Fatalf("after an agent's calls: %+v", status)
	}
}
