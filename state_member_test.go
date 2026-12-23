//go:build !ios_extension && !js

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"testing"
)

// The client token that api mints for a member of a team, or, with no memberId, for the owner of a personal network.
func testMemberClientJwt(networkId Id, userId Id, memberId *Id) string {
	member := ""
	if memberId != nil {
		member = fmt.Sprintf(`,"member_id":%q`, memberId)
	}
	return testClientJwt(fmt.Sprintf(`{"network_id":%q,"user_id":%q,"client_id":%q%s}`, networkId, userId, NewId(), member))
}

// A phone's state directory holding an enrolled sidecar that keeps byJwt.
func newMemberTestState(t *testing.T, networkId Id, byJwt string) (SidecarStoreBackend, *fakeKeyStore) {
	t.Helper()
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	recordRecoveryUnlockTestNetwork(t, instance, networkId, 0x10)
	secrets := instance.secrets(networkId, sidecarCoreSecretsNamespace)
	err := secrets.Delete(sidecarByJwtRecordName)
	if byJwt != "" {
		err = persistSidecarByJwt(secrets, byJwt)
	}
	if err != nil {
		t.Fatal(err)
	}
	instance.Close()
	return backend, keyStore
}

// Whose it is comes from the token alone, and asking changes nothing, whatever the answer.
func TestSidecarStateMember(t *testing.T) {
	networkId, userId, memberId := NewId(), NewId(), NewId()
	locked, failed := SidecarKeyStoreLocked, SidecarKeyStoreFailed
	for _, c := range []struct {
		name  string
		byJwt string
		asks  Id
		store *SidecarKeyStoreStatus
		loses bool
		want  Id
		err   error
	}{
		{name: "a member of a team", byJwt: testMemberClientJwt(networkId, userId, &memberId), asks: networkId, want: memberId},
		{name: "a personal network's owner", byJwt: testMemberClientJwt(networkId, userId, nil), asks: networkId, want: userId},
		{name: "its owner once it is a team", byJwt: testMemberClientJwt(networkId, userId, &userId), asks: networkId, want: userId},
		{name: "a member claim that is no id", byJwt: testClientJwt(fmt.Sprintf(`{"network_id":%q,"user_id":%q,"client_id":%q,"member_id":"x"}`,
			networkId, userId, NewId())), asks: networkId, err: ErrSidecarStoreAbsent},
		{name: "a token of another network", byJwt: testMemberClientJwt(NewId(), userId, nil), asks: networkId, err: ErrSidecarStoreAbsent},
		{name: "no token", asks: networkId, err: ErrSidecarStoreAbsent},
		{name: "a network not enrolled here", byJwt: testMemberClientJwt(networkId, userId, nil), asks: NewId(), err: ErrSidecarStoreAbsent},
		{name: "a locked key store", byJwt: testMemberClientJwt(networkId, userId, nil), asks: networkId, store: &locked, err: ErrSidecarStoreLocked},
		{name: "a key store that fails", byJwt: testMemberClientJwt(networkId, userId, nil), asks: networkId, store: &failed, err: ErrSidecarStoreFailed},
		{name: "a lost key store", byJwt: testMemberClientJwt(networkId, userId, nil), asks: networkId, loses: true, err: ErrSidecarKeystoreLost},
	} {
		t.Run(c.name, func(t *testing.T) {
			backend, keyStore := newMemberTestState(t, networkId, c.byJwt)
			if c.loses {
				keyStore.lose()
			}
			if c.store != nil {
				keyStore.answer(*c.store)
			}
			requireStateMember(t, backend, keyStore, c.asks, c.want, c.err)
		})
	}
	t.Run("an empty directory", func(t *testing.T) {
		requireStateMember(t, NewSidecarMemoryBackend(), newFakeKeyStore(), networkId, Id{}, ErrSidecarStoreAbsent)
	})
}

func requireStateMember(t *testing.T, backend SidecarStoreBackend, keyStore *fakeKeyStore, networkId Id, want Id, wantErr error) {
	t.Helper()
	before, items, writes, deletes := backendSnapshot(t, backend), keyStore.snapshot(), keyStore.writeCount, keyStore.deleteCount
	recording := &recordingBackend{SidecarStoreBackend: backend}
	got, err := SidecarStateMember(&SidecarInstanceArgs{Backend: recording, KeyStore: keyStore, Settings: cheapKeychainSettings()}, networkId)
	if got != want || !errors.Is(err, wantErr) {
		t.Fatalf("got %v, %v, want %v, %v", got, err, want, wantErr)
	}
	if recording.tempCount != 0 || keyStore.writeCount != writes || keyStore.deleteCount != deletes ||
		!maps.EqualFunc(items, keyStore.snapshot(), bytes.Equal) {
		t.Fatal("asking whose it is wrote something")
	}
	requireSameBackend(t, before, backend)
}

// One name for one person in one network. The owner of a personal network has the same one after it becomes a team, whose
// tokens name that owner's user id as the member (TestSidecarStateMember).
func TestSidecarInstanceForMember(t *testing.T) {
	ids := []Id{}
	for _, text := range []string{"12abcdef-2abc-3abc-4abc-123456789abc", "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"} {
		id, err := ParseId(text)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	names := map[string]bool{}
	for _, networkId := range ids {
		for _, memberId := range ids {
			name := SidecarInstanceForMember(networkId, memberId)
			if !isSidecarInstanceName(name) || name != SidecarInstanceForMember(networkId, memberId) {
				t.Fatalf("%q is no instance name", name)
			}
			names[name] = true
		}
		names[SidecarInstanceForNetwork(networkId)] = true
	}
	if len(names) != 6 {
		t.Fatalf("two people or two networks share a name: %v", names)
	}
	// a format value: the state of an installed app is found by it
	if name := SidecarInstanceForMember(ids[0], ids[1]); name != "29b684fc529ad34159720af92468f8c6" {
		t.Fatalf("the name changed: %s", name)
	}
}

// A's recovery code opens A's state for A alone. Typed by another member of the team it is one more wrong code: it counts as
// one, no other file and no key store item changes, nothing opens, and A's own try afterwards still works.
func TestUnlockWithRecoveryCodeOpensForItsOwnMemberAlone(t *testing.T) {
	userId, memberId, otherId := NewId(), NewId(), NewId()
	token := testMemberClientJwt(testNetworkId, userId, &memberId)
	shared, own := SidecarInstanceForNetwork(testNetworkId), SidecarInstanceForMember(testNetworkId, memberId)
	for _, c := range []struct {
		name     string
		byJwt    string
		instance string
		memberId Id
		want     error
	}{
		{name: "the member", byJwt: token, instance: own, memberId: memberId},
		{name: "the member, of an earlier build's state", byJwt: token, instance: shared, memberId: memberId},
		{name: "a personal network's owner", byJwt: testMemberClientJwt(testNetworkId, userId, nil),
			instance: SidecarInstanceForMember(testNetworkId, userId), memberId: userId},
		{name: "another member, of an earlier build's state", byJwt: token, instance: shared, memberId: otherId, want: ErrRecoveryCopyKey},
		{name: "another member, whose name the state came under", byJwt: token,
			instance: SidecarInstanceForMember(testNetworkId, otherId), memberId: otherId, want: ErrRecoveryCopyKey},
		{name: "another member, at the member's own state", byJwt: token, instance: own, memberId: otherId, want: ErrSidecarRecoveryUnlockUnavailable},
		{name: "a sign-in that names nobody", byJwt: token, instance: shared, want: ErrSidecarRecoveryUnlockUnavailable},
		{name: "a state that names nobody", instance: shared, memberId: memberId, want: ErrRecoveryCopyKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			backend, keyStore := newMemberTestState(t, testNetworkId, c.byJwt)
			keyStore.lose()
			before := backendSnapshot(t, backend)
			writes, deletes := keyStore.writeCount, keyStore.deleteCount
			recording := &recordingBackend{SidecarStoreBackend: backend}
			local := recoveryUnlockTestSidecar(newInstanceOn(t, recording, keyStore), testNetworkId)
			local.settings.Instance = c.instance
			words := recoveryUnlockTestWords(t, 0x10)
			if err := local.UnlockWithRecoveryCode(words, c.memberId); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if c.want == nil {
				requireState(t, local.instance, SidecarInstanceOpen)
				return
			}
			// another member's code is one more wrong one: only its count is written
			tried := errors.Is(c.want, ErrRecoveryCopyKey)
			if tried != (recording.tempCount == 1) || len(keyStore.snapshot()) != 0 || keyStore.writeCount != writes || keyStore.deleteCount != deletes {
				t.Fatal("the refused code wrote something")
			}
			if tried {
				requireOneTryCounted(t, before, backend)
			} else {
				requireSameBackend(t, before, backend)
			}
			if state := local.instance.state.Value(); state == SidecarInstanceOpen {
				t.Fatalf("the refused code left the instance %v", state)
			}
			if _, err := local.instance.secrets(testNetworkId, sidecarCoreSecretsNamespace).Get(sidecarByJwtRecordName); err == nil {
				t.Fatal("the refused code left the keychain open")
			}
			if c.byJwt != "" {
				local.settings.Instance = own
				if err := local.UnlockWithRecoveryCode(words, memberId); err != nil {
					t.Fatalf("the member's own try afterwards: %v", err)
				}
			}
		})
	}
	t.Run("another member at their own state", func(t *testing.T) {
		backend, keyStore := newMemberTestState(t, testNetworkId, testMemberClientJwt(testNetworkId, NewId(), &otherId))
		keyStore.lose()
		before := backendSnapshot(t, backend)
		local := recoveryUnlockTestSidecar(newInstanceOn(t, backend, keyStore), testNetworkId)
		local.settings.Instance = SidecarInstanceForMember(testNetworkId, otherId)
		if err := local.UnlockWithRecoveryCode(recoveryUnlockTestWords(t, 0x50), otherId); !errors.Is(err, ErrRecoveryCopyKey) {
			t.Fatalf("got %v, want %v", err, ErrRecoveryCopyKey)
		}
		requireOneTryCounted(t, before, backend)
	})
}
