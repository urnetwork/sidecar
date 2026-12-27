//go:build !ios_extension && !js && !ios && !android && !sdk_mobile_bind

// The parent recorded for a child follows the exact committed binding, including a restart and daemon pairing.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
)

func testChildCredential(networkId Id, parentClientId Id, childClientId Id) *SidecarEnrollCredential {
	return &SidecarEnrollCredential{
		ParentClientId: parentClientId,
		MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
			return &SidecarAuthClientResult{
				ByClientJwt: testPairChildToken(networkId, childClientId, true), ClientId: childClientId,
				AdminRefused: true, StrictExp: true,
			}, nil
		},
	}
}

func TestSdkChildEnrollmentRetryKeepsOriginalParent(t *testing.T) {
	world := newTestEnrollWorld(t)
	world.platform.connected.Set(true)
	firstParent, secondParent, thirdParent := NewId(), NewId(), NewId()
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, firstParent, NewId())); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	world.api.stateLock.Lock()
	world.api.loseBindReply = true
	world.api.stateLock.Unlock()
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, secondParent, NewId())); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("lost bind reply: %v", err)
	}
	if got := world.sidecar.Enrollment(); got.ParentClientId != firstParent.String() || got.Generation != 1 {
		t.Fatal("the prepared binding changed the previously committed enrollment")
	}
	if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{
		ParentClientId: thirdParent,
		MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
			t.Error("a new child was minted while the previous parent's bind was pending")
			return nil, errors.New("unexpected mint")
		},
	}); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("another parent's attempt recovered as its own: %v", err)
	}
	if got := world.sidecar.Enrollment(); got.ParentClientId != secondParent.String() || got.Generation != 2 {
		t.Fatal("recovery failed to record the parent of the binding that was actually committed")
	}
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, thirdParent, NewId())); err != nil {
		t.Fatal(err)
	}
	if got := world.sidecar.Enrollment(); got.ParentClientId != thirdParent.String() || got.Generation != 3 {
		t.Fatal("a retry failed to commit its own parent's child")
	}
}

// A first enrollment whose bind reached api and got no answer keeps nothing on disk and removes nothing: the person's
// next try posts the same bytes for the same child, so the network ends with one client and one sidecar_id. Another
// device's try starts over with its own child and removes the first (START-1's cut enrollment).
func TestSdkChildFirstEnrollmentGoesOnAfterALostBind(t *testing.T) {
	world := newTestEnrollWorld(t)
	world.api.stateLock.Lock()
	world.api.loseBindReply = true
	world.api.stateLock.Unlock()
	parent, child := NewId(), NewId()
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, parent, child)); err == nil {
		t.Fatal("an enrollment whose bind got no answer succeeded")
	}
	if got := world.sidecar.Enrollment(); got.Enrolled {
		t.Fatalf("an unanswered enrollment was kept: %+v", got)
	}
	used := []Id{}
	if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{
		ParentClientId: parent,
		MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
			t.Error("a second child was minted for one enrollment")
			return nil, errors.New("unexpected mint")
		},
		UseChild: func(result *SidecarAuthClientResult) { used = append(used, result.ClientId) },
	}); err != nil {
		t.Fatal(err)
	}
	if got := world.sidecar.Enrollment(); !got.Enrolled || got.ParentClientId != parent.String() || got.Generation != 1 {
		t.Fatalf("the enrollment did not go on: %+v", got)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if identity := world.sidecar.Identity(); identity.ClientId != child || len(used) != 1 || used[0] != child {
		t.Fatalf("the enrollment ended on client %s and told its host of %v, not %s", identity.ClientId, used, child)
	}
	world.api.stateLock.Lock()
	defer world.api.stateLock.Unlock()
	if len(world.api.removed) != 0 || len(world.api.bindingsBy) != 1 {
		t.Fatalf("%d clients were removed and %d identities bound, not 0 and 1", len(world.api.removed), len(world.api.bindingsBy))
	}
}

// A first mint that got no answer may have made a client only its key names: the next try under the same device mints with
// the same key, which api answers with that client, and another device's try makes its own (START-1's cut enrollment).
func TestSdkChildFirstEnrollmentMintsAgainWithItsKeyAfterALostMint(t *testing.T) {
	for _, sameDevice := range []bool{true, false} {
		world := newTestEnrollWorld(t)
		parent, child := NewId(), NewId()
		keys := [][]byte{}
		mint := func(result *SidecarAuthClientResult, err error) func(context.Context, []byte) (*SidecarAuthClientResult, error) {
			return func(_ context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
				keys = append(keys, bytes.Clone(clientPublicKey))
				return result, err
			}
		}
		lost := errors.New("no answer")
		if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{ParentClientId: parent, MintChild: mint(nil, lost)}); !errors.Is(err, lost) {
			t.Fatalf("the lost mint: %v", err)
		}
		if got := world.sidecar.Enrollment(); got.Enrolled {
			t.Fatalf("an unanswered mint was kept as an enrollment: %+v", got)
		}
		if !sameDevice {
			parent = NewId()
		}
		answer, err := testChildCredential(world.api.networkId, parent, child).MintChild(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{
			ParentClientId: parent,
			MintChild:      mint(answer, nil),
			UseChild:       func(*SidecarAuthClientResult) { t.Error("a child that was never answered was used again") },
		}); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		if identity := world.sidecar.Identity(); identity.ClientId != child {
			t.Fatalf("the enrollment ended on client %s, not %s", identity.ClientId, child)
		}
		if len(keys) != 2 || len(keys[0]) != ed25519.PublicKeySize || bytes.Equal(keys[0], keys[1]) != sameDevice {
			t.Fatalf("same device %t: the mints named %x", sameDevice, keys)
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			if len(world.api.removed) != 0 || len(world.api.bindingsBy) != 1 {
				t.Fatalf("%d clients were removed and %d identities bound, not 0 and 1", len(world.api.removed), len(world.api.bindingsBy))
			}
		}()
	}
}

// An enrollment whose bind got no answer leaves a client behind. Another device's credential takes a child of its own
// and removes that client alone.
func TestSdkChildFirstEnrollmentOfAnotherDeviceStartsOver(t *testing.T) {
	world := newTestEnrollWorld(t)
	world.api.stateLock.Lock()
	world.api.loseBindReply = true
	world.api.stateLock.Unlock()
	left := NewId()
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, NewId(), left)); err == nil {
		t.Fatal("an enrollment whose bind got no answer succeeded")
	}
	parent, child := NewId(), NewId()
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, parent, child)); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if got := world.sidecar.Enrollment(); got.ParentClientId != parent.String() || world.sidecar.Identity().ClientId != child {
		t.Fatalf("another device's enrollment took the first one's child: %+v", got)
	}
	world.api.stateLock.Lock()
	defer world.api.stateLock.Unlock()
	if len(world.api.removed) != 1 || world.api.removed[0] != left {
		t.Fatalf("the clients removed are %v, not %s alone", world.api.removed, left)
	}
}

func TestSdkChildEnrollmentReplaysJournalAcrossRestart(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		world := newTestEnrollWorld(t)
		parent := NewId()
		if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, NewId(), NewId())); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		world.api.stateLock.Lock()
		world.api.loseBindReply = true
		world.api.stateLock.Unlock()
		child := NewId()
		if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, parent, child)); !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("lost bind reply: %v", err)
		}
		if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
			t.Fatal(err)
		}
		if legacy {
			secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
			encoded, err := secrets.Get(sidecarPendingBindingName)
			if err != nil {
				t.Fatal(err)
			}
			var journal map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &journal); err != nil {
				t.Fatal(err)
			}
			delete(journal, "ParentClientId")
			delete(journal, "Operation")
			encoded, err = json.Marshal(journal)
			if err != nil {
				t.Fatal(err)
			}
			if err := secrets.Put(sidecarPendingBindingName, encoded); err != nil {
				t.Fatal(err)
			}
		}
		world.instance.Close()
		instance := newInstanceOn(t, world.backend, newFakeKeyStore())
		running := newTestRunningSidecar(t, instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
		running.sidecarApi.setTransport(world.api)
		if err := instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 2))
		wantParent := parent.String()
		if legacy {
			wantParent = ""
		}
		if got := running.Enrollment(); !got.Enrolled || got.Generation != 2 || got.ParentClientId != wantParent || running.Identity().ClientId != child {
			t.Fatalf("restart reported the wrong enrollment, legacy=%t", legacy)
		}
	}
}

func TestDaemonEnrollmentDoesNotTrustPairingAttribution(t *testing.T) {
	world := newPairTestWorld(t)
	pair := DaemonPairMethod(&testPairTarget{sidecar: world.sidecar})
	read := DaemonSidecarEnrollmentMethod()
	if !read.Network || read.Confirm {
		t.Fatal("the enrollment read needs one network and no user confirmation")
	}
	parent := NewId()
	childToken := testPairChildToken(world.api.networkId, NewId(), true)
	params, err := json.Marshal(map[string]any{"child_jwt": childToken, "parent_client_id": parent})
	if err != nil {
		t.Fatal(err)
	}
	hook := &DaemonHello{Mode: DaemonModeHook}
	if _, err := read.Handler(t.Context(), &DaemonCall{Hello: hook, Sidecar: world.sidecar}); err == nil {
		t.Fatal("a hook read enrollment attribution")
	}
	if got := world.sidecar.Enrollment(); got.Generation != 1 || got.ParentClientId != "" {
		t.Fatal("a refused request changed the enrollment")
	}
	control := &DaemonHello{Mode: DaemonModeControl}
	if _, err := pair.Handler(t.Context(), &DaemonCall{Hello: control, Params: params}); err != nil {
		t.Fatal(err)
	}
	result, err := read.Handler(t.Context(), &DaemonCall{Hello: control, Sidecar: world.sidecar})
	if err != nil {
		t.Fatal(err)
	}
	want := SidecarEnrollment{Version: SidecarEnrollmentVersion, Enrolled: true, Generation: 2, MemberId: world.api.networkId.String()}
	if result != want {
		t.Fatal("the daemon did not read the committed enrollment with unknown parent")
	}
	if err := checkDaemonReply(result); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentStateRejectsInvalidNewFields(t *testing.T) {
	world := newTestEnrollWorld(t)
	for _, row := range []SidecarNetworkRecord{{Generation: -1}, {ParentClientId: NewId()}} {
		row.NetworkId, row.ClientId, row.SidecarId, row.ConnectInstanceId = NewId(), NewId(), NewId(), NewId()
		if err := world.instance.RecordNetwork(row); err == nil || len(world.instance.Networks()) != 0 {
			t.Fatal("an invalid enrollment was recorded")
		}
		document := &sidecarStateDocument{Version: stateJsonVersion, InstanceId: NewId(), NetworkRecords: []SidecarNetworkRecord{row}}
		encoded, err := document.encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeStateDocument(encoded); !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("an invalid enrollment was read: %v", err)
		}
	}
}
