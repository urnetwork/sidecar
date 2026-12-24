//go:build !ios_extension && !js && !ios && !android && !sdk_mobile_bind

// The parent recorded for a child follows the exact committed binding, including a restart and daemon pairing.

package sidecar

import (
	"context"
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
