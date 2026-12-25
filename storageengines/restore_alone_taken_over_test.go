//go:build !js

package storageengines

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A person restored an export on a new device, whose keys were lost before the 72 hours were over. The device after it goes
// on in the same storage: it is asked for the words, other words change nothing, and the right ones let it in after a wait of
// its own, over a restart. Then it reads what the first device wrote, and neither of the two before it stands.
func TestADeviceThatStartsOverTakesTheRestoredStorageOver(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId, ownerId := sidecar.NewId(), sidecar.NewId()
	api.SetPersonalOwner(networkId, ownerId)
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()
	newWords := func() (enter func() *sidecar.RecoveryCode) {
		t.Helper()
		code, err := sidecar.NewRecoveryCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return func() *sidecar.RecoveryCode {
			entered := *code
			return &entered
		}
	}
	words := newWords()

	lost := newTestIsland(t, ctx, net, networkId, "lost")
	lost.startNetwork()
	if _, err := lost.running.BindRecoveryCode(ctx, words(), false, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatalf("the words' binding: %v", err)
	}
	const content = "written on the device that is lost"
	repoId := lost.writeNote(content)
	folder, err := sidecar.NewStorageDirFolder(filepath.Join(t.TempDir(), "export"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.StorageExport(ctx, folder, nil); err != nil {
		t.Fatalf("the export: %v", err)
	}
	lostId := lost.running.Identity().SidecarId
	lost.instance.Close()

	// its storage is beside its state, as a phone's is
	alone := newTestIslandOn(t, ctx, net, networkId, "alone", nil)
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	offer, err := alone.running.StorageImport(ctx, folder, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatalf("the export's check: %v", err)
	}
	if recovery, err := alone.running.StorageRestoreAlone(ctx, offer, words(), sidecar.SidecarActConfirmed); err != nil || recovery.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the restore: %+v %v", recovery, err)
	}
	if held, err := alone.running.LogoutStorage(ctx); err != nil || held.State != sidecar.SidecarLogoutStorageOwn || held.FolderCount == 0 {
		t.Errorf("a sign-out during the wait reads %+v, %v", held, err)
	}
	restorerId := alone.running.Identity().SidecarId

	if err := alone.instance.RestartWithoutKeys(); err != nil {
		t.Fatal(err)
	}
	alone.running = alone.instance.Sidecar(networkId)
	signIn := sidecar.SidecarSignIn{MemberId: ownerId, ClientId: sidecar.NewId()}
	if _, err := alone.running.StartOverAsNewDevice(ctx, signIn, sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatalf("the start over: %v", err)
	}
	if err := alone.running.Enroll(ctx, &sidecar.SidecarEnrollCredential{AuthKey: api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})}); err != nil {
		t.Fatalf("the new device signs in: %v", err)
	}
	if err := sidecartest.AwaitSidecarState(ctx, alone.running, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	alone.open()
	asked := func(when string) {
		t.Helper()
		if status := alone.untilPhase(sidecar.StorageRestoreAloneLocked); status.Admitted || status.Lapsed || status.AdmitsAt != nil {
			t.Fatalf("%s the storage that waits for the device before this one: %+v", when, status)
		}
	}
	asked("after the start over")
	if _, err := alone.running.StorageRestoreAloneGoOn(ctx, newWords()(), sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrSidecarRecoveryUnbound) {
		t.Fatalf("other words: %v", err)
	}
	if _, err := alone.running.StorageRestoreAloneGoOn(ctx, words(), sidecar.SidecarActUnconfirmed, nil); err == nil {
		t.Fatal("the words without the person's word")
	}
	asked("after other words")
	begun := net.Clock().Now()
	recovery, err := alone.running.StorageRestoreAloneGoOn(ctx, words(), sidecar.SidecarActConfirmed, nil)
	if err != nil || recovery.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the words: %+v %v", recovery, err)
	}
	if waits := recovery.ActivatesAfter.Sub(begun); waits < 72*time.Hour || 73*time.Hour < waits {
		t.Fatalf("this device waits %s", waits)
	}

	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.open()
	if status := alone.untilPhase(sidecar.StorageRestoreAloneLocked); status.Admitted || status.AdmitsAt == nil {
		t.Fatalf("the storage after a restart: %+v", status)
	}
	stopTime()
	net.Clock().AdvanceTo(recovery.ActivatesAfter)
	stopTime = passTestTimeAt(ctx, net, restoreTestSecond)
	alone.until("the device is let in", func() bool {
		_, status, err := alone.running.StorageRestoreAloneStatus(ctx)
		return err == nil && status != nil && status.Admitted
	})
	done, err := alone.running.StorageRestoreAloneGoOn(ctx, words(), sidecar.SidecarActConfirmed, nil)
	if err != nil || done.Phase != sidecar.SidecarRecoveryAnchored {
		t.Fatalf("the words after the wait: %+v %v", done, err)
	}
	alone.untilPhase(sidecar.StorageRestoreAloneNone)
	client, err := alone.running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatalf("the network: %v (%+v)", err, alone.running.ConfigFollower().Status())
	}
	alone.until("neither device before this one stands", func() bool {
		first, second := client.Authority().Admission(lostId), client.Authority().Admission(restorerId)
		return first != nil && first.Row.GetRevokedAt() != 0 && (second == nil || second.Row.GetRevokedAt() != 0)
	})
	alone.requireNote("on the third device", repoId, content)
}
