//go:build !js

package storageengines

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A plan ended, the storage came home to the person's only device, which the network's log names since, and the device is lost
// while our servers still keep their old copy. A new device offers the restore to its page and to ur, takes the export, and
// has our servers sign the lost device out before it removes it, so that nobody else has the storage. So it does where the
// person paid again before: our servers wait for the log then, and call the storage the network's own until they have it.
func TestAStorageThatCameHomeIsRestoredAfterItsDeviceIsLost(t *testing.T) {
	hosted := false
	for name, limits := range map[string]func(now time.Time) *sidecar.QuotaLimits{
		"in the days after the plan": func(now time.Time) *sidecar.QuotaLimits {
			end := now.Add(-24 * time.Hour)
			deleted := end.Add(90 * 24 * time.Hour)
			return &sidecar.QuotaLimits{
				Tier: "free", StorageHosted: &hosted, Limits: map[string]int64{},
				PlanEnd: &sidecar.QuotaPlanEnd{State: sidecar.QuotaPlanEndStateKept, EndTime: end, DeleteTime: &deleted, ByteCount: 1 << 20},
			}
		},
		"paid again": func(time.Time) *sidecar.QuotaLimits {
			return &sidecar.QuotaLimits{
				Tier: "pro", StorageHosted: &hosted, StorageRule: sidecar.QuotaStorageRuleReleased, Limits: map[string]int64{"storage": 0},
			}
		},
	} {
		t.Log(name)
		requireStorageRestoredAlone(t, limits)
	}
}

func requireStorageRestoredAlone(t *testing.T, limits func(now time.Time) *sidecar.QuotaLimits) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	api.SetLocalStore(networkId, true)
	net.Fakes().Quota.SetLimits(connect.Id(networkId), limits(net.Clock().Now()))
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()
	code, err := sidecar.NewRecoveryCode(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	words := func() *sidecar.RecoveryCode {
		entered := *code
		return &entered
	}

	lost := newTestIsland(t, ctx, net, networkId, "lost")
	lost.startNetwork()
	if _, err := lost.running.BindRecoveryCode(ctx, words(), false, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatalf("the words' binding: %v", err)
	}
	const content = "written on the device that is lost"
	repoId := lost.writeNote(content)
	if err := lost.running.DesignateStoreHolder(ctx, nil, nil, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatalf("the device's naming: %v", err)
	}
	lostId := lost.running.Identity().SidecarId
	lost.until("the log names the device", func() bool {
		holderId, named := lost.running.StoreIndexer()
		return named && holderId == lostId
	})
	folder, err := sidecar.NewStorageDirFolder(filepath.Join(t.TempDir(), "export"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.StorageExport(ctx, folder, nil); err != nil {
		t.Fatalf("the export: %v", err)
	}
	lostClientIds, err := lost.running.ClientIds()
	if err != nil || len(lostClientIds) == 0 {
		t.Fatalf("the lost device's clients: %v, %v", lostClientIds, err)
	}
	lost.instance.Close()

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	newTestRestoreDaemon(t, alone).untilReady()
	offer, err := alone.running.StorageImport(ctx, folder, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatalf("the export's check: %v", err)
	}
	recovery, err := alone.running.StorageRestoreAlone(ctx, offer, words(), sidecar.SidecarActConfirmed)
	if err != nil || recovery.Phase != sidecar.SidecarRecoveryPending {
		t.Fatalf("the restore: %+v %v", recovery, err)
	}
	if api.ClientRemoved(lostClientIds[0]) {
		t.Fatal("the lost device is signed out before the words' wait is over")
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
	for _, clientId := range lostClientIds {
		if !api.ClientRemoved(clientId) {
			t.Errorf("the lost device's client %s is still signed in", clientId)
		}
	}
	client, err := alone.running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatalf("the restored network: %v (%+v)", err, alone.running.ConfigFollower().Status())
	}
	alone.until("the lost device is removed", func() bool {
		admission := client.Authority().Admission(lostId)
		return admission != nil && admission.Row.GetRevokedAt() != 0
	})
	if holderId, named := alone.running.StoreIndexer(); named {
		t.Fatalf("the log still names %s", holderId)
	}
	alone.requireNote("after the restore", repoId, content)
}
