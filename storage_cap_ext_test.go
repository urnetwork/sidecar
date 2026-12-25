//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// StorageCap (§11.13.1's cap and refusal rows, D-EVS-75, D-QUOTA-16; FS-131's unit cases): the store's bytes from the
// backend's count, recounted by the nightly task; the exact cap refusing the next payload and nothing before; a lowered
// cap deleting nothing and none lifting it at once; the reserve against a sampled disk less the bytes written since; a
// failed sample refusing; Pro and Team unbound; the refusal reaching evs's gate through StorageQuota, upgrade false,
// with maintenance, config and a CLOSURE passing and a 1-byte push refused; a write that fails for space committing
// nothing and the store opening intact.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A cap over backend with the reserve off and a sample interval no test reaches.
func newStorageCapTest(t *testing.T, backend *sidecar.StorageBackend, clock sidecar.Clock, limits sidecar.StorageLimitsSource, reserve int64) *sidecar.StorageCap {
	t.Helper()
	settings := sidecar.DefaultStorageCapSettings()
	settings.ReserveByteCount = reserve
	storageCap, err := sidecar.NewStorageCap(&sidecar.StorageCapArgs{Store: backend, Clock: clock, Limits: limits, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	return storageCap
}

func storageCapTestKeys(t *testing.T, backend *sidecar.StorageBackend) []string {
	t.Helper()
	objects, _, err := backend.ListObjects(t.Context(), "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, object := range objects {
		keys = append(keys, object.Key)
	}
	return keys
}

func TestStorageCapRefusesAtTheExactCapAndDeletesNothing(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := openTestStorage(t, sidecartest.NewFakeFs(nil, nil), clock)
	cluster := storageTestCluster(t, backend)
	storageCap := newStorageCapTest(t, backend, clock, nil, 0)
	putStorageTestObject(t, cluster, "seg/a", "first")
	putStorageTestObject(t, cluster, "seg/b", "second")
	used, _ := backend.ByteCount()
	if used <= 0 {
		t.Fatalf("the store counts %d bytes", used)
	}
	storageCap.SetCap(used + 1)
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("a byte under the cap refused: %+v", refusal)
	}
	storageCap.SetCap(used)
	refusal := storageCap.CapRefusal()
	if refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreCap || refusal.Limit != used || refusal.Used != used || refusal.Upgrade {
		t.Fatalf("at the exact cap: %+v", refusal)
	}
	if !storageCap.Full() || !storageCap.Status().Full {
		t.Fatal("a store at its cap is not full")
	}
	before := storageCapTestKeys(t, backend)
	storageCap.SetCap(1)
	if after := storageCapTestKeys(t, backend); !slices.Equal(before, after) {
		t.Fatalf("a lowered cap changed the store: %v to %v", before, after)
	}
	wantStorageTestObject(t, cluster, "seg/a", "first")
	if refusal := storageCap.CapRefusal(); refusal == nil || refusal.Used != used {
		t.Fatalf("a cap under the store: %+v", refusal)
	}
	storageCap.SetCap(0)
	if refusal := storageCap.CapRefusal(); refusal != nil || storageCap.Full() {
		t.Fatalf("none did not lift the cap: %+v", refusal)
	}
	// deletions pass and lower the count
	storageCap.SetCap(used)
	if err := cluster.Delete(t.Context(), "seg/b"); err != nil {
		t.Fatal(err)
	}
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("a delete under the cap still refused: %+v", refusal)
	}
}

func TestStorageCapReserveCountsWritesSinceTheSample(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	disk := sidecartest.NewFakeFs(nil, &sidecartest.FakeFsSettings{DiskByteCount: 64 * 1024})
	backend := openTestStorage(t, disk, clock)
	cluster := storageTestCluster(t, backend)
	space, err := backend.DiskSpace()
	if err != nil {
		t.Fatal(err)
	}
	// a reserve 2 KiB under what is free: the next 4 KiB of writes reach it before any new sample
	storageCap := newStorageCapTest(t, backend, clock, nil, space.FreeByteCount-2048)
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("over the reserve: %+v", refusal)
	}
	putStorageTestObject(t, cluster, "seg/big", strings.Repeat("x", 4096))
	refusal := storageCap.CapRefusal()
	if refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreDisk || refusal.Upgrade {
		t.Fatalf("within the reserve by the store's own count: %+v", refusal)
	}
	if err := cluster.Delete(t.Context(), "seg/big"); err != nil {
		t.Fatal(err)
	}
	if err := storageCap.SampleDisk(); err != nil {
		t.Fatal(err)
	}
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("after the delete and a sample: %+v", refusal)
	}
	status := storageCap.Status()
	if status.DiskBytes != 64*1024 || status.FreeBytes <= 0 || status.Full {
		t.Fatalf("status %+v", status)
	}
}

// A store opened again knows none of its bytes until its first recount ends, which is after the disk was first sampled.
// What the recount finds was on the disk already, so it takes nothing from the free space the sample read, and a write
// after it still does.
func TestStorageCapRecountAfterAnOpenIsNoGrowth(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	disk := sidecartest.NewFakeFs(nil, &sidecartest.FakeFsSettings{DiskByteCount: 64 * 1024})
	first, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	putStorageTestObject(t, storageTestCluster(t, first), "seg/old", strings.Repeat("x", 24*1024))
	whole, _ := first.ByteCount()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	backend := openTestStorage(t, disk, clock)
	space, err := backend.DiskSpace()
	if err != nil {
		t.Fatal(err)
	}
	// more is free than the reserve, by less than the store holds
	storageCap := newStorageCapTest(t, backend, clock, nil, space.FreeByteCount-2048)
	if byteCount, isCounted := backend.ByteCount(); byteCount != 0 || isCounted {
		t.Fatalf("after the open: %d bytes, counted %t", byteCount, isCounted)
	}
	if err := storageCap.Recount(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	status := storageCap.Status()
	if status.StoreBytes != whole || status.FreeBytes != space.FreeByteCount || status.Full {
		t.Fatalf("after the first recount of %d bytes with %d free: %+v", whole, space.FreeByteCount, status)
	}
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("a recount read as growth: %+v", refusal)
	}
	putStorageTestObject(t, storageTestCluster(t, backend), "seg/new", strings.Repeat("y", 4096))
	if refusal := storageCap.CapRefusal(); refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreDisk {
		t.Fatalf("a write into the reserve after the recount: %+v", refusal)
	}
}

func TestStorageCapSamplesOnItsInterval(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	disk := sidecartest.NewFakeFs(nil, &sidecartest.FakeFsSettings{DiskByteCount: 64 * 1024})
	backend := openTestStorage(t, disk, clock)
	space, err := backend.DiskSpace()
	if err != nil {
		t.Fatal(err)
	}
	storageCap := newStorageCapTest(t, backend, clock, nil, space.FreeByteCount/2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go storageCap.Run(ctx)
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	// another tenant of the disk fills it: only a sample sees that
	disk.SetDiskByteCount(disk.ByteCount() + 10)
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("refused before the sample: %+v", refusal)
	}
	clock.Advance(sidecar.DefaultStorageCapSettings().DiskSampleInterval)
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if refusal := storageCap.CapRefusal(); refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreDisk {
		t.Fatalf("after the sample: %+v", refusal)
	}
}

// A store whose disk cannot be read.
type storageCapBrokenDisk struct {
	*sidecar.StorageBackend
}

func (self storageCapBrokenDisk) DiskSpace() (*sidecar.StorageDiskSpace, error) {
	return nil, errors.New("statfs failed")
}

func TestStorageCapUnknownDiskFailsClosed(t *testing.T) {
	backend := openTestStorage(t, sidecartest.NewFakeFs(nil, nil), nil)
	storageCap, err := sidecar.NewStorageCap(&sidecar.StorageCapArgs{Store: storageCapBrokenDisk{backend}})
	if err != nil {
		t.Fatal(err)
	}
	if refusal := storageCap.CapRefusal(); refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreDisk {
		t.Fatalf("an unknown disk: %+v", refusal)
	}
}

func TestStorageCapCommunityOnly(t *testing.T) {
	backend := openTestStorage(t, sidecartest.NewFakeFs(nil, nil), nil)
	putStorageTestObject(t, storageTestCluster(t, backend), "seg/a", "payload")
	limits := &storageTestLimits{}
	storageCap := newStorageCapTest(t, backend, nil, limits, 0)
	storageCap.SetCap(1)
	if storageCap.CapRefusal() == nil {
		t.Fatal("no answer from api yet: the person's cap still binds")
	}
	for _, tier := range []string{"pro", "team"} {
		limits.limits = &sidecar.QuotaLimits{Tier: tier, Limits: map[string]int64{}}
		if refusal := storageCap.CapRefusal(); refusal != nil || storageCap.Status().Full {
			t.Fatalf("%s refused: %+v", tier, refusal)
		}
	}
	limits.limits = &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{}}
	if storageCap.CapRefusal() == nil {
		t.Fatal("Community's cap did not bind")
	}
}

// Since entry 23 Pro keeps its store local under owner decision 816's rules (DESIGN-SECOND-PASS.md §48.11's "Who stores
// where"): api answers its `storage` 0, no hosted quota, and the cap binds as Community's; a compute plan's network,
// named pro too, answers `storage` none and keeps the hosted store, so nothing is refused here.
func TestStorageCapBindsAProNetworksLocalStore(t *testing.T) {
	backend := openTestStorage(t, sidecartest.NewFakeFs(nil, nil), nil)
	putStorageTestObject(t, storageTestCluster(t, backend), "seg/a", "payload")
	limits := &storageTestLimits{}
	storageCap := newStorageCapTest(t, backend, nil, limits, 0)
	storageCap.SetCap(1)
	limits.limits = &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{"storage": 0}}
	if refusal := storageCap.CapRefusal(); refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreCap || refusal.Upgrade {
		t.Fatalf("Pro's local store at its cap: %+v", refusal)
	}
	limits.limits = &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{"storage": -1}}
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("a compute plan's network refused: %+v", refusal)
	}
	limits.limits = &sidecar.QuotaLimits{Tier: "team", Limits: map[string]int64{"storage": -1}}
	if refusal := storageCap.CapRefusal(); refusal != nil {
		t.Fatalf("a Team refused: %+v", refusal)
	}
}

func TestStorageCapRecountIsANightlyTask(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := openTestStorage(t, sidecartest.NewFakeFs(nil, nil), clock)
	putStorageTestObject(t, storageTestCluster(t, backend), "seg/a", "payload")
	if _, err := backend.CountBytes(t.Context()); err != nil {
		t.Fatal(err)
	}
	tasks := sidecar.NewStorageTasks(t.Context(), clock, nil)
	t.Cleanup(tasks.CloseAndWait)
	storageCap := newStorageCapTest(t, backend, clock, nil, 0)
	count, changed := tasks.EndedRunCount()
	if err := storageCap.RegisterRecount(t.Context(), tasks); err != nil {
		t.Fatal(err)
	}
	storageTestWaitRuns(t, tasks, count, changed)
	pending := tasks.PendingRequests()
	if len(pending) != 1 || pending[0].Name != sidecar.StorageCapRecountTaskName || !pending[0].RunAt.Equal(clock.Now().Add(24*time.Hour)) {
		t.Fatalf("the next night's recount: %+v", pending)
	}
	byteCount, isCounted := backend.ByteCount()
	if !isCounted || byteCount <= 0 {
		t.Fatalf("the recount left %d, %v", byteCount, isCounted)
	}
}

// Waits until a run past count has ended.
func storageTestWaitRuns(t *testing.T, tasks *sidecar.StorageTasks, count uint64, changed chan struct{}) {
	t.Helper()
	deadline := time.After(storageTestGuard)
	for {
		now, nowChanged := tasks.EndedRunCount()
		if count < now {
			return
		}
		if nowChanged != changed {
			changed = nowChanged
			continue
		}
		select {
		case <-changed:
			_, changed = tasks.EndedRunCount()
		case <-deadline:
			t.Fatal("the recount never ran")
		}
	}
}

func TestStorageCapReachesEvsGate(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := openTestStorage(t, sidecartest.NewFakeFs(nil, nil), clock)
	putStorageTestObject(t, storageTestCluster(t, backend), "seg/a", "payload")
	used, _ := backend.ByteCount()
	storageCap := newStorageCapTest(t, backend, clock, nil, 0)
	networkId := sidecar.Id{7}
	quota := sidecar.NewStorageQuota(networkId, clock, nil, storageCap, nil)
	settings := evsservice.DefaultQuotaGateSettings()
	settings.OverLimitEveryCheck = true
	gate, err := evsservice.NewQuotaGate(t.Context(), &sidecar.ServiceHost{Quota: quota, Clock: clock}, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	network := connect.Id(networkId)
	payload := &evsservice.QuotaPush{NetworkId: network, InlineRecordCount: 1}
	if refusal := gate.CheckPush(payload); refusal != nil {
		t.Fatalf("under the cap: %+v", refusal)
	}
	storageCap.SetCap(used)
	refusal := gate.CheckPush(payload)
	if refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyStoreCap || refusal.Upgrade || refusal.RetryAfterMs != 0 {
		t.Fatalf("a 1-byte push at the cap: %+v", refusal)
	}
	if gate.CheckUpload(network, false, false) == nil {
		t.Fatal("a segment upload at the cap passed")
	}
	for _, flag := range []protocol.EvsPushFlag{
		protocol.EvsPushFlag_EVS_PUSH_DELETE, protocol.EvsPushFlag_EVS_PUSH_CONSUME, protocol.EvsPushFlag_EVS_PUSH_ERASE,
		protocol.EvsPushFlag_EVS_PUSH_BASE, protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH, protocol.EvsPushFlag_EVS_PUSH_CUT,
		protocol.EvsPushFlag_EVS_PUSH_DROP, protocol.EvsPushFlag_EVS_PUSH_CLOSURE,
	} {
		if refusal := gate.CheckPush(&evsservice.QuotaPush{NetworkId: network, Flags: uint32(flag)}); refusal != nil {
			t.Fatalf("%s at the cap: %+v", flag, refusal)
		}
	}
	if gate.CheckPush(&evsservice.QuotaPush{NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME), NewSegmentCount: 1}) == nil {
		t.Fatal("a maintenance push naming a new segment passed")
	}
	if refusal := gate.CheckPush(&evsservice.QuotaPush{NetworkId: network, Authorization: true, InlineRecordCount: 1}); refusal != nil {
		t.Fatalf("a config push at the cap: %+v", refusal)
	}
	// an erasure's uploads within the rekey bound: no allowance or pacing, however many
	for i := range 100 {
		refusal, err := gate.ChargeClosure(t.Context(), network, connect.Id{9}, sidecar.QuotaClosureUploadMaxByteCount, connect.NewId())
		if err != nil || refusal != nil {
			t.Fatalf("closure upload %d at the cap: %+v, %v", i, refusal, err)
		}
	}
	storageCap.SetCap(0)
	if refusal := gate.CheckPush(payload); refusal != nil {
		t.Fatalf("none did not lift at once: %+v", refusal)
	}
}

func TestStorageCapDiskFullCommitsNothing(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, &sidecartest.FakeFsSettings{DiskByteCount: 16 * 1024})
	backend, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cluster := storageTestCluster(t, backend)
	putStorageTestObject(t, cluster, "seg/kept", "seg/kept")
	before, _ := backend.ByteCount()
	if _, err := cluster.PutIfNoneMatch(t.Context(), "seg/huge", []byte(strings.Repeat("y", 32*1024)), nil); err == nil {
		t.Fatal("a write past the disk landed")
	}
	if after, _ := backend.ByteCount(); after != before {
		t.Fatalf("a failed write counted: %d to %d", before, after)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestStorage(t, disk.Durable(), nil)
	reopenedCluster := storageTestCluster(t, reopened)
	wantStorageTestObject(t, reopenedCluster, "seg/kept", "seg/kept")
	if _, err := reopenedCluster.Head(t.Context(), "seg/huge"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the failed write is there: %v", err)
	}
}
