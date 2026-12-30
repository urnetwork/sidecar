//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The person's storage acts outside the daemon (storage_acts.go): a phone's backup switch is a confirmed act on the
// island the phone holds, kept in storage.state and refused on any other host or store; the cap's bound is a
// setting; and an act's or a pairing's error maps to its section 3 refusal, any other error to none. Synthetic values
// only.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStorageBackupSwitchIsAPhonesConfirmedAct(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})

	// no person confirmed it: refused before anything is read or kept
	for _, origin := range []SidecarActOrigin{SidecarActHook, SidecarActMcp, SidecarActUnconfirmed} {
		if err := sidecar.setStorageBackup(false, origin, true); !errors.Is(err, ErrSidecarActRefused) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	// a host that is no phone holds no backup switch
	var refusal *StorageRefusalError
	if err := sidecar.setStorageBackup(false, SidecarActConfirmed, false); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
		t.Fatalf("a desktop's switch: %v", err)
	}
	if record, err := sidecar.storageStateRecord(); err != nil || record.Backup != nil {
		t.Fatalf("a refused switch was kept: %+v %v", record, err)
	}

	// a phone's island: off, then on, each kept
	for _, enabled := range []bool{false, true} {
		if err := sidecar.setStorageBackup(enabled, SidecarActConfirmed, true); err != nil {
			t.Fatalf("switch %t: %v", enabled, err)
		}
		record, err := sidecar.storageStateRecord()
		if err != nil || record.Backup == nil || *record.Backup != enabled || sidecar.storageBackupOn() != enabled {
			t.Fatalf("switch %t was not kept: %+v %v", enabled, record, err)
		}
	}

	// a store another device holds, and a hosted one, are not the phone's island
	otherId := NewId()
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	if err := sidecar.setStorageBackup(false, SidecarActConfirmed, true); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
		t.Fatalf("a network store: %v", err)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	if err := sidecar.setStorageBackup(false, SidecarActConfirmed, true); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
		t.Fatalf("hosted: %v", err)
	}
	if record, _ := sidecar.storageStateRecord(); record.Backup == nil || !*record.Backup {
		t.Fatalf("a refused switch changed the kept one: %+v", record)
	}
	// this build's own leg decides through SetStorageBackup: a test binary is no phone
	if !sidecarPhoneLeg {
		if err := sidecar.SetStorageBackup(true, SidecarActConfirmed); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
			t.Fatalf("this leg's switch: %v", err)
		}
	}
}

func TestStorageChoiceBoundIsASetting(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	settings := DefaultSidecarStorageSettings()
	settings.Device.ChoiceMaxByteCount = 1 << 20
	sidecar.settings.Storage = settings

	if err := sidecar.SetStorageCache(daemonStorageChoiceBytes, 1<<20); err != nil {
		t.Fatalf("at the bound: %v", err)
	}
	if err := sidecar.SetStorageCache(daemonStorageChoiceBytes, 1<<20+1); !errors.Is(err, ErrStorageChoice) {
		t.Fatalf("past the bound: %v", err)
	}
	if err := sidecar.SetStorageCap(daemonStorageChoiceBytes, 1<<20+1, SidecarActConfirmed); !errors.Is(err, ErrStorageChoice) {
		t.Fatalf("a cap past the bound: %v", err)
	}
	if err := sidecar.SetStorageCap(daemonStorageChoiceDefault, 0, SidecarActConfirmed); !errors.Is(err, ErrStorageChoice) {
		t.Fatalf("a cap takes no default: %v", err)
	}
	if record, _ := sidecar.storageStateRecord(); record.CacheByteCount != 1<<20 || record.CapSet {
		t.Fatalf("a refused choice was kept: %+v", record)
	}
}

// The cache size a person picks holds the cache of the evs client their device runs: at once, over what it holds already,
// back to the host's own with default, and from the first write after a restart. A choice made while no client runs, or
// one that couldn't be read when the client was made, is taken when its component starts.
func TestStorageCacheChoiceHoldsTheEvsCache(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Storage = DefaultSidecarStorageSettings()
	settings.Storage.CacheByteCount = 1 << 20
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	// the client, and what holds one after it asked for the cap in force
	newClient := func() (*EvsClient, chan struct{}) {
		t.Helper()
		asked := make(chan struct{}, 1)
		args, err := running.EvsClientArgs(&evsTestGkm{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		args.Transport = &evsTestTransport{handler: http.NotFoundHandler()}
		cacheCap := args.CacheCap
		args.CacheCap = func() (int64, error) {
			select {
			case asked <- struct{}{}:
			default:
			}
			return cacheCap()
		}
		client, err := NewEvsClient(args)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		return client, asked
	}
	usageOf := func(client *EvsClient) *EvsCacheUsage {
		t.Helper()
		usage, err := client.CacheUsage()
		if err != nil {
			t.Fatal(err)
		}
		return usage
	}
	choose := func(choice string, byteCount int64) {
		t.Helper()
		if err := running.SetStorageCache(choice, byteCount); err != nil {
			t.Fatalf("the choice %s %d: %v", choice, byteCount, err)
		}
	}

	client, _ := newClient()
	if usage := usageOf(client); usage.CapByteCount != 1<<20 {
		t.Fatalf("with no choice the cap is %d, not the storage settings' own", usage.CapByteCount)
	}
	remove, err := running.AddComponent(NewEvsComponent(client))
	if err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("repo")
	for _, label := range []string{"a", "b", "c"} {
		segmentId, content := evsMirrorCacheTestSegment(label, 1000)
		if err := client.cacheSegment(repoId, segmentId, bytes.NewReader(content), int64(len(content)), 0); err != nil {
			t.Fatal(err)
		}
	}
	choose(StorageCacheBytes, 2100)
	if usage := usageOf(client); usage.CapByteCount != 2100 || usage.FileCount != 2 || 2100 < usage.ByteCount {
		t.Fatalf("a smaller size leaves %+v", usage)
	}
	if state := running.StorageStatus(); state.CacheBytes != usageOf(client).ByteCount {
		t.Fatalf("the status says %d of %d bytes", state.CacheBytes, usageOf(client).ByteCount)
	}
	choose(StorageCacheNone, 0)
	if usage := usageOf(client); usage.CapByteCount != 0 || usage.FileCount != 2 {
		t.Fatalf("no limit leaves %+v", usage)
	}
	choose(StorageCacheDefault, 0)
	if usage := usageOf(client); usage.CapByteCount != 1<<20 {
		t.Fatalf("the default is %d", usage.CapByteCount)
	}

	// a client made after a choice starts at it
	choose(StorageCacheBytes, 1100)
	remove()
	next, asked := newClient()
	if next.cacheCapByteCount != 1100 || usageOf(next).CapByteCount != 1100 {
		t.Fatalf("the next client starts at %d", next.cacheCapByteCount)
	}

	// a choice made between the client and its component is taken as the component starts. The first client's component may
	// ask for the cap as late as here, for its own client
	choose(StorageCacheBytes, 1200)
	if usage := usageOf(next); usage.CapByteCount != 1100 {
		t.Fatalf("a client no component runs heard the choice: %d", usage.CapByteCount)
	}
	for len(asked) != 0 {
		<-asked
	}
	if _, err := running.AddComponent(NewEvsComponent(next)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the component didn't ask for the cap")
	}
	// it asks and sets the cap under the lock
	cache := next.mirrorCache()
	cache.capLock.Lock()
	defer cache.capLock.Unlock()
	if usage := usageOf(next); usage.CapByteCount != 1200 {
		t.Fatalf("the component left the cap at %d", usage.CapByteCount)
	}
}

// A repository kept offline on a device whose store another device holds stays in the cache of the evs client that device
// runs, whatever the cap, until it is let go; the holder, a hosted network and an unknown repository are refused.
func TestStorageKeepOfflineHoldsTheEvsCache(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Storage = DefaultSidecarStorageSettings()
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	args, err := running.EvsClientArgs(&evsTestGkm{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	args.Transport = &evsTestTransport{handler: http.NotFoundHandler()}
	client, err := NewEvsClient(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if _, err := running.AddComponent(NewEvsComponent(client)); err != nil {
		t.Fatal(err)
	}
	refused := func(why string, repoId Id, keep bool) {
		t.Helper()
		var refusal *StorageRefusalError
		if err := running.SetStorageKeepOffline(repoId, keep); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
			t.Errorf("%s: %v", why, err)
		}
		if kept, err := running.StorageKeptOffline(); err != nil || len(kept) != 0 {
			t.Errorf("%s: %v kept, %v", why, kept, err)
		}
	}
	net := newTestConfigNet(t)
	repoId := net.createRepo("kept offline")
	running.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	refused("the holder", repoId, true)
	otherId := NewId()
	running.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "nas", true })
	config := &ConfigClient{}
	config.configLog.Store(net.log)
	running.authorities.authority = &ConfigAuthority{client: config}
	refused("an unknown repository", NewId(), true)

	segmentId, content := evsMirrorCacheTestSegment("kept", 1000)
	if err := client.cacheSegment(repoId, segmentId, bytes.NewReader(content), int64(len(content)), 0); err != nil {
		t.Fatal(err)
	}
	if err := running.SetStorageKeepOffline(repoId, true); err != nil {
		t.Fatal(err)
	}
	if kept, err := running.StorageKeptOffline(); err != nil || len(kept) != 1 || kept[0] != repoId {
		t.Fatalf("kept offline: %v %v", kept, err)
	}
	if err := running.SetStorageCache(StorageCacheBytes, 1); err != nil {
		t.Fatal(err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.FileCount != 1 {
		t.Fatalf("the cap took a repository kept offline: %+v %v", usage, err)
	}
	if err := running.SetStorageKeepOffline(repoId, false); err != nil {
		t.Fatal(err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.FileCount != 0 {
		t.Fatalf("let go, the cap took nothing: %+v %v", usage, err)
	}
	running.setStorageLimits(&QuotaLimits{Tier: "team"})
	refused("a hosted network", repoId, true)
}

// A cap that can't be read evicts nothing: the client starts with none, and a later try that fails leaves the one it has.
func TestStorageCacheCapUnreadEvictsNothing(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	capByteCount, capErr := int64(0), errors.New("storage.state does not read")
	args := *test.client.args
	args.CacheCap = func() (int64, error) { return capByteCount, capErr }
	settings := *args.Settings
	settings.CacheByteCount = 1
	args.Settings = &settings
	client, err := NewEvsClient(&args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	segmentId, content := evsMirrorCacheTestSegment("a", 1000)
	if err := client.cacheSegment(evsTestId("repo"), segmentId, bytes.NewReader(content), int64(len(content)), 0); err != nil {
		t.Fatal(err)
	}
	expect := func(when string, wantCap int64, wantFileCount int) {
		t.Helper()
		usage, err := client.CacheUsage()
		if err != nil || usage.CapByteCount != wantCap || usage.FileCount != wantFileCount {
			t.Fatalf("%s: %+v, %v", when, usage, err)
		}
	}
	expect("a cap that doesn't read", 0, 1)
	if err := client.followCacheCap(); !errors.Is(err, capErr) {
		t.Fatalf("the second try: %v", err)
	}
	expect("the second try", 0, 1)
	capByteCount, capErr = 500, nil
	if err := client.followCacheCap(); err != nil {
		t.Fatal(err)
	}
	expect("a cap that reads again", 500, 0)
}

func TestStorageRefusalsMapEachError(t *testing.T) {
	for _, c := range []struct {
		err  error
		code string
	}{
		{err: &StorageRefusalError{Code: StorageRefusalNotDriver, Message: "m"}, code: StorageRefusalNotDriver},
		{err: fmt.Errorf("start: %w", ErrStorageClashOpen), code: StorageRefusalClashOpen},
		{err: ErrStorageExportInvalid, code: StorageRefusalExportInvalid},
		{err: ErrStorageExportIncomplete, code: StorageRefusalNotDriver},
		{err: fmt.Errorf("the holder: %w", ErrStorageExportOwner), code: StorageRefusalNotDriver},
		{err: ErrStorageFolderName, code: StorageRefusalFolder},
		{err: ErrStorageMigrationUnknown, code: StorageRefusalRefused},
		{err: ErrStorageRefused, code: StorageRefusalRefused},
		{err: errors.New("a fault"), code: ""},
		// an act that went through
		{},
	} {
		refusal := StorageActRefusal(c.err)
		switch {
		case c.code == "" && refusal != nil:
			t.Errorf("%v: refused %+v", c.err, refusal)
		case c.code != "" && (refusal == nil || refusal.Code != c.code):
			t.Errorf("%v: %+v, not %s", c.err, refusal, c.code)
		}
	}
	// a folder's own error names its file, and the refusal does not
	for _, cause := range []error{syscall.ENOSPC, fs.ErrPermission} {
		refusal := StorageActRefusal(fmt.Errorf("export: %w", &fs.PathError{Op: "write", Path: "/media/synthetic/ur-store", Err: cause}))
		if refusal == nil || refusal.Code != StorageRefusalFolder || refusal.Message == "" || strings.Contains(refusal.Message, "synthetic") {
			t.Errorf("%v: %+v", cause, refusal)
		}
	}
	// each with this code's own words, but a bare refusal, whose words are the daemon's own too
	for _, c := range []struct {
		err     error
		code    string
		message bool
	}{
		{err: ErrIslandPairingMismatch, code: StorageRefusalPairMismatch, message: true},
		{err: fmt.Errorf("offer: %w", ErrIslandPairingOffline), code: StorageRefusalPairOffline, message: true},
		{err: ErrIslandPairingClosed, code: StorageRefusalPairOffline, message: true},
		{err: ErrIslandPairingRefused, code: StorageRefusalRefused},
		{err: ErrIslandPairingUnknown, code: StorageRefusalRefused, message: true},
		{err: errors.New("a fault"), code: ""},
		{},
	} {
		refusal := StoragePairingRefusal(c.err)
		switch {
		case c.code == "" && refusal != nil:
			t.Errorf("%v: refused %+v", c.err, refusal)
		case c.code != "" && (refusal == nil || refusal.Code != c.code || (refusal.Message != "") != c.message):
			t.Errorf("%v: %+v, not %s (message %t)", c.err, refusal, c.code, c.message)
		}
	}
}
