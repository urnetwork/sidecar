//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The person's storage acts outside the daemon (storage_acts.go): a phone's backup switch is a confirmed act on the
// island the phone holds, kept in storage.state and refused on any other host or store; the cap's bound is a
// setting; and an act's or a pairing's error maps to its section 3 refusal, any other error to none. Synthetic values
// only.

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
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
