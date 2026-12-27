//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What another device writes at an archive's path (QD-2064): the holder's own version still opens until its deadline,
// and goes at it.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
	"time"
)

// A version another device of the vault puts over the archive, a removal with nil slots.
func (self *threadTestArchive) writeOver(slotIds ...Id) {
	newest := self.history[0]
	version := &EvsHistoryVersion{
		Version: newest.Version + 1, SignerSidecarId: evsTestId("another device"), Removed: len(slotIds) == 0,
		Created: newest.Removed, SlotIds: slotIds, EntrySha256: evsTestBytes("another entry", sha256.Size),
	}
	self.history = append([]*EvsHistoryVersion{version}, self.history...)
}

// Whatever other devices put over an archive, it restores before its deadline and is removed and erased after it, and
// nothing of theirs is erased with it.
func TestThreadArchiveOutlastsAnotherDevicesVersions(t *testing.T) {
	now := time.UnixMilli(1793923200000)
	plain := []byte("the work of one thread")
	for name, over := range map[string]func(evs *threadTestArchive){
		"a version": func(evs *threadTestArchive) { evs.writeOver(NewId()) },
		"versions": func(evs *threadTestArchive) {
			for range 40 {
				evs.writeOver(NewId())
			}
		},
		"a removal": func(evs *threadTestArchive) { evs.writeOver() },
		"a removal and a version": func(evs *threadTestArchive) {
			evs.writeOver()
			evs.writeOver(NewId())
		},
	} {
		evs := &threadTestArchive{place: threadArchivePlace{Member: NewId(), Holder: evsTestId("the holder"), Vault: NewId()}}
		receipt := &threadArchiveReceipt{Label: threadArchiveLabel{Place: evs.place, Archive: NewId(), Inventory: sha256.Sum256(plain)}}
		if err := receipt.create(t.Context(), evs.resolve, plain, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := receipt.read(t.Context(), evs.resolve, now, 1<<20); err != nil {
			t.Fatal(err)
		}
		slotIds := slices.Clone(receipt.Slots)
		over(evs)
		if opened, err := receipt.read(t.Context(), evs.resolve, now, 1<<20); err != nil || string(opened) != string(plain) {
			t.Errorf("%s over the archive: it opens as %q, %v", name, opened, err)
		}
		receipt.ClosedMillis, receipt.UntilMillis = now.UnixMilli(), now.Add(time.Hour).UnixMilli()
		receipt.Key = nil
		if err := receipt.expire(t.Context(), evs.resolve, now.Add(time.Hour)); err != nil {
			t.Errorf("%s over the archive: its removal: %v", name, err)
			continue
		}
		if !evs.history[0].Removed || len(evs.proofs) != 1 || len(evs.proofs[0].Keys) != len(slotIds) || !slices.Contains(slotIds, evs.proofs[0].Keys[0].SlotId) {
			t.Errorf("%s over the archive: removed %v, erased %+v", name, evs.history[0].Removed, evs.proofs)
		}
	}
}

// An answer lost at the creation is found again under any number of others' versions, by the path's first version.
func TestThreadArchiveFindsItsCreationUnderOthers(t *testing.T) {
	now := time.UnixMilli(1793923200000)
	plain := []byte("the work of one thread")
	evs := &threadTestArchive{place: threadArchivePlace{Member: NewId(), Holder: evsTestId("the holder"), Vault: NewId()}}
	receipt := &threadArchiveReceipt{Label: threadArchiveLabel{Place: evs.place, Archive: NewId(), Inventory: sha256.Sum256(plain)}}
	if err := receipt.create(t.Context(), evs.resolve, plain, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	receipt.Version = 0
	for range 10 {
		evs.writeOver(NewId())
	}
	if opened, err := receipt.read(t.Context(), evs.resolve, now, 1<<20); err != nil || string(opened) != string(plain) || receipt.Version != 1 {
		t.Fatalf("version %d opens as %q, %v", receipt.Version, opened, err)
	}
}

// A path whose own version isn't the one this holder wrote is neither opened nor removed nor erased.
func TestThreadArchiveRefusesAnotherOriginal(t *testing.T) {
	now := time.UnixMilli(1793923200000)
	plain := []byte("the work of one thread")
	for name, change := range map[string]func(original *EvsHistoryVersion){
		"another signer": func(original *EvsHistoryVersion) { original.SignerSidecarId = evsTestId("another device") },
		"other slots":    func(original *EvsHistoryVersion) { original.SlotIds = []Id{NewId()} },
		"another entry":  func(original *EvsHistoryVersion) { original.EntrySha256 = bytes.Repeat([]byte{2}, sha256.Size) },
		"no creation":    func(original *EvsHistoryVersion) { original.Created = false },
		"an ignored one": func(original *EvsHistoryVersion) { original.Ignored = true },
	} {
		evs := &threadTestArchive{place: threadArchivePlace{Member: NewId(), Holder: evsTestId("the holder"), Vault: NewId()}}
		receipt := &threadArchiveReceipt{Label: threadArchiveLabel{Place: evs.place, Archive: NewId(), Inventory: sha256.Sum256(plain)}}
		if err := receipt.create(t.Context(), evs.resolve, plain, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := receipt.read(t.Context(), evs.resolve, now, 1<<20); err != nil {
			t.Fatal(err)
		}
		evs.writeOver(NewId())
		change(evs.history[len(evs.history)-1])
		if _, err := receipt.read(t.Context(), evs.resolve, now, 1<<20); err == nil {
			t.Errorf("%s: the archive opens", name)
		}
		receipt.ClosedMillis, receipt.UntilMillis = now.UnixMilli(), now.Add(time.Hour).UnixMilli()
		receipt.Key = nil
		if err := receipt.expire(t.Context(), evs.resolve, now.Add(time.Hour)); err == nil || evs.history[0].Removed || len(evs.proofs) != 0 {
			t.Errorf("%s: removed %v, erased %+v, %v", name, evs.history[0].Removed, evs.proofs, err)
		}
	}
}
