//go:build !ios_extension && !sidecar_http && !js

// When the history rewrite may say that a value is gone (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): not while an
// erasure of it this device began has yet to take its keys, whatever became of the pass that began it, nor while the
// vault's search index still lists what it erased. Every value is made up.

package sidecar_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device whose erasure stopped before its first push counts the entry's key as gone, since from then on it takes no
// copy of it. Neither a restart that finds the store away again, nor the turn of another device that then left, lets it
// say that the value is gone before the key is.
func TestRedactionIsNotDoneBeforeItsStoppedErasureIsMade(t *testing.T) {
	for _, restarts := range []bool{true, false} {
		world := newTestRecordWorld(t)
		device, tap := world.eraserDevice()
		list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		laptop := &testShareDevice{testRecordDevice: device, list: list, record: device.open()}
		laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
		phone := world.shareDevice(2, nil)
		world.admit(phone.testRecordDevice)
		for _, joins := range []*testShareDevice{laptop, phone} {
			if err := joins.list.JoinKeysForTest(list); err != nil {
				t.Fatal(err)
			}
		}
		laptop.write(testRecordNote(nil, "the violet key and the amber lock"))
		fails := func(count int) {
			tap.stateLock.Lock()
			defer tap.stateLock.Unlock()
			tap.failDepositRefs = count
		}
		laptop.redact("violet key")
		fails(1)
		stopped := false
		for range 4 {
			if _, err := laptop.share.Step(t.Context()); errors.Is(err, errTestEraseKilled) {
				stopped = true
				break
			}
		}
		if !stopped {
			t.Fatal("no erasure met the fault")
		}
		if restarts {
			// another process of the device goes on with the erasure first, and finds the store away
			laptop.record = laptop.open()
			laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
			fails(1)
			if err := laptop.record.Eraser().Resume(t.Context()); !errors.Is(err, errTestEraseKilled) {
				t.Fatalf("the erasure resumed: %v", err)
			}
		} else {
			// the phone decides on another value, so the next turn is the phone's, which leaves the network before it takes it
			phone.locks = func(body []byte) bool {
				header, err := sidecar.ParseStoredRecordHeader(body)
				return err == nil && sidecar.RecordKind(header.Header.GetKind()) == sidecar.RecordKindRedacted
			}
			// later than the laptop's decision, which it would tie with
			world.clock.Advance(time.Second)
			phone.redact("amber lock")
			phone.attempt(1)
			if err := laptop.attempt(1); err != nil {
				t.Fatalf("the laptop's pass in the phone's turn: %v", err)
			}
			repo := world.fixture.Repos[world.vaultId]
			gone := func(sidecarId sidecar.Id) bool { return sidecarId == phone.sidecarId }
			repo.Consented, repo.Admins = slices.DeleteFunc(repo.Consented, gone), slices.DeleteFunc(repo.Admins, gone)
			repo.Readers, repo.Writers = slices.DeleteFunc(repo.Readers, gone), slices.DeleteFunc(repo.Writers, gone)
			world.publish()
		}
		opens := func() bool {
			for _, stored := range world.storedEntries(laptop.sidecarId) {
				if strings.Contains(string(stored.body), "violet key") {
					return true
				}
			}
			return false
		}
		if !opens() {
			t.Fatal("the stopped erasure took the entry's key")
		}
		for range 40 {
			laptop.attempt(1)
			if restarts {
				phone.attempt(1)
			}
			if !opens() {
				break
			}
			if laptop.done() {
				t.Fatalf("restarts %t: the value reads as gone while the entry still opens: %+v", restarts, laptop.view().Progress)
			}
			world.clock.Advance(30 * time.Second)
		}
		if opens() {
			t.Fatalf("restarts %t: the entry still opens twenty minutes later", restarts)
		}
		devices := []*testShareDevice{laptop}
		if restarts {
			devices = append(devices, phone)
		}
		testShareSettle(6, devices...)
		for _, device := range devices {
			if !device.done() {
				t.Fatalf("restarts %t: the redaction ends as %+v", restarts, device.view().Progress)
			}
		}
		world.requireGone("violet key", laptop, phone)
	}
}

// The vault's search index still lists what an erasure took until its files are written again, which waits where the
// index's list of erasures is full. Neither the device whose erasure waits says that the value is gone before that, nor
// one that goes on in its place, which reads it from the erasure's newest ERASE.
func TestRedactionIsNotDoneWhileTheIndexListsWhatItErased(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	desktop := world.shareDevice(2, nil)
	world.admit(desktop.testRecordDevice)
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, device.sidecarId, desktop.sidecarId)
	testEraseIndexTapOn(device, index)
	laptop := &testShareDevice{testRecordDevice: device, list: list, record: testEraseIndexOpen(device, index)}
	laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
	desktop.record.SetEraseIndex(index.Open(desktop.sidecarId))
	for _, joins := range []*testShareDevice{laptop, desktop} {
		if err := joins.list.JoinKeysForTest(list); err != nil {
			t.Fatal(err)
		}
	}
	laptop.write(testRecordNote(nil, "the violet key"))
	laptop.redact("violet key")
	index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
	attempt := func(when string) {
		t.Helper()
		for range 6 {
			for _, device := range []*testShareDevice{laptop, desktop} {
				device.attempt(1)
				if len(device.view().Entries) != 0 && device.done() {
					t.Fatalf("%s the value reads as gone while the index waits to list it no more: %+v", when, device.progress())
				}
			}
		}
	}
	attempt("in the laptop's turn")
	if !slices.Equal(index.Calls(), []string{"cut"}) {
		t.Fatalf("the erasure asked the index for %v", index.Calls())
	}
	world.requireGone("violet key", laptop)
	world.clock.Advance(sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	attempt("in the desktop's turn")
	// the index has room again, and the laptop's record goes on
	if err := laptop.record.Eraser().Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(index.Calls(), "rewrite") {
		t.Fatalf("the index was not written again: %v", index.Calls())
	}
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	if !laptop.done() || !desktop.done() {
		t.Fatalf("the redaction ends as %+v", desktop.progress())
	}
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
}
