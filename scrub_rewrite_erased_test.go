//go:build !ios_extension && !sidecar_http && !js

// When the history rewrite may say that a value is gone (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): not while an
// erasure of it this device began has yet to take its keys, whatever became of the pass that began it. Every value is
// made up.

package sidecar_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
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
