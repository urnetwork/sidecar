//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The link store's hooks (§22.4; MAILCAL-M13-01): testHookSecret with a link's secret at its save and at each open, so
// the privacy harness scans for every link's credential, and the store's barriers around each conditional write, held
// as a fault schedule would hold two devices between their reads and their writes.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"testing"
)

// A save and an open each reach testHookSecret with the link's secret under its kind, an ics link's with the whole
// address, and each write of link.json is between calendar_link.write.before and .after, keyed by its repo's id.
func TestCalendarLinkHooksAtSaveOpenAndWrite(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	password := []byte("a hooked app password")
	address := []byte("https://feeds.calendar.example/hooked-feed/basic.ics")

	hookLock := sync.Mutex{}
	hooked := [][]byte{}
	barriers := []string{}
	SetTestHooks(&TestHooks{
		Secret: func(kind string, secret []byte) {
			hookLock.Lock()
			defer hookLock.Unlock()
			if kind == calendarLinkSecretKind {
				hooked = append(hooked, secret)
			}
		},
		Barrier: func(name string, key string) {
			hookLock.Lock()
			defer hookLock.Unlock()
			if name == "calendar_link.write.before" || name == "calendar_link.write.after" {
				barriers = append(barriers, name+" "+key)
			}
		},
	})
	defer SetTestHooks(nil)

	personal, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", string(password)))
	if err != nil {
		t.Fatal(err)
	}
	holidays, err := desktop.store.Save(ctx, testCalendarLinkIcsArgs("holidays", string(address)))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := desktop.store.Open(ctx, personal.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	opened.Clear()

	hookLock.Lock()
	defer hookLock.Unlock()
	want := [][]byte{password, address, password}
	if !slices.EqualFunc(hooked, want, bytes.Equal) {
		t.Errorf("hooked %q", hooked)
	}
	wantBarriers := []string{
		"calendar_link.write.before " + personal.RepoId.String(), "calendar_link.write.after " + personal.RepoId.String(),
		"calendar_link.write.before " + holidays.RepoId.String(), "calendar_link.write.after " + holidays.RepoId.String(),
	}
	if !slices.Equal(barriers, wantBarriers) {
		t.Errorf("barriers %v", barriers)
	}
}
