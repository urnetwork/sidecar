//go:build !ios_extension && !sidecar_http

// A link's one exit in link.json (DESIGN-COMPUTE §23.7; MAILCAL-M13-03): CalendarLinkStore.KeepExit on the seal's test
// world (calendar_link_store_test.go), the write held to the record still keeping the exit the session replaces.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// The first exit is written where the record keeps none; a device that would write over another's answers the one
// the record keeps and writes nothing; a replacement lands only over the exit it replaces; a read_only device keeps
// none; and the secret stays sealed as it was.
func TestCalendarLinkStoreKeepExit(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member := NewId()
	desktop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	laptop := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	saved, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "the app password"))
	if err != nil {
		t.Fatal(err)
	}
	first := &ServiceExit{ClientId: NewId(), Country: "NL", ChosenMs: 1767225660000}
	kept, err := desktop.store.KeepExit(ctx, saved.RepoId, nil, first)
	if err != nil || !kept.same(first) {
		t.Fatalf("the first exit: %+v, %v", kept, err)
	}
	// the laptop chose another first exit at the same time: it follows the desktop's
	other := &ServiceExit{ClientId: NewId(), ChosenMs: 1767225670000}
	writes := world.writes()
	followed, err := laptop.store.KeepExit(ctx, saved.RepoId, nil, other)
	if err != nil || !followed.same(first) || world.writes() != writes {
		t.Fatalf("the laptop's late first exit: %+v, %v, %d writes", followed, err, world.writes()-writes)
	}
	replacement := first.next(NewId(), "DE", world.clock.Now(), ServiceExitReasonUnanswered, DefaultServiceEgressSettings())
	replaced, err := laptop.store.KeepExit(ctx, saved.RepoId, first, replacement)
	if err != nil || !replaced.same(replacement) {
		t.Fatalf("the replacement: %+v, %v", replaced, err)
	}
	entries, err := desktop.store.List(ctx)
	if err != nil || len(entries) != 1 || !entries[0].Link.Exit.same(replacement) || len(entries[0].Link.Exit.Changes) != 1 {
		t.Fatalf("link.json keeps %+v, %v", entries, err)
	}
	opened, err := desktop.store.Open(ctx, saved.RepoId)
	if err != nil || string(opened.Secret()) != "the app password" {
		t.Fatalf("the secret after the exits: %v", err)
	}
	opened.Clear()

	worker := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, nil)
	if _, err := worker.store.KeepExit(ctx, saved.RepoId, replacement, first); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Errorf("a read_only device's exit: %v", err)
	}
	if _, err := desktop.store.KeepExit(ctx, NewId(), nil, first); err == nil {
		t.Errorf("an exit for a repo that holds no link")
	}
}
