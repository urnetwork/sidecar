//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
	"time"
)

// Only the private manifest acquires a passing path. Bind the active
// switch to the original relay and the duration of one wait.
func TestAttachedWatcherLifetime(t *testing.T) {
	for _, fixture := range []struct{ binary, version, path string }{
		{binary: "grok", version: "1.0.97", path: "monitor"},
		{binary: "claude", version: "2.1.334", path: "mod"},
		{binary: "agy", version: "1.5.24", path: "pull"},
		{binary: "copilot", version: "1.0.118", path: "notification"},
	} {
		ctx := t.Context()
		row := testAttachedSession()
		row.Harness, row.Version = fixture.binary, fixture.version
		row.Models = []*attachedModel{{Id: "current", Name: "Session", Efforts: []string{"current"}, By: "current"}}
		d := testAttachedDispatchFor(t, row)
		d.session.registration = testConfigId("original")
		if err := d.local.publish(ctx, "desktop", []*attachedSession{row}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.host.BeginWatch(ctx, d.relay, ""); err == nil {
			t.Fatal("open release")
		}
		for _, pin := range d.local.paths.Paths {
			if pin.Binary == fixture.binary && pin.Version == fixture.version && pin.Path == fixture.path {
				pin.State = "pass"
			}
		}
		foreign := *d.relay
		if _, err := d.host.BeginWatch(ctx, &foreign, "session"); err == nil {
			t.Fatal("another relay")
		}
		first, err := d.host.BeginWatch(ctx, d.relay, "")
		if err != nil {
			t.Fatal(fixture.binary, err)
		}
		if _, err := d.host.BeginWatch(ctx, d.relay, "session"); err == nil {
			t.Fatal("two simultaneous waits")
		}
		route, err := d.host.Route(ctx, d.relay, "session")
		if err != nil || !first.Current(route) || route.Path != fixture.path {
			t.Fatal("no signed watcher", route, err)
		}
		if err := first.Close(ctx); err != nil {
			t.Fatal(err)
		}
		if first.Current(route) {
			t.Fatal("stale waiter")
		}
		route, err = d.host.Route(ctx, d.relay, "session")
		if err != nil || route.Path != "hook" {
			t.Fatal("missing fallback", route, err)
		}
		second, err := d.host.BeginWatch(ctx, d.relay, "session")
		if err != nil {
			t.Fatal(err)
		}
		if !second.SameRegistration(first) {
			t.Fatal("continuous watcher lost registration")
		}
		if _, err := first.Next(ctx); err == nil {
			t.Fatal("stale waiter took work")
		}
		if _, err := d.host.Next(ctx, d.relay, "session", fixture.path, true); err == nil {
			t.Fatal("unrelated poll took work")
		}
		if fixture.binary == "copilot" {
			if second.Wake() {
				t.Fatal("empty queue woke the shell")
			}
			if _, err := d.host.Next(ctx, d.relay, "session", fixture.path, false); err != nil {
				t.Fatal(err)
			}
			if !second.Wake() {
				t.Fatal("no shell wake")
			}
			if err := second.Close(ctx); err != nil {
				t.Fatal(err)
			}
			task, err := d.host.Notification(ctx, d.relay, "session")
			if err != nil || task == nil {
				t.Fatal("no notification", err)
			}
			if _, err := d.host.Notification(ctx, d.relay, "session"); err == nil {
				t.Fatal("repeat notification")
			}
		} else {
			task, err := second.Next(ctx)
			if err != nil || task == nil {
				t.Fatal("no task", err)
			}
			if err := second.Close(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if len(d.origins) != 1 {
			t.Fatal("delivery count", len(d.origins))
		}
	}
}

// A closed relay cannot recover even a previously armed watcher.
func TestAttachedWatcherClosed(t *testing.T) {
	ctx := t.Context()
	row := testAttachedSession()
	row.Harness, row.Version = "grok", "1.0.97"
	d := testAttachedDispatchFor(t, row)
	for _, pin := range d.local.paths.Paths {
		if pin.Binary == "grok" && pin.Path == "monitor" {
			pin.State = "pass"
		}
	}
	if err := d.local.publish(ctx, "desktop", []*attachedSession{row}); err != nil {
		t.Fatal(err)
	}
	watch, err := d.host.BeginWatch(ctx, d.relay, "session")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.host.CloseRelay(ctx, d.relay); err != nil {
		t.Fatal(err)
	}
	if _, err := watch.Next(ctx); err == nil || len(d.origins) != 0 {
		t.Fatal("retired watcher took work")
	}
	if err := watch.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !d.session.wakeUntil.Equal(time.Time{}) {
		t.Fatal("peer left a wake")
	}
}
