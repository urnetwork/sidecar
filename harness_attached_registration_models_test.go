//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Use the synthetic member vault and signed task path for subagent
// changes. The local account proof never consults a real login.

package sidecar

import (
	"context"
	"testing"
)

// Task admission and the later handoff must both use the original
// account, even if the durable task record took time to create.
func TestAttachedModelOwnerAtHandoff(t *testing.T) {
	for _, afterRecord := range []bool{false, true} {
		d := newTestAttachedDispatch(t)
		d.session.hook.ModelPath = "hook"
		d.session.hook.ModelsCurrent = func(context.Context) bool {
			if !d.host.stateLock.TryLock() {
				t.Fatal("account lookup under host lock")
			}
			d.host.stateLock.Unlock()
			return afterRecord && len(d.origins) == 0
		}
		task, err := d.host.Next(t.Context(), d.relay, "session", "hook", true)
		if task != nil || err == nil || (len(d.origins) == 1) != afterRecord || len(d.host.sessions) != 0 {
			t.Fatalf("lost account, task %v, error %v, origins %d", task != nil, err, len(d.origins))
		}
		if afterRecord && !d.card(t).finished() {
			t.Fatal("ambiguous handoff can restart")
		}
	}
}

// The monitor and mod use their own verified model sources. Closing
// either path cannot put those choices on the fallback hook.
func TestAttachedModelOwnerChangesPath(t *testing.T) {
	for _, path := range []string{"monitor", "mod"} {
		row := testAttachedSession()
		if path == "monitor" {
			row.Harness, row.Version = "grok", "1.0.97"
		}
		d := testAttachedDispatchFor(t, row)
		d.session.hook.Model = "ordinary"
		d.session.hook.ModelPath = "hook"
		d.session.hook.ModelsCurrent = func(context.Context) bool { return true }
		d.session.hook.Models = []AttachedHarnessModel{{Id: "other", Efforts: []string{"high"}}}
		d.host.watchPath(d.session, &AttachedHarnessWatch{path: path})
		check := func(expected string) *attachedHostSession {
			t.Helper()
			actual := d.host.sessions[row.Session]
			if actual.session.Path != expected || actual.hook.ModelPath != "" || actual.hook.ModelsCurrent != nil ||
				actual.hook.Models == nil || len(actual.hook.Models) != 0 || len(actual.session.Models) != 1 ||
				actual.session.Models[0].Id != "ordinary" || actual.session.Models[0].By != "current" {
				t.Fatal("inherited a different path's catalogue")
			}
			return actual
		}
		current := check(path)
		current.hook.ModelPath = path
		current.hook.ModelsCurrent = func(context.Context) bool { return true }
		current.hook.Models = []AttachedHarnessModel{{Id: "third", Efforts: []string{"max"}}}
		d.host.watchPath(current, nil)
		check("hook")
	}
}

// A timer may refresh only a still-attested row. If another observation
// arrived during the read its replacement survives the stale refusal.
func TestAttachedModelOwnerRefresh(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		d := newTestAttachedDispatch(t)
		d.session.hook.ModelPath = "hook"
		d.session.hook.ModelsCurrent = func(context.Context) bool {
			if !d.host.stateLock.TryLock() {
				t.Fatal("refresh held host lock")
			}
			defer d.host.stateLock.Unlock()
			if replaced {
				newer := *d.session
				newer.registration = testConfigId("later")
				newer.hook.ModelsCurrent = func(context.Context) bool { return true }
				d.host.sessions["session"] = &newer
			}
			return false
		}
		if err := d.host.publish(t.Context()); err != nil {
			t.Fatal(err)
		}
		d.host.refreshModels(d.host.next)
		current := d.host.sessions["session"]
		if (current != nil) != replaced || current == d.session {
			t.Fatal("stale refresh removed replacement or retained old offer")
		}
	}
}
