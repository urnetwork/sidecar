//go:build !ios_extension && !sidecar_http

// An edit wakes a subscribed local runner without retaining a removed observer.
package sidecar

import "testing"

// A local writer must not wait for an idle timer to read an invalidation.
// Losing a subscription must not block another observer or retain a send.
func TestSchedulerLocalInvalidations(t *testing.T) {
	changes := &programScheduleChanges{}
	first := make(chan struct{}, 1)
	second := make(chan struct{}, 1)
	stopFirst := changes.listen(first)
	stopSecond := changes.listen(second)
	changes.changed()
	changes.changed()
	if len(first) != 1 || len(second) != 1 {
		t.Fatal("invalidations did not coalesce")
	}
	<-first
	<-second
	stopFirst()
	stopFirst()
	changes.changed()
	if len(first) != 0 || len(second) != 1 {
		t.Fatal("removed watcher remained active")
	}
	stopSecond()
	if len(changes.watchers) != 0 {
		t.Fatal("watchers retained after removal")
	}
}
