//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"
	"time"
)

// Which reads of the vault count for who waits until the list took them (scrubShare.awaitTaken): none from before the device
// slept, whose age the process's own clock does not tell, none that another list took, and, for one who waits already, none
// that began too long ago, after which the pass is asked for another.
func TestRedactionShareWaitsForARecentReadOfItsList(t *testing.T) {
	const age = 30 * time.Second
	at := time.Now()
	clock := &supportLogTestClock{now: at}
	share := &scrubShare{
		record: &SidecarRecord{writer: &recordWriter{clock: clock}},
		wake:   make(chan struct{}, 1), hints: make(chan struct{}, 1),
		taken: NewMonitorValue(scrubShareTaken{}),
	}
	share.running.Add(1)
	list, other := &RedactionList{}, &RedactionList{}
	// ended already, so a wait answers at once what it finds
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for _, c := range []struct {
		name  string
		taken scrubShareTaken
		now   time.Time
		want  bool
	}{
		{name: "none yet", now: at},
		{name: "a moment ago", taken: scrubShareTaken{of: list, at: at}, now: at.Add(time.Second), want: true},
		{name: "too long ago", taken: scrubShareTaken{of: list, at: at}, now: at.Add(age)},
		{name: "before a sleep", taken: scrubShareTaken{of: list, at: at}, now: testClockSlept(t, at, time.Second, time.Hour)},
		{name: "by another list", taken: scrubShareTaken{of: other, at: at}, now: at.Add(time.Second)},
	} {
		share.taken.Set(c.taken)
		func() {
			clock.stateLock.Lock()
			defer clock.stateLock.Unlock()
			clock.now = c.now
		}()
		if got := share.awaitTaken(ended, list, age); got != c.want {
			t.Errorf("a read taken %s counts %t", c.name, got)
		}
	}

	func() {
		clock.stateLock.Lock()
		defer clock.stateLock.Unlock()
		clock.now = at.Add(time.Hour)
	}()
	share.taken.Set(scrubShareTaken{})
	select {
	case <-share.hints:
	default:
	}
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	answered := make(chan bool, 1)
	go func() { answered <- share.awaitTaken(ctx, list, age) }()
	for i, taken := range []scrubShareTaken{{of: list, at: at}, {of: other, at: at.Add(time.Hour)}, {of: list, at: at.Add(time.Hour)}} {
		select {
		case <-share.hints:
		case got := <-answered:
			t.Fatalf("the wait ended with %t after %d reads that do not count", got, i)
		}
		share.taken.Set(taken)
	}
	if !<-answered {
		t.Fatal("the wait ended without the read that counts")
	}
}
