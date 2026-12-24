// The running daemon's update job reads in process. Explicit checks receive a bounded local snapshot.
package main

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Exercise the daily path with a fast and a slow wall clock beside the unchanged schedule.
func TestUpdateDailyUsesHostedApiClock(t *testing.T) {
	daemon := testUpdateClockDaemon(t)
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	world.host.random = func(int64) int64 { return 0 }
	world.host.apiTime = func(context.Context) (time.Time, bool) {
		t.Fatal("the daily job used the command's clock reader")
		return time.Time{}, false
	}
	cli, _, _ := newTestUrCli("unused")
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		t.Fatal("the daemon opened a session against itself")
		return nil, nil
	}
	elapsed := sidecartest.NewFakeClock(testUpdateStart)
	job := newUrDaemonUpdate(cli, &urDaemonUpdateArgs{Daemon: daemon.daemon, Clock: elapsed, Log: sidecar.NewNoopLogger()})
	if job == nil {
		t.Fatal("no daily job")
	}
	reads := 0
	read := job.updater.host.apiTime
	job.updater.host.apiTime = func(ctx context.Context) (time.Time, bool) {
		reads++
		api, known := read(ctx)
		if !known || !api.Equal(testUpdateStart) {
			t.Fatalf("api reading %v, known %t", api, known)
		}
		return api, known
	}
	world.clock = testUpdateStart.Add(90 * 24 * time.Hour)
	job.step(t.Context())
	world.clock = testUpdateStart.Add(-90 * 24 * time.Hour)
	elapsed.Advance(time.Minute)
	job.step(t.Context())
	requests := world.github.recorded()
	if reads != 1 || testUpdateStatementReads(requests) != 1 || world.readState().Floor != testUpdateNew {
		t.Fatalf("%d time reads and %v after a wall clock change", reads, testUpdateRequestLines(requests))
	}
	checkTestUpdateRequestsNameNoOne(t, requests)
}

// A versioned control reply must belong to this instance and carry a complete, fresh observation.
func TestUpdateClockReadingBoundaries(t *testing.T) {
	life := defaultUrUpdateSettings().ApiTimeLife
	for _, c := range []struct {
		age   time.Duration
		known bool
	}{
		{age: -time.Nanosecond},
		{age: 0, known: true},
		{age: life, known: true},
		{age: life + time.Nanosecond},
	} {
		reading := &urUpdateApiClock{Date: testUpdateStart, Age: &c.age}
		reply := &urStatusReply{Instance: "desk", Version: sidecar.Version, ApiClock: reading}
		now, known := reply.updateClock("desk").current(life)
		if known != c.known || known && !now.Equal(testUpdateStart.Add(c.age)) {
			t.Errorf("age %s gave %v, known %t", c.age, now, known)
		}
		if _, ok := reply.updateClock("elsewhere").current(life); ok {
			t.Error("accepted another instance")
		}
		reply.Version += "-other"
		if _, ok := reply.updateClock("desk").current(life); ok {
			t.Error("accepted another daemon version")
		}
		if _, ok := reading.current(0); ok {
			t.Error("accepted a reading with the clock disabled")
		}
	}
	zero := time.Duration(0)
	for _, reading := range []*urUpdateApiClock{nil, {Age: &zero}, {Date: testUpdateStart}} {
		if _, known := reading.current(life); known {
			t.Errorf("accepted an incomplete reading: %+v", reading)
		}
	}
}
