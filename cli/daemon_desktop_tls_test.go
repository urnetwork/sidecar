package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A device that joins its network's own store publishes on over the follower that stands then (REC-2 on a NAS's store).
// The one it had is closed, and a service that keeps it refuses every publish until the daemon is started again.
func TestDesktopTlsPublishesOverTheFollowerThatReplacedItsOwn(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	previous := running.ConfigFollower()
	settings := urDesktopTlsSettings()
	settings.DirectoryUrl, settings.IdlePollInterval = "", 10*time.Millisecond
	service := startUrDesktopTls(world.ctx, running, previous, "", &urDaemonNetwork{tlsSettings: settings}, sidecar.NewNoopLogger())
	if service == nil {
		t.Fatal("the device runs no TLS service")
	}
	// a publish gets past its host's check, which reads the client names of the verified config
	awaitChecked := func(when string) {
		t.Helper()
		for {
			_, err := running.PublishTls(world.ctx, &sidecar.TlsPublishSettings{Host: "app", Target: "127.0.0.1:9", Audience: sidecar.TlsPublishAudiencePublic})
			if err != nil && !errors.Is(err, sidecar.ErrTlsComponentAbsent) && !strings.Contains(err.Error(), "no verified config") {
				return
			}
			select {
			case <-world.ctx.Done():
				t.Fatalf("%s a publish answers: %v", when, err)
			default:
				runtime.Gosched()
			}
		}
	}
	awaitChecked("at first")

	previous.Close()
	start, err := urConfigFollowerArgs(running, service.follow, sidecar.NewNoopLogger()).PrepareStoreJoin()
	if err != nil {
		t.Fatal(err)
	}
	if err := start(); err != nil {
		t.Fatal(err)
	}
	if follower, _ := service.following(); follower == previous || follower != running.ConfigFollower() {
		t.Fatal("the TLS service still follows the closed follower")
	}
	awaitChecked("over the follower that replaced the first")
}

// Hands the warnings over as they come.
type testDesktopTlsLog struct {
	sidecar.Logger
	warned chan string
}

func (self *testDesktopTlsLog) Warningf(format string, args ...any) {
	self.warned <- fmt.Sprintf(format, args...)
}

// A serve that panics is said and leaves the daemon: the service goes on to the follower that comes next, and ends as it
// is closed.
func TestDesktopTlsServeThatPanicsLeavesTheDaemon(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	log := &testDesktopTlsLog{Logger: sidecar.NewNoopLogger(), warned: make(chan string, 1)}
	// no follower stands, which a serve does not expect
	service := &urDesktopTls{network: &urDaemonNetwork{}, cancel: cancel, done: make(chan struct{}), replaced: make(chan struct{})}
	go service.run(ctx, log)
	awaitWarning := func(when string) {
		t.Helper()
		select {
		case warning := <-log.warned:
			if !strings.Contains(warning, "TLS is not served") {
				t.Fatalf("%s: %q", when, warning)
			}
		case <-time.After(urTestTimeout):
			t.Fatalf("%s: nothing was said", when)
		}
	}
	awaitWarning("a serve that panicked")
	service.follow(&sidecar.SidecarConfigFollower{})
	awaitWarning("the serve over the follower after it")
	service.Close()
}
