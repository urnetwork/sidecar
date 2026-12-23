package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A device that joins its network's own store publishes on over the follower that stands then (REC-2 on a NAS's store).
// The one it had is closed, and a service that kept it refused every publish until the daemon was started again.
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
			case <-time.After(settings.IdlePollInterval):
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
