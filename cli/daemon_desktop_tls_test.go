package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/tlsacme"
)

// A device that joins its network's own store publishes on over the follower that stands then (REC-2 on a NAS's store).
// The one it had is closed, and a service that keeps it refuses every publish until the daemon is started again.
func TestDesktopTlsPublishesOverTheFollowerThatReplacedItsOwn(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	previous := running.ConfigFollower()
	settings := tlsacme.Settings()
	settings.DirectoryUrl, settings.IdlePollInterval = "", 10*time.Millisecond
	var served *sidecar.SidecarConfigFollower
	parts := &urFollowedParts{running: running, start: func(follower *sidecar.SidecarConfigFollower) func() {
		remove := startUrDesktopTls(world.ctx, running, follower, "", &urDaemonNetwork{tlsSettings: settings}, sidecar.NewNoopLogger())
		if remove == nil {
			t.Error("the device runs no TLS service")
		}
		served = follower
		return remove
	}}
	parts.follow(previous)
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
	start, err := urConfigFollowerArgs(running, sidecar.NewNoopLogger(), parts.follow).PrepareStoreJoin()
	if err != nil {
		t.Fatal(err)
	}
	if err := start(); err != nil {
		t.Fatal(err)
	}
	if served == previous || served != running.ConfigFollower() {
		t.Fatal("the TLS service still follows the closed follower")
	}
	awaitChecked("over the follower that replaced the first")
}

// Hands the warnings over as they come, those past what warned holds dropped.
type testDesktopTlsLog struct {
	sidecar.Logger
	warned chan string
}

func (self *testDesktopTlsLog) Warningf(format string, args ...any) {
	select {
	case self.warned <- fmt.Sprintf(format, args...):
	default:
	}
}

// A serve that panics is said and leaves the daemon: the service serves again after IdlePollInterval with no other
// follower, and ends as it is closed, at once however long the interval is. So does the one over the follower after it.
func TestDesktopTlsServeThatPanicsLeavesTheDaemon(t *testing.T) {
	for _, interval := range []time.Duration{time.Millisecond, time.Hour} {
		ctx, cancel := context.WithCancel(t.Context())
		log := &testDesktopTlsLog{Logger: sidecar.NewNoopLogger(), warned: make(chan string, 1024)}
		settings := sidecar.DefaultTlsCustomSettings()
		settings.IdlePollInterval = interval
		// no follower stands, which a serve does not expect
		service := &urDesktopTls{network: &urDaemonNetwork{tlsSettings: settings}, cancel: cancel, done: make(chan struct{})}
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
		if interval < time.Hour {
			awaitWarning("the serve after it, over the same follower")
		}
		service.Close()
		for 0 < len(log.warned) {
			<-log.warned
		}
		nextCtx, cancelNext := context.WithCancel(t.Context())
		next := &urDesktopTls{follower: &sidecar.SidecarConfigFollower{}, network: &urDaemonNetwork{tlsSettings: settings}, cancel: cancelNext, done: make(chan struct{})}
		go next.run(nextCtx, log)
		awaitWarning("the serve over the follower after it")
		next.Close()
	}
}

// What serve did stands until it panics again: one that returns is run no more, and one whose context ended says nothing.
func TestDesktopTlsRunsAgainOnlyWhatPanicked(t *testing.T) {
	settings := sidecar.DefaultTlsCustomSettings()
	settings.IdlePollInterval = time.Millisecond
	service := &urDesktopTls{network: &urDaemonNetwork{tlsSettings: settings}}
	log := &testDesktopTlsLog{Logger: sidecar.NewNoopLogger(), warned: make(chan string, 8)}
	runCount := 0
	service.throughPanics(t.Context(), log, "custom domains are", func() {
		runCount += 1
		if runCount < 3 {
			panic("an answer nobody expects")
		}
	})
	if runCount != 3 || len(log.warned) != 2 || !strings.Contains(<-log.warned, "custom domains are not served for 1ms") {
		t.Fatalf("ran %d times, said %d", runCount, len(log.warned))
	}
	ctx, cancel := context.WithCancel(t.Context())
	<-log.warned
	service.throughPanics(ctx, log, "custom domains are", func() {
		cancel()
		panic("cut off")
	})
	if len(log.warned) != 0 {
		t.Fatalf("a serve that was ended says %q", <-log.warned)
	}
}

// A panic in a custom domain's pass ends that pass alone: what this device publishes stands while its custom domains are
// tried again.
func TestDesktopTlsKeepsItsPublishesWhereACustomDomainsPassPanics(t *testing.T) {
	var world *testUrFollowWorld
	world = newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		if world != nil {
			api, err := world.net.Api()
			if err != nil {
				t.Error(err)
				return settings
			}
			settings.Tls.CertsResource = api.ServiceOrigin("certs")
		}
		return settings
	})
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	network := world.networks[0]
	api.ServeService("dns", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		json.NewEncoder(writer).Encode(&sidecar.DnsZone{NetworkId: network.NetworkId(), Root: "users.example", Label: "k7q2m9x4p1", Version: 1})
	}))
	t.Cleanup(func() { api.ServeService("dns", nil) })
	// the pass asks for its service token first
	api.SetExchangeScopeSource(func(_ context.Context, request *sidecartest.FakeApiScopeRequest) (*sidecartest.FakeApiScopeGrant, error) {
		if request.Audience == "certs" {
			panic("an answer nobody expects")
		}
		return &sidecartest.FakeApiScopeGrant{Scopes: request.Scopes}, nil
	})
	previousClient := urDaemonEvsClient
	t.Cleanup(func() { urDaemonEvsClient = previousClient })
	urDaemonEvsClient = func(*sidecar.Sidecar) (*sidecar.EvsClient, error) { return &sidecar.EvsClient{}, nil }

	running := world.host(network, nil)
	world.standing(running, network)
	settings := sidecar.DefaultTlsCustomSettings()
	settings.DirectoryUrl, settings.IdlePollInterval = "https://ca.example/directory", 10*time.Millisecond
	log := &testDesktopTlsLog{Logger: sidecar.NewNoopLogger(), warned: make(chan string, 1024)}
	if startUrDesktopTls(world.ctx, running, running.ConfigFollower(), "", &urDaemonNetwork{tlsSettings: settings}, log) == nil {
		t.Fatal("the device runs no TLS service")
	}
	for range 3 {
		select {
		case warning := <-log.warned:
			if !strings.Contains(warning, "custom domains are not served") {
				t.Fatalf("a pass that panicked: %q", warning)
			}
		case <-world.ctx.Done():
			t.Fatal("no custom domain's pass ran")
		}
		if _, err := running.PublishTls(world.ctx, &sidecar.TlsPublishSettings{Host: "app", Target: "127.0.0.1:9", Audience: sidecar.TlsPublishAudiencePublic}); errors.Is(err, sidecar.ErrTlsComponentAbsent) {
			t.Fatalf("the device publishes nothing after it: %v", err)
		}
	}
}
