//go:build !sidecar_http && !ios_extension

// A write after a start waits until a follow has read the log to its end (config_client_start_read.go).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A log whose store is out of reach until it is back.
type testAwayProjection struct {
	*testConfigProjection
	back atomic.Bool
}

func (self *testAwayProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if !self.back.Load() {
		return nil, errors.New("the store is away")
	}
	return self.testConfigProjection.ReadConfigProjection(ctx, after)
}

// A device that was off reads its log up to a base whose head it cannot read yet, and the base after that one turns on a
// feature it lacks. It writes nothing where it stands, and once it reads on it holds, so it never writes at all.
func TestConfigClientStartWritesNothingBeforeItsLogIsRead(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	net := world.net
	net.log.authFeatures = AuthFeatureAgentRepos
	member, first := net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	world.publish()
	settings := DefaultConfigClientSettings()
	client := world.client(settings)
	below := world.caughtUp(client).Pin().GetVersion()
	client.Close()

	// while it is off: a device joins, a base follows whose head it cannot read yet, and the next turns the feature on
	net.admitDevice(first, net.device("m second", member), 0)
	prefix := net.n
	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.fold(net.owner, net.n, configVersion)
	configVersion++
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, configVersion)
	world.publish()
	away := func(away bool) {
		world.heads.stateLock.Lock()
		defer world.heads.stateLock.Unlock()
		world.heads.away = away
	}
	away(true)

	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	restarted := world.client(settings)
	defer restarted.Close()
	device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
	device.authorities.authority = &ConfigAuthority{client: restarted}
	if err := restarted.CatchUp(ctx); err == nil {
		t.Fatal("the follow read a head that is away")
	}
	if at := restarted.Pin().GetVersion(); at != prefix || at <= below {
		t.Fatalf("the restart stands at %d, not at %d below the base", at, prefix)
	}
	if err := device.groupSealAllowed()(NewId()); err != nil {
		t.Fatalf("something else stops the seal already: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- device.awaitStartRead(ctx) }()
	for aclTestArmed(t, world.clock) != settings.StartReadTimeout {
	}
	select {
	case err := <-waited:
		t.Fatalf("a write below an entry the start knows of did not wait: %v", err)
	default:
	}
	world.clock.Advance(settings.StartReadTimeout)
	if err := <-waited; !errors.Is(err, ErrGkmWait) {
		t.Fatalf("a write below an entry the start knows of: %v", err)
	}

	away(false)
	if err := restarted.CatchUp(ctx); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("the follow that reads the base: %v", err)
	}
	if err := device.awaitStartRead(ctx); err != nil {
		t.Fatalf("a held device's wait: %v", err)
	}
	if err := device.groupSealAllowed()(NewId()); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("a held device's seal: %v", err)
	}
}

// The wait ends as the log is read to its end, and a later entry holds up no write of a device that runs.
func TestConfigClientStartWritesOnceItsLogIsRead(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	world.publish()
	settings := DefaultConfigClientSettings()
	closed := &testClosedProjection{testConfigProjection: world.projection, opened: make(chan struct{})}
	client := world.clientWith(settings, func(args *ConfigClientArgs) { args.Projection = closed })
	defer client.Close()
	device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
	device.authorities.authority = &ConfigAuthority{client: client}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	waited := make(chan error, 1)
	go func() { waited <- device.awaitStartRead(ctx) }()
	select {
	case err := <-waited:
		t.Fatalf("a write before the start's first follow ended: %v", err)
	default:
	}
	close(closed.opened)
	if err := <-waited; err != nil {
		t.Fatalf("a write once the log was read: %v", err)
	}

	world.heads.stateLock.Lock()
	world.heads.away = true
	world.heads.stateLock.Unlock()
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	world.publish()
	if err := client.CatchUp(ctx); err == nil {
		t.Fatal("the follow read a head that is away")
	}
	if err := device.awaitStartRead(ctx); err != nil {
		t.Fatalf("a write of a device that read its log since it started: %v", err)
	}
}

// With its store out of reach a start's first follow fails, which lets nothing be written: once the store answers, the
// queue and the log race, and the log goes first.
func TestConfigClientStartWritesNothingBeforeItsStoreAnswers(t *testing.T) {
	world := newTestConfigClientWorld(t)
	world.publish()
	settings := DefaultConfigClientSettings()
	client := world.client(settings)
	world.caughtUp(client)
	client.Close()
	away := &testAwayProjection{testConfigProjection: world.projection}
	restarted := world.clientWith(settings, func(args *ConfigClientArgs) { args.Projection = away })
	defer restarted.Close()
	device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
	device.authorities.authority = &ConfigAuthority{client: restarted}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := restarted.CatchUp(ctx); err == nil {
		t.Fatal("the follow read a store that is away")
	}
	waited := make(chan error, 1)
	go func() { waited <- device.awaitStartRead(ctx) }()
	for aclTestArmed(t, world.clock) != settings.StartReadTimeout {
	}
	away.back.Store(true)
	if err := restarted.CatchUp(ctx); err != nil {
		t.Fatalf("the follow once the store is back: %v", err)
	}
	if err := <-waited; err != nil {
		t.Fatalf("a write once the log was read: %v", err)
	}
}
