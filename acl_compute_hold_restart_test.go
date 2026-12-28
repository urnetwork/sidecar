// A hold outlives the process that met it (acl_compute_features.go's restart row): the kept log ends below the base the
// release cannot read, so a restart, as an unlocked keychain's, stands on that older state, and seals nothing on it
// before a follow meets the base again.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A log whose store answers no read until it is opened.
type testClosedProjection struct {
	*testConfigProjection
	opened chan struct{}
}

// Answers once opened, or ends with ctx.
func (self *testClosedProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	select {
	case <-self.opened:
		return self.testConfigProjection.ReadConfigProjection(ctx, after)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A device held at a base it cannot read is held again right after a restart, before anything read the log, also where
// the base is the first entry api still serves, and where the store refused the first write of the hold. The release that
// reads the base goes on.
func TestAuthFeatureHoldOutlivesARestart(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	for _, c := range []struct{ start, refused bool }{{}, {start: true}, {refused: true}, {start: true, refused: true}} {
		// the client's release implements none; the network's own reader implements agent_repos
		WithAuthFeaturesImplementedForTest(t, 0, nil)
		world := newTestConfigClientWorld(t)
		net := world.net
		net.log.authFeatures = AuthFeatureAgentRepos
		member, first := net.consentedMember("m")
		net.fold(net.owner, net.n, 2)
		world.publish()
		settings := DefaultConfigClientSettings()
		settings.RetainFullTail = true
		client := world.client(settings)
		below := world.caughtUp(client).Pin().GetVersion()

		state := net.log.State()
		configVersion := state.Base().GetConfigVersion() + 1
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
		if c.start {
			// a start at the base passes over an entry this device never read
			net.admitMember(net.owner, testConfigId("between"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		}
		net.fold(net.owner, net.n, configVersion)
		baseAt := net.n
		net.admitDevice(first, net.device("m second", member), 0)
		if c.start {
			// the base is the first entry api still serves, so the log this device stands on never meets it
			world.projection.stateLock.Lock()
			world.projection.retainedFrom = baseAt
			world.projection.stateLock.Unlock()
		}
		if c.refused {
			// the store refuses the write that keeps the hold, and takes the one of the next follow
			func() {
				world.store.stateLock.Lock()
				defer world.store.stateLock.Unlock()
				world.store.failCommitCount = 1
			}()
		}
		world.publish()
		client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
		if hold := testFeatureStopped(t, client); hold.N != baseAt || hold.UpgradeRequired != AuthFeatureAgentRepos {
			t.Fatalf("%+v: the client stopped at %v", c, hold)
		}
		if c.refused {
			if err := client.CatchUp(t.Context()); !errors.Is(err, ErrConfigUpgradeRequired) {
				t.Fatalf("%+v: the next follow: %v", c, err)
			}
		}
		client.Close()

		// the restart stands on the log below the base, and nothing has read the network's log yet
		closed := &testClosedProjection{testConfigProjection: world.projection, opened: make(chan struct{})}
		restarted := world.clientWith(settings, func(args *ConfigClientArgs) {
			args.Projection = closed
		})
		if pin := restarted.Pin(); pin.GetVersion() != below {
			t.Fatalf("%+v: the restart stands at %v, not %d", c, pin, below)
		}
		device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
		device.authorities.authority = &ConfigAuthority{client: restarted}
		if err := device.groupSealAllowed()(NewId()); !errors.Is(err, ErrHeadStop) || !errors.Is(err, ErrConfigUpgradeRequired) {
			t.Errorf("%+v: a seal before the restart's first follow: %v", c, err)
		}
		if hold := restarted.Fork(); !hold.Held() || hold.N != baseAt || hold.UpgradeRequired != AuthFeatureAgentRepos {
			t.Errorf("%+v: the restart's stop %v", c, hold)
		}
		// it follows on to the base, holds there itself and says so again
		close(closed.opened)
		ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
		if _, err := restarted.WaitFor(ctx, net.n); !errors.Is(err, ErrConfigUpgradeRequired) {
			t.Errorf("%+v: the restart's follow: %v", c, err)
		}
		if upgrades, headAlarms := world.upgradeEvents(); len(upgrades) != 2 || headAlarms != 0 {
			t.Errorf("%+v: %d upgrade_required and %d head alarms of two runs", c, len(upgrades), headAlarms)
		}
		restarted.Close()

		// the update checks the base and goes on, held until its log stood where the held one had read to
		WithAuthFeaturesImplementedForTest(t, AuthFeatureAgentRepos, nil)
		updated := world.client(settings)
		if _, err := updated.WaitFor(ctx, net.n); err != nil {
			t.Errorf("%+v: the update's follow: %v", c, err)
		}
		if hold := updated.Fork(); hold != nil {
			t.Errorf("%+v: the update stops at %v", c, hold)
		}
		cancel()
		updated.Close()
	}
}

// A store that serves less of the log than the held device has seen, as a copy of it that lags does, ends no hold: the
// device that restarts there still seals nothing, and says that it is held, until it meets the base again.
func TestAuthFeatureHoldOutlivesAStoreThatLags(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	net := world.net
	net.log.authFeatures = AuthFeatureAgentRepos
	net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	world.publish()
	settings := DefaultConfigClientSettings()
	client := world.client(settings)
	world.caughtUp(client)
	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, configVersion)
	baseAt := net.n
	lagging := func(withheldFrom uint64) {
		world.projection.stateLock.Lock()
		defer world.projection.stateLock.Unlock()
		world.projection.withheldFrom = withheldFrom
	}
	world.publish()
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: baseAt})
	testFeatureStopped(t, client)
	client.Close()

	lagging(baseAt)
	restarted := world.client(settings)
	defer restarted.Close()
	device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
	device.authorities.authority = &ConfigAuthority{client: restarted}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := restarted.CatchUp(ctx); err != nil {
		t.Fatalf("a follow of what the store serves: %v", err)
	}
	if err := device.groupSealAllowed()(NewId()); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Errorf("a seal at a store that lags behind the hold: %v", err)
	}
	if hold := restarted.Fork(); hold == nil || hold.N != baseAt || !hold.Held() {
		t.Errorf("the restart's stop at a store that lags: %v", hold)
	}
	lagging(0)
	if _, err := restarted.WaitFor(ctx, baseAt); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Errorf("the follow that meets the base again: %v", err)
	}
}

// The hold a restart kept is written again with every save, also while another stop answers for the log, as a
// re-derivation's wait does: a second restart holds as the first did.
func TestAuthFeatureHoldIsKeptBesideAnotherStop(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	world.net.consentedMember("m")
	world.publish()
	settings := DefaultConfigClientSettings()
	client := world.client(settings)
	world.caughtUp(client)
	client.Close()
	log, holdAt := client.configLog.Load(), world.net.n+1
	log.held.Store(&configHeld{fork: newConfigHold(holdAt, AuthFeatureAgentRepos), through: holdAt})
	func() {
		log.stateLock.Lock()
		defer log.stateLock.Unlock()
		log.rederive = &ConfigForkError{N: world.net.n, UpgradeRequired: AuthFeatureListeners, Rederiving: true}
	}()
	if err := client.save(nil, 0); err != nil {
		t.Fatal(err)
	}
	restarted := world.client(settings)
	defer restarted.Close()
	if hold := restarted.configLog.Load().keptHold(); hold == nil || hold.N != holdAt || hold.UpgradeRequired != AuthFeatureAgentRepos {
		t.Fatalf("the second restart's hold: %v", hold)
	}
}

// The hold a restart kept ends in the store too, with the entry its log stands at past it: a restart that then reads
// nothing, as one with no network, stands on the log and not held.
func TestAuthFeatureHoldEndsInTheStoreToo(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	member, first := world.net.consentedMember("m")
	world.publish()
	settings := DefaultConfigClientSettings()
	client := world.client(settings)
	world.caughtUp(client)
	client.Close()
	// the entry it was held at, which this release reads
	world.net.admitDevice(first, world.net.device("m second", member), 0)
	heldAt := world.net.log.State()
	client.configLog.Load().held.Store(&configHeld{fork: newConfigHold(heldAt.n, AuthFeatureAgentRepos), through: heldAt.n, throughChain: heldAt.chain})
	if err := client.save(nil, 0); err != nil {
		t.Fatal(err)
	}
	world.publish()
	restarted := world.client(settings)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := restarted.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if hold := restarted.Fork(); hold != nil || restarted.Pin().GetVersion() != world.net.n {
		t.Fatalf("the restart past the base stands at %v, held by %v", restarted.Pin(), hold)
	}
	restarted.Close()

	offline := world.clientWith(settings, func(args *ConfigClientArgs) {
		args.Projection = &testClosedProjection{testConfigProjection: world.projection, opened: make(chan struct{})}
	})
	defer offline.Close()
	if hold := offline.Fork(); hold != nil || offline.Pin().GetVersion() != world.net.n {
		t.Errorf("the next restart, which reads nothing, stands at %v, held by %v", offline.Pin(), hold)
	}
}
