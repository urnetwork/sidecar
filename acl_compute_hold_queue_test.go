//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue of a device held at an authorization feature its release lacks (acl_compute_features.go).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A key client that asks its own device before it seals, as GkmGroupClient does.
type evsHoldTestGkm struct {
	GkmClient
	device *Sidecar
}

// Waits for the device's own read of the log and its leave to seal before the key is asked for.
func (self *evsHoldTestGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if err := self.device.awaitStartRead(ctx); err != nil {
		return nil, err
	}
	if err := self.device.groupSealAllowed()(repoId); err != nil {
		return nil, err
	}
	return self.GkmClient.EnsureWritable(ctx, repoId)
}

// A network turns on a feature a device's release lacks while the store's holder is away and the device's changes wait. The
// holder comes back before the device is updated: however many rounds pass meanwhile no change is refused, and once the
// device is updated each lands once and in the order made.
func TestEvsQueueKeepsChangesUntilAHeldDeviceIsUpdated(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	net := world.net
	net.log.authFeatures = AuthFeatureAgentRepos
	net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	world.publish()
	settings := DefaultConfigClientSettings()
	held := world.client(settings)
	world.caughtUp(held)
	device := &Sidecar{settings: DefaultSidecarSettings(), clock: RealClock{}}
	device.authorities.authority = &ConfigAuthority{client: held}

	writer := newEvsQueueTestWriter(t)
	args := writer.test.client.args
	args.Gkm = &evsHoldTestGkm{GkmClient: args.Gkm, device: device}
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueIds := []Id{
		writer.queue(t, "out/a.txt", []byte("a"), 1, nil),
		writer.queue(t, "out/b.txt", []byte("b"), 2, nil),
	}

	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, configVersion)
	world.publish()
	held.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	testFeatureStopped(t, held)
	writer.holder.comeBack()
	evs := writer.test.client
	for round := range evs.settings.QueueFailureCount + 1 {
		if err := evs.DeliverQueue(t.Context()); !errors.Is(err, ErrConfigUpgradeRequired) {
			t.Fatalf("round %d of the held device: %v", round, err)
		}
	}
	for _, queueId := range queueIds {
		if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
			t.Errorf("the held device's change of %q is %s %s", entry.Paths, entry.State, entry.Code)
		}
	}
	held.Close()

	WithAuthFeaturesImplementedForTest(t, AuthFeatureAgentRepos, nil)
	updated := world.client(settings)
	defer updated.Close()
	world.caughtUp(updated)
	device.authorities.authority = &ConfigAuthority{client: updated}
	if err := evs.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the round once the device is updated: %v", err)
	}
	writer.requireCommittedOnceInOrder(t, queueIds...)
}
