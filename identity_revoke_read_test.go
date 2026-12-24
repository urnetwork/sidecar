//go:build !js && !ios_extension && !sidecar_http

// The reading of the vault before a removal (identity_revoke_read.go; owner decision 1125): the vault is read before
// anything is signed, the removal says so, and a vault that can't be read, or isn't read in time, holds up no removal.

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Streams whose list each sync asks read for first.
type testRevokeReadStreams struct {
	testRecordBodySink
	read func(ctx context.Context) error
}

func (self *testRevokeReadStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	if err := self.read(ctx); err != nil {
		return nil, err
	}
	return self.testRecordBodySink.Streams(ctx, repoId)
}

// Names the world's network, as an enrolled device does, so that its stores open.
func (self *revokeTestWorld) openStores() {
	networkId := self.sidecar.currentIdentity().NetworkId
	self.sidecar.stateLock.Lock()
	defer self.sidecar.stateLock.Unlock()
	self.sidecar.networkId = &networkId
}

// Removes the world's other device over streams that read answers, told how many statements were posted by then.
func testRevokeRead(t *testing.T, timeout time.Duration, read func(ctx context.Context, posted int) error) *DeviceRevocation {
	t.Helper()
	world := newRevokeTestWorld(t)
	world.openStores()
	record, err := world.sidecar.Record()
	if err != nil {
		t.Fatal(err)
	}
	body := newTestRecordBodyWorld()
	body.auth.writerId = world.selfId
	record.Bind(&testRevokeReadStreams{read: func(ctx context.Context) error {
		return read(ctx, len(world.deltaApi.postsSoFar()))
	}}, func() RecordAuthView { return body.auth })
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	world.sidecar.revokePlans.settings.vaultReadTimeout = timeout
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE || revocation.Entry == nil {
		t.Fatalf("%d statements posted, the entry %v", len(posts), revocation.Entry)
	}
	return revocation
}

func TestRevokeReadsTheVaultFirst(t *testing.T) {
	reads := 0
	revocation := testRevokeRead(t, time.Minute, func(ctx context.Context, posted int) error {
		if reads == 0 && posted != 0 {
			t.Errorf("%d statements posted before the vault was read", posted)
		}
		reads += 1
		return nil
	})
	if reads == 0 || !revocation.VaultRead {
		t.Errorf("read %d times, and the removal says %t", reads, revocation.VaultRead)
	}
}

func TestRevokeGoesOnWithAVaultItCannotRead(t *testing.T) {
	revocation := testRevokeRead(t, time.Minute, func(ctx context.Context, posted int) error {
		return ErrRecordStreamsUnavailable
	})
	if revocation.VaultRead {
		t.Error("the removal says that the vault was read")
	}
}

// The read hangs, and does not hear that its time is over.
func TestRevokeWaitsForNoVaultPastItsTime(t *testing.T) {
	release := make(chan struct{})
	ended := make(chan struct{})
	revocation := testRevokeRead(t, 20*time.Millisecond, func(ctx context.Context, posted int) error {
		defer close(ended)
		<-release
		return nil
	})
	if revocation.VaultRead {
		t.Error("the removal says that the vault was read")
	}
	close(release)
	<-ended
}
