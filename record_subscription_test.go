//go:build !js

// A running record follows its ingester grants as the verified configuration
// changes, keeping a standing lease until the grant is gone.
package sidecar

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Records every subscription made by the record loop. The test inspects these
// counters only while the loop is parked at its tend hook, or after it returns.
type testRecordSubscriptionStreams struct {
	RecordStreamsUnavailable
	subscribedRepoIds   []Id
	unsubscribedRepoIds []Id
}

// Counts a subscription and its teardown in the single record loop.
func (self *testRecordSubscriptionStreams) Subscribe(repoId Id, _ func(Id)) func() {
	self.subscribedRepoIds = append(self.subscribedRepoIds, repoId)
	return func() {
		self.unsubscribedRepoIds = append(self.unsubscribedRepoIds, repoId)
	}
}

// Applies a signed vault creation and withdrawal while the same generation
// runs, including authorization-only and transport changes between them.
func TestRecordSubscriptionFollowsVerifiedConfig(t *testing.T) {
	world := newTestConfigClientWorld(t)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	owner := world.net.owner
	streams := &testRecordSubscriptionStreams{}
	auth := func() RecordAuthView { return newConfigRecordAuth(client.State(), world.clock.Now()) }
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId: owner.sidecarId, IdentityPublicKey: owner.publicKey(),
		Store: testRecordStore(t), Sign: testRecordSigner(owner.sidecarId, owner.key),
		Streams: streams, Auth: auth,
		Clock: world.clock, Settings: defaultSidecarRecordSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	parked := make(chan struct{})
	resume := make(chan struct{})
	record.tendHooks = append(record.tendHooks, func(ctx context.Context) {
		select {
		case parked <- struct{}{}:
		case <-ctx.Done():
			return
		}
		select {
		case <-resume:
		case <-ctx.Done():
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	remove := client.AddEntryCallback(func(*SidecarAuthorityEntry) {
		record.writer.signal()
	})
	defer remove()

	awaitPass := func() {
		t.Helper()
		select {
		case <-parked:
		case <-ctx.Done():
			t.Fatalf("wait for the record pass: %v", ctx.Err())
		}
	}
	advance := func() {
		t.Helper()
		select {
		case resume <- struct{}{}:
		case <-ctx.Done():
			t.Fatalf("resume the record loop: %v", ctx.Err())
		}
		awaitPass()
	}
	apply := func() {
		t.Helper()
		world.publish()
		if err := client.CatchUp(ctx); err != nil {
			t.Fatal(err)
		}
		if client.Pin().GetVersion() != world.net.n {
			t.Fatal("the signed change did not verify at the client")
		}
		advance()
	}
	expect := func(streams *testRecordSubscriptionStreams, subscribedRepoIds, unsubscribedRepoIds []Id) {
		t.Helper()
		if !slices.Equal(streams.subscribedRepoIds, subscribedRepoIds) || !slices.Equal(streams.unsubscribedRepoIds, unsubscribedRepoIds) {
			t.Fatalf("subscribed to %v and released %v, want subscriptions %v and releases %v",
				streams.subscribedRepoIds, streams.unsubscribedRepoIds, subscribedRepoIds, unsubscribedRepoIds)
		}
	}
	awaitPass()
	expect(streams, nil, nil)
	vaultId := testConfigId("late record vault")
	world.net.mustPost(owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	apply()
	expect(streams, []Id{vaultId}, nil)
	world.net.mustPost(owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.net.header(), RepoId: testConfigId("unrelated general repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	apply()
	expect(streams, []Id{vaultId}, nil)

	record.Bind(nil, func() RecordAuthView { return RecordAuthUnavailable{} })
	advance()
	expect(streams, []Id{vaultId}, []Id{vaultId})
	record.Bind(nil, auth)
	advance()
	expect(streams, []Id{vaultId, vaultId}, []Id{vaultId})

	replacement := &testRecordSubscriptionStreams{}
	record.Bind(replacement, nil)
	advance()
	expect(streams, []Id{vaultId, vaultId}, []Id{vaultId, vaultId})
	expect(replacement, []Id{vaultId}, nil)

	world.net.mustPost(owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: world.net.header(), RepoId: vaultId.Bytes(), DeletionId: testConfigId("withdraw late record vault").Bytes(),
	})
	apply()
	expect(streams, []Id{vaultId, vaultId}, []Id{vaultId, vaultId})
	expect(replacement, []Id{vaultId}, []Id{vaultId})
}
