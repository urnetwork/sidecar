//go:build !ios_extension

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the source of immutable fixture bytes is a double. ConfigClient follows and publishes itself, and the
// production CheckConfigBase compares exact fold records and recompiles each projection. The scoped test ACL
// compiler covers these empty policy rows. No fixture sets authReplayVerified or calls a writer or endpoint.
type activeIslandReplayFollower struct {
	client     *ConfigClient
	projection *testConfigProjection
	heads      *activeIslandReplayHeads
}

type activeIslandReplayHeads struct {
	next  *testConfigHeadReader
	mu    sync.Mutex
	reads map[uint64]bool
}

func (self *activeIslandReplayHeads) ReadConfigHead(ctx context.Context, version uint64, digest []byte) (*ConfigHead, error) {
	head, err := self.next.ReadConfigHead(ctx, version, digest)
	if err == nil {
		self.mu.Lock()
		self.reads[version] = true
		self.mu.Unlock()
	}
	return head, err
}

func (self *activeIslandReplayHeads) readVersion(version uint64) bool {
	self.mu.Lock()
	defer self.mu.Unlock()
	return self.reads[version]
}

func newActiveIslandReplayFollower(t *testing.T, net *testConfigNet, first uint64) *activeIslandReplayFollower {
	t.Helper()
	registerTestConfigAclCompiler(t)
	projection := newTestConfigProjection(net)
	projection.retainedFrom = first
	heads := &activeIslandReplayHeads{next: newTestConfigHeadReader(net), reads: map[uint64]bool{}}
	settings := DefaultConfigClientSettings()
	logSettings := *net.log.settings
	logSettings.Log = NewNoopLogger()
	settings.Log, settings.LogSettings = NewNoopLogger(), &logSettings
	client, err := NewConfigClient(t.Context(), &ConfigClientArgs{
		NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis),
		Projection: projection, Heads: heads, Settings: settings, Clock: newTestConfigClock(),
	})
	if err != nil {
		t.Fatal("the fixture follower did not initialize")
	}
	t.Cleanup(client.Close)
	follower := &activeIslandReplayFollower{client: client, projection: projection, heads: heads}
	follower.follow(t, net)
	return follower
}

func (self *activeIslandReplayFollower) follow(t *testing.T, net *testConfigNet) {
	t.Helper()
	self.heads.next.publish(net)
	self.projection.publish(net)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := self.client.CatchUp(ctx); err != nil {
		t.Fatal("the real fixture follower could not verify its projection")
	}
	log := self.client.Log()
	if log == nil || log.RowsOnly() || self.client.Fork() != nil || !proto.Equal(log.Pin(), net.log.Pin()) {
		t.Fatal("the real fixture follower did not publish the exact requested full pin")
	}
}

func TestIslandRecoveryActiveCheckpointRequiresRecompiledLineage(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	coldStart := f.net.log.State().Base().GetVersion()
	if coldStart <= 1 {
		t.Fatal("the fixture did not have a later signed BASE")
	}
	warm := newActiveIslandReplayFollower(t, f.net, 1)
	cold := newActiveIslandReplayFollower(t, f.net, coldStart)
	settingsOnly := heldIslandAuthorityTestClient(f.net.log)

	if !warm.heads.readVersion(1) || !warm.heads.readVersion(2) ||
		cold.heads.readVersion(1) || !cold.heads.readVersion(2) {
		t.Fatal("the independent followers did not exercise the distinct full-replay and retained-BASE routes")
	}
	checkpoint, err := warm.client.captureIslandRecoveryCheckpoint()
	if err != nil || checkpoint == nil || !warm.client.State().authReplayVerified {
		t.Fatal("the complete replay and recompilation could not supply authority")
	}
	replay, err := replayIslandRecovery(t.Context(), f.args, f.keys)
	if err != nil || replay == nil {
		t.Fatal("the independent complete archive did not replay provisionally")
	}
	authority, err := confirmIslandRecoveryAuthority(replay, checkpoint)
	if err != nil || authority == nil || authority.state != warm.client.State() {
		t.Fatal("the matching export did not use the genuinely recompiled destination state")
	}
	for _, unqualified := range []struct {
		name   string
		client *ConfigClient
	}{
		{name: "retained-base-at-the-same-pin", client: cold.client},
		{name: "settings-only-at-the-same-pin", client: settingsOnly},
	} {
		t.Run(unqualified.name, func(t *testing.T) {
			state := unqualified.client.State()
			if state == nil || state.authReplayVerified || state.genesisChain != checkpoint.state.genesisChain ||
				state.NetworkId() != checkpoint.state.NetworkId() || !proto.Equal(state.Pin(), checkpoint.state.Pin()) ||
				!proto.Equal(state.Rows(), checkpoint.state.Rows()) {
				t.Fatal("the negative fixture did not isolate missing lineage from the identical published state")
			}
			if got, err := unqualified.client.captureIslandRecoveryCheckpoint(); got != nil ||
				!errors.Is(err, ErrIslandRecoveryUnattested) {
				t.Fatal("a full-looking but unqualified state emitted a trusted checkpoint")
			}
			// A shape-only internal handle cannot evade the consumer-side lineage check.
			if got, err := confirmIslandRecoveryAuthority(replay, &islandRecoveryTrustedCheckpoint{state: state}); got != nil ||
				!errors.Is(err, ErrIslandRecoveryUnattested) {
				t.Fatal("a shape-only matching checkpoint became authority")
			}
		})
	}
	if !f.net.fold(f.net.owner, f.net.n, 3).Accepted() {
		t.Fatal("the fixture did not land its later honest BASE")
	}
	warm.follow(t, f.net)
	cold.follow(t, f.net)
	if !warm.heads.readVersion(3) || !cold.heads.readVersion(3) ||
		!proto.Equal(warm.client.Pin(), cold.client.Pin()) || !warm.client.State().authReplayVerified ||
		cold.client.State().authReplayVerified {
		t.Fatal("the honest later recompilation did not retain the provenance difference at the same new pin")
	}
	if got, err := cold.client.captureIslandRecoveryCheckpoint(); got != nil ||
		!errors.Is(err, ErrIslandRecoveryUnattested) {
		t.Fatal("a later honest fold silently upgraded a cold projection")
	}
}

func TestIslandRecoveryActiveDetachedCheckpointRejectsUnqualifiedKnown(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	witness, _ := islandTestDetachedBase(t, f, f.net.owner)
	warm := newActiveIslandReplayFollower(t, f.net, 1)
	cold := newActiveIslandReplayFollower(t, f.net, f.net.log.State().Base().GetVersion())
	known, err := warm.client.captureIslandRecoveryCheckpoint()
	if err != nil || known == nil || !proto.Equal(cold.client.Pin(), known.state.Pin()) ||
		cold.client.State().authReplayVerified {
		t.Fatal("the fixture did not publish qualified and cold states at the same pin")
	}
	witness.known = known
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); got == nil || err != nil ||
		!proto.Equal(got.pin(), known.state.Pin()) {
		t.Fatal("the detached witness did not qualify with independent replayed knowledge")
	}
	witness.known = &islandRecoveryTrustedCheckpoint{state: cold.client.State()}
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); got != nil ||
		!errors.Is(err, ErrIslandRecoveryDetachedConflict) {
		t.Fatal("the detached path silently ignored a supplied checkpoint without replay lineage")
	}
}
