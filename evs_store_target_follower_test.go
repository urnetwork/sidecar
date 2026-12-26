//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func publishCommunityStoreForFollower(t *testing.T, network *sidecartest.AdmissionNet, holder *sidecartest.AdmissionDevice) *bridge.AuthPin {
	t.Helper()
	repoId, err := sidecar.IdFromBytes(network.State().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	// Unit fixture key for the sealed services field, not a held-store GKM endpoint.
	key, _, err := sidecar.NewGkmFirstGeneration(repoId, network.Id("store config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	header := network.Header()
	sealed, err := sidecar.SealConfigBody(key, sidecar.NewConfigSealContext(bridge.SignedType_SIGNED_INDEXER_SET, header), &protocol.IndexerServices{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := &protocol.IndexerSet{
		Header: header, SidecarId: holder.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, SealedServices: sealed,
	}
	return network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_INDEXER_SET, body)).Pin
}

func communityStoreEnrollAnchor(genesis [sha256.Size]byte, pin *bridge.AuthPin) *sidecar.SidecarEnrollAnchor {
	return &sidecar.SidecarEnrollAnchor{GenesisSha256: genesis[:], HeadVersion: pin.GetVersion(), HeadChain: pin.GetChain()}
}

func requireCommunityStoreFollowerTarget(t *testing.T, running *sidecar.Sidecar, client *sidecar.ConfigClient, network *sidecartest.AdmissionNet,
	genesis [sha256.Size]byte, holder *sidecartest.AdmissionDevice, designated *bridge.AuthPin) {
	t.Helper()
	target, err := running.CommunityEvsStoreTarget()
	if err != nil || target.NetworkId != network.NetworkId() || target.SidecarId != holder.SidecarId || target.GenesisSha256 != genesis ||
		!bytes.Equal(target.IdentityPublicKey[:], holder.PublicKey()) ||
		target.DesignatedAt != designated.GetVersion() || !proto.Equal(target.VerifiedAt, client.Pin()) {
		t.Fatalf("public Store target = %+v, %v", target, err)
	}
}

func requireNoCommunityStoreFollowerTarget(t *testing.T, running *sidecar.Sidecar, want error, reason string) {
	t.Helper()
	target, err := running.CommunityEvsStoreTarget()
	if target != (sidecar.EvsStoreTarget{}) || !errors.Is(err, want) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("public Store target = %+v, %v, want refusal %v (%s)", target, err, want, reason)
	}
}

// Uses a real Sidecar.FollowConfig started by the host, ordinary enrollment with an independently pinned head,
// the config client's actual signature/compile path, and the public selector. The fixture has no EVS Store routes.
func TestCommunityStorePublicFollowerSelectsAndStopsUsingCompromisedHolder(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	genesis := world.genesis(network)
	first := network.Device("NAS", network.Owner().MemberId)
	admission := network.AdmitDevice(network.Owner(), first, 0).Pin
	firstSet := publishCommunityStoreForFollower(t, network, first)
	running := world.host(network, communityStoreEnrollAnchor(genesis, admission))
	client := world.standing(running, network)
	requireCommunityStoreFollowerTarget(t, running, client, network, genesis, first, firstSet)

	network.Fold(true)
	world.standing(running, network)
	requireCommunityStoreFollowerTarget(t, running, client, network, genesis, first, firstSet)

	second := network.Device("second NAS", network.Owner().MemberId)
	network.AdmitDevice(network.Owner(), second, 0)
	secondSet := publishCommunityStoreForFollower(t, network, second)
	world.standing(running, network)
	requireCommunityStoreFollowerTarget(t, running, client, network, genesis, first, firstSet)

	revocation := network.Revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, admission.GetVersion())
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_SIDECAR_REVOKE, revocation))
	world.standing(running, network)
	if client.State().SidecarRow(first.SidecarId).GetRevokedAt() == 0 {
		t.Fatal("the public follower did not receive the signed compromise revocation")
	}
	requireCommunityStoreFollowerTarget(t, running, client, network, genesis, second, secondSet)
	client.Close()
	requireNoCommunityStoreFollowerTarget(t, running, sidecar.ErrEvsStoreTargetUnverified, "")
}

// A device that founded its network, or took it at its first use, has no enrollment head: it still shows from the log it
// keeps itself that it is the store's holder, though the proof that a reader asks of another holder's log refuses it.
func TestCommunityStoreHolderWithNoEnrollmentHeadHoldsItsStore(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	running := world.host(network, nil)
	client := world.standing(running, network)
	if err := running.CheckHeldStoreDesignationForTest(client.Pin()); !errors.Is(err, sidecar.ErrEvsStoreNotDesignated) {
		t.Errorf("no store yet: %v", err)
	}
	publishCommunityStoreForFollower(t, network, &sidecartest.AdmissionDevice{SidecarId: running.Identity().SidecarId})
	world.standing(running, network)
	if err := running.CheckHeldStoreDesignationForTest(client.Pin()); err != nil {
		t.Errorf("its own store: %v", err)
	}
	if _, err := running.EvsStoreDesignation(); !errors.Is(err, sidecar.ErrEvsStoreTargetProofUnavailable) {
		t.Errorf("a reader's proof with no enrollment head: %v", err)
	}
}

func TestCommunityStorePublicFollowerRefusesPrunedAnchorAndColdProjection(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	genesis := world.genesis(network)
	holder := network.Device("NAS with a folded designation", network.Owner().MemberId)
	// An admission is deliberately not a base pin, so normal retention drops this historical enrollment proof.
	oldAnchor := network.AdmitDevice(network.Owner(), holder, 0).Pin
	designated := publishCommunityStoreForFollower(t, network, holder)
	warm := world.host(network, communityStoreEnrollAnchor(genesis, oldAnchor))
	warmClient := world.standing(warm, network)
	requireCommunityStoreFollowerTarget(t, warm, warmClient, network, genesis, holder, designated)
	network.Fold(true)
	world.standing(warm, network)
	requireCommunityStoreFollowerTarget(t, warm, warmClient, network, genesis, holder, designated)

	designated = publishCommunityStoreForFollower(t, network, holder)
	recentAnchor := network.Fold(true)
	world.standing(warm, network)
	firstRetained := warmClient.State().RetentionPoint()
	if firstRetained <= oldAnchor.GetVersion() || warmClient.State().OnChain(oldAnchor) {
		t.Fatalf("the warm follower did not prune enrollment pin %d, retained from %d", oldAnchor.GetVersion(), firstRetained)
	}
	requireNoCommunityStoreFollowerTarget(t, warm, sidecar.ErrEvsStoreTargetProofUnavailable, "enrollment head is not retained")

	// Reproduce the normal retained projection on our own isolated fake cluster. Keep Signed Genesis and all
	// entries/rows needed by the latest retained base. Do not insert a forged row or bypass its signed config head.
	tier, err := world.net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	for n := uint64(1); n < firstRetained; n++ {
		if err := tier.Cluster.Delete(world.ctx, sidecar.ConfigEntryKey(network.NetworkId(), n)); err != nil {
			t.Fatal(err)
		}
	}
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	projection, err := (&sidecartest.FakeApiConfigReader{Api: api, NetworkId: network.NetworkId()}).ReadConfigProjection(world.ctx, 0)
	if err != nil || len(projection.Entries) == 0 {
		t.Fatalf("cold projection: %v", err)
	}
	first := &bridge.AuthEntry{}
	if err := proto.Unmarshal(projection.Entries[0], first); err != nil || first.GetN() != firstRetained {
		t.Fatalf("cold projection starts at %d, want %d: %v", first.GetN(), firstRetained, err)
	}
	coldInstance, err := world.net.StartInstance("cold Store device", &sidecartest.TestInstanceArgs{Start: world.follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coldInstance.Close)
	cold, err := coldInstance.AddSidecarIn(network.NetworkId(), communityStoreEnrollAnchor(genesis, recentAnchor))
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), cold.Identity(), network.Owner().MemberId, 0)
	coldClient := world.standing(cold, network)
	if !coldClient.State().OnChain(recentAnchor) {
		t.Fatal("cold follower did not retain its real enrollment pin")
	}
	indexers := coldClient.State().Indexers()
	if len(indexers) != 1 || !indexers[0].Store || indexers[0].SidecarId != holder.SidecarId || indexers[0].At != designated.GetVersion() {
		t.Fatalf("cold follower lacks the legitimate, folded Store row: %+v", indexers)
	}
	requireNoCommunityStoreFollowerTarget(t, cold, sidecar.ErrEvsStoreTargetProofUnavailable, "signed replay and projection checks from Genesis are missing")
	// A valid later Store statement and a normally recompiled base still depend on the cold snapshot's old
	// roles and admissions. They must not silently upgrade its lineage to independently replayed authority.
	publishCommunityStoreForFollower(t, network, holder)
	network.Fold(true)
	world.standing(cold, network)
	if !coldClient.State().OnChain(recentAnchor) {
		t.Fatal("the second refusal would not isolate the cold provenance check")
	}
	requireNoCommunityStoreFollowerTarget(t, cold, sidecar.ErrEvsStoreTargetProofUnavailable, "signed replay and projection checks from Genesis are missing")
}
