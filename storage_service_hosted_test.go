//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A log's reads that answer as api does before it has the log.
type logNotHostedReader struct{}

func (logNotHostedReader) ReadConfigProjection(context.Context, uint64) (*sidecar.ConfigProjection, error) {
	return nil, &sidecar.SidecarApiError{Route: "GET /network/config/projection", Status: http.StatusConflict, Code: "local_store"}
}

// What is left of a network's storage on the device is judged by the log at the hosted store: a device removed there
// loses the rest here, and once that log wasn't read for a while the store serves its own device alone.
func TestStorageUpgradeRemovedDeviceLosesTheRestAtHome(t *testing.T) {
	world, service, _, log := openStorageServiceGateWorld(t, &storageServiceGateSource{})
	ctx := t.Context()
	if err := log.Start(sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}); err != nil {
		t.Fatal(err)
	}
	post := func(holder *sidecar.ConfigSequencer, signedType bridge.SignedType, body proto.Message) {
		t.Helper()
		pin, err := holder.AppendStatement(ctx, world.networkId, log.SignAsOwner(signedType, body))
		if err != nil {
			t.Fatalf("%s: %v", signedType, err)
		}
		log.SetTip(pin)
	}
	peer := func() *sidecar.StoragePeer {
		sidecarId := sidecar.NewId()
		key := bridge.TestSigningKey("hosted follow " + sidecarId.String()).PublicKey()
		post(service.ConfigSequencer(), bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header: log.Header(), NetworkId: world.networkId.Bytes(), MemberId: log.OwnerMemberId().Bytes(),
			SidecarId: sidecarId.Bytes(), IdentityPublicKey: key, IdentityAlg: "mldsa65-ed25519",
		})
		return &sidecar.StoragePeer{NetworkId: world.networkId, ClientId: sidecar.NewId(), SidecarId: sidecarId, IdentityPublicKey: key}
	}
	removed, staying := peer(), peer()
	served := func(when string, peer *sidecar.StoragePeer, want int) {
		t.Helper()
		if status, _ := storageServiceTestDo(t, storageServiceTestClient(service, peer), "GET", "/evs/v1/what", nil, nil); status != want {
			t.Fatalf("%s: %d, want %d", when, status, want)
		}
	}
	served("before the move", removed, http.StatusOK)
	post(service.ConfigSequencer(), bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: log.Header(), SidecarId: log.OwnerSidecarId().Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED,
	})

	tip, err := service.ConfigSequencer().Tip(ctx, world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	moveId := sidecar.NewId()
	if err := service.StopLogForHosted(ctx, log.OwnerSidecarId(), moveId, tip); err != nil {
		t.Fatal(err)
	}
	if id, moved, err := service.HostedLogMove(ctx); err != nil || !moved || id != moveId {
		t.Fatalf("the move the log went by: %s %t %v", id, moved, err)
	}
	served("after the stop", removed, http.StatusOK)

	cluster, err := sidecartest.NewFakeBlobs(log.Clock(), nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	hosted := sidecartest.NewConfigLogFixtureSequencer(log.Clock(), cluster, nil, nil)
	pushes := func(_ context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error) {
		return log.ConfigPushes(after, base.GetConfigVersion()), nil
	}
	follow := func(source sidecar.ConfigProjectionReader) {
		t.Helper()
		if err := service.FollowHostedLog(ctx, &sidecar.ConfigLogFollowArgs{Source: source, Floor: tip, ConfigPushes: pushes}); err != nil {
			t.Fatal(err)
		}
	}
	// the hosted store has no log yet: this store's own is the newest there is
	log.Clock().Advance(4 * time.Minute)
	follow(logNotHostedReader{})
	log.Clock().Advance(4 * time.Minute)
	served("before the adoption", removed, http.StatusOK)

	whole, err := service.ConfigSequencer().Read(ctx, world.networkId, 0)
	if err != nil {
		t.Fatal(err)
	}
	state, err := service.ConfigSequencer().State(ctx, world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	run, err := sidecar.VerifyConfigHandoff(whole.SignedGenesis, whole.Entries, whole.Rows, log.ConfigPushes(0, state.Base().GetConfigVersion()))
	if err != nil {
		t.Fatal(err)
	}
	if err := hosted.WriteRun(ctx, world.networkId, run); err != nil {
		t.Fatal(err)
	}
	post(hosted, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: log.Header(), SidecarId: removed.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	follow(logHostedReader{hosted: hosted, networkId: world.networkId})
	served("removed at the hosted store", removed, http.StatusForbidden)
	served("a device that stands there", staying, http.StatusOK)

	log.Clock().Advance(6 * time.Minute)
	served("with the hosted log not read for six minutes", staying, http.StatusServiceUnavailable)
	served("this device", world.ownPeer(), http.StatusOK)
	follow(logHostedReader{hosted: hosted, networkId: world.networkId})
	served("once it was read again", staying, http.StatusOK)
}
