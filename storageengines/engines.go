// Package storageengines builds the engines of a store that a device holds (§5.4's SidecarConnectSettings.StorageEngines,
// D-CORE-21, D-REPO-10): evs and gkm, over the ServiceHost that the root's storage service filled for one store, with
// the local write order as its Budget. ur's daemon, the apps' Sidecar on a phone and ur.io's page Worker all take them
// from here, so a store runs the same code whichever device holds it (owner decision 816). It is the one client package
// that links an engine (§4.4, check's layering rule); the iOS forwarding extension and the HTTP-only Worker don't link it.
//
// Evs is evsservice's NewLocalEvs, with gkmservice.ShredGroup as its group shredding and dropverify.Verify as its format
// 2 drop verifier, as taskworker injects them for the hosted store; gkm is gkmservice's NewLocalGkm over evs's verified
// gate cache. Each engine's revocation reader is the store's authenticator, which reads the store's log alone. Evs takes
// a local store's own routes, GET /evs/v1/store/objects and /evs/v1/store/object/<key> (§11.12's store row;
// EvsSettings.LocalStoreRoutes), by which an Owner's consented device exports the store from a snapshot this holder keeps
// for it (evsservice/store_objects.go and store_snapshot.go).
package storageengines

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/evsservice/dropverify"
	"github.com/urnetwork/sidecar/gkmservice"
)

// A program that has the engines keeps its stores itself.
func init() {
	sidecar.LinkStorageService()
}

// The revocation reader both engines take.
type revocationReader interface {
	Check(ctx context.Context, principal *sidecar.Principal) error
}

// The engines for a host whose storage settings are settings, nil for this build's own defaults: evs's caches are sized
// from MemoryByteCount, which is 64 MiB on a daemon and 4 MiB on a phone and in a browser.
func New(settings *sidecar.SidecarStorageSettings) sidecar.SidecarStorageEngines {
	if settings == nil {
		settings = sidecar.DefaultSidecarStorageSettings()
	}
	memoryByteCount := settings.MemoryByteCount
	return func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
		return open(host, memoryByteCount)
	}
}

// Builds a held store's evs and gkm.
func open(host *sidecar.ServiceHost, memoryByteCount int64) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
	networkId, ok := sidecar.StorageHostNetworkId(host)
	if !ok {
		return nil, nil, errors.New("storage engines: the host is no storage service's")
	}
	revocations, ok := host.Authenticator.(revocationReader)
	if !ok {
		return nil, nil, errors.New("storage engines: the host's authenticator reads no revocations")
	}
	if host.Budget == nil {
		budget, err := evsservice.NewLocalWriteOrder(host.Clock, nil)
		if err != nil {
			return nil, nil, err
		}
		host.Budget = budget
	}
	ctx := context.Background()
	evs, err := evsservice.NewLocalEvs(ctx, host, evsSettings(memoryByteCount), evsservice.LocalEvsDeps{
		Revocations: revocations,
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return gkmservice.ShredGroup(ctx, host, cluster, repoId, final, nil)
		},
		DropVerifier: dropVerifier{},
		NetworkId:    networkId,
		StoreHold: func(ctx context.Context) (evsservice.StoreSnapshotHold, error) {
			hold, err := sidecar.StorageHostHoldExport(ctx, host)
			if err != nil {
				return nil, err
			}
			return hold, nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	gkm, err := gkmservice.NewLocalGkm(ctx, host, nil, gkmservice.LocalGkmDeps{
		NetworkId: networkId, Gate: evs.GateCache(), Revocations: revocations,
	})
	if err != nil {
		evs.Close()
		return nil, nil, err
	}
	return evs, gkm, nil
}

// A held store's evs settings: the local ones for memoryByteCount, with a local store's own routes taken.
func evsSettings(memoryByteCount int64) *evsservice.LocalEvsHostSettings {
	settings := evsservice.LocalEvsSettings(memoryByteCount)
	settings.Engine.LocalStoreRoutes = true
	return settings
}

// dropverify.Verify behind evsservice.DropVerifier, as taskworker injects it.
type dropVerifier struct{}

func (dropVerifier) Verify(ctx context.Context, request *evsservice.DropVerifyRequest) (*evsservice.DropVerifyResult, error) {
	drops := make([]*dropverify.Drop, 0, len(request.Drops))
	for _, drop := range request.Drops {
		drops = append(drops, &dropverify.Drop{DropId: drop.DropId, RefId: drop.RefId, Version: drop.Version})
	}
	var executed func(dropId sidecar.Id) bool
	if request.Liveness != nil {
		executed = request.Liveness.Executed
	}
	result, err := dropverify.Verify(ctx, &dropverify.Request{
		Cluster: request.Cluster, SegmentCluster: request.SegmentCluster, RepoId: request.RepoId, JobId: request.JobId,
		Round: request.Round, Marked: request.Marked, Since: request.Since, Drops: drops,
		Executed: executed, LockStanding: request.LockStanding, Pace: request.Pace,
	})
	if err != nil {
		return nil, err
	}
	lateMarks := make([]evsservice.DropScanId, 0, len(result.LateMarks))
	for _, id := range result.LateMarks {
		lateMarks = append(lateMarks, evsservice.DropScanId{Id: id.Id, Kind: evsservice.DropIdKind(id.Kind)})
	}
	return &evsservice.DropVerifyResult{
		Snapshot: result.Snapshot, Disagree: result.Disagree, Detail: result.Detail, LateMarks: lateMarks,
		Cancelled: result.Cancelled, Locked: result.Locked, ScanByteCount: result.ScanByteCount,
	}, nil
}
