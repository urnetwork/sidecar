// The storage service's engines on a daemon (§5.4's SidecarConnectSettings.StorageEngines, D-CORE-21): evs and gkm,
// built over the ServiceHost the root's storage service filled for one held store, with the local write order as its
// Budget. This file is the one place the CLI links an engine (§4.4's exception for D-REPO-10, which check's layering
// rule names): evsservice's NewLocalEvs, with gkmservice.ShredGroup as its group shredding and dropverify.Verify as
// its format 2 drop verifier, as taskworker injects them for the hosted store, and gkmservice's NewLocalGkm over evs's
// verified gate cache. Each engine's revocation reader is the store's authenticator, which reads the store's log alone.
// Evs takes a local store's own routes, GET /evs/v1/store/objects and /evs/v1/store/object/<key> (§11.12's store row;
// EvsSettings.LocalStoreRoutes), by which an Owner's consented device exports the store from a snapshot this holder keeps
// for it (evsservice/store_objects.go and store_snapshot.go).

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/evsservice/dropverify"
	"github.com/urnetwork/sidecar/gkmservice"
)

// The revocation reader both engines take.
type urStorageRevocations interface {
	Check(ctx context.Context, principal *sidecar.Principal) error
}

// Builds a held store's evs and gkm. See the file header.
func urStorageEngines(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
	networkId, ok := sidecar.StorageHostNetworkId(host)
	if !ok {
		return nil, nil, errors.New("storage engines: the host is no storage service's")
	}
	revocations, ok := host.Authenticator.(urStorageRevocations)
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
	evs, err := evsservice.NewLocalEvs(ctx, host, urStorageEvsSettings(), evsservice.LocalEvsDeps{
		Revocations: revocations,
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return gkmservice.ShredGroup(ctx, host, cluster, repoId, final, nil)
		},
		DropVerifier: urStorageDropVerifier{},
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

// A held store's evs settings: the local defaults for the store's in-process state, NewLocalEvs's own, with a local
// store's own routes taken (see the file header).
func urStorageEvsSettings() *evsservice.LocalEvsHostSettings {
	settings := evsservice.LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	settings.Engine.LocalStoreRoutes = true
	return settings
}

// dropverify.Verify behind evsservice.DropVerifier, as taskworker injects it.
type urStorageDropVerifier struct{}

func (urStorageDropVerifier) Verify(ctx context.Context, request *evsservice.DropVerifyRequest) (*evsservice.DropVerifyResult, error) {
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
