//go:build !ios_extension && !sidecar_http

// A vault merge's bindings over evs, for a seam that brings none (RecordVaultMergeSeam.Bind): the record streams of each
// repo of the merge's args through that repo's own client, and the state that client verifies. The destination's
// identity drives the merge and signs its EvsMoved. The waiting deposits, the pushes' journals and the scratch of both
// are in the mover's sealed store, so a merge after a restart finds them.

package sidecar

import (
	"context"
	"fmt"
)

// A seam over the clients of args' two repos.
func recordVaultMergeEvsSeam(args *StorageMergeArgs) (*RecordVaultMergeSeam, error) {
	client := args.Destination.client
	if client == nil || args.Source.client == nil || client.args.Identity == nil || client.args.Sign == nil {
		return nil, fmt.Errorf("a store without a client of this device's")
	}
	identity := client.args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("this device has no identity in the destination")
	}
	return &RecordVaultMergeSeam{SidecarId: identity.SidecarId, Sign: EvsMovedSign(client.args.Sign), Bind: bindRecordVaultMergeEvs}, nil
}

// See the file header.
func bindRecordVaultMergeEvs(ctx context.Context, args *StorageMergeArgs) (*RecordVaultMergeBinding, error) {
	bind := func(repo *EvsRepo, name string) (*RecordEvsStreams, func() RecordAuthView, error) {
		store, err := args.Store.Directory(name, "")
		if err != nil {
			return nil, nil, err
		}
		streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: repo.client, Store: store})
		if err != nil {
			return nil, nil, err
		}
		return streams, func() RecordAuthView {
			if state := recordMergeConfigState(repo.client); state != nil {
				return newConfigRecordAuth(state, repo.client.clock.Now())
			}
			return nil
		}, nil
	}
	source, sourceAuth, err := bind(args.Source, "record-merge-source")
	if err != nil {
		return nil, err
	}
	destination, destinationAuth, err := bind(args.Destination, "record-merge-destination")
	if err != nil {
		return nil, err
	}
	sourceState := recordMergeConfigState(args.Source.client)
	if sourceState == nil {
		return nil, fmt.Errorf("no verified state of the source's log")
	}
	return &RecordVaultMergeBinding{
		Source: source, SourceAuth: sourceAuth, Destination: destination, DestinationAuth: destinationAuth,
		SourceGenesisSha256: sourceState.GenesisSha256(),
	}, nil
}

// The state a client verifies, nil while it has none.
func recordMergeConfigState(client *EvsClient) *ConfigState {
	view, err := client.verifier.config()
	if err != nil {
		return nil
	}
	state, _ := view.(*ConfigState)
	return state
}
