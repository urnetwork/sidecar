// What the root package asks of a device's own key client by its shape, in one place (§10.14).

//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// All of it, beside GkmClient. An asker takes a client that lacks a method for one with nothing to do, and says
// nothing: so each client that stands for the device's GkmGroupClient names this interface in a var _ line, and the
// method that a new question needs is added here first.
type GkmDeviceClient interface {
	GkmClient
	GkmStatementSealer
	GkmGroupDrafter
	GkmConfigJoiner
	GkmGenerationReader
	GkmMovedKeys
	GkmLogForgetter
	forwardingSetupGkm
	storageGroupFormer
	HeldElsewhere(ctx context.Context, repoId Id, without Id) (bool, error)
	HandOnRepoKey(ctx context.Context, repoId Id) (bool, error)
}

var (
	_ GkmDeviceClient = (*GkmGroupClient)(nil)
	_ GkmDeviceClient = (*memberReplicaKeys)(nil)
	_ GkmDeviceClient = (*networkRecovery)(nil)
)
