//go:build !ios_extension && !sidecar_http

// Where the reopening of an enclave's disk meets the storage's move into an enclave and out of it (owner decision 1620;
// enclave_store_arrive.go). Each side sets what the other calls, as its file is built. A storage that is moving into an
// enclave is held at its old holder while the enclave restarts once, so that the restart is proven before anything
// depends on it. The disk that nobody finished such a move for opens to nobody: without the functions a log that is still
// arriving is refused.
package sidecar

import (
	"context"
)

// Set by the move.
var (
	// Where log stands on this disk: one of the enclaveStoreStanding* values.
	enclaveStoreStandingOf func(ctx context.Context, log *ConfigSequencer, networkId Id) (string, error)
	// Lets a log that waits for its restart take entries, right before the reopening's are written. Again it does nothing.
	enclaveStoreFinishRestart func(ctx context.Context, log *ConfigSequencer, networkId Id) error
	// The old holder's yes to the restart of enclaveId's enclave, asked right before an Owner's device signs: from then on
	// it doesn't go on with the storage by itself. Nil at once where no move waits.
	enclaveStoreAllowRestart func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error
	// Whether a move into enclaveId's enclave stands and the old holder still has everything, so that a delete of the
	// machine loses nothing of the network's.
	enclaveStoreMoveWaits func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error)
	// Whether the storage left enclaveId's enclave and a part of it is still on that disk alone: its log is at the new
	// holder, and the rest is fetched from there. The enclave restarts then as any other, by the log that goes on, and a
	// delete of the machine loses that part.
	enclaveStoreLeaves func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error)
	// Says that enclaveId's machine and its disk are deleted, so that its log can't go on there.
	enclaveStoreGone func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error
)

// Set by the reopening, nil in a build that starts no machine in a cloud.
var (
	// Keeps the enclave's stack record on this device before the storage moves into it (CloudWizard.KeepEnclaveHolder).
	KeepEnclaveHolder func(ctx context.Context, sidecar *Sidecar, stackId Id) error
	// Starts the enclave again for its restart, in the background. The storage opens with the person's own unlock, which
	// this never stands for: CloudWizard.EnclaveStore says when it waits for it. One that the storage leaves starts in the
	// ordinary way, let in by the log at the new holder.
	ReopenEnclaveStore func(ctx context.Context, sidecar *Sidecar, stackId Id) error
	// The stack of the enclave whose every start is admitted with tagId (EnclaveIdTagAtom), which is all that a log says of
	// it. False where this device can't see one of the person's.
	enclaveHolderStackOf func(ctx context.Context, sidecar *Sidecar, tagId Id) (Id, bool, error)
)

// The standings that a reopening goes with: the store is this enclave's, or has arrived and waits for its one restart.
const (
	enclaveStoreStandingHolds    = "holds"
	enclaveStoreStandingRestarts = "restarts"
)
