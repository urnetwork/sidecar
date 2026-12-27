//go:build !ios_extension && !sidecar_http

// Where the reopening of an enclave's disk meets the storage's move into an enclave and out of it (owner decision 1620;
// enclave_store_arrive.go). Each side sets what the other calls, as its file is built. A storage that is moving into an
// enclave is held at its old holder while the enclave restarts once, so that the restart is proven before anything
// depends on it. The disk that nobody finished such a move for opens to nobody: without the functions a log that is still
// arriving is refused.
package sidecar

import (
	"context"
	"time"
)

// Set by the move.
var (
	// Where log stands on this disk: one of the enclaveStoreStanding* values.
	enclaveStoreStandingOf func(ctx context.Context, log *ConfigSequencer, networkId Id) (string, error)
	// Lets a log that waits for its restart take entries, right before the reopening's are written. Again it does nothing.
	enclaveStoreFinishRestart func(ctx context.Context, log *ConfigSequencer, networkId Id) error
	// The old holder's yes to opening, the restart of enclaveId's enclave, asked right before an Owner's device signs: from
	// then on it doesn't go on with the storage by itself. Nil at once where no move waits.
	enclaveStoreAllowRestart func(ctx context.Context, sidecar *Sidecar, enclaveId Id, opening *StorageEnclaveOpening) error
	// Whether a move into enclaveId's enclave stands and the old holder still has everything, so that a delete of the
	// machine loses nothing of the network's.
	enclaveStoreMoveWaits func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error)
	// Whether the storage left enclaveId's enclave and a part of it is still on that disk alone: its log is at the new
	// holder, and the rest is fetched from there. The enclave restarts then as any other, by the log that goes on, and a
	// delete of the machine loses that part.
	enclaveStoreLeaves func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error)
	// Says that enclaveId's machine and its disk are deleted, so that its log can't go on there.
	enclaveStoreGone func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error
	// Until when a signed yes may still open the disk of an enclave that a move waits for, zero for none.
	enclaveStoreOpensUntil func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (time.Time, error)
	// Says that enclaveId's machine is gone by the person's word alone, where nobody can look (storage_push_enclave_lost.go).
	// ErrStorageEnclaveOpens until enclaveStoreOpensUntil.
	enclaveStoreLost func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error
)

// Set by the reopening, nil in a build that starts no machine in a cloud.
var (
	// Keeps the enclave's stack record on this device before the storage moves into it (CloudWizard.KeepEnclaveHolder).
	KeepEnclaveHolder func(ctx context.Context, sidecar *Sidecar, stackId Id) error
	// Starts the enclave again for its restart, in the background. The storage opens with the person's own unlock, which
	// this never stands for: CloudWizard.EnclaveStore says when it waits for it. One that the storage leaves starts in the
	// ordinary way, let in by the log at the new holder.
	ReopenEnclaveStore func(ctx context.Context, sidecar *Sidecar, stackId Id) error
	// The stack of the enclave that the log names by tagId (EnclaveIdTagAtom), false where this device can't see one of the
	// person's.
	enclaveHolderStackOf func(ctx context.Context, sidecar *Sidecar, tagId Id) (Id, bool, error)
	// Until when the enclave whose start sidecarId is can open the network's storage, for the words before the person's yes
	// to a move there (enclave_store_reopen_end.go). Nil where this device can't see it among the person's.
	EnclaveStoreEndOf func(ctx context.Context, sidecar *Sidecar, sidecarId Id) (*EnclaveStoreEnd, error)
)

// The last day of an enclave as the network's storage.
type EnclaveStoreEnd struct {
	// What runs on it is allowed until then, ms since the epoch, 0 where nothing says. Where nothing renews it, a day less, so
	// that the storage is still there all through the date that this is told as.
	AtMs int64
	// Whether a yes of the person's brings it to a newer image, before that day or after. Where it doesn't, the storage has
	// to be moved out by then, or it is lost for good.
	Renews bool
	// When no start of its image is allowed any more, 0 where this device can't tell.
	imageEndsMs int64
}

// The standings that a reopening goes with: the store is this enclave's, or has arrived and waits for its one restart.
const (
	enclaveStoreStandingHolds    = "holds"
	enclaveStoreStandingRestarts = "restarts"
)
