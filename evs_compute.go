//go:build !ios_extension

// The device price check on a hosted push, before the first upload.
// Retokens, new push ids and head changes share the first check. The
// service still enforces its current reserve on every request.
package sidecar

import (
	"context"
	"math"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// A hosted write can report a storage refusal on any EVS transport.
// Only a device with a compute client can show the offer.
const ComputeActionStorage = "storage"

// Held by legs with the network compute client.
type evsComputeHost interface {
	checkHostedStorage(ctx context.Context, addedBytes int64) error
	ComputeNeeded(action string)
}

// The EVS generation only uses the matching network's client, never a
// local island or a different sidecar selected later by a surface.
func (self *EvsClient) hostedCompute() evsComputeHost {
	self.stateLock.Lock()
	host := self.effectLookupSidecar
	self.stateLock.Unlock()
	if host == nil || !self.ReachesHostedStore() {
		return nil
	}
	compute, _ := any(host).(evsComputeHost)
	return compute
}

// The write's check and prompt survive a rebuild. Parallel PUTs can be
// refused independently, but raise one event.
type evsStorageCheck struct {
	checked sync.Once
	refused sync.Once
	err     error
}

// The active write's estimate, shared through the planner and uploader.
type evsStorageCheckKey struct{}

// A new operation starts with no estimate or refusal.
func evsStorageWriteContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, evsStorageCheckKey{}, &evsStorageCheck{})
}

// Where a write made at a command's own terminal shows its estimate, beside the event the apps read.
type evsStorageShowKey struct{}

// Writes under the context show their estimate's words through show, each write once.
func evsStorageShowContext(ctx context.Context, show func(text string)) context.Context {
	return context.WithValue(ctx, evsStorageShowKey{}, show)
}

// A caller sending an already sealed push may have no outer planner.
func evsStorageCheckOf(ctx context.Context) *evsStorageCheck {
	if check, _ := ctx.Value(evsStorageCheckKey{}).(*evsStorageCheck); check != nil {
		return check
	}
	return &evsStorageCheck{}
}

// Sealed segments include history and the new records in diffs. Kept
// locators add no bytes. Metadata and maintenance add no reserve here.
func (self *evsStorageCheck) beforeUpload(ctx context.Context, host evsComputeHost, sealed *EvsSealedWrite) error {
	const changes = uint32(protocol.EvsPushFlag_EVS_PUSH_FORCE | protocol.EvsPushFlag_EVS_PUSH_IMMUTABLE | protocol.EvsPushFlag_EVS_PUSH_BASE)
	if host == nil || sealed.Plan.Flags&^changes != 0 || len(sealed.Segments) == 0 {
		return nil
	}
	self.checked.Do(func() {
		var added int64
		for _, segment := range sealed.Segments {
			if segment.PaddedSize > uint64(math.MaxInt64-added) {
				added = math.MaxInt64
				break
			}
			added += int64(segment.PaddedSize)
		}
		self.err = host.checkHostedStorage(ctx, added)
		if refusal, ok := EvsErrorOf(self.err); ok {
			self.notice(host, refusal)
		}
	})
	return self.err
}

// Both a forecast shortage and a service refusal reach the same prompt.
func (self *evsStorageCheck) notice(host evsComputeHost, refusal *EvsError) {
	if host != nil && refusal.computeBalance() {
		self.refused.Do(func() { host.ComputeNeeded(ComputeActionStorage) })
	}
}
