//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"io"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A join's compact counterpart of socketListenerIdentities, guarded by passLock, or by the one caller that made it
// (storageJoinListedApart).
// The component owns one network. Changing it drops all previously checked bindings.
type storageJoinListCache struct {
	component        weak.Pointer[SocketComponent]
	networkId        Id
	kept             map[Id]storageJoinListIdentity
	stopExpiry       func() bool
	expiryGeneration uint64
}

// A valid identity response, including a revocation (no checked clients), and
// the time the original lookup expires. A failed lookup has no expiry.
type storageJoinListIdentity struct {
	checked *Blob
	until   time.Time
}

// Moves a still-current response into this scan, or checks a new one. The scan
// keeps failures too, so even a failed lookup runs only once across all pages.
func (self *storageJoinListCache) take(ctx context.Context, source storageJoinListSource, store SidecarStore,
	networkId, sidecarId Id, timeout time.Duration, now func() time.Time,
) storageJoinListIdentity {
	if previous, ok := self.kept[sidecarId]; ok {
		delete(self.kept, sidecarId)
		if now().Before(previous.until) {
			return previous
		}
		previous.close()
	}
	body, err := source.storageJoinListIdentity(ctx, sidecarId, store)
	if body != nil {
		defer body.Close()
	}
	if err != nil || body == nil {
		return storageJoinListIdentity{}
	}
	checked, err := readStorageJoinListIdentity(body, store, networkId, sidecarId)
	if err != nil {
		return storageJoinListIdentity{}
	}
	return storageJoinListIdentity{checked: checked, until: now().Add(timeout)}
}

// Keep at most one listing's worth of responses, preferring the current scan.
// Even a zero-timeout response stays readable through this scan's holder checks.
func (self *storageJoinListCache) keep(current map[Id]storageJoinListIdentity, limit int) {
	for id, identity := range current {
		if identity.checked == nil && identity.until.IsZero() {
			delete(current, id)
		}
	}
	for id, identity := range self.kept {
		if len(current) < limit {
			current[id] = identity
		} else {
			identity.close()
		}
	}
	self.kept = current
}

// Drop expired entries and find the earliest remaining deadline. Called
// before a scan or after the last holder check, when no keys are borrowed.
func (self *storageJoinListCache) expire(now time.Time) time.Time {
	var next time.Time
	for id, identity := range self.kept {
		if !now.Before(identity.until) {
			identity.close()
			delete(self.kept, id)
		} else if next.IsZero() || identity.until.Before(next) {
			next = identity.until
		}
	}
	return next
}

// A pass owns its borrowed identity keys. Invalidate a timer that has
// already fired but is still waiting to take passLock.
func (self *storageJoinListCache) stopTimer() {
	if self.stopExpiry != nil {
		self.stopExpiry()
		self.stopExpiry = nil
		self.expiryGeneration++
	}
}

// Between passes, reap sealed scratch on the same socket clock that timed
// the lookup, even if the next list or foreground wake is much later.
// Called with passLock held and the previous timer stopped or consumed.
func (self *storageJoin) armListIdentityExpiry() {
	cache := &self.listIdentities
	if len(cache.kept) == 0 {
		return
	}
	component := cache.component.Value()
	if component == nil {
		cache.close()
		return
	}
	next := cache.expire(component.clock.Now())
	if len(cache.kept) == 0 {
		return
	}
	generation := cache.expiryGeneration
	reap := func() {
		defer self.passLock.Unlock()
		if cache.expiryGeneration != generation {
			return
		}
		cache.stopExpiry = nil
		self.armListIdentityExpiry()
	}
	cache.stopExpiry = ClockAfterFuncAtAsync(component.clock, next, func() {
		// A fake clock fires future timers on the goroutine advancing it.
		// A pass can need that same clock to finish borrowing its keys.
		if self.passLock.TryLock() {
			reap()
			return
		}
		go func() {
			self.passLock.Lock()
			reap()
		}()
	})
}

// Releases all checked identities when the join stops listing this network.
func (self *storageJoinListCache) close() {
	self.stopTimer()
	for _, identity := range self.kept {
		identity.close()
	}
	self.kept = nil
}

// Releases a checked identity's scratch, if any.
func (self storageJoinListIdentity) close() {
	if self.checked != nil {
		self.checked.Close()
	}
}

// Reads an identity reply and keeps its checked client IDs, under one identity key, in sealed scratch.
func readStorageJoinListIdentity(source BlobSource, store SidecarStore, networkId, sidecarId Id) (*Blob, error) {
	wire := openStorageJoinListWire(source)
	defer wire.input.Close()
	var binding, history BlobSource
	var key []byte
	var status, algorithm string
	var repliedId *Id
	fields := []string{"browser_admission", "sidecar_id", "identity_public_key", "identity_alg", "status", "binding", "bindings"}
	err := wire.readFields(fields, func(field string) (err error) {
		switch field {
		case "browser_admission":
			err = wire.skipText()
		case "sidecar_id":
			err = wire.readID(&repliedId)
		case "identity_public_key":
			key, _, err = wire.readBytes(bridge.SigningPublicKeyByteCount)
		case "identity_alg":
			err = wire.readText(&algorithm, sidecarApiMaxCodeByteCount)
		case "status":
			err = wire.readText(&status, sidecarApiMaxCodeByteCount)
		case "binding":
			binding, err = wire.section(wire.SkipValue)
		case "bindings":
			history, err = wire.section(wire.SkipValue)
		default:
			err = wire.SkipValue()
		}
		return err
	})
	if err == nil {
		err = wire.End()
	}
	if err != nil {
		return nil, err
	}
	if (repliedId != nil && *repliedId != sidecarId) || len(key) != bridge.SigningPublicKeyByteCount ||
		algorithm == "" || status == "" {
		return nil, ErrSidecarApiReply
	}
	if status == "revoked" {
		return nil, nil
	}
	return writeBlob(store, NewBlobBudget(0), func(writer *BlobWriter) error {
		if _, err := writer.Write(key); err != nil {
			return err
		}
		if err := writeStorageJoinListClientIds(writer, binding, networkId, sidecarId, key, false); err != nil {
			return err
		}
		return writeStorageJoinListClientIds(writer, history, networkId, sidecarId, key, true)
	})
}

// Checks each original binding under the identity reply's key and the scan's network.
func writeStorageJoinListClientIds(destination io.Writer, source BlobSource, networkId, sidecarId Id, key []byte, array bool) error {
	if source == nil {
		return nil
	}
	wire := openStorageJoinListWire(source)
	defer wire.input.Close()
	// socketListenerBinding uses VerifySidecarIdentityBinding's default bound.
	limit := DefaultSidecarIdentityBindingSettings().MaxByteCount
	readBinding := func() error {
		original, _, err := wire.readBytes(limit)
		if err != nil {
			return err
		}
		if binding := socketListenerBinding(original, networkId, sidecarId, key); binding != nil {
			_, err = destination.Write(binding.ClientId[:])
		}
		return err
	}
	var err error
	if array {
		err = wire.ReadArray(readBinding)
	} else {
		err = readBinding()
	}
	if err != nil {
		return err
	}
	return wire.End()
}

// Resolves a listener client against the checked bindings kept for one sidecar during this scan.
func storageJoinListIdentityKey(identity *Blob, clientId Id) ([]byte, error) {
	if identity == nil {
		return nil, nil
	}
	input := identity.Reader()
	defer input.Close()
	key := make([]byte, bridge.SigningPublicKeyByteCount)
	if _, err := io.ReadFull(input, key); err != nil {
		return nil, err
	}
	var current Id
	for {
		_, err := io.ReadFull(input, current[:])
		switch {
		case err == io.EOF:
			return nil, nil
		case err != nil:
			return nil, err
		case current == clientId:
			return key, nil
		}
	}
}
