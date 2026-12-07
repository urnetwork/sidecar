//go:build !ios_extension && !sidecar_http

// Reads a retained Support bundle from the selected network's open store and checks the enrollment before release.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
)

// The enrolled network, open keychain and authorization observations used by one retained bundle read.
type supportSentBundleScope struct {
	identity         *SidecarIdentity
	binding          SidecarNetworkRecord
	keychain         *keychain
	instanceChanged  <-chan struct{}
	authorityChanges uint64
	identityHash     [sha256.Size]byte
}

// Compares the immutable fields of a binding, allowing an equivalent identity copy from ordinary reconciliation.
func sameSupportSentBundleIdentity(a, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.NetworkId == b.NetworkId && a.SidecarId == b.SidecarId && a.ClientId == b.ClientId &&
		a.Generation == b.Generation && bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey) && bytes.Equal(a.ClientPublicKey, b.ClientPublicKey)
}

// Checks that both observations describe the same open store, enrollment and authority.
func (self supportSentBundleScope) matches(other supportSentBundleScope) bool {
	return self.binding == other.binding && self.keychain == other.keychain && self.instanceChanged == other.instanceChanged &&
		self.authorityChanges == other.authorityChanges && self.identityHash == other.identityHash &&
		sameSupportSentBundleIdentity(self.identity, other.identity)
}

// Reads a retained bundle of the selected enrolled network through its already open keychain.
func (self *Sidecar) SupportSentBundleForNetwork(ctx context.Context, networkId Id, clientRef string) (*SupportLogBundleDocument, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if supportClientRefBytes(clientRef) == nil {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	scope, encoded, err := self.supportSentBundleScope(networkId, nil)
	if err != nil {
		return nil, err
	}
	// The decoder can invoke a test hook. It reads the captured bytes outside the scope's locks.
	record, err := decodeSidecarIdentityRecord(encoded)
	clear(encoded)
	if err != nil {
		return nil, ErrSupportUnavailable
	}
	record.keys.erase()
	if !sameSupportSentBundleIdentity(record.identity, scope.identity) {
		return nil, ErrSupportUnavailable
	}
	client, err := self.Support()
	if err != nil {
		return nil, ErrSupportUnavailable
	}
	var document *SupportLogBundleDocument
	compressed, err := client.sentBundleInScope(scope, clientRef)
	if err == nil {
		document, err = SupportLogBundleOpen(compressed, DefaultSupportSettings().BundleMaxByteCount*16)
	}
	clear(compressed)
	if _, _, scopeErr := self.supportSentBundleScope(networkId, &scope); scopeErr != nil {
		return nil, ErrSupportUnavailable
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return document, err
}

// Captures or rechecks the enrolled binding and already open keychain under the same locks. Only the initial
// capture returns identity bytes for the caller to decode and clear outside the locks.
func (self *Sidecar) supportSentBundleScope(networkId Id, prior *supportSentBundleScope) (supportSentBundleScope, []byte, error) {
	instance := self.instance
	if instance == nil || instance.ctx == nil || self.ctx == nil || networkId == (Id{}) || !self.enrollLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer self.enrollLock.Unlock()
	// A write can reach the backend before its new network row or keychain records are published in memory.
	if !instance.operationLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer instance.operationLock.Unlock()
	state, changed := instance.State()
	if state != SidecarInstanceOpen || !instance.stateLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	opened, document := instance.networkIdKeychains[networkId], instance.document
	instance.stateLock.Unlock()
	if opened == nil || document == nil || !opened.persistLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer opened.persistLock.Unlock()
	if !opened.stateLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer opened.stateLock.Unlock()
	encoded, ok := opened.records[sidecarCoreSecretsNamespace+"/"+sidecarIdentityRecordName]
	if opened.closed || !ok || !self.stateLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer self.stateLock.Unlock()
	identity := self.identity
	if self.closed || self.lifecycle.state == SidecarStateRevoked || self.networkId == nil || *self.networkId != networkId ||
		identity == nil || identity.NetworkId != networkId || identity.Generation <= self.endedGeneration {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	var binding SidecarNetworkRecord
	for _, record := range document.NetworkRecords {
		if record.NetworkId == networkId {
			binding = record
			break
		}
	}
	if binding.NetworkId != networkId || binding.ReplaceRequired || binding.SidecarId != identity.SidecarId ||
		binding.ClientId != identity.ClientId || (binding.Generation != 0 && binding.Generation != identity.Generation) {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	if !self.authorities.stateLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer self.authorities.stateLock.Unlock()
	if self.ctx.Err() != nil || instance.ctx.Err() != nil {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	select {
	case <-changed:
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	default:
	}
	scope := supportSentBundleScope{
		identity: identity, binding: binding, keychain: opened, instanceChanged: changed,
		authorityChanges: self.authorities.changes, identityHash: sha256.Sum256(encoded),
	}
	if prior != nil {
		if !scope.matches(*prior) {
			return supportSentBundleScope{}, nil, ErrSupportUnavailable
		}
		return scope, nil, nil
	}
	return scope, bytes.Clone(encoded), nil
}

// Opens a bounded Support read on the captured keychain and its Support directory.
func (self supportSentBundleScope) open(name string) (io.ReadCloser, error) {
	store := sealedStore{directory: supportStoreName}
	path, err := store.networkPath(name)
	if err != nil {
		return nil, err
	}
	return self.keychain.openSealed(supportStoreName, path)
}

// Reads the descriptor and attachment from the same keychain while holding the outbox's store lock.
func (self *SupportClient) sentBundleInScope(scope supportSentBundleScope, clientRef string) ([]byte, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	item, err := self.readOutboxItem(clientRef, scope.open)
	if err != nil || !item.Logs {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	compressed, err := self.readOutboxAttachment(clientRef, 0, scope.open)
	if err != nil {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	return compressed, nil
}
