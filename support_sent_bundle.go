//go:build !ios_extension && !sidecar_http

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

// Reads a retained bundle of the selected enrolled network through its already open keychain.
func (self *Sidecar) SupportSentBundleForNetwork(ctx context.Context, networkId Id, clientRef string) (*SupportLogBundleDocument, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if supportClientRefBytes(clientRef) == nil {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	scope, encoded, err := self.supportSentBundleScope(networkId)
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
	identity := record.identity
	if identity.NetworkId != networkId || identity.SidecarId != scope.identity.SidecarId ||
		identity.ClientId != scope.identity.ClientId || identity.Generation != scope.identity.Generation ||
		!bytes.Equal(identity.IdentityPublicKey, scope.identity.IdentityPublicKey) ||
		!bytes.Equal(identity.ClientPublicKey, scope.identity.ClientPublicKey) {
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
	current, encoded, scopeErr := self.supportSentBundleScope(networkId)
	clear(encoded)
	if scopeErr != nil || scope != current {
		return nil, ErrSupportUnavailable
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return document, err
}

// Captures the current committed enrollment and an open keychain without opening a cold one. The caller clears the
// returned identity bytes. File reads and identity decoding happen after these locks have been released.
func (self *Sidecar) supportSentBundleScope(networkId Id) (supportSentBundleScope, []byte, error) {
	instance := self.instance
	if instance == nil || self.ctx == nil || self.ctx.Err() != nil || networkId == (Id{}) || !self.enrollLock.TryLock() {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	defer self.enrollLock.Unlock()
	state, changed := instance.State()
	if state != SidecarInstanceOpen {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	identity := func() *SidecarIdentity {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.networkId == nil || *self.networkId != networkId || self.identity == nil ||
			self.identity.NetworkId != networkId || self.identity.Generation <= self.endedGeneration {
			return nil
		}
		return self.identity
	}()
	if identity == nil {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	opened, document := func() (*keychain, *sidecarStateDocument) {
		instance.stateLock.Lock()
		defer instance.stateLock.Unlock()
		return instance.networkIdKeychains[networkId], instance.document
	}()
	if opened == nil || document == nil {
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
	encoded, err := opened.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName)
	if err != nil {
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	}
	authorityChanges := func() uint64 {
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		return self.authorities.changes
	}()
	select {
	case <-changed:
		clear(encoded)
		return supportSentBundleScope{}, nil, ErrSupportUnavailable
	default:
	}
	return supportSentBundleScope{
		identity: identity, binding: binding, keychain: opened, instanceChanged: changed,
		authorityChanges: authorityChanges, identityHash: sha256.Sum256(encoded),
	}, encoded, nil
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
