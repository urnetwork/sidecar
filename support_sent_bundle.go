//go:build !ios_extension && !sidecar_http

// The support store's scope: one enrolled network's open keychain, its committed network row, the running identity
// and the authority's change count, captured together and checked again once a read is done, so what the read took
// came from the one store of the one enrollment the scope names and no other (the first review's hold on 2b6873fb).
// Its reads and writes go through the captured keychain alone, never through a store resolved again.
//
// The scope takes its locks with TryLock and refuses rather than waits, as the calendar's link read does: an
// enrollment, pairing or logout under way, or a keychain or document write not yet published in memory, refuses. A
// refusal of that kind, and a recheck that finds the scope changed during the read, is errSupportScopeBusy; a change
// is errSupportScopeMoved too. A page, read mark or write (support_reading.go) tries a busy scope again before taking
// it, keeps that scope once admitted, and tries its later checks again only for a lock held, never for a scope moved.
//
// Here too the sent bundle's read (§28.7): a retained bundle of the selected network, read once, its descriptor and
// attachment from the same keychain, released only once the scope still holds. It tries a held lock again as a page
// does, a bounded count of times with nothing held between them, and never reads past a change of the enrollment.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// What a scope answers while a step holding one of its locks is under way, or when what it captured changed during the
// read: worth another attempt, unlike a refusal that is ErrSupportUnavailable alone.
var errSupportScopeBusy = fmt.Errorf("%w: its store is changing", ErrSupportUnavailable)

// What a recheck answers when the scope it was given is no longer the one its locks find: errSupportScopeBusy to a
// capture, which looks again, and ErrSupportBusy to an operation that already uses the scope.
var errSupportScopeMoved = fmt.Errorf("%w: it moved", errSupportScopeBusy)

// The enrolled network, open keychain and authorization observations one support read or write is bound to.
type supportStoreScope struct {
	identity         *SidecarIdentity
	binding          SidecarNetworkRecord
	keychain         *keychain
	instanceChanged  <-chan struct{}
	authorityChanges uint64
	identityHash     [sha256.Size]byte
}

// Compares the immutable fields of a binding, allowing an equivalent identity copy from ordinary reconciliation.
func sameSupportScopeIdentity(a, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.NetworkId == b.NetworkId && a.SidecarId == b.SidecarId && a.ClientId == b.ClientId &&
		a.Generation == b.Generation && bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey) && bytes.Equal(a.ClientPublicKey, b.ClientPublicKey)
}

// Checks that both observations describe the same open store, enrollment and authority.
func (self supportStoreScope) matches(other supportStoreScope) bool {
	return self.binding == other.binding && self.keychain == other.keychain && self.instanceChanged == other.instanceChanged &&
		self.authorityChanges == other.authorityChanges && self.identityHash == other.identityHash &&
		sameSupportScopeIdentity(self.identity, other.identity)
}

// Reads a retained bundle of the selected enrolled network through its already open keychain, once. clientRef is taken in
// both forms, as SentBundle takes it.
func (self *Sidecar) SupportSentBundleForNetwork(ctx context.Context, networkId Id, clientRef string) (*SupportLogBundleDocument, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clientRef = ToolIdDigits(clientRef)
	if supportClientRefBytes(clientRef) == nil {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	var document *SupportLogBundleDocument
	err := self.supportInScopeOnce(ctx, networkId, func(scope supportStoreScope) error {
		client, err := self.Support()
		if err != nil {
			return ErrSupportUnavailable
		}
		compressed, err := client.sentBundleInScope(scope, clientRef)
		defer clear(compressed)
		if err != nil {
			return err
		}
		document, err = SupportLogBundleOpen(compressed, client.settings.BundleDocumentMaxByteCount)
		return err
	})
	if errors.Is(err, errSupportScopeMoved) {
		return nil, supportMoved("the enrollment or its store changed meanwhile")
	}
	if errors.Is(err, errSupportScopeBusy) {
		return nil, supportBusy()
	}
	if err != nil {
		return nil, err
	}
	return document, nil
}

// Runs use on the scope of networkId's enrollment once: the scope captured, the keychain's identity record decoded and
// held to it, use, and the scope checked again, whose change is errSupportScopeBusy. use's own error is answered only
// once the scope still holds, so nothing it read leaves a scope that changed under it. The scope is that of the
// enrollment and store opening the call began under, though a held lock made its capture wait.
func (self *Sidecar) supportInScopeOnce(ctx context.Context, networkId Id, use func(scope supportStoreScope) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.instance == nil {
		return ErrSupportUnavailable
	}
	startingIdentity := self.Identity()
	_, instanceChanged := self.instance.State()
	scope, encoded, err := self.awaitSupportStoreScope(ctx, networkId, nil)
	if err != nil {
		return err
	}
	// The decoder can invoke a test hook. It reads the captured bytes outside the scope's locks.
	record, err := decodeSidecarIdentityRecord(encoded)
	clear(encoded)
	if err != nil {
		return ErrSupportUnavailable
	}
	record.keys.erase()
	if !sameSupportScopeIdentity(record.identity, scope.identity) {
		return ErrSupportUnavailable
	}
	if !sameSupportScopeIdentity(startingIdentity, scope.identity) || scope.instanceChanged != instanceChanged {
		return errSupportScopeMoved
	}
	useErr := use(scope)
	if _, _, err := self.awaitSupportStoreScope(ctx, networkId, &scope); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return useErr
}

// supportStoreScope, a lock another step holds tried again as a page's is: on the support client's clock,
// ScopeAttemptCount times in all, with no lock held between two attempts. The device's own work holds one a moment at
// any time, a status read or a keychain write; a step that outlasts the attempts, as an enrollment may, refuses. A
// scope that moved since prior is answered at once.
func (self *Sidecar) awaitSupportStoreScope(ctx context.Context, networkId Id, prior *supportStoreScope) (supportStoreScope, []byte, error) {
	client, err := self.Support()
	if err != nil {
		return supportStoreScope{}, nil, ErrSupportUnavailable
	}
	for attempt := 1; ; attempt += 1 {
		scope, encoded, err := self.supportStoreScope(networkId, prior)
		if !errors.Is(err, errSupportScopeBusy) || errors.Is(err, errSupportScopeMoved) || client.settings.ScopeAttemptCount <= attempt {
			return scope, encoded, err
		}
		select {
		case <-ctx.Done():
			return supportStoreScope{}, nil, ctx.Err()
		case <-client.clock.After(client.settings.ScopeRetryInterval):
		}
	}
}

// Captures or rechecks the enrolled binding and already open keychain under the same locks. Only the initial
// capture returns identity bytes for the caller to decode and clear outside the locks.
func (self *Sidecar) supportStoreScope(networkId Id, prior *supportStoreScope) (supportStoreScope, []byte, error) {
	return self.supportStoreScopeWith(networkId, prior, nil)
}

// Runs inspectWithLocks under the enrolled store's locks. A nil inspector keeps the retained bundle read's scope. What a
// recheck no longer finds, a store closed or an enrollment revoked since among it, has moved; a capture that does not
// find it is refused, and both are where this Sidecar has ended.
func (self *Sidecar) supportStoreScopeWith(networkId Id, prior *supportStoreScope, inspectWithLocks func(supportStoreScope) error) (supportStoreScope, []byte, error) {
	instance := self.instance
	if instance == nil || instance.ctx == nil || self.ctx == nil || networkId == (Id{}) {
		return supportStoreScope{}, nil, ErrSupportUnavailable
	}
	absent := ErrSupportUnavailable
	if prior != nil && self.ctx.Err() == nil && instance.ctx.Err() == nil {
		absent = errSupportScopeMoved
	}
	unlock, held := self.tryEnrollCheck()
	if held != nil {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	defer unlock()
	// A write can reach the backend before its new network row or keychain records are published in memory.
	if !instance.operationLock.TryLock() {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	defer instance.operationLock.Unlock()
	state, changed := instance.State()
	if state != SidecarInstanceOpen {
		return supportStoreScope{}, nil, absent
	}
	if !instance.stateLock.TryLock() {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	opened, document := instance.networkIdKeychains[networkId], instance.document
	instance.stateLock.Unlock()
	if opened == nil || document == nil {
		return supportStoreScope{}, nil, absent
	}
	if !opened.persistLock.TryLock() {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	defer opened.persistLock.Unlock()
	if !opened.stateLock.TryLock() {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	defer opened.stateLock.Unlock()
	encoded, ok := opened.records[sidecarCoreSecretsNamespace+"/"+sidecarIdentityRecordName]
	if opened.closed || !ok {
		return supportStoreScope{}, nil, absent
	}
	if !self.stateLock.TryLock() {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	defer self.stateLock.Unlock()
	identity := self.identity
	if self.closed {
		return supportStoreScope{}, nil, ErrSupportUnavailable
	}
	if self.lifecycle.state == SidecarStateRevoked || self.networkId == nil || *self.networkId != networkId ||
		identity == nil || identity.NetworkId != networkId || identity.Generation <= self.endedGeneration {
		return supportStoreScope{}, nil, absent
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
		return supportStoreScope{}, nil, absent
	}
	if !self.authorities.stateLock.TryLock() {
		return supportStoreScope{}, nil, errSupportScopeBusy
	}
	defer self.authorities.stateLock.Unlock()
	if self.ctx.Err() != nil || instance.ctx.Err() != nil {
		return supportStoreScope{}, nil, ErrSupportUnavailable
	}
	select {
	case <-changed:
		// the instance moved while the scope looked: its next state is published, so another attempt reads it
		return supportStoreScope{}, nil, errSupportScopeBusy
	default:
	}
	scope := supportStoreScope{
		identity: identity, binding: binding, keychain: opened, instanceChanged: changed,
		authorityChanges: self.authorities.changes, identityHash: sha256.Sum256(encoded),
	}
	if prior != nil && !scope.matches(*prior) {
		return supportStoreScope{}, nil, errSupportScopeMoved
	}
	if inspectWithLocks != nil {
		if err := inspectWithLocks(scope); err != nil {
			return supportStoreScope{}, nil, err
		}
	}
	if prior != nil {
		return scope, nil, nil
	}
	return scope, bytes.Clone(encoded), nil
}

// The captured keychain's support directory as a store, so what a page or a read mark reads and writes is the one
// store the scope checked.
func (self supportStoreScope) store() supportScopeStore {
	return supportScopeStore{keychain: self.keychain}
}

// Opens a bounded Support read on the captured keychain and its Support directory.
func (self supportStoreScope) open(name string) (io.ReadCloser, error) {
	return self.store().Open(name)
}

// One captured keychain's support directory, sealed under the support class. Directory is refused: nothing beneath the
// support directory is narrowed.
type supportScopeStore struct {
	keychain *keychain
}

// name's path in the network's directory, as the support client's own store spells it.
func (self supportScopeStore) path(name string) (string, error) {
	store := sealedStore{directory: supportStoreName}
	return store.networkPath(name)
}

// Streams a sealed file of the support directory. See SidecarStore.
func (self supportScopeStore) Open(name string) (io.ReadCloser, error) {
	path, err := self.path(name)
	if err != nil {
		return nil, err
	}
	return self.keychain.openSealed(supportStoreName, path)
}

// Starts replacing a sealed file of the support directory. See SidecarStore.
func (self supportScopeStore) Create(name string) (SidecarStoreWriter, error) {
	path, err := self.path(name)
	if err != nil {
		return nil, err
	}
	writer, err := self.keychain.createSealed(supportStoreName, path)
	if err != nil {
		return nil, err
	}
	return writer, nil
}

// Takes a file of the support directory away. See SidecarStore.
func (self supportScopeStore) Remove(name string) error {
	path, err := self.path(name)
	if err != nil {
		return err
	}
	return self.keychain.removeSealed(path)
}

// Lists the support directory by prefix. See SidecarStore.
func (self supportScopeStore) List(prefix string) ([]SidecarStoreEntry, error) {
	// a prefix may end mid-segment, so what it holds is held to the rule by finishing that segment
	if prefix != "" && !isStoreName(prefix+"x") {
		return nil, ErrSidecarStoreName
	}
	return self.keychain.listSealed(supportStoreName+"/", prefix)
}

// Refused: a scope's store is the support directory alone.
func (self supportScopeStore) Directory(name string, class string) (SidecarStore, error) {
	return nil, ErrSidecarStoreName
}

// Reads the descriptor and attachment from the same keychain while holding the outbox's store lock.
func (self *SupportClient) sentBundleInScope(scope supportStoreScope, clientRef string) ([]byte, error) {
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
