//go:build !ios_extension

// EVS reads done once and used by every caller that asks for the same thing (DESIGN-THIRD-PASS §53.4; D-MANY-2,
// R-MANY-2, R-MANY-3): identical work in flight is joined (WorkJoin), and a push's sealed metadata is kept in memory
// after it.
//
//	push     a push's sealed metadata as its checked record held it, still sealed: each use opens it with its own keys
//	         and runs the signer's checks (evs_read_provenance.go). A record evs lacks is not kept
//	trust    sharing work never shares trust: a caller's guard, its own head and path checks, the receipt gate, the
//	         drop, size and mail checks and the store it began on are its own, in readFileOnline's order
//	memory   kept values are at most EvsSettings.ReadShareByteCount together, the least recently used going first. They
//	         go when the instance locks and when the client closes, and work that either overtakes keeps nothing. It is
//	         one client's memory and no file, so processes share none of it
//
// On every leg but the ios_extension legs, where evs_read.go's seam is nil and each read works alone. Safe for
// concurrent use: no lock is held across a request.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
)

// What holding a value takes beside its bytes, about: its name, its list entry and its struct.
const evsSharedValueByteCount = 1024

// Registers the sharing a client's reads go through (evs_read.go's seam).
func init() {
	newEvsReadSharing = func(client *EvsClient) evsReadSharing {
		if client.settings.ReadShareByteCount <= 0 {
			return nil
		}
		return newEvsReadShares(client)
	}
}

// Work in flight: what is read, and the store it is read from (evsHttp.selection), so work begun on one store is never
// joined on another, nor by a caller whose operation is held to a store by one that is not.
type evsSharedKey struct {
	name     string
	owner    *evsHttp
	endpoint *evsHttpEndpoint
}

// One client's shared reads: see the file header.
type evsReadShares struct {
	client *EvsClient
	// the sealed metadata, by name
	kept   *searchDecodedCache
	pushes *WorkJoin[evsSharedKey, []byte]

	stateLock sync.Mutex
	closed    bool
	// ends the watch of the instance's lock, which begins with the first value to keep; nil before it
	watchCancel context.CancelFunc
}

// A client's shared reads, nothing in flight or kept.
func newEvsReadShares(client *EvsClient) *evsReadShares {
	return &evsReadShares{
		client: client,
		kept:   newSearchDecodedCache(client.settings.ReadShareByteCount),
		pushes: NewWorkJoin[evsSharedKey, []byte](),
	}
}

// Ends the watch and drops what is kept. A read after it still joins, and keeps nothing.
func (self *evsReadShares) close() {
	cancel := func() context.CancelFunc {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		cancel := self.watchCancel
		self.watchCancel = nil
		return cancel
	}()
	if cancel != nil {
		cancel()
	}
	self.kept.drop()
}

// Whether a value may be kept from now on, the instance's lock watched before this answers. A store that is no
// instance's never locks.
func (self *evsReadShares) keeps() bool {
	instance, _, locks := sidecarInstanceOfStore(self.client.args.Store)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	if locks && self.watchCancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		self.watchCancel = cancel
		go self.watchLock(ctx, instance)
	}
	return true
}

// Drops what is kept each time the instance leaves Open, until ctx ends.
func (self *evsReadShares) watchLock(ctx context.Context, instance *SidecarInstance) {
	for {
		state, changed := instance.State()
		if state != SidecarInstanceOpen {
			self.kept.drop()
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

// The name of one thing a caller asks for: what it is, whose, and the identity that asks.
func (self *evsReadShares) name(kind string, repoId Id, refId Id, of string) string {
	identity := self.client.args.Identity()
	if identity == nil {
		return fmt.Sprintf("%s/%s/%s//%s", kind, repoId, refId, of)
	}
	return fmt.Sprintf("%s/%s/%s/%s.%s/%s", kind, repoId, refId, identity.SidecarId, identity.ClientId, of)
}

// The key of work ctx's caller asks for.
func (self *evsReadShares) key(ctx context.Context, name string) evsSharedKey {
	owner, endpoint := self.client.http.selection(ctx)
	return evsSharedKey{name: name, owner: owner, endpoint: endpoint}
}

// The value kept under name, else work's, joined by callers that ask on the same store meanwhile and kept after it,
// unless work gives it a negative size.
func evsShareWork[V any](ctx context.Context, shares *evsReadShares, join *WorkJoin[evsSharedKey, V], name string, work func(ctx context.Context) (V, int64, error)) (V, error) {
	if value, ok, _ := shares.kept.lookup(name); ok {
		return value.(V), nil
	}
	value, _, err := join.Do(ctx, shares.key(ctx, name), func(ctx context.Context) (V, error) {
		if !shares.keeps() {
			value, _, err := work(ctx)
			return value, err
		}
		value, err := shares.kept.get(name, func() (any, int64, error) {
			return work(ctx)
		})
		if err != nil {
			return *new(V), err
		}
		return value.(V), nil
	})
	return value, err
}

// evsReadSharing's.
func (self *evsReadShares) pushMetadata(ctx context.Context, repo *EvsRepo, refId Id, statement *EvsVerifiedStatement, read func(ctx context.Context) ([]byte, error)) ([]byte, error) {
	if len(statement.Statement.Bytes) == 0 {
		// nothing to tell this statement from another by
		return read(ctx)
	}
	of := fmt.Sprintf("%x/%d/%x", statement.Statement.Push.GetPushId(), statement.Version, sha256.Sum256(statement.Statement.Bytes))
	return evsShareWork(ctx, self, self.pushes, self.name("push", repo.repoId, refId, of), func(ctx context.Context) ([]byte, int64, error) {
		sealed, err := read(ctx)
		byteCount := int64(evsSharedValueByteCount + len(sealed))
		if self.client.settings.ReadShareValueByteCount < int64(len(sealed)) {
			byteCount = -1
		}
		return sealed, byteCount, err
	})
}
