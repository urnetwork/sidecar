//go:build !ios_extension

// EVS reads done once and used by every caller that asks for the same thing (DESIGN-THIRD-PASS §53.4; D-MANY-2,
// R-MANY-2, R-MANY-3): identical work in flight is joined (WorkJoin), and a verified file and a push's sealed metadata
// are kept in memory after it.
//
//	head     a request for a ref's head and paths is joined by an identical one, the same pin, paths and held drops,
//	         of a caller that knows the same of the ref (evsReadKnown). So a read never joins one begun before this
//	         device's own push, before a notice that the ref may have moved (evs_hint.go's joined row), or before
//	         another read raised the pin its answer is judged against. Nothing of it is kept: every call still reads a
//	         head. A caller that asks fresh joins nothing, since it asks for what evs holds from that moment on
//	own      a caller has all it would have had of a request of its own (WorkJoin's own row). It leaves another's work once
//	         evs has sent nothing of its answer for EvsSettings.ReadJoinTimeout, as when the device has changed networks
//	         since. It takes no failure of it but a refusal that is evs's judgment of the request (evsSharesRefusal): a
//	         503 that ended a read after its few tries is no answer to a write's plan, which asks for as long as a push
//	         does (evsWritePlanningKey). It then asks for itself
//	slow     where evs takes longer than ReadJoinTimeout to begin its answers, callers that leave one request share the
//	         next (WorkJoin's chain row), for EvsSettings.RequestTimeout in all. A head that evs answers to a request
//	         they left is theirs where it is not below what this device knows of the ref by then: the pin, this
//	         device's own pushes, and no reseed since they asked. Below that it is no answer, and they wait on
//	file     a version's content, by repo, ref, path, version, commit and its entry's bytes. A caller comes here only
//	         with the version the head it just verified names, so a version no head names is never served. A version
//	         with a slot is read alone: an ERASE destroys a slot's key and moves no ref head, so nothing a caller has
//	         checked would tell a kept one is erased. So is one a DROP names, one past
//	         EvsSettings.ReadShareValueByteCount, and any of a repo that is not a general one
//	push     a push's sealed metadata as its checked record held it, still sealed: each use opens it with its own keys
//	         and runs the signer's checks (evs_read_provenance.go). A record evs lacks is not kept
//	trust    sharing work never shares trust: a caller's guard, its own head and path checks, the receipt gate, the
//	         drop, size and mail checks and the store it began on are its own, in readFileOnline's order. So is the ask
//	         for the import that a head shows (evs_imported.go's unanswered row): it ends with half of what its caller
//	         has left, and with the caller, and a head that nothing explains is that caller's to refuse and alarm
//	memory   kept values are at most EvsSettings.ReadShareByteCount together, the least recently used going first. They
//	         go when the instance locks and when the client closes, and work that either overtakes keeps nothing. It is
//	         one client's memory and no file, so processes share none of it. On a holder's store each caller also gets
//	         the sealed ranges, which it keeps in the disk cache as if it had fetched them, and the disk cache fills
//	         what memory lacks (evs_read_offline.go)
//
// On every leg but the ios_extension legs, where evs_read.go's seam is nil and each read works alone. Safe for
// concurrent use: no lock is held across a request.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What holding a value takes beside its bytes, about: its name, its list entry and its struct.
const evsSharedValueByteCount = 1024

// Fills objects with what the disk cache holds of entry's chain (evs_read_offline.go), nil on the legs with no cache.
var evsReadFill func(client *EvsClient, repoId Id, entry *protocol.EvsEntryVersion, objects *evsReadObjects) error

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
	// for a head, what its callers know of the ref
	known evsReadKnown
}

// Sealed objects as bytes that need no closing. Nobody writes them.
type evsSharedObjects struct {
	keyBytes  map[evsReadObjectKey][]byte
	missing   map[string]bool
	byteCount int64
}

// A request's reply, which no caller changes. objects is nil where they are past the bound, and each caller then asks
// alone.
type evsSharedReply struct {
	repoId  Id
	refId   Id
	reply   *evsReadReply
	objects *evsSharedObjects
}

// A version's checked content, with its sealed ranges where the callers keep them on disk.
type evsSharedFile struct {
	content []byte
	oid     EvsGitOid
	objects *evsSharedObjects
}

// One client's shared reads: see the file header.
type evsReadShares struct {
	client *EvsClient
	// the checked contents and sealed metadata, by name
	kept    *searchDecodedCache
	replies *WorkJoin[evsSharedKey, *evsSharedReply]
	files   *WorkJoin[evsSharedKey, *evsSharedFile]
	pushes  *WorkJoin[evsSharedKey, []byte]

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
		replies: newEvsWorkJoin(client, func(key evsSharedKey, shared *evsSharedReply) bool {
			return client.replyStands(key.known, shared)
		}),
		// a version's content and a push's metadata never change
		files:  newEvsWorkJoin(client, func(key evsSharedKey, file *evsSharedFile) bool { return true }),
		pushes: newEvsWorkJoin(client, func(key evsSharedKey, sealed []byte) bool { return true }),
	}
}

// Drops what is kept, as an executed drop does (evs_drop_executed.go).
func (self *evsReadShares) forget() {
	self.kept.drop()
}

// A join of client's reads, whose callers wait as its settings say. stands is WorkJoinWithin's.
func newEvsWorkJoin[V any](client *EvsClient, stands func(key evsSharedKey, value V) bool) *WorkJoin[evsSharedKey, V] {
	return NewWorkJoinWithin(&WorkJoinWithin[evsSharedKey, V]{
		Clock: client.clock, JoinTimeout: client.settings.ReadJoinTimeout, WaitTimeout: client.settings.RequestTimeout,
		SharesError: evsSharesRefusal, Stands: stands,
	})
}

// Whether a caller that knew known of the ref as it asked, and has left this reply's request for a newer one, may still
// take the reply: see the file header's slow row.
func (self *EvsClient) replyStands(known evsReadKnown, shared *evsSharedReply) bool {
	ask, err := self.pins.ask(shared.repoId, shared.refId)
	if err != nil {
		return false
	}
	now, version := self.readKnown(shared.repoId, shared.refId, ask), shared.reply.head.GetVersion()
	return now.reseeds == known.reseeds && max(now.pinVersion, now.ownFloor) <= version
}

// Whether err is evs's judgment of a request, the same for whoever sends it: a 4xx but a 401 and a 429, and but a 408 and
// a 425, which a load balancer sends for how one request came. A 503, an answer cut short or a request that got none says
// nothing of the next one.
func evsSharesRefusal(err error) bool {
	refusal, ok := EvsErrorOf(err)
	if !ok || refusal.Status < 400 || 500 <= refusal.Status {
		return false
	}
	switch refusal.Status {
	case http.StatusUnauthorized, http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return false
	}
	return true
}

// join's answer to key, its work heard of at each answer of evs's and as its bytes come.
func evsJoinWork[V any](ctx context.Context, join *WorkJoin[evsSharedKey, V], key evsSharedKey, work func(ctx context.Context) (V, error)) (V, error) {
	value, _, err := join.Do(ctx, key, func(ctx context.Context) (V, error) {
		return work(context.WithValue(ctx, evsCallHeardKey{}, workHeard(ctx)))
	})
	return value, err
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
	return evsJoinWork(ctx, join, shares.key(ctx, name), func(ctx context.Context) (V, error) {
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
}

// evsReadSharing's.
func (self *evsReadShares) reply(ctx context.Context, repo *EvsRepo, refId Id, request *protocol.EvsReadRequest, known evsReadKnown, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error) {
	client := self.client
	requestBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, nil, err
	}
	key := self.key(ctx, self.name("head", repo.repoId, refId, fmt.Sprintf("%x", sha256.Sum256(requestBytes))))
	key.known = known
	// the work may outlive the caller that began it, which goes on to change its request
	asked := proto.Clone(request).(*protocol.EvsReadRequest)
	shared, err := evsJoinWork(ctx, self.replies, key, func(ctx context.Context) (*evsSharedReply, error) {
		reply, objects, err := client.fetchReadWithin(ctx, repo.repoId, asked, nil)
		if err != nil {
			return nil, err
		}
		defer objects.close()
		shared := &evsSharedReply{repoId: repo.repoId, refId: refId, reply: reply}
		if shared.objects, err = evsShareObjects(objects, client.settings.ReadShareValueByteCount); err != nil {
			return nil, err
		}
		return shared, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if shared.objects == nil {
		return client.postReadKnowing(ctx, repo.repoId, request, budget, &known)
	}
	reply := *shared.reply
	if err := client.settleImportServed(ctx, repo.repoId, request, &reply, &known); err != nil {
		return nil, nil, err
	}
	objects := newEvsReadObjectsWithin(client, budget)
	shared.objects.addTo(objects)
	return &reply, objects, nil
}

// evsReadSharing's.
func (self *evsReadShares) content(ctx context.Context, repo *EvsRepo, result *evsReadResult, verified *EvsVerifiedPath, fields *protocol.EvsSealedFields, fileId Id) (*Blob, EvsGitOid, bool, error) {
	client, entry := self.client, verified.Entry
	maxByteCount := uint64(max(0, client.settings.ReadShareValueByteCount))
	chainByteCount := uint64(0)
	for _, locator := range entry.GetChain() {
		chainByteCount += uint64(locator.GetLength())
	}
	switch {
	case result.searchReceipt != nil, result.receiptExempt, verified.Drop != nil, 0 < len(entry.GetSlotIds()):
		return nil, EvsGitOid{}, false, nil
	case 0 < len(result.objects.objects):
		// the reply carried the chain already
		return nil, EvsGitOid{}, false, nil
	case maxByteCount < fields.GetSize(), 2*maxByteCount < chainByteCount:
		// a chain takes about half more than its file, or far more where an earlier version was far larger
		return nil, EvsGitOid{}, false, nil
	}
	path := result.pathOf(verified)
	row, err := repo.repoRow()
	if path == nil || err != nil || row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || evsRepoSlotKeyed(row) {
		return nil, EvsGitOid{}, false, nil
	}
	// the work's own read: no other caller's keys or objects, which end with their caller
	own, keepsObjects := *result, result.keepsObjects
	of := fmt.Sprintf("%t/%d/%d/%x/%s", keepsObjects, entry.GetVersion(), verified.CommitVersion, sha256.Sum256(verified.EntryBytes), path.path)
	shared, err := evsShareWork(ctx, self, self.files, self.name("file", repo.repoId, result.refId, of), func(ctx context.Context) (*evsSharedFile, int64, error) {
		own.keys, own.objects = newEvsReadKeys(repo), newEvsReadObjects(client)
		defer func() { own.objects.close() }()
		if keepsObjects && evsReadFill != nil {
			if err := evsReadFill(client, repo.repoId, entry, own.objects); err != nil {
				client.log.Warningf("[evs]a read of repo %s not filled from the cache: %v", repo.repoId, err)
			}
		}
		content, oid, err := repo.versionContent(ctx, &own, verified, fields, fileId, nil)
		if err != nil {
			return nil, 0, err
		}
		defer content.Close()
		file := &evsSharedFile{oid: oid}
		if file.content, err = evsBlobBytes(content); err != nil {
			return nil, 0, err
		}
		byteCount := int64(evsSharedValueByteCount + len(file.content))
		if keepsObjects {
			if file.objects, err = evsShareObjects(own.objects, -1); err != nil {
				return nil, 0, err
			}
			byteCount += file.objects.byteCount
		}
		return file, byteCount, nil
	})
	if err != nil {
		return nil, EvsGitOid{}, true, err
	}
	if keepsObjects {
		shared.objects.addTo(result.objects)
	}
	return BlobOf(shared.content), shared.oid, true, nil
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

// The objects as shared bytes, nil where they are past maxByteCount, which a negative one never is.
func evsShareObjects(objects *evsReadObjects, maxByteCount int64) (*evsSharedObjects, error) {
	shared := &evsSharedObjects{keyBytes: map[evsReadObjectKey][]byte{}, missing: map[string]bool{}}
	for _, blob := range objects.objects {
		shared.byteCount += blob.Size()
	}
	if 0 <= maxByteCount && maxByteCount < shared.byteCount {
		return nil, nil
	}
	for key, blob := range objects.objects {
		data, err := evsBlobBytes(blob)
		if err != nil {
			return nil, err
		}
		shared.keyBytes[key] = data
	}
	for id := range objects.missing {
		shared.missing[id] = true
	}
	return shared, nil
}

// Puts the bytes among a caller's own objects, each a blob it may close.
func (self *evsSharedObjects) addTo(objects *evsReadObjects) {
	blobs := make(map[evsReadObjectKey]*Blob, len(self.keyBytes))
	for key, data := range self.keyBytes {
		blobs[key] = BlobOf(data)
	}
	objects.merge(&evsReadObjects{objects: blobs, missing: self.missing})
}
