//go:build !ios_extension

// Durable suppression of cache versions covered by a verified DROP (§11.11).
package sidecar

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Verified mirror evidence for a single repo, ref, store, and reseed.
type evsMirrorCacheDropStore struct {
	cache  *evsMirrorCache
	store  SidecarStore
	source evsCacheStoreRef
	head   *EvsVerifiedHead
}

var evsMirrorCachedDrops func(*EvsClient, *evsHttpEndpoint, *EvsVerifiedHead) (*evsMirrorCacheDropStore, error)

var errEvsCacheDropUnresolved = errors.New("evs: a cached version needs its verified drop lineage refreshed")

// A lineage checked for a named read. Its epochs need not be consecutive.
type evsCachedPathDrop struct {
	Drop              EvsDropState
	Epochs            []uint64
	ThroughVersion    uint64
	Executed          bool
	WithheldVersion   uint64             `json:",omitempty"`
	WithheldStatement *[sha256.Size]byte `json:",omitempty"`
}

// The verified prefix whose DROP and cancel evidence is durable for this source.
type evsMirrorCacheDropCursor struct {
	Version uint64
	Chain   [sha256.Size]byte
}

// The evidence cursor and its records share the selected store and ref history.
func (self *evsMirrorCacheDropStore) prefix(family string) string {
	return self.cache.dropPrefix(family, self.head.RefId, self.source, evsCacheReseedOf(self.head), nil)
}

// Reconciles the complete signed-record prefix, including proof from a compatible held head.
func (self *evsMirrorRun) reconcileCacheDrops(
	ctx context.Context, head *EvsVerifiedHead, through uint64, whole bool, endpoint *evsHttpEndpoint,
) error {
	client := self.mirror.client
	if through == 0 || evsMirrorCachedDrops == nil || client.format2Reader() == nil {
		return nil
	}
	evidence, err := evsMirrorCachedDrops(client, endpoint, head)
	if err != nil || evidence == nil {
		return err
	}
	// An older cursor covered cancel statements without placing their targets. Replay those prefixes once.
	cursorName := evidence.prefix("mirror-drop-index-cursor") + "verified-targets"
	cursor, err := evsCacheReadJson[evsMirrorCacheDropCursor](evidence.store, cursorName)
	if err != nil {
		return err
	}
	if cursor == nil {
		cursor = &evsMirrorCacheDropCursor{Chain: EvsChainStart(head.RepoId, head.RefId)}
	}
	if through <= cursor.Version {
		chain, placed := head.chainAt(cursor.Version)
		if !placed || chain != cursor.Chain {
			return ErrEvsReadStale
		}
		return nil
	}
	// The spool retains only (version, chain) pairs and lets cancels be observed before their target DROPs.
	budget := client.newBlobBudget()
	placements := NewBlobWriter(client.args.Store, budget)
	defer placements.Abort()
	chain := cursor.Chain
	const placementSize = 8 + sha256.Size
	var placement [placementSize]byte
	for version := cursor.Version + 1; version <= through; version++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		statement, err := self.cacheDropStatement(head, version)
		if err != nil {
			return err
		}
		chain = EvsChainNext(chain, Id(statement.Push.GetPushId()), statement.Sha256)
		if statement.Push.GetFlags() == uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
			binary.BigEndian.PutUint64(placement[:8], version)
			copy(placement[8:], chain[:])
			if _, err := placements.Write(placement[:]); err != nil {
				return err
			}
		}
	}
	want, placed := head.chainAt(through)
	if !placed || want != chain {
		return ErrEvsChainBroken
	}
	proofs, err := placements.Blob()
	if err != nil {
		return err
	}
	defer proofs.Close()
	if proofs.Size() == 0 && !whole {
		return nil
	}
	// The signed listing may be fully verified even when it names an unavailable object beyond the complete prefix.
	if err := client.verifier.Pin(head); err != nil {
		return err
	}
	reader := proofs.Reader()
	defer reader.Close()
	for offset := proofs.Size(); offset > 0; {
		offset -= placementSize
		if _, err := reader.ReadAt(placement[:], offset); err != nil {
			return err
		}
		version := binary.BigEndian.Uint64(placement[:8])
		statement, err := self.cacheDropStatement(head, version)
		if err != nil {
			return err
		}
		walked := &EvsVerifiedStatement{Version: version, Chain: [sha256.Size]byte(placement[8:]), Statement: statement}
		if err := self.observeCacheDrop(ctx, evidence, walked, budget); err != nil {
			return err
		}
	}
	evidence.cache.lock.Lock()
	defer evidence.cache.lock.Unlock()
	current, err := evsCacheReadJson[evsMirrorCacheDropCursor](evidence.store, cursorName)
	if err != nil || (current != nil && through <= current.Version) {
		return err
	}
	return evsCacheWriteJson(evidence.store, cursorName, &evsMirrorCacheDropCursor{Version: through, Chain: chain})
}

// A statement from the current walk or from the mirror prefix that preceded it.
func (self *evsMirrorRun) cacheDropStatement(head *EvsVerifiedHead, version uint64) (*EvsStatement, error) {
	if walked, ok := head.StatementAt(version); ok {
		return walked.Statement, nil
	}
	raw, err := self.heldBytes(EvsMirrorStatementKey(head.RefId, version))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("%w: a completed mirror prefix lacks a statement", ErrEvsMirrorRecordInvalid)
	}
	return ParseEvsStatementFormat2(raw)
}

// A later cancel can stand across a missing unrelated record when its placed target and both signed bodies stand.
func (self *evsMirrorRun) reconcileCacheCancels(
	ctx context.Context, head *EvsVerifiedHead, recordsThrough uint64, endpoint *evsHttpEndpoint,
) error {
	client := self.mirror.client
	if recordsThrough == head.Version || evsMirrorCachedDrops == nil || client.format2Reader() == nil {
		return nil
	}
	evidence, err := evsMirrorCachedDrops(client, endpoint, head)
	if err != nil || evidence == nil {
		return err
	}
	for _, walked := range head.Statements {
		if walked.Version <= recordsThrough || walked.Statement.Push.GetFlags() != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
			continue
		}
		checked, err := self.heldCacheDropPayload(walked.Statement)
		if err != nil {
			return err
		}
		if checked == nil || checked.Drop == nil || !checked.Drop.Cancel() {
			continue
		}
		if err := evsDropSignedBy(client.verifier, walked.Statement, head.RepoId, true); err != nil {
			if errors.Is(err, ErrEvsStatementRefused) {
				continue
			}
			return err
		}
		target, err := self.cacheCancelTarget(ctx, head, walked, checked.Drop.History)
		if err != nil {
			return err
		}
		if target == nil {
			continue
		}
		if !head.pinned {
			if err := client.verifier.Pin(head); err != nil {
				return err
			}
		}
		if err := evidence.keepWalked(walked, checked.Drop, target); err != nil {
			return err
		}
	}
	return nil
}

// Holds a cancel to the named DROP at its actual position in the same authenticated history.
func (self *evsMirrorRun) cacheCancelTarget(
	ctx context.Context, head *EvsVerifiedHead, observed *EvsVerifiedStatement, cancel *protocol.EvsDropHistory,
) (*EvsStatement, error) {
	version := cancel.GetCancelsVersion()
	if version == 0 || observed.Version <= version {
		return nil, nil
	}
	var target *EvsStatement
	if walked, ok := head.StatementAt(version); ok {
		target = walked.Statement
	} else {
		// The held start is the source's verified ancestor. Check the target against that exact chain.
		chain := EvsChainStart(head.RepoId, head.RefId)
		for at := uint64(1); at <= head.FromVersion; at++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			statement, err := self.cacheDropStatement(head, at)
			if err != nil {
				return nil, err
			}
			chain = EvsChainNext(chain, Id(statement.Push.GetPushId()), statement.Sha256)
			if at == version {
				target = statement
			}
			if at == observed.Version && statement.Sha256 != observed.Statement.Sha256 {
				return nil, ErrEvsChainBroken
			}
		}
		if chain != head.fromChain {
			return nil, ErrEvsChainBroken
		}
	}
	if target == nil || target.Push.GetFlags() != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
		return nil, nil
	}
	// the chain above placed it, a merged ref's at or below its EvsMoved among them
	client := self.mirror.client
	target, err := client.verifier.verifyWalked(ctx, target.Bytes, head.RepoId, head.RefId, version, client.MovedBoundary(head.RepoId, head.RefId))
	if err != nil {
		return nil, err
	}
	if err := evsDropSignedBy(self.mirror.client.verifier, target, head.RepoId, false); err != nil {
		if errors.Is(err, ErrEvsStatementRefused) {
			return nil, nil
		}
		return nil, err
	}
	checked, err := self.heldCacheDropPayload(target)
	if err != nil || checked == nil || checked.Drop == nil || checked.Drop.Cancel() {
		return nil, err
	}
	if !bytes.Equal(checked.Drop.History.GetDropId(), cancel.GetCancelsDropId()) {
		return nil, nil
	}
	return target, nil
}

// The listing places this statement. The record checks tie the DROP to its own signed body and lists.
func (self *evsMirrorRun) observeCacheDrop(
	ctx context.Context, evidence *evsMirrorCacheDropStore, walked *EvsVerifiedStatement, budget *BlobBudget,
) error {
	checked, err := self.heldCacheDropPayload(walked.Statement)
	if err != nil {
		return err
	}
	if checked == nil || checked.Drop == nil {
		return fmt.Errorf("%w: a completed mirror prefix lacks a DROP's record", ErrEvsMirrorRecordInvalid)
	}
	cancel := checked.Drop.Cancel()
	if err := evsDropSignedBy(self.mirror.client.verifier, walked.Statement, evidence.head.RepoId, cancel); err != nil {
		if errors.Is(err, ErrEvsStatementRefused) {
			return nil
		}
		return err
	}
	var target *EvsStatement
	if cancel {
		target, err = self.cacheCancelTarget(ctx, evidence.head, walked, checked.Drop.History)
		if err != nil || target == nil {
			return err
		}
	} else {
		exact, err := self.cacheDropExact(ctx, evidence.head.RefId, walked, checked.Drop, budget)
		if err != nil || !exact {
			return err
		}
	}
	return evidence.keepWalked(walked, checked.Drop, target)
}

// Checks the held records for a statement already placed by the mirror's verified walk.
func (self *evsMirrorRun) heldCacheDropPayload(statement *EvsStatement) (*EvsCheckedPayload, error) {
	pushId, err := IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		return nil, err
	}
	checked, _, err := self.checkHeldRecords(statement, pushId)
	return checked, err
}

// Checks the DROP's declared lists against the held ref. The sorters share a run allocation and spill through Blobs.
func (self *evsMirrorRun) cacheDropExact(
	ctx context.Context, refId Id, walked *EvsVerifiedStatement, drop *EvsCheckedDrop, budget *BlobBudget,
) (bool, error) {
	lists, err := NewEvsDropLists(walked.Statement.Push, drop.Body)
	if err != nil {
		return false, err
	}
	paths := lists.History().GetPaths()
	sorters := make([]*evsDropListSorter, len(paths))
	total := uint64(0)
	for _, path := range paths {
		total += uint64(path.GetCount())
	}
	for index, path := range paths {
		sorter := newEvsDropListSorter(self.mirror.client.args.Store, budget)
		sorter.runValueCount = max(1, int(uint64(sorter.runValueCount)*uint64(path.GetCount())/max(1, total)))
		sorters[index] = sorter
		defer sorter.removeRuns()
	}
	chain := EvsChainStart(self.mirror.repoId, refId)
	for version := uint64(1); version < walked.Version; version++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		raw, err := self.heldBytes(EvsMirrorStatementKey(refId, version))
		if err != nil {
			return false, err
		}
		if raw == nil {
			return false, fmt.Errorf("%w: a DROP's completed mirror prefix lacks a statement", ErrEvsMirrorRecordInvalid)
		}
		statement, err := ParseEvsStatementFormat2(raw)
		if err != nil {
			return false, err
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			return false, err
		}
		chain = EvsChainNext(chain, pushId, statement.Sha256)
		checked, err := self.heldCacheDropPayload(statement)
		if err != nil {
			return false, err
		}
		if checked == nil {
			return false, fmt.Errorf("%w: a DROP's completed mirror prefix lacks a record", ErrEvsMirrorRecordInvalid)
		}
		epoch := max(1, statement.Push.GetPathEpoch())
		for _, change := range checked.Changes {
			entryPaths := lists.entryPaths[evsDropLineageKey{epoch: epoch, tokenPath: string(change.TokenPath.Bytes())}]
			if !change.WritesEntry() || len(entryPaths) == 0 {
				continue
			}
			entry := &protocol.EvsEntryVersion{}
			if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
				return false, err
			}
			pathVersion := entry.GetVersion()
			if change.Elided {
				// an earlier drop's, its hash in its statement still
				pathVersion = evsElidedVersion(statement, change)
			}
			for _, index := range entryPaths {
				if pathVersion >= paths[index].GetThroughVersion() {
					continue
				}
				sorter := sorters[index]
				if uint64(sorter.count()) == uint64(paths[index].GetCount()) {
					return false, nil
				}
				// the signed hash, which an entry held was checked against
				if err := sorter.add(change.Change.GetEntrySha256()); err != nil {
					return false, err
				}
			}
		}
	}
	pushId, err := IdFromBytes(walked.Statement.Push.GetPushId())
	if err != nil {
		return false, err
	}
	if EvsChainNext(chain, pushId, walked.Statement.Sha256) != walked.Chain {
		return false, ErrEvsChainBroken
	}
	for index, sorter := range sorters {
		if uint64(sorter.count()) != uint64(paths[index].GetCount()) {
			return false, nil
		}
		listed, digest, err := sorter.finish()
		listed.Close()
		if errors.Is(err, ErrEvsDropList) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !bytes.Equal(digest, paths[index].GetListedSha256()) {
			return false, nil
		}
	}
	return true, nil
}

// A full mirror checked this DROP and its cancellation state. Its list can also cover cache-only versions.
type evsCachedMirrorDrop struct {
	Version   uint64 `json:"version"`
	Statement []byte `json:"statement"`
	Body      []byte `json:"body"`
}

// The placed, signed cancellation and the cache history it was observed on.
type evsCachedMirrorCancel struct {
	evsCachedMirrorDrop
	Source       evsCacheStoreRef `json:"source"`
	ReseedId     []byte           `json:"reseed_id,omitempty"`
	TargetSha256 string           `json:"target_sha256,omitempty"`
}

// One scan's clock sample and its earliest possible pending cutoff.
type evsCacheDropScan struct {
	client   *EvsClient
	now      time.Time
	deadline time.Time
}

// Records a future cutoff so the caller can check whether it passed during the scan.
func (self *evsCacheDropScan) pending(notBefore time.Time) bool {
	if !self.now.Before(notBefore) {
		return false
	}
	if self.deadline.IsZero() || notBefore.Before(self.deadline) {
		self.deadline = notBefore
	}
	return true
}

// The history that the read or mirror walk verified against, as captured when it asked.
func evsCacheReseedOf(head *EvsVerifiedHead) []byte {
	if head.ask != nil && head.ask.pin != nil && head.ask.pin.Loss != nil {
		return head.ask.pin.Loss.IncidentId
	}
	return nil
}

// A sealed evidence directory for one ref, store, and reseed, optionally narrowed to a named path.
func (self *evsMirrorCache) dropPrefix(
	family string, refId Id, source evsCacheStoreRef, reseedId []byte, pathKey []byte,
) string {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte("evs cache " + family))
	mac.Write(refId[:])
	mac.Write(source.HolderId[:])
	mac.Write(source.GenesisSha256[:])
	mac.Write(pathKey)
	mac.Write(reseedId)
	return family + "/" + hex.EncodeToString(mac.Sum(nil)) + "/"
}

// The exact-version guard written before path cutoffs were kept.
func (self *evsMirrorCache) dropName(
	repoId Id, refId Id, path string, version uint64, statementSha256 [sha256.Size]byte, source evsCacheStoreRef,
) string {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte("evs cache drop"))
	pathKey := self.pathKeyOf(repoId, refId, path)
	mac.Write(pathKey[:])
	mac.Write(binary.BigEndian.AppendUint64(nil, version))
	mac.Write(statementSha256[:])
	mac.Write(source.HolderId[:])
	mac.Write(source.GenesisSha256[:])
	return "drop/" + hex.EncodeToString(mac.Sum(nil))
}

// A signed reseed can retain the DROP as well as the content. Only a complete chain to the new
// verified head can prove the old id absent. Use the read's own statements and fill any gaps from
// the local mirror. If the prefix carries other DROPs, require their scoped evidence to be ready.
func (self *evsMirrorCache) excludesLegacyDrop(
	ctx context.Context, store SidecarStore, client *EvsClient, head *EvsVerifiedHead,
	cached *evsCachedVersion, content *EvsStatement, dropId Id,
) (bool, error) {
	if head == nil || head.Gap || len(cached.reseedId) == 0 || cached.commitVersion == 0 || cached.commitVersion > head.Version {
		return false, nil
	}
	mirror, err := openEvsMirror(client, head.RepoId, nil)
	if err != nil {
		return false, err
	}
	run := &evsMirrorRun{mirror: mirror}
	chain := EvsChainStart(head.RepoId, head.RefId)
	hasDrops := false
	for version := uint64(1); version <= head.Version; version++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		statement := content
		if version != cached.commitVersion {
			statement, err = run.cacheDropStatement(head, version)
			if errors.Is(err, ErrEvsMirrorRecordInvalid) {
				// A local mirror may not have reached this version of the replacement history yet.
				return false, nil
			}
			if err != nil {
				return false, err
			}
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			return false, err
		}
		chain = EvsChainNext(chain, pushId, statement.Sha256)
		if statement.Push.GetFlags() != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
			continue
		}
		hasDrops = true
		checked, err := run.heldCacheDropPayload(statement)
		if err != nil || checked == nil || checked.Drop == nil {
			return false, err
		}
		if !checked.Drop.Cancel() && bytes.Equal(checked.Drop.History.GetDropId(), dropId[:]) {
			return false, nil
		}
	}
	if chain != head.Chain {
		return false, ErrEvsChainBroken
	}
	if hasDrops {
		prefix := self.dropPrefix("mirror-drop-index-cursor", head.RefId, cached.store, cached.reseedId, nil)
		cursor, err := evsCacheReadJson[evsMirrorCacheDropCursor](store, prefix+"verified-targets")
		return cursor != nil && cursor.Version == head.Version && cursor.Chain == head.Chain, err
	}
	return true, nil
}

// Checks the durable observation before cached bytes are used or a concurrent older read repopulates them.
func (self *evsMirrorCache) checkDrop(
	ctx context.Context, repoId Id, cached *evsCachedVersion, statement *EvsStatement, keys *evsReadKeys, now time.Time,
	online *EvsVerifiedHead,
) (time.Time, error) {
	scan := &evsCacheDropScan{now: now, client: keys.repo.client}
	store, err := self.repoStore(repoId)
	if err != nil {
		return time.Time{}, err
	}
	// The old guard names the content statement but lacks both a reseed id and the signed
	// DROP's digest. A normal path reply or a cancel of the same id and version cannot clear it.
	name := self.dropName(repoId, cached.refId, cached.path, cached.version, statement.Sha256, cached.store)
	drop, err := evsCacheReadJson[EvsDropState](store, name)
	if err != nil {
		return time.Time{}, err
	}
	if drop != nil && (len(cached.reseedId) == 0 || cached.excludedDropId == nil || *cached.excludedDropId != drop.DropId) {
		absent, err := self.excludesLegacyDrop(ctx, store, scan.client, online, cached, statement, drop.DropId)
		if err != nil {
			return time.Time{}, err
		}
		if !absent {
			return time.Time{}, evsDroppedError(drop)
		}
		// Persist this conclusion only with the verified version and its exact reseed and head.
		cached.excludedDropId = &drop.DropId
	}
	if err := self.checkPathDrops(ctx, repoId, store, cached, statement, scan); err != nil {
		return time.Time{}, err
	}
	err = self.checkMirrorDrops(ctx, repoId, store, cached, statement, keys, scan)
	return scan.deadline, err
}

// Saves only the lineage whose name and scope the path reader checked.
func (self *evsMirrorCache) keepPathDrop(
	repoId Id, head *EvsVerifiedHead, path string, source evsCacheStoreRef, verified *EvsVerifiedPath, now time.Time,
) error {
	store, err := self.repoStore(repoId)
	if err != nil {
		return err
	}
	pathKey := self.pathKeyOf(repoId, head.RefId, path)
	reseedId := evsCacheReseedOf(head)
	prefix := self.dropPrefix("path-drop", head.RefId, source, reseedId, pathKey[:])
	key := hex.EncodeToString(verified.dropStatement.Sha256[:])
	drop := evsCachedPathDrop{
		Drop: *verified.Drop, ThroughVersion: verified.dropLineage.GetThroughVersion(),
		Executed: !now.Before(verified.Drop.NotBefore),
	}
	drop.Drop.Withheld = false
	for _, entry := range verified.dropLineage.GetLineage() {
		drop.Epochs = append(drop.Epochs, entry.GetEpoch())
	}
	if !drop.Executed && verified.Drop.Withheld {
		// Early withholding proves the state of this version only. The cutoff still governs its siblings.
		drop.WithheldVersion = verified.Entry.GetVersion()
		drop.WithheldStatement = &verified.Statement.Sha256
		key += "-" + hex.EncodeToString(drop.WithheldStatement[:])
	}
	scope, finish := self.holdDropScope(repoId, head.RefId, source, reseedId)
	defer finish()
	return scope.publish(func() error {
		index := &evsCacheDropIndex[evsCachedPathDrop]{store: store, prefix: prefix}
		return index.keep(key, func(previous *evsCachedPathDrop) evsCachedPathDrop {
			if previous != nil {
				drop.Executed = drop.Executed || previous.Executed
				if drop.Drop.DropVersion == 0 {
					drop.Drop.DropVersion = previous.Drop.DropVersion
				}
			}
			return drop
		})
	})
}

// Finds a verified path observation whose signed cutoff and epoch cover the cached version.
func (self *evsMirrorCache) checkPathDrops(
	ctx context.Context, repoId Id, store SidecarStore, cached *evsCachedVersion, statement *EvsStatement, scan *evsCacheDropScan,
) error {
	pathKey := self.pathKeyOf(repoId, cached.refId, cached.path)
	prefix := self.dropPrefix("path-drop", cached.refId, cached.store, cached.reseedId, pathKey[:])
	index := &evsCacheDropIndex[evsCachedPathDrop]{store: store, prefix: prefix}
	err := self.migrateLegacyDrops(ctx, store, repoId, cached, prefix, prefix, evsCacheFlatPathDropName, func(name string) error {
		old, err := evsCacheReadJson[evsCachedPathDrop](store, prefix+name)
		if err != nil {
			return err
		}
		if old == nil {
			return fmt.Errorf("%w: a legacy path DROP disappeared during indexing", ErrSidecarStoreFailed)
		}
		return index.keep(name, func(previous *evsCachedPathDrop) evsCachedPathDrop {
			if previous == nil {
				return *old
			}
			previous.Executed = previous.Executed || old.Executed
			if previous.Drop.DropVersion == 0 {
				previous.Drop.DropVersion = old.Drop.DropVersion
			}
			return *previous
		})
	})
	if err != nil {
		return err
	}
	epoch := max(1, statement.Push.GetPathEpoch())
	for entry, err := range index.entries {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		note := &entry.Proof
		if cached.version >= note.ThroughVersion || !slices.Contains(note.Epochs, epoch) ||
			(note.Drop.DropVersion != 0 && statement.Push.GetBaseVersion() >= note.Drop.DropVersion) {
			continue
		}
		withheld := note.WithheldVersion == cached.version &&
			note.WithheldStatement != nil && *note.WithheldStatement == statement.Sha256
		if !withheld && !note.Executed && scan.pending(note.Drop.NotBefore) {
			continue
		}
		target, _, _ := strings.Cut(entry.Key, "-")
		if !evsCacheDropDigest(target) {
			return fmt.Errorf("%w: a path DROP without a statement digest", ErrSidecarStoreFailed)
		}
		cancelled, err := self.cacheDropCancelled(ctx, store, repoId, cached, &note.Drop, scan.client, target)
		if err != nil {
			return err
		}
		if !cancelled {
			note.Drop.Withheld = withheld
			return evsDroppedError(&note.Drop)
		}
	}
	return nil
}

// A later head can extend this cached history. A reseed can reuse the same version numbers with a different history.
func (self *evsCachedVersion) matchesHeadPin(pin *EvsPin) bool {
	if pin.Version < self.headVersion || (pin.Version == self.headVersion && pin.Chain != self.headChain) {
		return false
	}
	var reseedId []byte
	if pin.Loss != nil {
		reseedId = pin.Loss.IncidentId
	}
	return bytes.Equal(self.reseedId, reseedId)
}

// Earlier caches retained an empty marker, or a signed cancel without proof of its target.
// Rebuild only from the same ref's pinned chain, never from the marker or a directory listing alone.
func (self *evsMirrorCache) upgradeCacheCancel(
	ctx context.Context, store SidecarStore, repoId Id, cached *evsCachedVersion, client *EvsClient,
	id Id, version uint64, old *evsCachedMirrorCancel,
) (*evsCachedMirrorCancel, error) {
	ask, err := client.pins.ask(repoId, cached.refId)
	if err != nil {
		return nil, err
	}
	pin := ask.pin
	if pin == nil || !cached.matchesHeadPin(pin) || pin.Version <= version {
		return nil, errEvsCacheDropUnresolved
	}
	if old.Version != 0 && (old.Version <= version || old.Version > pin.Version ||
		old.Source != cached.store || !bytes.Equal(old.ReseedId, cached.reseedId)) {
		return nil, nil
	}
	mirror, err := openEvsMirror(client, repoId, nil)
	if err != nil {
		return nil, err
	}
	run := &evsMirrorRun{mirror: mirror}
	head := &EvsVerifiedHead{
		RepoId: repoId, RefId: pin.RefId, Version: pin.Version, Chain: pin.Chain,
		FromVersion: pin.Version, fromChain: pin.Chain, ask: ask,
	}
	for at := version + 1; at <= pin.Version; at++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if old.Version != 0 && old.Version != at {
			continue
		}
		statement, err := run.cacheDropStatement(head, at)
		if err != nil {
			return nil, err
		}
		if statement.Push.GetFlags() != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
			continue
		}
		checked, err := run.heldCacheDropPayload(statement)
		if err != nil {
			return nil, err
		}
		if checked == nil || checked.Drop == nil || !checked.Drop.Cancel() {
			continue
		}
		history := checked.Drop.History
		if history.GetCancelsVersion() != version || !bytes.Equal(history.GetCancelsDropId(), id[:]) {
			continue
		}
		if old.Version != 0 && (!bytes.Equal(statement.Bytes, old.Statement) || !bytes.Equal(checked.Drop.Body, old.Body)) {
			return nil, nil
		}
		statement, err = client.verifier.verifyWalked(ctx, statement.Bytes, repoId, pin.RefId, at, client.MovedBoundary(repoId, pin.RefId))
		if err != nil {
			return nil, err
		}
		if err := evsDropSignedBy(client.verifier, statement, repoId, true); err != nil {
			return nil, err
		}
		// The target check replays all the way to C_pin, placing the cancel there too.
		walked := &EvsVerifiedStatement{Version: at, Statement: statement}
		target, err := run.cacheCancelTarget(ctx, head, walked, history)
		if err != nil || target == nil {
			return nil, err
		}
		evidence := &evsMirrorCacheDropStore{cache: self, store: store, source: cached.store, head: head}
		if err := evidence.keep(walked, checked.Drop, target); err != nil {
			return nil, err
		}
		return evidence.cancelRecord(walked, checked.Drop, target), nil
	}
	return nil, errEvsCacheDropUnresolved
}

// A cancel checked on the same store and ref history. A path reply can leave the DROP version unplaced.
func (self *evsMirrorCache) cacheDropCancelled(
	ctx context.Context, store SidecarStore, repoId Id, cached *evsCachedVersion, drop *EvsDropState,
	client *EvsClient, target string,
) (bool, error) {
	prefix := self.dropPrefix("drop-cancel", cached.refId, cached.store, cached.reseedId, nil) + drop.DropId.String() + "/"
	match := func(name string, targetVersion uint64) (bool, error) {
		cancel, err := evsCacheReadJsonOrEmpty[evsCachedMirrorCancel](store, name, true)
		if err != nil || cancel == nil {
			return false, err
		}
		if cancel.TargetSha256 == "" {
			cancel, err = self.upgradeCacheCancel(ctx, store, repoId, cached, client, drop.DropId, targetVersion, cancel)
			if err != nil || cancel == nil {
				return false, err
			}
		}
		// Even an unplaced path observation names one particular signed statement.
		if !evsCacheDropDigest(cancel.TargetSha256) || cancel.TargetSha256 != target {
			return false, nil
		}
		if cancel.Version <= targetVersion || cancel.Source != cached.store || !bytes.Equal(cancel.ReseedId, cached.reseedId) {
			return false, nil
		}
		statement, err := ParseEvsStatementFormat2(cancel.Statement)
		if err != nil || statement.Push.GetFlags() != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) ||
			!bytes.Equal(statement.Push.GetRepoId(), repoId[:]) || !bytes.Equal(statement.Push.GetRefId(), cached.refId[:]) {
			return false, nil
		}
		history, err := evsCheckDropBody(DefaultEvsFormatSettings(), statement.Push, cancel.Body)
		if err != nil {
			return false, nil
		}
		return history.GetAction() == evsDropActionCancel && history.GetCancelsVersion() == targetVersion &&
			bytes.Equal(history.GetCancelsDropId(), drop.DropId[:]), nil
	}
	if drop.DropVersion != 0 {
		return match(prefix+strconv.FormatUint(drop.DropVersion, 10), drop.DropVersion)
	}
	index := &evsCacheDropIndex[uint64]{store: store, prefix: prefix + "unplaced/"}
	parse := func(name string) uint64 {
		version, err := strconv.ParseUint(name, 10, 64)
		if err != nil || strconv.FormatUint(version, 10) != name {
			return 0
		}
		return version
	}
	accepts := func(name string) bool { return parse(name) != 0 }
	err := self.migrateLegacyDrops(ctx, store, repoId, cached, prefix, index.prefix, accepts, func(name string) error {
		return index.keep(name, func(*uint64) uint64 { return parse(name) })
	})
	if err != nil {
		return false, err
	}
	for entry, err := range index.entries {
		if err != nil {
			return false, err
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		version := entry.Proof
		if version == 0 || entry.Key != strconv.FormatUint(version, 10) {
			return false, fmt.Errorf("%w: a cached cancellation targets another DROP version", ErrSidecarStoreFailed)
		}
		cancelled, err := match(prefix+entry.Key, version)
		if err != nil || cancelled {
			return cancelled, err
		}
	}
	return false, nil
}

// Matches the cached statement's independently verified name in its own epoch against the mirror's DROPs.
func (self *evsMirrorCache) checkMirrorDrops(
	ctx context.Context, repoId Id, store SidecarStore, cached *evsCachedVersion, contentStatement *EvsStatement,
	keys *evsReadKeys, scan *evsCacheDropScan,
) error {
	prefix := self.dropPrefix("mirror-drop", cached.refId, cached.store, cached.reseedId, nil)
	index := &evsCacheDropIndex[evsCachedMirrorDrop]{store: store, prefix: prefix}
	err := self.migrateLegacyDrops(ctx, store, repoId, cached, prefix, prefix, evsCacheDropDigest, func(name string) error {
		old, err := evsCacheReadJson[evsCachedMirrorDrop](store, prefix+name)
		if err != nil {
			return err
		}
		if old == nil {
			return fmt.Errorf("%w: a legacy mirror DROP disappeared during indexing", ErrSidecarStoreFailed)
		}
		digest := EvsStatementSha256(old.Statement)
		if hex.EncodeToString(digest[:]) != name {
			return fmt.Errorf("%w: a legacy mirror DROP has no matching statement", ErrSidecarStoreFailed)
		}
		key := name + "-" + strconv.FormatUint(old.Version, 10)
		return index.keep(key, func(*evsCachedMirrorDrop) evsCachedMirrorDrop { return *old })
	})
	if err != nil {
		return err
	}
	names, err := evsReadPathNames(cached.path)
	if err != nil {
		return err
	}
	epoch := max(1, contentStatement.Push.GetPathEpoch())
	tokenPathIn := cached.tokenPathIn(ctx, keys, names, epoch)
	for entry, err := range index.entries {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		note := &entry.Proof
		if note.Version <= cached.commitVersion || note.Version <= contentStatement.Push.GetBaseVersion() {
			continue
		}
		statement, err := ParseEvsStatementFormat2(note.Statement)
		if err != nil {
			return err
		}
		history, err := evsCheckDropBody(DefaultEvsFormatSettings(), statement.Push, note.Body)
		if err != nil {
			return err
		}
		notBefore := evsTime(history.GetNotBeforeMs())
		if scan.pending(notBefore) {
			continue
		}
		covered, coverErr := evsCacheMirrorCovers(history, epoch, cached.version, tokenPathIn)
		if !covered && coverErr == nil {
			continue
		}
		dropId, err := IdFromBytes(history.GetDropId())
		if err != nil {
			return err
		}
		signerId, err := IdFromBytes(statement.Push.GetSignerSidecarId())
		if err != nil {
			return err
		}
		drop := &EvsDropState{DropId: dropId, DropVersion: note.Version, SignerSidecarId: signerId, NotBefore: notBefore}
		cancelled, err := self.cacheDropCancelled(ctx, store, repoId, cached, drop, scan.client, hex.EncodeToString(statement.Sha256[:]))
		if err != nil {
			return err
		}
		if cancelled {
			continue
		}
		if coverErr != nil {
			return coverErr
		}
		return evsDroppedError(drop)
	}
	return nil
}

// The version's token path in each epoch: its own statement's as the change named it, else derived.
func (self *evsCachedVersion) tokenPathIn(ctx context.Context, keys *evsReadKeys, names [][]byte, epoch uint64) func(at uint64) (EvsTokenPath, error) {
	return func(at uint64) (EvsTokenPath, error) {
		if at == epoch && len(self.changePath) != 0 {
			return ParseEvsChangedTokenPath(self.changePath)
		}
		return keys.tokenPathIn(ctx, names, at)
	}
}

// Checks both coverage of the statement's own token path and the lineage's name across its epochs.
func evsCacheMirrorCovers(
	history *protocol.EvsDropHistory, epoch uint64, version uint64, tokenPathIn func(uint64) (EvsTokenPath, error),
) (bool, error) {
	for _, listing := range history.GetPaths() {
		if version >= listing.GetThroughVersion() {
			continue
		}
		for _, entry := range listing.GetLineage() {
			if entry.GetEpoch() != epoch {
				continue
			}
			tokenPath, err := tokenPathIn(epoch)
			if err != nil {
				return false, errEvsCacheDropUnresolved
			}
			if !bytes.Equal(bytes.Join(entry.GetTokenPath(), nil), tokenPath.Bytes()) {
				break
			}
			var keyErr error
			if evsDropLineageNamed(listing, func(at uint64) (EvsTokenPath, error) {
				named, err := tokenPathIn(at)
				keyErr = err
				return named, err
			}) {
				return true, nil
			}
			if keyErr != nil {
				return false, errEvsCacheDropUnresolved
			}
		}
	}
	return false, nil
}

// The cancellation statement and the statement digest at the exact ref version it cancels.
func (self *evsMirrorCacheDropStore) cancelRecord(
	walked *EvsVerifiedStatement, drop *EvsCheckedDrop, target *EvsStatement,
) *evsCachedMirrorCancel {
	return &evsCachedMirrorCancel{
		evsCachedMirrorDrop: evsCachedMirrorDrop{Version: walked.Version, Statement: walked.Statement.Bytes, Body: drop.Body},
		Source:              self.source, ReseedId: evsCacheReseedOf(self.head), TargetSha256: hex.EncodeToString(target.Sha256[:]),
	}
}

// Keeps what a sync's walk verified, and says of a cancel that it is one, and which DROP it took back, where the cache holds
// versions back for DROPs whose lists it has not read (evs_mirror_cache_destroyed.go).
func (self *evsMirrorCacheDropStore) keepWalked(walked *EvsVerifiedStatement, drop *EvsCheckedDrop, target *EvsStatement) error {
	if err := self.keep(walked, drop, target); err != nil || !drop.Cancel() {
		return err
	}
	return self.cache.noteCancel(self.head.RepoId, self.head.RefId, evsCacheReseedOf(self.head), walked, drop.History.GetCancelsVersion(), target)
}

// Keeps a verified DROP or cancel under the source of the mirror's pinned head.
func (self *evsMirrorCacheDropStore) keep(walked *EvsVerifiedStatement, drop *EvsCheckedDrop, target *EvsStatement) error {
	note := evsCachedMirrorDrop{Version: walked.Version, Statement: walked.Statement.Bytes, Body: drop.Body}
	history := drop.History
	reseedId := evsCacheReseedOf(self.head)
	scope, finish := self.cache.holdDropScope(self.head.RepoId, self.head.RefId, self.source, reseedId)
	defer finish()
	return scope.publish(func() error {
		if drop.Cancel() {
			if target == nil {
				return errEvsCacheDropUnresolved
			}
			id, err := IdFromBytes(history.GetCancelsDropId())
			if err != nil {
				return err
			}
			prefix := self.prefix("drop-cancel") + id.String() + "/"
			version := history.GetCancelsVersion()
			key := strconv.FormatUint(version, 10)
			index := &evsCacheDropIndex[uint64]{store: self.store, prefix: prefix + "unplaced/"}
			if err := index.keep(key, func(*uint64) uint64 { return version }); err != nil {
				return err
			}
			return evsCacheWriteJson(self.store, prefix+key, self.cancelRecord(walked, drop, target))
		}
		key := hex.EncodeToString(walked.Statement.Sha256[:]) + "-" + strconv.FormatUint(walked.Version, 10)
		index := &evsCacheDropIndex[evsCachedMirrorDrop]{store: self.store, prefix: self.prefix("mirror-drop")}
		return index.keep(key, func(*evsCachedMirrorDrop) evsCachedMirrorDrop { return note })
	})
}
