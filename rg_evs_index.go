//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// A missing shard, policy ambiguity or unverified chunk means read the
// file. The index is never the authority for a positive line match.
package sidecar

import (
	"context"
	"math"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// One held root, merged under the ordinary newest and erasure rules.
type rgIndexCandidates struct {
	content    *indexEvsStore
	refKey     []byte
	refId      Id
	version    uint64
	query      *SearchQuery
	chunkBytes uint64
	winners    *indexMergeWinners
}

// A ref may have an independent index on ur/index. The content version
// below always belongs to the selected ref, never the companion.
func (self *EvsRepo) rgIndexAt(ctx context.Context, ref []byte, refId Id, version uint64, query *SearchQuery, git bool) *rgIndexCandidates {
	row, err := self.repoRow()
	if err != nil || row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || AclRepoIsInbox(row) || len(row.GetPrefixRules()) != 0 {
		return nil
	}
	key, err := self.client.args.Gkm.CurrentRepoKey(ctx, self.repoId)
	if err != nil {
		return nil
	}
	refKey, err := indexRefKey(key)
	if err != nil {
		return nil
	}
	admin, err := self.indexAdmins()
	if err != nil {
		return nil
	}
	content := newIndexEvsStore(self, ref, false)
	content.searchMetadata = true
	store := newIndexEvsStore(self, ref, false)
	indexId, indexVersion := refId, version
	if git {
		store = newIndexEvsStore(self, nil, true)
		indexId, err = store.refId(ctx)
		if err != nil {
			return nil
		}
		head, err := store.Head(ctx)
		if err != nil {
			return nil
		}
		indexVersion = head.version
	}
	settings := DefaultIndexFormatSettings()
	view, err := indexLoadView(ctx, &indexViewArgs{store: store, repoId: self.repoId, refId: indexId, refVersion: indexVersion, repoKind: row.GetKind(), companion: git, isAdmin: admin, settings: settings})
	if err != nil || view.erasureSetUnreadable || view.newerFormat || len(view.alarms) != 0 || len(view.roots) != 1 {
		return nil
	}
	root := view.writeRoot()
	if root.off() {
		return nil
	}
	candidates := &rgIndexCandidates{content: content, refKey: refKey, refId: refId, version: version, query: query, chunkBytes: uint64(settings.ChunkByteCount), winners: indexNewMergeWinners()}
	merge := func(bucket *indexViewBucket, files []*indexViewShard) bool {
		shards := []*indexShard{}
		for _, file := range files {
			shard, err := view.shard(ctx, file)
			if err != nil || shard == nil {
				return false
			}
			shards = append(shards, shard)
		}
		winners, err := indexMergeCandidates(bucket, shards, nil, bucket != nil, true, view.erased, map[Id]uint32{})
		if err != nil {
			return false
		}
		for _, candidate := range winners.documents {
			candidates.winners.consider(candidate)
		}
		for _, candidate := range winners.refs {
			candidates.winners.consider(candidate)
		}
		return true
	}
	if !merge(&indexViewBucket{}, root.allShards) {
		return nil
	}
	for _, bucket := range root.buckets {
		if !merge(bucket, bucket.shards) {
			return nil
		}
	}
	candidates.winners.dropRefRows()
	return candidates
}

// Check the current sealed path version at the held pin before narrowing.
// The metadata reader opens no body, even for a version without a digest.
func (self *rgIndexCandidates) excludes(ctx context.Context, name string, needsTrust bool) (*EvsFileInfo, bool) {
	if self == nil || self.query.Empty() {
		return nil, false
	}
	repo := self.content.repo
	result, err := repo.read(ctx, self.refId, []string{name}, 0, false)
	if err != nil {
		return nil, false
	}
	defer result.objects.close()
	if indexHeadOfEvs(result.head).version != self.version || len(result.replies) != 1 {
		return nil, false
	}
	verified := result.replies[0]
	if verified.Absent || verified.Removal != nil || verified.Entry == nil || verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		return nil, false
	}
	if err := repo.client.preDecrypt(ctx, repo.repoId, self.refId, nil); err != nil {
		return nil, false
	}
	version, err := self.content.fileVersion(ctx, result, name, verified)
	if err != nil || version.byteCount < 0 || !self.excludesVersion(name, version.version, uint64(version.byteCount)) {
		return nil, false
	}
	if !needsTrust {
		return nil, true
	}
	// A negative match can itself expose a path. Check the original push
	// before disclosing it, exactly as for a positive match.
	if evsProvenanceRead == nil {
		return nil, false
	}
	provenance, err := evsProvenanceRead(ctx, repo, result, verified)
	if err != nil {
		return nil, false
	}
	return &EvsFileInfo{RefId: self.refId, HeadVersion: self.version, Version: version.version, SignerSidecarId: version.signerSidecarId, Provenance: provenance}, true
}

// A utf-16 stream can expand to three bytes per two input bytes. Requiring
// the upper bound on decoded chunks is conservative for an unknown encoding.
func (self *rgIndexCandidates) excludesVersion(name string, version, size uint64) bool {
	if self.chunkBytes == 0 || size > math.MaxUint64/3 || version == 0 {
		return false
	}
	maximum := 3 * ((size + 1) / 2)
	count := max(1, maximum/self.chunkBytes)
	if maximum > self.chunkBytes && maximum%self.chunkBytes != 0 {
		count++
	}
	if count > math.MaxUint32 || count > uint64(len(self.winners.documents)) {
		return false
	}
	keys := indexKeySet{}
	for chunk := range count {
		key, err := indexDocKey(self.refKey, self.refId, []byte(name), uint32(chunk))
		if err != nil {
			return false
		}
		winner := self.winners.documents[key]
		if winner == nil || winner.kind != indexEntryFull || winner.version != version || winner.row == nil {
			return false
		}
		row := winner.row
		if row.docKind != indexDocFile || row.flags&indexRowInexact != 0 || row.locator != name || row.byteCount != size ||
			row.chunk != chunk || row.trigramCount != uint64(len(winner.keys)) {
			return false
		}
		keys = keys.with(winner.keys)
	}
	return !rgIndexMayMatch(self.query, keys)
}

// Each group must have at least one alternative with every required key.
// Union before this test permits a match crossing a chunk boundary.
func rgIndexMayMatch(query *SearchQuery, keys indexKeySet) bool {
	for _, group := range query.Groups {
		found := false
		for _, term := range group {
			if !slices.ContainsFunc(term.trigrams, func(key uint32) bool { _, ok := slices.BinarySearch(keys, key); return !ok }) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
