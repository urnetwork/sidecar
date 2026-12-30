//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// A missing shard, policy ambiguity or unverified chunk means read the
// file. The index is never the authority for a positive line match.
package sidecar

import (
	"context"
	"math"
	"slices"
	"unsafe"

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
	// What the walk asks of the files it has reached and of those read ahead with them, by path, for this one call.
	verdicts map[string]rgIndexVerdict
	// The git blob each file is asked about, by path, where the caller searches another version of the ref than the held
	// one: a current version of any other blob rules nothing out. Nil asks about the held version itself.
	oids map[string]EvsGitOid
	// The next files of a file's directory, read with it; nil reads each file's version alone.
	ahead func(name string, count int) []string
	// The head searched, under which the client keeps each file's checked version for its next search; nil where this
	// device's pin does not name it.
	head *evsFileVersionHead
	// The keys of each word that a search in vain says what is near to, nil where it says nothing (harness_rg_near.go).
	nearKeys []indexKeySet
}

// Whether a file's own rows at the held pin rule it out, then its size and mode, and its origin where the caller asked
// for it.
type rgIndexVerdict struct {
	excluded  bool
	byteCount uint64
	mode      uint32
	info      *EvsFileInfo
	// How much of each word's keys the file has, from 0 to 1.
	nearShares []float64
}

// A ref may have an independent index on ur/index. The content version
// below always belongs to the selected ref, never the companion. With the store out of reach, away, it is the index an
// earlier search of the same head left (evs_index_cache.go) or none: the files it rules out were never read, so this
// device holds no copy of them to search instead.
func (self *EvsRepo) rgIndexAt(ctx context.Context, ref []byte, refId Id, version uint64, query *SearchQuery, git bool, away bool) *rgIndexCandidates {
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
	contentHead := (*evsFileVersionHead)(nil)
	if pin, found, err := self.client.pins.Pin(self.repoId, refId); err == nil && found && pin.Version == version {
		contentHead = &evsFileVersionHead{repoId: self.repoId, refId: refId, version: version, chain: pin.Chain}
	}
	settings := DefaultIndexFormatSettings()
	policy := self.searchPolicy()
	winners := (*indexMergeWinners)(nil)
	if away {
		if contentHead != nil {
			winners, _ = self.client.searchIndexes.held(*contentHead).(*indexMergeWinners)
		}
	} else {
		store, indexId, indexVersion, indexHead := newIndexEvsStore(self, ref, false), refId, version, contentHead
		if git {
			store = newIndexEvsStore(self, nil, true)
			if indexId, err = store.refId(ctx); err != nil {
				return nil
			}
			head, err := store.Head(ctx)
			if err != nil {
				return nil
			}
			indexVersion = head.version
			indexHead = &evsFileVersionHead{repoId: self.repoId, refId: indexId, version: head.version, chain: head.chain}
		}
		read := func() *indexMergeWinners {
			return rgMergedIndex(ctx, &indexViewArgs{store: store, repoId: self.repoId, refId: indexId, refVersion: indexVersion, repoKind: row.GetKind(), companion: git, isAdmin: admin, settings: settings})
		}
		if contentHead == nil || policy == "" {
			winners = read()
		} else {
			limits := self.client.settings
			kept := self.client.searchIndexes.get(ctx, evsIndexCacheKey{content: *contentHead, index: *indexHead, policy: policy},
				limits.SearchIndexCacheByteCount, limits.SearchIndexKeepTimeout, func() (any, int64) {
					winners := read()
					if winners == nil {
						return nil, 0
					}
					return winners, winners.byteCount()
				})
			winners, _ = kept.(*indexMergeWinners)
		}
	}
	if winners == nil {
		return nil
	}
	return &rgIndexCandidates{content: content, refKey: refKey, refId: refId, version: version, query: query, chunkBytes: uint64(settings.ChunkByteCount), winners: winners, head: contentHead}
}

// The signed configuration this device judges the network by, by its chain; empty where it holds none.
func (self *EvsRepo) searchPolicy() string {
	state, err := self.client.verifier.config()
	if err != nil || state == nil {
		return ""
	}
	return string(state.Pin().GetChain())
}

// Every document of the one root args names, merged, whatever is asked of it; nil where a missing shard, an alarm or a
// format this build does not read leaves the index no authority. Searches share it, and none may change it.
func rgMergedIndex(ctx context.Context, args *indexViewArgs) *indexMergeWinners {
	view, err := indexLoadView(ctx, args)
	if err != nil || view.erasureSetUnreadable || view.newerFormat || len(view.alarms) != 0 || len(view.roots) != 1 {
		return nil
	}
	root := view.writeRoot()
	if root.off() {
		return nil
	}
	merged := indexNewMergeWinners()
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
			merged.consider(candidate)
		}
		for _, candidate := range winners.refs {
			merged.consider(candidate)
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
	merged.dropRefRows()
	return merged
}

// About what the documents take in memory: each one's row, words and place in the map.
func (self *indexMergeWinners) byteCount() int64 {
	byteCount := int64(0)
	for _, candidate := range self.documents {
		byteCount += int64(unsafe.Sizeof(*candidate)) + int64(len(candidate.keys))*int64(unsafe.Sizeof(uint32(0))) + 64
		if row := candidate.row; row != nil {
			byteCount += int64(unsafe.Sizeof(*row)) + int64(len(row.locator)+len(row.refId))
			for _, field := range row.fields {
				byteCount += int64(len(field))
			}
		}
	}
	return byteCount
}

// Check the current sealed path version at the held pin before narrowing. A search asks this of every file it visits, so
// the versions of a directory's next files come with the first one's, up to one read's path count, and one an earlier
// search read at the same head comes from the client.
func (self *rgIndexCandidates) excludes(ctx context.Context, name string, needsTrust bool) (*EvsFileInfo, bool) {
	if self == nil || self.query.Empty() {
		return nil, false
	}
	verdict, judged := self.verdicts[name]
	if !judged {
		if self.verdicts == nil {
			self.verdicts = map[string]rgIndexVerdict{}
		}
		if !self.recall(name, needsTrust) {
			self.ask(ctx, name, needsTrust)
		}
		verdict = self.verdicts[name]
	}
	return verdict.info, verdict.excluded
}

// The size of a file that excludes has ruled out; false for a link, which is no file of its own.
func (self *rgIndexCandidates) ruledOutByteCount(name string) (uint64, bool) {
	verdict := self.verdicts[name]
	return verdict.byteCount, verdict.excluded && verdict.mode != EvsGitModeSymlink
}

// Judges name, and the next files of its directory with it, by their current versions: read here, but for those that
// another search at this head is reading now, for which name waits once.
func (self *rgIndexCandidates) ask(ctx context.Context, name string, needsTrust bool) {
	names := []string{name}
	if self.ahead != nil {
		for _, next := range self.ahead(name, DefaultEvsFormatSettings().ReadMaxPathCount-1) {
			if _, judged := self.verdicts[next]; !judged && !self.recall(next, needsTrust) {
				names = append(names, next)
			}
		}
	}
	if self.head != nil {
		keys := make([]any, len(names))
		for index, path := range names {
			keys[index] = evsSharedVersion{head: *self.head, path: path, needsTrust: needsTrust}
		}
		mine, end, other := self.content.repo.client.sharedReads.begin(keys)
		if other != nil {
			select {
			case <-other:
			case <-ctx.Done():
				return
			}
			if self.recall(name, needsTrust) {
				return
			}
			names = names[:1]
		} else {
			defer end()
			own := names[:0]
			for index, path := range names {
				if mine[index] {
					own = append(own, path)
				}
			}
			names = own
		}
	}
	if !self.judge(ctx, names, needsTrust) && 1 < len(names) {
		// one path's own failure fails the whole read: from here each file is asked for alone
		self.ahead = nil
		self.judge(ctx, names[:1], needsTrust)
	}
}

// Judges name by the version an earlier search read at this head; false where the client keeps none that says enough.
func (self *rgIndexCandidates) recall(name string, needsTrust bool) bool {
	if self.head == nil {
		return false
	}
	version, held := self.content.repo.client.fileVersions.get(*self.head, name)
	if !held || needsTrust && version.file && version.provenance == nil {
		return false
	}
	self.verdicts[name] = self.verdict(name, &version, needsTrust)
	return true
}

// Reads the current versions of names in one read and keeps each one's verdict; false where the read failed. The
// metadata reader opens no body, even for a version without a digest.
func (self *rgIndexCandidates) judge(ctx context.Context, names []string, needsTrust bool) bool {
	repo := self.content.repo
	result, err := repo.read(ctx, self.refId, names, 0, false)
	if err != nil {
		return false
	}
	defer result.objects.close()
	head := indexHeadOfEvs(result.head)
	if head.version != self.version || len(result.replies) != len(names) {
		return false
	}
	if err := repo.client.preDecrypt(ctx, repo.repoId, self.refId, nil); err != nil {
		return false
	}
	for index, verified := range result.replies {
		version, err := self.versionOf(ctx, result, names[index], verified, needsTrust)
		if err != nil {
			self.verdicts[names[index]] = rgIndexVerdict{}
			continue
		}
		if self.head != nil && self.head.chain == head.chain {
			repo.client.fileVersions.put(*self.head, names[index], *version, repo.client.settings.FileVersionCacheCount)
		}
		self.verdicts[names[index]] = self.verdict(names[index], version, needsTrust)
	}
	return true
}

// What a verified answer shows at a path, its push's origin with it where the caller asks for that.
func (self *rgIndexCandidates) versionOf(ctx context.Context, result *evsReadResult, name string, verified *EvsVerifiedPath, needsTrust bool) (*evsFileVersion, error) {
	if verified.Absent || verified.Removal != nil || verified.Entry == nil || verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		return &evsFileVersion{}, nil
	}
	read, err := self.content.fileVersion(ctx, result, name, verified)
	if err != nil {
		return nil, err
	}
	version := &evsFileVersion{file: true, version: read.version, byteCount: read.byteCount, mode: read.mode, gitOid: read.gitOid, signerSidecarId: read.signerSidecarId}
	if needsTrust && evsProvenanceRead != nil {
		if version.provenance, err = evsProvenanceRead(ctx, self.content.repo, result, verified); err != nil {
			return nil, err
		}
	}
	return version, nil
}

// One file's verdict from its verified version at the pin.
func (self *rgIndexCandidates) verdict(name string, version *evsFileVersion, needsTrust bool) rgIndexVerdict {
	if !version.file || version.byteCount < 0 {
		return rgIndexVerdict{}
	}
	keys, ok := self.keysOfVersion(name, version.version, uint64(version.byteCount))
	if !ok || rgIndexMayMatch(self.query, keys) {
		return rgIndexVerdict{}
	}
	if self.oids != nil {
		if oid, asked := self.oids[name]; !asked || oid == (EvsGitOid{}) || version.gitOid != oid {
			return rgIndexVerdict{}
		}
	}
	if !needsTrust {
		return rgIndexVerdict{excluded: true, byteCount: uint64(version.byteCount), mode: version.mode, nearShares: self.nearSharesOf(keys)}
	}
	// A negative match can itself expose a path. Check the original push
	// before disclosing it, exactly as for a positive match.
	if evsProvenanceRead == nil {
		return rgIndexVerdict{}
	}
	return rgIndexVerdict{excluded: true, byteCount: uint64(version.byteCount), mode: version.mode, info: &EvsFileInfo{
		RefId: self.refId, HeadVersion: self.version, Version: version.version, Mode: version.mode, SignerSidecarId: version.signerSidecarId, Provenance: version.provenance,
	}}
}

func (self *rgIndexCandidates) excludesVersion(name string, version, size uint64) bool {
	keys, ok := self.keysOfVersion(name, version, size)
	return ok && !rgIndexMayMatch(self.query, keys)
}

func (self *rgIndexCandidates) nearSharesOf(keys indexKeySet) []float64 {
	if len(self.nearKeys) == 0 {
		return nil
	}
	shares := make([]float64, len(self.nearKeys))
	for i, wordKeys := range self.nearKeys {
		count := 0
		for _, key := range wordKeys {
			if _, ok := slices.BinarySearch(keys, key); ok {
				count += 1
			}
		}
		if count != 0 {
			shares[i] = float64(count) / float64(len(wordKeys))
		}
	}
	return shares
}

// The keys of a version of a file, false where the index doesn't have all of them.
//
// A utf-16 stream can expand to three bytes per two input bytes. Requiring
// the upper bound on decoded chunks is conservative for an unknown encoding.
func (self *rgIndexCandidates) keysOfVersion(name string, version, size uint64) (indexKeySet, bool) {
	if self.chunkBytes == 0 || size > math.MaxUint64/3 || version == 0 {
		return nil, false
	}
	maximum := 3 * ((size + 1) / 2)
	count := max(1, maximum/self.chunkBytes)
	if maximum > self.chunkBytes && maximum%self.chunkBytes != 0 {
		count++
	}
	if count > math.MaxUint32 || count > uint64(len(self.winners.documents)) {
		return nil, false
	}
	keys := indexKeySet{}
	for chunk := range count {
		key, err := indexDocKey(self.refKey, self.refId, []byte(name), uint32(chunk))
		if err != nil {
			return nil, false
		}
		winner := self.winners.documents[key]
		if winner == nil || winner.kind != indexEntryFull || winner.version != version || winner.row == nil {
			return nil, false
		}
		row := winner.row
		if row.docKind != indexDocFile || row.flags&indexRowInexact != 0 || row.locator != name || row.byteCount != size ||
			row.chunk != chunk || row.trigramCount != uint64(len(winner.keys)) {
			return nil, false
		}
		keys = keys.with(winner.keys)
	}
	return keys, true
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
