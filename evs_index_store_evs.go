//go:build !ios_extension

// indexRefStore over EvsRepo (§11.14's head and commit rows; §11.9; SEARCH-M10-13): what every index builder reads and
// writes of one ref through the verifying reader and the push sender, so merges, roll-ups, backfills, companion pushes
// and the CUT run on the real path as they run on the fake.
//
//	Head     the ref's verified head: its version, chain and index_epoch, and its push's signed time where the
//	         read's walk holds that statement (0 where it does not, which nothing in the index reads)
//	List     the index's directories walked at the head, one verified read a directory, then every file's entry
//	         version a ReadMaxPathCount at a time: its version, its push's commit version, signer and signed time,
//	         and its plaintext's length and content_sha256 from its sealed fields. The settings, the one versioned
//	         file, carry no content_sha256, so its content is read and hashed, which is what Read holds it to; a
//	         settings version whose key a committed ERASE destroyed (ErrEvsErased) is listed with no hash, by the
//	         version a write replacing it names, and Settings passes over it. Settings a push removed are named apart,
//	         read with the first files, since the versions below a removal count still where no admin signed it
//	         EvsRepo reads a directory or a file at the ref's head, or at a version of the path itself, never at an
//	         older ref version, so a listing asked at a ref version is the head's, and where the head is no longer
//	         that version, or moves while the walk reads, the index moved under its reader: errIndexCollected, on
//	         which a builder reruns from its read, and errEvsIndexMoved, on which a hooked push is planned again,
//	         never a state other than the one asked for under its name
//	Settings the newest settings an admin signed that still read, however much others wrote over them
//	         (evs_index_settings_walk.go), those a push after the ref version asked for wrote left out, read and
//	         hashed the same way; one evs no longer keeps, collected, or whose key a committed ERASE destroyed, which
//	         reads as erased (evs_read_erased.go), left out too, and a write over an erased version plans a
//	         checkpoint (evs_plan_erased.go)
//	Read     one version's plaintext, reconstructed and verified by evs's reader, then held to its content_sha256
//	         where the version carries one; a replaced versionless version answers errIndexCollected. A version the
//	         eraser's Retained names from History carries none, and is held to what evs's reader held it to, its
//	         entry's own sealed size, git oid and content_sha256 (QD-1110), so a writer's head file at its second
//	         version reads its first
//	caps     every read is held to its path's cap, a slot's or erasure set's 16,208 B and 1 MiB for any other index
//	         file (indexPathCap; D-EVS-48), before it is read past it: a file whose sealed size passes the cap is read
//	         not at all, the settings' listed with no hash, and one whose size the read does not know first is read
//	         no further than the cap. Past it a read answers errIndexPastCap, which every reader takes as the format's
//	         refusal of a file past its cap, dropping it and raising index_malformed; Settings gives such a version
//	         with no hash and a size past the cap, which Read refuses unread (owner decision 815)
//	Commit   one push of index files and removals through EvsRepo's sender, each write the index's reserved
//	         writer's (versioning 2, staged under 16 KiB; the settings versioning 0) held to the version its builder
//	         read (IfVersion, so 5g's path CAS spans the build to the commit), naming the push's index_epoch, its
//	         signed time the builder's own, a CUT flagged; refusals come back as *indexRefusal, a full cluster's
//	         507 as the storage limit's quota refusal (indexRefusalOfEvs; QD-1118)
//
// A CLOSURE goes through the eraser's seam at the end of this file (indexEraseStore's Closure, over EvsRepo.Closure,
// which seals its erasure note), so Commit refuses one. Paths stay on the device (I-13). Safe for concurrent use as
// EvsRepo is.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The index of one ref on EvsRepo: a file-mode ref's .ur-index/, or ur/index.
type indexEvsStore struct {
	repo *EvsRepo
	// The content ref's name, or ur/index.
	refName   []byte
	companion bool
	// A protected search listing reads only authenticated file metadata; the round requests the bodies later.
	searchMetadata bool
}

// The store of a file-mode ref's own index (refName nil is main), or of the repo's ur/index (companion).
func newIndexEvsStore(repo *EvsRepo, refName []byte, companion bool) *indexEvsStore {
	if companion {
		refName = evsIndexRefName
	} else if refName == nil {
		refName = EvsMainRefName
	}
	return &indexEvsStore{repo: repo, refName: refName, companion: companion}
}

// The directory the index's files sit under: .ur-index on a file-mode ref, the root of ur/index.
func (self *indexEvsStore) rootDirectory() string {
	if self.companion {
		return ""
	}
	return strings.TrimSuffix(indexFileModePrefix, "/")
}

// The ref's id, from its name.
func (self *indexEvsStore) refId(ctx context.Context) (Id, error) {
	return self.repo.RefIdOf(ctx, self.refName)
}

// The head a read verified, as the index reads it.
func indexHeadOfEvs(head *EvsVerifiedHead) *indexRefHead {
	indexHead := &indexRefHead{version: head.Version, chain: head.Chain, indexEpoch: head.Head.GetIndexEpoch()}
	if statement, ok := head.StatementAt(head.Version); ok && statement.Statement != nil {
		indexHead.signedTimeMs = statement.Statement.Push.GetTimeMs()
	}
	return indexHead
}

// See indexRefStore.
func (self *indexEvsStore) Head(ctx context.Context) (*indexRefHead, error) {
	refId, err := self.refId(ctx)
	if err != nil {
		return nil, err
	}
	result, err := self.repo.read(ctx, refId, []string{""}, 0, true)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	return indexHeadOfEvs(result.head), nil
}

// The index moved under a read asked at a ref version that is no longer the head (see the file header).
func indexEvsMoved(refVersion uint64, headVersion uint64) error {
	return fmt.Errorf("%w: %w: read at %d, the head at %d", errIndexCollected, errEvsIndexMoved, refVersion, headVersion)
}

// See indexRefStore, and the file header's List row.
func (self *indexEvsStore) List(ctx context.Context, refVersion uint64) (*indexListing, error) {
	refId, err := self.refId(ctx)
	if err != nil {
		return nil, err
	}
	// the head every read of the walk must show, the one asked for where one was
	walkVersion := refVersion
	held := func(headVersion uint64) error {
		if walkVersion == 0 {
			walkVersion = headVersion
		}
		if headVersion != walkVersion {
			return indexEvsMoved(walkVersion, headVersion)
		}
		return nil
	}
	directories := []string{self.rootDirectory()}
	filePaths := []string{}
	for 0 < len(directories) {
		directory := directories[0]
		directories = directories[1:]
		listing, err := self.repo.List(ctx, &EvsReadArgs{RefId: &refId, Path: directory, IndexFiles: true})
		if errors.Is(err, ErrEvsPathAbsent) && directory == self.rootDirectory() {
			// no index on the ref yet
			break
		}
		if err != nil {
			return nil, err
		}
		if err := held(listing.HeadVersion); err != nil {
			return nil, err
		}
		for _, entry := range listing.Entries {
			child := string(entry.Name)
			if directory != "" {
				child = directory + "/" + child
			}
			switch entry.Kind {
			case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
				directories = append(directories, child)
			default:
				filePaths = append(filePaths, child)
			}
		}
	}
	indexListing := &indexListing{}
	batchCount := DefaultEvsFormatSettings().ReadMaxPathCount - 2
	for start := 0; start < len(filePaths) || indexListing.head == nil; start += batchCount {
		batch := filePaths[start:min(len(filePaths), start+batchCount)]
		if len(batch) == 0 {
			// the head alone, for an index with no file
			batch = []string{self.rootDirectory()}
		}
		if start == 0 {
			// settings that don't stand, asked for with the first files: a removal says there were some
			for _, rootNumber := range []uint32{indexRootNumber, indexMailRootNumber} {
				if path := indexNewPaths(self.companion, rootNumber).settings(); !slices.Contains(filePaths, path) {
					batch = append(slices.Clip(batch), path)
				}
			}
		}
		listed, err := self.fileVersions(ctx, refId, batch)
		if err != nil {
			return nil, err
		}
		if err := held(listed.head.version); err != nil {
			return nil, err
		}
		if indexListing.head == nil {
			indexListing.head = listed.head
		}
		indexListing.files = append(indexListing.files, listed.files...)
		indexListing.removedSettings = append(indexListing.removedSettings, listed.removedSettings...)
		if len(filePaths) <= start+batchCount {
			break
		}
	}
	return indexListing, nil
}

// The entry versions of paths at the head, each with its sealed fields' length and content_sha256, and the head the
// read verified. A path that does not stand, a directory among them, is left out, removed settings named apart.
func (self *indexEvsStore) fileVersions(ctx context.Context, refId Id, paths []string) (*indexListing, error) {
	result, err := self.repo.read(ctx, refId, paths, 0, false)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	if err := self.repo.client.preDecrypt(ctx, self.repo.repoId, refId, nil); err != nil {
		return nil, err
	}
	listing := &indexListing{head: indexHeadOfEvs(result.head)}
	for index, verified := range result.replies {
		if verified.Entry == nil || verified.Removal != nil || verified.Absent ||
			verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
			if parsed, ok := indexParsePath(paths[index], self.companion); ok && parsed.kind == indexPathSettings && verified.Removal != nil {
				listing.removedSettings = append(listing.removedSettings, paths[index])
			}
			continue
		}
		file, err := self.fileVersion(ctx, result, paths[index], verified)
		if err != nil {
			return nil, err
		}
		listing.files = append(listing.files, file)
	}
	return listing, nil
}

// The paths in each of directories at the ref's head, read at once, none of one that is not there; and that head.
func (self *indexEvsStore) childPaths(ctx context.Context, refId Id, directories []string) ([]string, *indexRefHead, error) {
	result, err := self.repo.read(ctx, refId, directories, 0, false)
	if err != nil {
		return nil, nil, err
	}
	defer result.objects.close()
	if err := self.repo.client.preDecrypt(ctx, self.repo.repoId, refId, nil); err != nil {
		return nil, nil, err
	}
	children := []string{}
	for index, verified := range result.replies {
		if verified.Entry == nil || verified.Removal != nil || verified.Absent ||
			verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			continue
		}
		rows, err := self.repo.openListing(ctx, result, index)
		if err != nil {
			return nil, nil, err
		}
		for _, row := range rows {
			children = append(children, directories[index]+"/"+string(row.name))
		}
	}
	return children, indexHeadOfEvs(result.head), nil
}

// The sealed fields of a verified entry version: its size, its mode and its digest.
func (self *indexEvsStore) openFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*protocol.EvsSealedFields, error) {
	entry := verified.Entry
	manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
	if err != nil {
		return nil, err
	}
	if entry.GetVersioning() == 0 {
		return EvsOpenFields(manifest, entry.GetSealedFields())
	}
	return EvsOpenFieldsFormat2(manifest, entry.GetSealedFields(), entry.GetVersioning())
}

// One verified entry version as the index reads it.
func (self *indexEvsStore) fileVersion(ctx context.Context, result *evsReadResult, path string, verified *EvsVerifiedPath) (*indexFileVersion, error) {
	entry := verified.Entry
	push := verified.Statement.Push
	fields, err := self.openFields(ctx, result, verified)
	if err != nil {
		return nil, err
	}
	signer, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil {
		return nil, fmt.Errorf("%w: a statement's signer", ErrEvsSealInvalid)
	}
	file := &indexFileVersion{
		path: path, version: entry.GetVersion(), commitVersion: verified.CommitVersion, baseVersion: push.GetBaseVersion(), byteCount: int(fields.GetSize()),
		mode: fields.GetMode(), signerSidecarId: signer, signedTimeMs: push.GetTimeMs(),
		cut: push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_CUT) != 0,
	}
	if fields.GetOidKind() == protocol.EvsOidKind_EVS_OID_SHA1 && len(fields.GetGitOid()) == len(file.gitOid) {
		file.gitOid = EvsGitOid(fields.GetGitOid())
	}
	if len(fields.GetContentSha256()) == sha256.Size {
		copy(file.contentSha256[:], fields.GetContentSha256())
		return file, nil
	}
	if self.searchMetadata {
		// A missing digest is left to the protected settings history. No body opens during discovery.
		if parsed, ok := indexParsePath(path, self.companion); ok && parsed.kind == indexPathSettings {
			file.contentSha256 = memberSearchSettingsDigest(fields)
		}
		return file, nil
	}
	maxByteCount := self.pathCap(path)
	if uint64(maxByteCount) < fields.GetSize() {
		// past its path's cap by its sealed size: listed with no hash, read not at all (the file header's caps row)
		return file, nil
	}
	// a versioned file, the settings: its content, verified by evs's reader, is what its hash is of
	plaintext, err := self.readVerified(ctx, result.refId, path, file.version, maxByteCount)
	if errors.Is(err, ErrEvsErased) {
		// its key a committed ERASE destroyed: listed by its version, with no hash (the file header's List row)
		return file, nil
	}
	if err != nil {
		return nil, err
	}
	file.contentSha256 = sha256.Sum256(plaintext)
	return file, nil
}

// A file past its path's cap, read no further than it (the file header's caps row): the format's refusal of one, which
// a reader answers by dropping the file and raising index_malformed.
var errIndexPastCap = fmt.Errorf("%w: a file past its path's cap", errIndexMalformed)

// The most an index file at path holds: its path's cap, a slot's or erasure set's 16,208 B and 1 MiB for any other
// (indexPathCap), 1 MiB for a path the index does not name (D-EVS-48).
func (self *indexEvsStore) pathCap(path string) int {
	if parsed, ok := indexParsePath(path, self.companion); ok {
		return indexPathCap(parsed.kind, DefaultIndexFormatSettings())
	}
	return indexShardPaddedMaxByteCount
}

// What a read of an index file holds: at most maxByteCount bytes, the write past them refused with errIndexPastCap,
// so a file is never read further than its path's cap (owner decision 815). No io.ReaderFrom, so a copy into it goes
// through Write.
type indexCappedBuffer struct {
	content      []byte
	maxByteCount int
}

// Appends p, or refuses it past the cap.
func (self *indexCappedBuffer) Write(p []byte) (int, error) {
	if self.maxByteCount-len(self.content) < len(p) {
		return 0, errIndexPastCap
	}
	self.content = append(self.content, p...)
	return len(p), nil
}

// One version's plaintext as evs's reader reconstructs and verifies it, read no further than maxByteCount, past which
// it answers errIndexPastCap; errIndexCollected wrapped for a replaced versionless version.
func (self *indexEvsStore) readVerified(ctx context.Context, refId Id, path string, version uint64, maxByteCount int) ([]byte, error) {
	buffer := &indexCappedBuffer{maxByteCount: maxByteCount}
	if _, err := self.repo.ReadVersion(ctx, &EvsReadArgs{RefId: &refId, Path: path, Version: version}, buffer); err != nil {
		if errors.Is(err, ErrEvsCollected) {
			return nil, fmt.Errorf("%w: %w", errIndexCollected, err)
		}
		return nil, err
	}
	return buffer.content, nil
}

// An admin's settings version as the index reads it: its content read and hashed, or, where this store reads metadata
// alone, what its sealed fields say (the file header's Settings row).
func (self *indexEvsStore) settingsFile(ctx context.Context, refId Id, path string, version *EvsHistoryVersion) (*indexFileVersion, error) {
	if self.searchMetadata {
		result, err := self.repo.read(ctx, refId, []string{path}, version.Version, false)
		if err != nil {
			return nil, err
		}
		defer result.objects.close()
		verified := result.replies[0]
		if verified.Entry == nil || verified.Entry.Version != version.Version || verified.CommitVersion != version.CommitVersion {
			return nil, errIndexCollected
		}
		return self.fileVersion(ctx, result, path, verified)
	}
	file := &indexFileVersion{
		path: path, version: version.Version, commitVersion: version.CommitVersion,
		signerSidecarId: version.SignerSidecarId, signedTimeMs: version.Time.UnixMilli(),
	}
	maxByteCount := self.pathCap(path)
	plaintext, err := self.readVerified(ctx, refId, path, version.Version, maxByteCount)
	if errors.Is(err, errIndexPastCap) {
		// past its path's cap, read no further: no hash, and a size past the cap, which Read refuses unread (the file
		// header's caps row)
		file.byteCount = maxByteCount + 1
		return file, nil
	}
	if err != nil {
		return nil, err
	}
	file.contentSha256, file.byteCount = sha256.Sum256(plaintext), len(plaintext)
	return file, nil
}

// See indexRefStore. A version Retained named carries no hash: its history gives none, and evs's reader has held the
// bytes to the entry's own sealed fields.
func (self *indexEvsStore) Read(ctx context.Context, file *indexFileVersion) ([]byte, error) {
	maxByteCount := self.pathCap(file.path)
	if maxByteCount < file.byteCount {
		// past its path's cap by the size its listing gave: read not at all (the file header's caps row)
		return nil, errIndexPastCap
	}
	refId, err := self.refId(ctx)
	if err != nil {
		return nil, err
	}
	plaintext, err := self.readVerified(ctx, refId, file.path, file.version, maxByteCount)
	if err != nil {
		return nil, err
	}
	if file.contentSha256 != ([sha256.Size]byte{}) && sha256.Sum256(plaintext) != file.contentSha256 {
		return nil, fmt.Errorf("%w: plaintext hash mismatch", ErrEvsSealInvalid)
	}
	return plaintext, nil
}

// See indexRefStore.
func (self *indexEvsStore) Commit(ctx context.Context, push *indexPush) (*indexCommitted, error) {
	// who signs, read before the push: this device can close as the push is answered, and has no identity then
	signer, err := self.repo.client.sidecarId()
	if err != nil {
		return nil, err
	}
	extras := &evsPushExtras{indexEpoch: push.indexEpoch, signedTimeMs: push.signedTimeMs}
	switch push.kind {
	case indexPushCut:
		// evs takes a CUT only from an admin, refusing one below it 403 before any write (§11.12's cut and directory
		// rows), so it goes under the admin scope, as a CLOSURE does (EvsRepo.Closure)
		extras.flags, extras.scope = uint32(protocol.EvsPushFlag_EVS_PUSH_CUT), evsScopeAdmin
	case indexPushClosure:
		return nil, fmt.Errorf("%w: a CLOSURE goes through the eraser", ErrEvsWriteInvalid)
	}
	writes := []*EvsPathWrite{}
	for _, file := range push.files {
		replaces := file.replaces
		options := &EvsWriteOptions{Reserved: EvsReservedIndex}
		if parsed, ok := indexParsePath(file.path, self.companion); ok && parsed.kind == indexPathSettings {
			// the settings keep every version, since only a repo admin's counts (§11.14's settings row)
			options.Versioning = EvsVersioningOn
		}
		writes = append(writes, &EvsPathWrite{Path: file.path, Content: bytes.NewReader(file.plaintext), IfVersion: &replaces, Options: options})
	}
	for _, removal := range push.removals {
		version := removal.version
		writes = append(writes, &EvsPathWrite{Path: removal.path, Remove: true, IfVersion: &version, Options: &EvsWriteOptions{Reserved: EvsReservedIndex}})
	}
	if len(writes) == 0 {
		return nil, fmt.Errorf("%w: an index push of nothing", ErrEvsWriteInvalid)
	}
	if push.exact {
		refId, err := self.refId(ctx)
		if err != nil {
			return nil, err
		}
		head, err := self.repo.readHeadAlone(ctx, refId, true)
		if err != nil {
			return nil, err
		}
		if !head.Head.GetSupportsExactHead() {
			// an evs that would commit it anywhere
			return nil, errEvsIndexExactUnsupported
		}
		extras.flags, extras.exactVersion = uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD), push.baseVersion
	}
	result, err := self.repo.writePaths(ctx, &EvsWritePathsArgs{RefName: self.refName, Writes: writes}, extras)
	if errors.Is(err, errEvsExactHeadMoved) || push.exact && evsExactHeadRefused(err) {
		return nil, errors.Join(&indexRefusal{kind: indexRefusalConflict}, err)
	}
	if err != nil {
		return nil, indexRefusalOfEvs(err)
	}
	committed := &indexCommitted{version: result.Version}
	for index, file := range push.files {
		committed.files = append(committed.files, &indexFileVersion{
			path: file.path, version: result.PathVersions[index], commitVersion: result.Version,
			contentSha256: sha256.Sum256(file.plaintext), byteCount: len(file.plaintext), signerSidecarId: signer,
			signedTimeMs: push.signedTimeMs,
		})
	}
	return committed, nil
}

// The eraser's seam over EvsRepo (indexEraseStore; SEARCH-M10-17): a CLOSURE through EvsRepo.Closure, each file the
// index's reserved writer's, held to the version its eraser read and padded already to that version's length; an
// ERASE through EvsRepo.Erase; the keys through EraseOlderVersions, which fails closed on a path it can't walk whole; the
// erasure's progress from the ref's CLOSUREs and the erasure ref's ERASEs, by their notes. Retained finds removed
// index paths in the ref's signed directory deltas and holds every path's walk to the signed writes at one head.
// A version whose every slot a committed ERASE named opens under no key, its staged bytes with it, and evs still lists
// it kept and refuses its read for the key: Retained leaves it out, nothing being left there to hold, so the walk of
// an erasure resumed after another's ERASE goes on (QD-1110; question mail-m10-04-index-eraser-history-reads).
var _ indexEraseStore = (*indexEvsStore)(nil)

// A refusal of an eraser's push or upload as the index reads it, with the allowance a 429 or the storage limit's
// QuotaRefusal names. A full cluster's 507 CLUSTER_FULL is the index's quota refusal too (indexRefusalOfEvs; QD-1118),
// naming its wait alone, its Retry-After, and no allowance, so the eraser waits it out as at the storage limit.
func indexEraseRefusalOfEvs(err error) error {
	refusal := indexRefusalOfEvs(err)
	typed, ok := refusal.(*indexRefusal)
	if !ok || typed.kind != indexRefusalRetry && typed.kind != indexRefusalQuota {
		return refusal
	}
	if evsError, ok := EvsErrorOf(err); ok && evsError.Quota != nil {
		typed.quota = &QuotaRefusal{
			LimitKey: evsError.Quota.GetLimitKey(), Limit: evsError.Quota.GetLimit(), Used: evsError.Quota.GetUsed(),
			RetryAfterMs: evsError.Quota.GetRetryAfterMs(), Upgrade: evsError.Quota.GetUpgrade(),
		}
	}
	return typed
}

// See indexEraseStore.
func (self *indexEvsStore) Closure(ctx context.Context, closure *indexClosurePush) (*indexCommitted, error) {
	// who signs, read before the push: this device can close as the push is answered, and has no identity then
	signer, err := self.repo.client.sidecarId()
	if err != nil {
		return nil, err
	}
	writes := make([]*EvsPathWrite, 0, len(closure.files))
	for _, file := range closure.files {
		replaces := file.replaces
		writes = append(writes, &EvsPathWrite{
			Path: file.path, Content: bytes.NewReader(file.plaintext), IfVersion: &replaces,
			Options: &EvsWriteOptions{Reserved: EvsReservedIndex},
		})
	}
	result, err := self.repo.Closure(ctx, &EvsClosureArgs{
		ErasureId: closure.erasureId, RefName: self.refName, Writes: writes, Erased: closure.erased,
	})
	if err != nil {
		return nil, indexEraseRefusalOfEvs(err)
	}
	committed := &indexCommitted{version: result.Version}
	for index, file := range closure.files {
		committed.files = append(committed.files, &indexFileVersion{
			path: file.path, version: result.PathVersions[index], commitVersion: result.Version,
			contentSha256: sha256.Sum256(file.plaintext), byteCount: len(file.plaintext), signerSidecarId: signer,
			signedTimeMs: closure.signedTimeMs,
		})
	}
	return committed, nil
}

// See indexEraseStore.
func (self *indexEvsStore) Erase(ctx context.Context, erase *indexErasePush) error {
	_, err := self.repo.Erase(ctx, &EvsEraseArgs{
		ErasureId: erase.erasureId, Keys: erase.keys, Complete: erase.complete, Note: erase.note, Completion: erase.completion,
	})
	if err != nil {
		return indexEraseRefusalOfEvs(err)
	}
	return nil
}

// See indexEraseStore. A path of more versions than one page is held to the signed writes too, since Retained leaves such
// a path once it is decided.
func (self *indexEvsStore) KeysOf(ctx context.Context, erasureId Id, paths []string, end *evsEraseEnd) (*EvsEraseOlderResult, error) {
	var signed map[string]map[uint64]bool
	left, err := self.repo.EraseOlderVersions(ctx, &EvsEraseOlderArgs{
		ErasureId: erasureId, RefName: self.refName, Paths: paths, end: end, isPartial: true,
		writes: func(ctx context.Context, path string, first *EvsHistory) (*evsEraseWrites, error) {
			if signed == nil {
				head, err := self.repo.readHeadAlone(ctx, first.RefId, true)
				if err != nil {
					return nil, err
				}
				if signed, err = self.retainedFileWrites(ctx, head); err != nil {
					return nil, err
				}
			}
			return newEvsEraseWrites(signed[path], first.Versions[0].CommitVersion), nil
		},
	})
	if err != nil {
		return nil, indexEraseRefusalOfEvs(err)
	}
	return left, nil
}

// See indexEraseStore. Each path's history includes its newest removal, where it no longer stands.
func (self *indexEvsStore) Retained(ctx context.Context, args *indexRetainedArgs) (bool, bool, error) {
	refId, err := self.refId(ctx)
	if err != nil {
		return false, false, err
	}
	head, err := self.repo.readHeadAlone(ctx, refId, true)
	if err != nil {
		return false, false, err
	}
	if args.headVersion != 0 && args.headVersion != head.Version {
		return false, false, indexEvsMoved(args.headVersion, head.Version)
	}
	signed, err := self.retainedFileWrites(ctx, head)
	if err != nil {
		return false, false, err
	}
	row, err := self.repo.repoRow()
	if err != nil {
		return false, false, err
	}
	unreached := false
	complete := self.repo.client.format2Reader() != nil && evsRepoSlotKeyed(row) && head.Head.GetBase() == nil
	// the committed ERASEs, read once a path shows a version beside its newest
	var erasures []*EvsErasure
	readErasures := func(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
		if erasures == nil {
			read, err := self.repo.ReadErasures(ctx, 0)
			if err != nil {
				return nil, err
			}
			erasures = append([]*EvsErasure{}, read...)
		}
		return erasures, nil
	}
	// the slots a committed ERASE names a key of: a version whose every slot is among them opens under no key, its staged
	// bytes with it, so it is none the ref still stores
	var erasedSlots map[Id]bool
	keyErased := func(version *EvsHistoryVersion) (bool, error) {
		if len(version.SlotIds) == 0 {
			return false, nil
		}
		if erasedSlots == nil {
			read, err := readErasures(ctx, 0)
			if err != nil {
				return false, err
			}
			erasedSlots = map[Id]bool{}
			for _, erasure := range read {
				if erasure.Completion {
					continue
				}
				for _, key := range erasure.Keys {
					if key.KeyIndex == evsChainSlotKeyIndex {
						erasedSlots[key.SlotId] = true
					}
				}
			}
		}
		for _, slotId := range version.SlotIds {
			if !erasedSlots[slotId] {
				return false, nil
			}
		}
		return true, nil
	}
	sidecarId, err := self.repo.client.sidecarId()
	if err != nil {
		return false, false, err
	}
	stretches := newEvsErasedStretches(args.erasureId, sidecarId, readErasures)
	for _, path := range slices.Sorted(maps.Keys(signed)) {
		writes := newEvsEraseWrites(signed[path], head.Version)
		walk := self.repo.eraseWalk(self.refName, path, stretches)
		walk.accounted = writes
		for {
			version, err := walk.next(ctx)
			if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsOverlayBase) || errors.Is(err, ErrEvsSlotKeysIncomplete) {
				complete, unreached = false, unreached || errors.Is(err, ErrEvsSlotKeysIncomplete)
				break
			}
			if err != nil {
				return false, false, err
			}
			if walk.headVersion != head.Version {
				return false, false, indexEvsMoved(head.Version, walk.headVersion)
			}
			if version == nil {
				complete = complete && writes.whole()
				break
			}
			if version.Removed {
				continue
			}
			if len(version.SlotIds) == 0 {
				complete = false
			}
			// newest first: each version past the live one, replaced by the version above it
			replacer := walk.above
			if replacer == nil {
				continue
			}
			if erased, err := keyErased(version); err != nil {
				return false, false, err
			} else if erased {
				continue
			}
			decided, err := args.take(&indexRetainedVersion{
				file: &indexFileVersion{
					path: path, version: version.Version, commitVersion: version.CommitVersion,
					signerSidecarId: version.SignerSidecarId, signedTimeMs: version.Time.UnixMilli(),
				},
				readable:        version.State == "kept",
				replacedVersion: replacer.CommitVersion,
				replacedMs:      replacer.Time.UnixMilli(),
			})
			if err != nil {
				return false, false, err
			}
			if decided && walk.isLong {
				// KeysOf walks it to its first version, held to the signed writes, before anything says complete
				complete = complete && !writes.mismatched
				break
			}
		}
	}
	return complete, unreached, nil
}

// See indexEraseStore.
func (self *indexEvsStore) Progress(ctx context.Context, erasureId Id) (*indexEraseProgress, error) {
	closures, err := self.repo.ReadClosures(ctx, self.refName, 0)
	if err != nil {
		return nil, err
	}
	erasures, err := self.repo.ReadErasures(ctx, 0)
	if err != nil {
		return nil, err
	}
	progress := &indexEraseProgress{}
	progress.completionKey, _ = evsCompletionKeyOf(erasures, erasureId, func(erased *EvsErasure) (Id, []*EvsErasedKey) {
		return erased.ErasureId, erased.Keys
	})
	progress.parts = indexEraseParts(erasures, erasureId, func(erased *EvsErasure) (Id, bool, bool, int64) {
		id, complete, applies := erased.completionState()
		if !applies {
			return Id{}, false, false, 0
		}
		return id, complete, 0 < len(erased.Note), erased.Time.UnixMilli()
	})
	for _, closure := range closures {
		if closure.ErasureId == erasureId && !closure.Unchecked {
			progress.closures = append(progress.closures, &indexEraseClosed{version: closure.Version, keys: closure.Keys})
		}
	}
	for _, erasure := range evsErasuresJudged(erasures) {
		if erasure.ErasureId == erasureId && (!erasure.Completion || erasure.Complete) {
			progress.erases = append(progress.erases, &indexEraseErased{keys: erasure.Keys, complete: erasure.Complete, timeMs: erasure.Time.UnixMilli()})
		}
	}
	return progress, nil
}
