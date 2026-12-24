//go:build !ios_extension

// The ref's unbucketed names partition (§39.5, QD-1943). A writer folds its delta
// into the sealed shards in the same statement, including the manifest's version
// check even when the number of shards stays unchanged.
package sidecar

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// A path at the ref head. The identity survives revisions of the same file.
type FileName struct {
	Path           string
	FileId         Id
	Kind           string
	Size           uint64
	Version        uint64
	ChangedSeconds int64
	WriterId       Id
	Hidden         bool
	Ignored        bool
	Binary         bool
	Tainted        bool
	Outside        bool
	// The names a workspace or folder saw the file move from, the newest first. A ref's names carry none.
	Former []string `json:",omitempty"`
}

// Keeps the name a file moved from, so a find for it gives the file. A name it takes again is former no more.
func (self *FileName) movedFrom(previous *FileName, count int) {
	names := []string{}
	for _, name := range append([]string{previous.Path}, previous.Former...) {
		if name != self.Path && len(names) < count {
			names = append(names, name)
		}
	}
	self.Former = nil
	if len(names) != 0 {
		self.Former = names
	}
}

// A file's identity has no clock bits.
func newFileIdentity() Id {
	var id Id
	rand.Read(id[:])
	return id
}

// A full build bootstraps paths predating their first names row (QD-2145).
// Bind the exact live version at the pin, independently of builder and time.
func initialIndexFileIdentity(refKey []byte, refId Id, path string, version uint64, commitVersion uint64) Id {
	mac := hmac.New(sha256.New, refKey)
	mac.Write([]byte("UR evs 1.0 initial file id"))
	mac.Write(refId[:])
	mac.Write(binary.BigEndian.AppendUint16(nil, uint16(len(path))))
	mac.Write([]byte(path))
	mac.Write(binary.BigEndian.AppendUint64(nil, version))
	mac.Write(binary.BigEndian.AppendUint64(nil, commitVersion))
	return Id(mac.Sum(nil)[:indexIdByteCount])
}

// Use a separate label and no chunk number, including for an empty file.
func indexNameKey(refKey []byte, refId Id, name string) [indexIdByteCount]byte {
	mac := hmac.New(sha256.New, refKey)
	mac.Write([]byte("UR evs 1.0 name"))
	mac.Write(refId[:])
	mac.Write(binary.BigEndian.AppendUint16(nil, uint16(len(name))))
	mac.Write([]byte(name))
	return [indexIdByteCount]byte(mac.Sum(nil)[:indexIdByteCount])
}

// A locator must be usable as written. Never use the cut prefix of another path.
func indexNameAllowed(name string) bool {
	if !utf8.ValidString(name) || len(name) > indexLocatorMaxByteCount || name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\x00\r\n") {
		return false
	}
	for component := range strings.SplitSeq(name, "/") {
		if strings.EqualFold(component, ".git") || strings.EqualFold(component, ".ur-index") {
			return false
		}
	}
	return true
}

// The order of the flags is part of the sealed encoding.
func (self *FileName) flags() string {
	flags := []string{}
	if self.Hidden {
		flags = append(flags, "hidden")
	}
	if self.Ignored {
		flags = append(flags, "ignored")
	}
	if self.Binary {
		flags = append(flags, "binary")
	}
	return strings.Join(flags, " ")
}

// The document key covers only the path under the ref. Its postings must never
// include the ids or other display metadata.
func (self *FileName) document(normalizer *indexNormalizer, refKey []byte, refId Id, companion bool) (*indexShardDocument, error) {
	if !indexNameAllowed(self.Path) {
		return nil, indexMalformed("invalid name path")
	}
	keys, err := normalizer.documentKeys([]indexTextField{{number: indexFieldTitle, text: strings.NewReader(self.Path)}})
	if err != nil {
		return nil, err
	}
	row := &indexRow{docKind: indexDocName, locator: self.Path, trigramCount: uint64(len(keys)), byteCount: self.Size}
	if self.Outside {
		row.flags |= indexRowOutside
	}
	if self.Tainted {
		row.flags |= indexRowTainted
	}
	if companion {
		row.refId = refId.Bytes()
	}
	row.fields[6] = hex.EncodeToString(self.FileId[:])
	row.fields[7] = self.Kind
	row.fields[8] = self.flags()
	row.fields[9] = hex.EncodeToString(self.WriterId[:])
	if err := indexCheckNameRow(indexPathNamesShard, row); err != nil {
		return nil, err
	}
	return &indexShardDocument{key: indexNameKey(refKey, refId, self.Path), row: row, keys: keys, version: self.Version, timeSeconds: uint64(self.ChangedSeconds)}, nil
}

// Decode ids as bytes, never as timestamps, and reject ambiguous metadata.
func indexFileName(row *indexRow) (*FileName, error) {
	file := &FileName{Path: row.locator, Kind: row.fields[7], Size: row.byteCount, Tainted: row.flags&indexRowTainted != 0, Outside: row.flags&indexRowOutside != 0}
	if !indexNameAllowed(file.Path) || row.chunk != 0 || row.flags & ^(indexRowTainted|indexRowOutside) != 0 ||
		(file.Kind != "file" && file.Kind != "folder" && file.Kind != "link") {
		return nil, indexMalformed("invalid name metadata")
	}
	for field, value := range row.fields {
		switch field {
		case 6, 9:
			id, err := hex.DecodeString(value)
			if err != nil || len(id) != indexIdByteCount || value != strings.ToLower(value) || bytes.Equal(id, make([]byte, indexIdByteCount)) {
				return nil, indexMalformed("invalid name identity")
			}
			if field == 6 {
				file.FileId = Id(id)
			} else {
				file.WriterId = Id(id)
			}
		case 7:
		case 8:
			flags := strings.Fields(value)
			file.Hidden = slices.Contains(flags, "hidden")
			file.Ignored = slices.Contains(flags, "ignored")
			file.Binary = slices.Contains(flags, "binary")
			if file.flags() != value {
				return nil, indexMalformed("invalid name flags")
			}
		default:
			if value != "" {
				return nil, indexMalformed("unexpected name field")
			}
		}
	}
	return file, nil
}

// Kind 5 lives only in the names partition.
func indexCheckNameRow(kind indexPathKind, row *indexRow) error {
	if (kind == indexPathNamesShard) != (row.docKind == indexDocName) {
		return indexMalformed("mixed name and content rows")
	}
	if kind == indexPathNamesShard {
		_, err := indexFileName(row)
		return err
	}
	return nil
}

// Verify a snapshot before using it as the basis of either a read or a write.
// A missing shard is a coverage gap, never a reason to replace a partial index.
func (self *indexView) readNames(ctx context.Context, refKey []byte) ([]*indexLayoutShard, map[[indexIdByteCount]byte]*FileName, error) {
	root := self.writeRoot()
	files := map[[indexIdByteCount]byte]*FileName{}
	if root.namesManifestFile == nil {
		if len(root.namesShardFiles) != 0 {
			return nil, nil, indexMalformed("names without manifest")
		}
		return nil, files, nil
	}
	validated, err := self.readValidated(ctx, root.namesManifestFile)
	if err != nil {
		return nil, nil, err
	}
	if validated == nil {
		return nil, nil, indexMalformed("unreadable names manifest")
	}
	manifest := validated.message.(*protocol.IndexManifest)
	shards := self.manifestShards(manifest, root.namesManifestFile, root.namesShardFiles, root.paths.namesShard)
	if len(shards) != len(manifest.Shards) || len(shards) != len(root.namesShardFiles) {
		return nil, nil, indexMalformed("incomplete names manifest")
	}
	layout := []*indexLayoutShard{}
	for _, held := range shards {
		shard, err := self.shard(ctx, held)
		if err != nil {
			return nil, nil, err
		}
		if shard == nil {
			return nil, nil, indexMalformed("unreadable names shard")
		}
		layout = append(layout, indexLayoutShardOf(held.path.shardNumber, held.file, shard))
		for _, doc := range shard.documents {
			if self.erased(doc.key, doc.version) {
				continue
			}
			file, err := indexFileName(doc.row)
			if err != nil {
				return nil, nil, err
			}
			refId := self.refId
			if self.companion {
				refId = Id(doc.row.refId)
			}
			if indexNameKey(refKey, refId, file.Path) != doc.key || files[doc.key] != nil {
				return nil, nil, indexMalformed("wrong or repeated name key")
			}
			file.Version = doc.version
			file.ChangedSeconds = int64(doc.timeSeconds)
			files[doc.key] = file
		}
	}
	return layout, files, nil
}

// Fold removals before appending replacements. Copies that merely have identical
// content are distinct files and never inherit one another's links.
//
// since, nil for none, is what pushes without the partition changed after it was written, which this push folds in: the
// partition then holds every push up to the version this one is planned on (namesThrough). Where that is more than one
// reading takes, the partition stays as it is, and a find reads this push's names from the push.
func (self *indexView) writeNames(ctx context.Context, plan *EvsWritePlan, changes []*indexWriterChange, since func(after uint64) (*evsNamesSince, error), refKey []byte, writerId Id, signedTimeMs int64, normalizer *indexNormalizer, padKey *indexPadKey) ([]*indexPushFile, []*indexPushRemoval, error) {
	layout, files, err := self.readNames(ctx, refKey)
	if err != nil {
		return nil, nil, err
	}
	earlier := &evsNamesSince{complete: true}
	if since != nil {
		if earlier, err = since(self.namesThrough()); err != nil {
			return nil, nil, err
		}
		if !earlier.complete {
			return nil, nil, nil
		}
	}
	byPath := map[string]*indexWriterChange{}
	for _, change := range changes {
		byPath[change.planned.Path] = change
	}
	changed := map[[indexIdByteCount]byte]bool{}
	appended := []*indexLayoutEntry{}
	for _, planned := range plan.Paths {
		if !indexNameAllowed(planned.Path) {
			continue
		}
		change := byPath[planned.Path]
		if change == nil && planned.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			continue
		}
		key := indexNameKey(refKey, plan.RefId, planned.Path)
		if planned.Remove {
			if files[key] != nil {
				changed[key] = true
			}
			continue
		}
		if planned.Version == 0 || self.erased(key, planned.Version) {
			continue
		}
		file := &FileName{Path: planned.Path, Kind: "folder", WriterId: writerId, ChangedSeconds: int64(indexEntrySeconds(signedTimeMs)), Version: planned.Version, Tainted: plan.Tainted, Hidden: strings.Contains("/"+planned.Path, "/.")}
		if old := files[key]; old != nil && planned.BaseEntryVersion != 0 {
			file.FileId = old.FileId
		} else {
			file.FileId = newFileIdentity()
		}
		if change != nil {
			file.Kind = "file"
			if planned.Fields.GetMode() == 0o120000 {
				file.Kind = "link"
			}
			file.Binary = change.binary
			file.Size = uint64(change.write.Content.Size())
			file.Outside = change.write.Outside
		}
		document, err := file.document(normalizer, refKey, plan.RefId, self.companion)
		if err != nil {
			return nil, nil, err
		}
		changed[key] = true
		appended = append(appended, &indexLayoutEntry{document: document})
	}
	planned := map[string]bool{}
	for _, path := range plan.Paths {
		planned[path.Path] = true
	}
	for key, file := range files {
		if !planned[file.Path] && earlier.gone(file.Path) {
			changed[key] = true
		}
	}
	for _, file := range earlier.files {
		key := indexNameKey(refKey, plan.RefId, file.Path)
		old := files[key]
		if planned[file.Path] || self.erased(key, file.Version) || old != nil && file.Version <= old.Version {
			continue
		}
		row := *file
		row.FileId = earlier.identity(old, file)
		document, err := row.document(normalizer, refKey, plan.RefId, self.companion)
		if err != nil {
			return nil, nil, err
		}
		changed[key] = true
		appended = append(appended, &indexLayoutEntry{document: document})
	}
	return self.layoutNames(layout, changed, appended, padKey)
}

// The ref version a file-mode ref's partition holds every name through, 0 for none: its manifest's own push, where that
// committed right after the version it was planned on. evs takes a push that shares no path with those that landed in
// between, and one of them that wrote no names is not in the partition, so there it holds every name through the base
// alone, and whoever reads on from there meets its own push's names again.
func (self *indexView) namesThrough() uint64 {
	manifest := self.writeRoot().namesManifestFile
	switch {
	case manifest == nil:
		return 0
	case manifest.baseVersion+1 < manifest.commitVersion:
		return manifest.baseVersion
	}
	return manifest.commitVersion
}

// The file writer and git companion use identical padded layout and
// manifest replacement rules. The root comparison guards every edit.
func (self *indexView) layoutNames(layout []*indexLayoutShard, changed map[[indexIdByteCount]byte]bool, appended []*indexLayoutEntry, padKey *indexPadKey) ([]*indexPushFile, []*indexPushRemoval, error) {
	if len(changed) == 0 {
		return nil, nil, nil
	}
	slices.SortFunc(appended, indexCompareLayoutEntries)
	root := self.writeRoot()
	result, err := indexLayout(&indexLayoutArgs{root: root, names: true, fileType: indexFileAllShard, shards: layout,
		keepDocument:  func(doc *indexShardDocument) bool { return !changed[doc.key] && !self.erased(doc.key, doc.version) },
		keepTombstone: func(_ *indexShardTombstone) bool { return false },
		appended:      appended, padKey: padKey, tables: indexLinkedTables(), companion: self.companion, settings: self.settings})
	if err != nil {
		return nil, nil, err
	}
	manifest, err := indexEncodeManifest(&protocol.IndexManifest{Shards: result.manifestShards}, true)
	if err != nil {
		return nil, nil, err
	}
	commit := &indexPushFile{path: root.paths.namesManifest(), plaintext: manifest}
	if root.namesManifestFile != nil {
		commit.replaces = root.namesManifestFile.version
	}
	writes := []*indexPushFile{commit}
	for _, shard := range result.files {
		writes = append(writes, &indexPushFile{path: shard.path.String(), plaintext: shard.file, replaces: shard.replaces})
	}
	return writes, result.removals, nil
}

// What a push folds into the names partition of one content ref: the names that the pushes it covers changed.
type indexNamesFold struct {
	refId Id
	since *evsNamesSince
	// The files among them that are no text, as their content showed.
	binaries map[string]bool
	// Where a file that a push moved was before, nil for one no push moved, and whether the pushes made it there, so that a
	// row the partition has of that name is another file's.
	movedFrom func(name string) (*indexJournalMove, bool)
	// Every name that stands, where since holds them all rather than some pushes'; nil otherwise.
	whole map[string]bool
}

// What the pushes at versions fold into the partition, or, for whole, every name that stands: what a push that deleted
// the ref leaves, and all that a partition too far behind can take.
func indexNamesFoldOf(ctx context.Context, content indexContentRef, named indexNamedContent, refKey []byte, versions map[uint64]bool, whole bool) (*indexNamesFold, error) {
	fold := &indexNamesFold{refId: content.RefId(), binaries: map[string]bool{}}
	if !whole {
		since, err := named.NamesOf(ctx, refKey, versions)
		if err != nil {
			return nil, err
		}
		fold.since = since
		return fold, nil
	}
	head, err := content.Head(ctx)
	if err != nil {
		return nil, err
	}
	files, err := named.NamesAt(ctx, refKey, head.version)
	if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
		return nil, err
	}
	fold.since, fold.whole = &evsNamesSince{complete: true, files: files}, map[string]bool{}
	for _, file := range files {
		fold.whole[file.Path] = true
	}
	return fold, nil
}

// Whether the fold's pushes left no such name.
func (self *indexNamesFold) gone(name string) bool {
	return self.since.gone(name) || self.whole != nil && !self.whole[name]
}

// The partition as it is, under a manifest of a new version: no name changed since the last.
func (self *indexView) rewriteNames(ctx context.Context, refKey []byte, padKey *indexPadKey) ([]*indexPushFile, []*indexPushRemoval, error) {
	layout, _, err := self.readNames(ctx, refKey)
	if err != nil {
		return nil, nil, err
	}
	// no name's key, so every shard stays as it is
	return self.layoutNames(layout, map[[indexIdByteCount]byte]bool{{}: true}, nil, padKey)
}

// Whether a content's first bytes show it is no text.
func indexContentBinary(state *indexContentState, settings *IndexFormatSettings) (bool, error) {
	if state.content == nil {
		return false, nil
	}
	prefix := make([]byte, min(uint64(settings.SniffByteCount), state.byteCount))
	if len(prefix) > 0 {
		if _, err := state.content.ReadAt(prefix, 0); err != nil && err != io.EOF {
			return false, err
		}
	}
	_, text := indexSniff(prefix, settings)
	return !text, nil
}

// The files and removals that bring the partition to what the folds' pushes left of their refs' names. A name keeps its
// row's identity through each new version, and through a move, so what links it opens it still. A copy, and a name made
// anew, is another file.
func (self *indexView) foldNames(ctx context.Context, refKey []byte, folds []*indexNamesFold, normalizer *indexNormalizer, padKey *indexPadKey) ([]*indexPushFile, []*indexPushRemoval, error) {
	layout, names, err := self.readNames(ctx, refKey)
	if err != nil {
		return nil, nil, err
	}
	changed := map[[indexIdByteCount]byte]bool{}
	appended := []*indexLayoutEntry{}
	for _, fold := range folds {
		for key, file := range names {
			if fold.gone(file.Path) && (!self.companion || indexNameKey(refKey, fold.refId, file.Path) == key) {
				changed[key] = true
			}
		}
		for _, file := range fold.since.files {
			key := indexNameKey(refKey, fold.refId, file.Path)
			old := names[key]
			if self.erased(key, file.Version) || old != nil && file.Version == old.Version || fold.whole == nil && old != nil && file.Version < old.Version {
				continue
			}
			row := *file
			row.Binary = fold.binaries[file.Path]
			var from *indexJournalMove
			made := false
			if fold.movedFrom != nil {
				from, made = fold.movedFrom(file.Path)
			}
			switch {
			case from == nil:
				row.FileId = fold.since.identity(old, file)
			case !made && names[indexNameKey(refKey, fold.refId, from.From)] != nil:
				row.FileId = names[indexNameKey(refKey, fold.refId, from.From)].FileId
			default:
				// no partition held the file before it moved, and this is what a reader took for its identity
				row.FileId = initialIndexFileIdentity(refKey, fold.refId, from.From, from.Version, from.CommitVersion)
			}
			document, err := row.document(normalizer, refKey, fold.refId, self.companion)
			if err != nil {
				return nil, nil, err
			}
			changed[key] = true
			appended = append(appended, &indexLayoutEntry{document: document})
		}
	}
	return self.layoutNames(layout, changed, appended, padKey)
}
