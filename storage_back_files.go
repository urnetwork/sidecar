//go:build !sidecar_http && !ios_extension

// Files of an export or a takeout against those that are here, and into a repo of their own beside them
// (storage_bring_back.go). Two trees are compared by names, git's blob ids and modes, so no content of a file that is here
// already is read or moved.
//
//	same     here at the same path with the same content and mode, or in the repo an earlier bringing made
//	missing  anything else: deleted here since, or changed. It goes into the made repo, never into the present one
//	erased   missing, and an erasure of the present repo names its path. Counted and brought apart
//	written  create-only, where nothing ever stood: a file that somebody changed or removed in the made repo stays so
//	marks    a version's tainted and limited_use bits are written again with it. One whose marks can't be read any more, and
//	         one an import brought from outside, is tainted; so is every file of a takeout, which carries none

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The files one look at a repo asks for, and the files and bytes one push writes.
	storageBackLookCount     = 64
	storageBackPushCount     = 32
	storageBackPushByteCount = 8 * 1024 * 1024
)

// One file of a tree.
type storageBackFile struct {
	refName []byte
	path    string
	// git's, 0 where the picked files don't say, as a takeout's don't: it is then like any
	mode      uint32
	oid       EvsGitOid
	byteCount int64
}

// What a version says of the run that wrote it.
type storageBackMarks struct {
	tainted    bool
	limitedUse bool
}

// Files that may come in.
type storageBackTree interface {
	// Visits every file, one ref's after another's.
	walk(ctx context.Context, visit func(file *storageBackFile) error) error
	// A file's content, which the caller closes, in store's scratch where it is large.
	open(ctx context.Context, file *storageBackFile, store SidecarStore) (*Blob, storageBackMarks, error)
}

// How a file stands.
type storageBackFileState int

const (
	storageBackFileSame storageBackFileState = iota
	storageBackFileMissing
	storageBackFileErased
)

// One shared ref of a repo.
type storageBackRef struct {
	refId   Id
	name    []byte
	mode    protocol.EvsRefMode
	version uint64
	chain   []byte
}

// The refs of repo that hold something and that people share, the search index's left out.
func storageBackRefs(ctx context.Context, repo *EvsRepo) ([]*storageBackRef, error) {
	listing, err := repo.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	refs := []*storageBackRef{}
	for _, head := range listing.Refs {
		if head.GetDeleted() || head.GetVersion() == 0 || head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED {
			continue
		}
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
		}
		name, err := repo.prefixRefName(ctx, refId)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(name, EvsIndexRefName) {
			continue
		}
		refs = append(refs, &storageBackRef{refId: refId, name: name, mode: head.GetRefMode(), version: head.GetVersion(), chain: head.GetChain()})
	}
	return refs, nil
}

// Whether one of refs is git's.
func storageBackRefsGit(refs []*storageBackRef) bool {
	for _, ref := range refs {
		if ref.mode == protocol.EvsRefMode_EVS_REF_GIT {
			return true
		}
	}
	return false
}

// Whether err says that a repo or a ref has nothing to show.
func storageBackAbsent(err error) bool {
	return errors.Is(err, ErrEvsPathAbsent) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// The files at paths of refName as they stand, nil for one that doesn't, with nothing of their content read. A file whose
// fields don't open is given with no id, so it is like no other.
func storageBackLook(ctx context.Context, repo *EvsRepo, refName []byte, paths []string) ([]*storageBackFile, error) {
	files := make([]*storageBackFile, len(paths))
	if repo == nil || len(paths) == 0 {
		return files, nil
	}
	refId, err := repo.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	result, err := repo.read(ctx, refId, paths, 0, false)
	if storageBackAbsent(err) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	for index, verified := range result.replies {
		if verified == nil || verified.Absent || verified.Removal != nil {
			continue
		}
		files[index] = &storageBackFile{refName: refName, path: paths[index]}
		if verified.Base != nil || verified.Entry == nil || verified.Statement == nil {
			continue
		}
		manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
		if err != nil {
			if ctx.Err() != nil || StoreUnanswered(err) {
				return nil, err
			}
			continue
		}
		var fields *protocol.EvsSealedFields
		if versioning := verified.Entry.GetVersioning(); versioning != 0 {
			fields, err = EvsOpenFieldsFormat2(manifest, verified.Entry.GetSealedFields(), versioning)
		} else {
			fields, err = EvsOpenFields(manifest, verified.Entry.GetSealedFields())
		}
		if err != nil || len(fields.GetGitOid()) != len(EvsGitOid{}) {
			continue
		}
		files[index].mode, files[index].oid, files[index].byteCount = fields.GetMode(), EvsGitOid(fields.GetGitOid()), int64(fields.GetSize())
	}
	return files, nil
}

// The files of an evs repo's file refs.
type storageBackRepoTree struct {
	repo *EvsRepo
	refs []*storageBackRef
}

// Visits each file of the repo's branches.
func (self *storageBackRepoTree) walk(ctx context.Context, visit func(file *storageBackFile) error) error {
	for _, ref := range self.refs {
		if ref.mode != protocol.EvsRefMode_EVS_REF_FILE {
			continue
		}
		paths := []string{}
		look := func() error {
			files, err := storageBackLook(ctx, self.repo, ref.name, paths)
			if err != nil {
				return err
			}
			for _, file := range files {
				if file == nil {
					continue
				}
				if err := visit(file); err != nil {
					return err
				}
			}
			paths = paths[:0]
			return nil
		}
		if err := storageMergeWalk(ctx, self.repo, ref.name, func(filePath string) error {
			if paths = append(paths, filePath); len(paths) < storageBackLookCount {
				return nil
			}
			return look()
		}); err != nil {
			return err
		}
		if err := look(); err != nil {
			return err
		}
	}
	return nil
}

// One file's content and marks as the repo holds them, spooled into the given store.
func (self *storageBackRepoTree) open(ctx context.Context, file *storageBackFile, store SidecarStore) (*Blob, storageBackMarks, error) {
	writer := NewBlobWriter(store, nil)
	info, err := self.repo.ReadHead(ctx, &EvsReadArgs{RefName: file.refName, Path: file.path, Provenance: true}, writer)
	if err != nil {
		writer.Abort()
		return nil, storageBackMarks{}, err
	}
	blob, err := writer.Blob()
	if err != nil {
		return nil, storageBackMarks{}, err
	}
	// what the read verified, where the look couldn't say
	file.mode, file.oid = info.Mode, info.GitOid
	return blob, storageBackMarksOf(info.Provenance), nil
}

// The marks a copy of a version of provenance is written with.
func storageBackMarksOf(provenance *EvsPushProvenance) storageBackMarks {
	if provenance == nil {
		// nobody can say what the run had read
		return storageBackMarks{tainted: true}
	}
	return storageBackMarks{
		tainted: provenance.Tainted || provenance.Imported || provenance.Refused, limitedUse: provenance.LimitedUse,
	}
}

// The paths that erasures of repo name.
func storageBackErasedPaths(ctx context.Context, repo *EvsRepo) (map[string]bool, error) {
	paths := map[string]bool{}
	if repo == nil {
		return paths, nil
	}
	erasures, err := repo.Erasures(ctx)
	if storageBackAbsent(err) {
		return paths, nil
	}
	if err != nil {
		return nil, err
	}
	for _, erasure := range erasures {
		if erasure.Path != "" {
			paths[erasure.Path] = true
		}
	}
	return paths, nil
}

// What a tree's files are held against.
type storageBackAgainst struct {
	// the repo that is here, nil for none, and the ref of it that the tree's main one is, nil for the same
	present    *EvsRepo
	presentRef []byte
	// the repo an earlier bringing made, nil for none
	made *EvsRepo
	// everything of the present repo was erased with it
	erased bool
}

// Visits every file of tree with how it stands: see the file header.
func (self *storageBackAgainst) each(ctx context.Context, tree storageBackTree, visit func(file *storageBackFile, state storageBackFileState) error) error {
	erasedPaths, err := storageBackErasedPaths(ctx, self.present)
	if err != nil {
		return err
	}
	pending := []*storageBackFile{}
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		paths := make([]string, 0, len(pending))
		for _, file := range pending {
			paths = append(paths, file.path)
		}
		refName, presentRef := pending[0].refName, pending[0].refName
		if self.presentRef != nil {
			presentRef = self.presentRef
		}
		present, err := storageBackLook(ctx, self.present, presentRef, paths)
		if err != nil {
			return err
		}
		made, err := storageBackLook(ctx, self.made, refName, paths)
		if err != nil {
			return err
		}
		same := func(a *storageBackFile, b *storageBackFile) bool {
			return b != nil && a.oid != (EvsGitOid{}) && a.oid == b.oid && (a.mode == 0 || a.mode == b.mode)
		}
		for index, file := range pending {
			state := storageBackFileMissing
			switch {
			case same(file, present[index]), same(file, made[index]):
				state = storageBackFileSame
			case self.erased, erasedPaths[file.path]:
				state = storageBackFileErased
			}
			if err := visit(file, state); err != nil {
				return err
			}
		}
		pending = pending[:0]
		return nil
	}
	if err := tree.walk(ctx, func(file *storageBackFile) error {
		if 0 < len(pending) && (storageBackLookCount <= len(pending) || !bytes.Equal(pending[0].refName, file.refName)) {
			if err := flush(); err != nil {
				return err
			}
		}
		pending = append(pending, file)
		return ctx.Err()
	}); err != nil {
		return err
	}
	return flush()
}

// What a comparison counted.
type storageBackCount struct {
	all             int64
	missing         int64
	missingBytes    int64
	erased          int64
	erasedByteCount int64
}

// Counts a compared file, and apart those that are missing or were erased.
func (self *storageBackCount) add(file *storageBackFile, state storageBackFileState) {
	self.all += 1
	switch state {
	case storageBackFileMissing:
		self.missing += 1
		self.missingBytes += file.byteCount
	case storageBackFileErased:
		self.erased += 1
		self.erasedByteCount += file.byteCount
	}
}

// Compares tree, changing nothing.
func (self *storageBackAgainst) count(ctx context.Context, tree storageBackTree) (*storageBackCount, error) {
	count := &storageBackCount{}
	err := self.each(ctx, tree, func(file *storageBackFile, state storageBackFileState) error {
		count.add(file, state)
		return nil
	})
	return count, err
}

// Writes the files of tree that stand as state into the made repo, telling the bytes of each push.
func (self *storageBackAgainst) bring(ctx context.Context, tree storageBackTree, state storageBackFileState, label string, store SidecarStore, told func(byteCount int64)) error {
	writer := &storageBackWriter{made: self.made, label: label, told: told}
	defer writer.drop()
	if err := self.each(ctx, tree, func(file *storageBackFile, held storageBackFileState) error {
		if held != state {
			return nil
		}
		blob, marks, err := tree.open(ctx, file, store)
		if err != nil {
			return err
		}
		return writer.add(ctx, file, blob, marks)
	}); err != nil {
		return err
	}
	return writer.flush(ctx)
}

// Files on their way into a made repo, those of one ref and of the same marks in one push.
type storageBackWriter struct {
	made      *EvsRepo
	label     string
	told      func(byteCount int64)
	files     []*storageBackFile
	blobs     []*Blob
	marks     storageBackMarks
	byteCount int64
}

// Closes the files that wait to be written and forgets them.
func (self *storageBackWriter) drop() {
	for _, blob := range self.blobs {
		blob.Close()
	}
	self.files, self.blobs, self.byteCount = nil, nil, 0
}

// Takes blob.
func (self *storageBackWriter) add(ctx context.Context, file *storageBackFile, blob *Blob, marks storageBackMarks) error {
	if 0 < len(self.files) && (self.marks != marks || !bytes.Equal(self.files[0].refName, file.refName) ||
		storageBackPushCount <= len(self.files) || storageBackPushByteCount < self.byteCount+blob.Size()) {
		if err := self.flush(ctx); err != nil {
			blob.Close()
			return err
		}
	}
	self.marks = marks
	self.files, self.blobs, self.byteCount = append(self.files, file), append(self.blobs, blob), self.byteCount+blob.Size()
	return nil
}

// Writes the waiting files as one change, and one at a time where that runs into a conflict.
func (self *storageBackWriter) flush(ctx context.Context) error {
	if len(self.files) == 0 {
		return nil
	}
	defer self.drop()
	err := self.write(ctx, self.files, self.blobs, "")
	if storageMergeConflicted(err) {
		// one of them stood there already: each by itself says which
		for index := range self.files {
			if err := self.writeOne(ctx, self.files[index], self.blobs[index]); err != nil {
				return err
			}
		}
		err = nil
	}
	if err != nil {
		return err
	}
	if self.told != nil {
		self.told(self.byteCount)
	}
	return nil
}

// One push, each path under path in place of its own where it isn't empty.
func (self *storageBackWriter) write(ctx context.Context, files []*storageBackFile, blobs []*Blob, path string) error {
	writes := []*EvsPathWrite{}
	for index, file := range files {
		never := uint64(0)
		filePath := file.path
		if path != "" {
			filePath = path
		}
		writes = append(writes, &EvsPathWrite{
			Path: filePath, Content: blobs[index], Mode: file.mode, IfBaseVersion: &never,
			Options: storageMergeWriteOptions(file.refName, filePath, EvsVersioningKeepSetting),
		})
	}
	_, err := self.made.WritePaths(ctx, &EvsWritePathsArgs{
		RefName: files[0].refName, Writes: writes, Tainted: self.marks.tainted, LimitedUse: self.marks.limitedUse, insists: true,
	})
	return err
}

// A file that met something at its path: what an earlier run wrote stays as people made it since, and next to anything
// else the file goes under a name of its own.
func (self *storageBackWriter) writeOne(ctx context.Context, file *storageBackFile, blob *Blob) error {
	err := self.write(ctx, []*storageBackFile{file}, []*Blob{blob}, "")
	if !storageMergeConflicted(err) {
		return err
	}
	held, err := storageBackLook(ctx, self.made, file.refName, []string{file.path})
	if err != nil {
		return err
	}
	if held[0] == nil || held[0].oid == file.oid && (file.mode == 0 || held[0].mode == file.mode) {
		// removed there since it came, or whole already
		return nil
	}
	err = self.write(ctx, []*storageBackFile{file}, []*Blob{blob}, StorageMergeBesideName(file.path, self.label))
	if storageMergeConflicted(err) {
		return nil
	}
	return err
}
