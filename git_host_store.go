//go:build !ios_extension && !sidecar_http

// What a fetch from an outside host brings into the device's store (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): the
// pack, once it is held to be what was asked for, and whole.
//
//	spooled   beside the store's packs under a temporary name, which the store's own sweep takes where the app ends
//	          in the middle. Nothing reads it before it has its name
//	named     every oid worked out here (git_pack_index.go). The sender's say is never taken for one
//	whole     each commit, tree and tag reads as git has it, and what it names is in the pack or in this store, of the
//	          kind it is named as: an oid that stands nowhere refuses the whole fetch
//	files     where the host left them out, each file a tree names is noted as one to read later, durable before a ref
//	          names what stands on it
//	apart     each outside repository has a store of its own, so nothing one of them sends answers for another
//	leaves    with the last worktree of it. The network's own repositories stay a while (git_store_gc.go's forget), and
//	          somebody else's private history stays no longer than the work on it: the client looks as it starts and
//	          at each upkeep. What is left is an empty store under a name that is a hash of the repository's
//	moved     iOS may give the app's files another place with an update, so a worktree whose workspace isn't where it
//	          was, nor what the workspace stood in, may stand elsewhere: it counts for StoreForgetAge from when it was
//	          last seen, and its next command registers it where it stands and forgets it here

package sidecar

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
)

// What the pack being taken holds and names.
type gitHostHistory struct {
	settings *GitHostSettings
	// each commit's, tree's and tag's kind in the pack
	kinds map[EvsGitOid]byte
	// what they name, each as the kind it is named as
	named map[EvsGitOid]byte
}

// Starts with no object seen.
func newGitHostHistory(settings *GitHostSettings) *gitHostHistory {
	return &gitHostHistory{settings: settings, kinds: map[EvsGitOid]byte{}, named: map[EvsGitOid]byte{}}
}

// Notes that something names oid as an object of packType.
func (self *gitHostHistory) name(oid EvsGitOid, packType byte) error {
	held, known := self.named[oid]
	if known && held != packType {
		return fmt.Errorf("%w: an object named as two kinds", ErrGitPackCorrupt)
	}
	if !known && self.settings.NamedObjectCount <= len(self.named) {
		return ErrGitPackTooBig
	}
	self.named[oid] = packType
	return nil
}

// Reads one commit, tree or tag of the pack.
func (self *gitHostHistory) see(oid EvsGitOid, kind string, content []byte) error {
	packType, err := evsGitPackType(kind)
	if err != nil {
		return err
	}
	self.kinds[oid] = packType
	refused := func(err error) error {
		return fmt.Errorf("%w: a %s: %w", ErrGitPackCorrupt, kind, err)
	}
	switch packType {
	case evsGitPackCommit:
		treeOid, parentOids, err := EvsGitCommitGraph(content)
		if err != nil {
			return refused(err)
		}
		if err := self.name(treeOid, evsGitPackTree); err != nil {
			return err
		}
		for _, parentOid := range parentOids {
			if err := self.name(parentOid, evsGitPackCommit); err != nil {
				return err
			}
		}
	case evsGitPackTree:
		entries, err := EvsGitTreeRead(content)
		if err != nil {
			return refused(err)
		}
		for _, entry := range entries {
			named := byte(evsGitPackBlob)
			switch EvsGitCanonMode(entry.Mode) {
			case EvsGitModeGitlink:
				// another repository's commit, which is not this one's to hold
				continue
			case EvsGitModeDirectory:
				named = evsGitPackTree
			}
			if err := self.name(entry.Oid, named); err != nil {
				return err
			}
		}
	case evsGitPackTag:
		tag, err := EvsGitTagDecode(content)
		if err != nil {
			return refused(err)
		}
		named, err := evsGitPackType(tag.ObjectKind)
		if err != nil {
			return refused(err)
		}
		return self.name(tag.ObjectOid, named)
	}
	return nil
}

// Takes everything out of an outside repository's store where no worktree of it stands any more, as the file header's
// leaves row says. Nothing where one stands or can't be read; ErrGitStoreBusy where a command holds the store.
func (self *GitStore) leaveHost(ctx context.Context) error {
	if err := self.lock(ctx, true); err != nil {
		return err
	}
	defer self.release()
	releasePack, locked, err := self.tryPackLock()
	if err != nil {
		return err
	}
	if !locked {
		return ErrGitStoreBusy
	}
	defer releasePack()
	worktrees, err := self.worktrees()
	if err != nil {
		return err
	}
	for id, worktree := range worktrees {
		if worktree == nil {
			return fmt.Errorf("%w: a worktree's registration does not read", ErrGitStoreUnproven)
		}
		if self.awaited(worktree) {
			return nil
		}
		repository, closeRepository, err := self.openWorktree(id, worktree)
		if err != nil {
			return fmt.Errorf("%w: a worktree does not read: %w", ErrGitStoreUnproven, err)
		}
		if repository != nil {
			return closeRepository()
		}
	}
	// a stop at any step here leaves a store the next look takes the same way
	for id := range worktrees {
		if err := self.forget(id); err != nil {
			return err
		}
	}
	refs, err := self.refs.List(gitRefsPrefix)
	if err != nil {
		return err
	}
	if 0 < len(refs) {
		return fmt.Errorf("%w: a ref no worktree registered", ErrGitStoreUnproven)
	}
	// what a command left half made goes with the rest: nothing is written here without the store's lock
	entries, err := self.fileSystem.ReadDir(gitObjectsDirectory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := gitObjectsDirectory + "/" + entry.Name()
		if entry.Name() != "info" && entry.Name() != "pack" {
			gitRemoveAll(self.fileSystem, name)
			continue
		}
		held, err := self.fileSystem.ReadDir(name)
		if err != nil {
			return err
		}
		for _, file := range held {
			gitRemoveAll(self.fileSystem, name+"/"+file.Name())
		}
	}
	return nil
}

// What a host's pack brought.
type gitHostTaken struct {
	// The files named and not here.
	files []EvsGitOid
}

// Takes the pack of a fetch into the store, whose shared lock the caller holds: see the file header. Nothing stands
// where it refuses.
func (self *GitStore) takeHostPack(ctx context.Context, settings *GitHostSettings, pack io.Reader, fetched *gitHostFetched) (*gitHostTaken, error) {
	packTemp, indexTemp := "", ""
	defer func() {
		for _, temp := range []string{packTemp, indexTemp} {
			if temp != "" {
				self.fileSystem.Remove(temp)
			}
		}
	}()
	write := func(name *string, content func(out io.Writer) error) error {
		temp := gitPacksDirectory + "/" + gitStoreTempPrefix + NewId().String()
		file, err := self.fileSystem.Create(temp, 0o600, true)
		if err != nil {
			return err
		}
		*name = temp
		if err := content(file); err != nil {
			file.Close()
			return err
		}
		if err := file.Sync(); err != nil {
			file.Close()
			return err
		}
		return file.Close()
	}
	if err := write(&packTemp, func(out io.Writer) error {
		_, err := io.Copy(out, pack)
		return err
	}); err != nil {
		return nil, err
	}
	history := newGitHostHistory(settings)
	rows, sum, err := self.indexHostPack(ctx, settings, packTemp, history)
	if err != nil {
		return nil, err
	}
	taken := &gitHostTaken{}
	if taken.files, err = self.hostHistoryWhole(ctx, rows, history, fetched); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return taken, nil
	}
	name := "pack-" + hex.EncodeToString(sum[:])
	if _, err := self.fileSystem.Lstat(gitPacksDirectory + "/" + name + ".idx"); err == nil {
		// the same bytes stand already
		return taken, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := write(&indexTemp, func(out io.Writer) error { return gitWritePackIndex(out, rows, sum) }); err != nil {
		return nil, err
	}
	return taken, self.installPack(packTemp, indexTemp, name)
}

// The index of the pack under a temporary name.
func (self *GitStore) indexHostPack(ctx context.Context, settings *GitHostSettings, packTemp string, history *gitHostHistory) ([]gitPackIndexRow, [sha1.Size]byte, error) {
	opened, err := self.fileSystem.Open(packTemp)
	if err != nil {
		return nil, [sha1.Size]byte{}, err
	}
	defer opened.Close()
	file, ok := opened.(gitPackFile)
	if !ok {
		return nil, [sha1.Size]byte{}, errors.ErrUnsupported
	}
	return gitIndexPack(ctx, file, gitPackIndexLimits{
		objectCount: settings.PackObjectCount, kindLimit: self.loose.kindLimit, chainCount: self.settings.PackReadChainCount,
		workByteCount: settings.PackWorkByteCount, cacheByteCount: self.settings.PackCacheByteCount,
	}, history.see)
}

// Whether what the pack brought is whole with what stands in the store, and is what was asked for: the files it names
// that are nowhere yet, where the host was asked to leave them out.
func (self *GitStore) hostHistoryWhole(ctx context.Context, rows []gitPackIndexRow, history *gitHostHistory, fetched *gitHostFetched) ([]EvsGitOid, error) {
	packed := make(map[EvsGitOid]struct{}, len(rows))
	for _, row := range rows {
		packed[row.oid] = struct{}{}
	}
	// the type of what is in the pack or the store, 0 for what is in neither
	typeOf := func(oid EvsGitOid) (byte, error) {
		if packType := history.kinds[oid]; packType != 0 {
			return packType, nil
		}
		if _, held := packed[oid]; held {
			return evsGitPackBlob, nil
		}
		kind, err := self.kind(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		return evsGitPackType(kind)
	}
	for _, oid := range fetched.Oids {
		held, err := typeOf(oid)
		if err != nil {
			return nil, err
		}
		if held == 0 || (held == evsGitPackBlob) != fetched.Files {
			return nil, fmt.Errorf("%w: what was asked for is not in it", ErrGitPackCorrupt)
		}
	}
	files := []EvsGitOid{}
	for oid, named := range history.named {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		held, err := typeOf(oid)
		if err != nil {
			return nil, err
		}
		switch {
		case held == named:
		case held != 0:
			return nil, fmt.Errorf("%w: an object of another kind than it is named as", ErrGitPackCorrupt)
		case named == evsGitPackBlob && fetched.WithoutFiles:
			files = append(files, oid)
		default:
			return nil, fmt.Errorf("%w: a history with a part missing", ErrGitPackCorrupt)
		}
	}
	return files, nil
}
