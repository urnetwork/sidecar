//go:build !ios_extension && !sidecar_http

// The upkeep of a device's store (DESIGN-COMPUTE §52.2; CO-181, D-JJ-1, R-JJ-1; git_store.go's locks): packing what is
// loose, joining small packs, taking what nothing reaches, and taking what was erased.
//
//	pack      past StoreLoosePackCount loose objects or StoreLoosePackByteCount of them, they become one pack, and past
//	          StorePackCount packs the small ones become one, git's geometric rule, their deltas copied. A pack is
//	          read back whole before the copies it replaces go (writePack), so a reader finds each object in one or
//	          the other. One process packs at a time (ur/lock.pack), no command waits for it, and it needs no other lock
//	          since nothing leaves the store
//	prune     nothing goes that is not proved unreached. Under the exclusive lock the roots are every ref of the
//	          store, a mount's and the worktrees' registered tips, and what each registered worktree's own files name
//	          now, read there. The walk reads every commit and tree they reach: one that is missing or does not read,
//	          a worktree whose files do not read, or anything here that names objects this file does not know (a
//	          linked worktree's directory, a shallow file) ends the prune with nothing taken. What is unreached goes
//	          once its file is older than StorePruneAge, as git's own does, which is stock git's grace too
//	graph     git's commit-graph is written again where a pack is newer than it (git_commit_graph.go)
//	forget    a worktree whose directory is gone, or holds another, stays registered StoreForgetAge from when a
//	          command or an upkeep last found it, its tips roots as before; an agent's own workspace is forgotten at
//	          once, but for the last worktree of a store no mount serves, so a repo used again within StoreForgetAge is
//	          not fetched again (Q-JJ-10). A store nothing registers with is left empty
//	when      a mount's store by its sync engine under the mount's upkeep lock (evs_local_sync.go), any other by the evs
//	          client while it is connected (git_store_directory.go)
//	erase     what a caller names goes from the packs, rewritten once, from the loose objects and from the
//	          registered worktrees' own, reached or not, and is remembered with its time (ur/erased), so no worktree
//	          settles back a copy from before it, while the same content pushed anew is kept
//	clock     ages are by the settings' clock against the files' times
//
// The Harness starts no process (IC-7), so it packs with git_pack_write.go; the daemon, where it found a git, gives its
// pack-objects as the packer, fed the same list of objects, its pack read back the same way. git's own gc is never run
// on a store: it fails on a blob a lazy worktree left promised, and knows no worktree's index or stash.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	gitStorePrunedName = gitStoreDirectory + "/pruned"
	gitStoreErasedName = gitStoreDirectory + "/erased"
)

// A prune that found something it cannot prove: nothing was taken.
var ErrGitStoreUnproven = errors.New("git: the device's store holds what cannot be proved unreached, so nothing was removed")

// Packs the objects list names, a line each of an oid and the name a tree gives it, into the bare repository at
// directory under prefix, answering what stands after prefix in the pack's name (git pack-objects).
type GitStorePacker func(ctx context.Context, directory string, prefix string, list io.Reader) (string, error)

// What an upkeep is asked beyond packing what is due.
type gitStoreUpkeepArgs struct {
	// nil packs in this process.
	packer GitStorePacker
	// Prunes where StorePruneInterval passed; now prunes without asking.
	prune bool
	now   bool
}

// What an upkeep did.
type gitStoreUpkeepResult struct {
	PackedCount    int
	JoinedCount    int
	ForgottenCount int
	Pruned         bool
	PrunedCount    int
}

// One loose object.
type gitLooseObject struct {
	oid       EvsGitOid
	byteCount int64
	modTime   time.Time
}

// The loose objects of the .git on fileSystem.
func gitLooseObjects(fileSystem GitFileSystem) ([]gitLooseObject, error) {
	objects := []gitLooseObject{}
	directories, err := fileSystem.ReadDir(gitObjectsDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return objects, nil
	}
	if err != nil {
		return nil, err
	}
	for _, directory := range directories {
		if !directory.IsDir() || len(directory.Name()) != 2 {
			continue
		}
		entries, err := fileSystem.ReadDir(gitObjectsDirectory + "/" + directory.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			oid, err := evsGitOidDecodeHex([]byte(directory.Name() + entry.Name()))
			if err != nil {
				continue
			}
			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			objects = append(objects, gitLooseObject{oid: oid, byteCount: info.Size(), modTime: info.ModTime()})
		}
	}
	return objects, nil
}

// Takes the packing lock if nobody holds it: false where another packs.
func (self *GitStore) tryPackLock() (func(), bool, error) {
	file, err := self.openLock(gitStorePackLockName)
	if err != nil {
		return nil, false, err
	}
	locked, err := self.host.lockFile(file, true)
	if err != nil || !locked {
		file.Close()
		return nil, false, err
	}
	return func() { file.Close() }, true, nil
}

// Packs and prunes what is due: see the file header.
func (self *GitStore) upkeep(ctx context.Context, args *gitStoreUpkeepArgs) (*gitStoreUpkeepResult, error) {
	result := &gitStoreUpkeepResult{}
	if err := func() error {
		release, locked, err := self.tryPackLock()
		if err != nil || !locked {
			return err
		}
		defer release()
		if err := self.packLoose(ctx, args.packer, result); err != nil {
			return err
		}
		if err := self.joinPacks(ctx, args.packer, result); err != nil {
			return err
		}
		return self.writeCommitGraph(ctx)
	}(); err != nil {
		return result, err
	}
	if !args.prune {
		return result, nil
	}
	due, err := self.pruneDue()
	if err != nil || !due && !args.now {
		return result, err
	}
	return result, self.prune(ctx, args.packer, result)
}

// Packs the loose objects where they are past a threshold, the packing lock held.
func (self *GitStore) packLoose(ctx context.Context, packer GitStorePacker, result *gitStoreUpkeepResult) error {
	loose, err := gitLooseObjects(self.fileSystem)
	if err != nil {
		return err
	}
	byteCount := int64(0)
	for _, object := range loose {
		byteCount += object.byteCount
	}
	counted := 0 < self.settings.StoreLoosePackCount && self.settings.StoreLoosePackCount <= len(loose)
	sized := 0 < self.settings.StoreLoosePackByteCount && self.settings.StoreLoosePackByteCount <= byteCount && 1 < len(loose)
	if !counted && !sized {
		return nil
	}
	modTime := time.Time{}
	oids := make([]EvsGitOid, 0, len(loose))
	packed := []EvsGitOid{}
	for _, object := range loose {
		if _, found, err := self.find(object.oid); err != nil {
			return err
		} else if found {
			// a stop left it beside the pack that holds it
			packed = append(packed, object.oid)
			continue
		}
		if modTime.Before(object.modTime) {
			modTime = object.modTime
		}
		oids = append(oids, object.oid)
	}
	_, written, err := self.repack(ctx, packer, oids, nil, modTime)
	if err != nil {
		return err
	}
	packed = append(packed, written...)
	result.PackedCount = len(packed)
	return self.dropLoose(packed)
}

// Removes loose objects a pack now holds; one that stays, open elsewhere on Windows, is taken next time.
func (self *GitStore) dropLoose(oids []EvsGitOid) error {
	for _, oid := range oids {
		if _, found, err := self.find(oid); err != nil {
			return err
		} else if found {
			self.fileSystem.Remove(gitObjectName(oid))
		}
	}
	return nil
}

// The objects of a pack, in its index's order, each with where it stands. The index's count is its word alone, a
// container's among them, so nothing is allocated by it.
func (self *GitStore) packObjects(pack *gitPack) ([]gitPackIndexRow, error) {
	index := pack.indexReader(self.settings.PackIndexCacheByteCount)
	rows := []gitPackIndexRow{}
	for at := range pack.count {
		oid, err := pack.oidAt(index, at)
		if err != nil {
			return nil, err
		}
		offset, err := pack.offsetAt(index, at)
		if err != nil {
			return nil, err
		}
		rows = append(rows, gitPackIndexRow{oid: oid, offset: offset})
	}
	return rows, nil
}

// Joins the small packs into one where they are past StorePackCount, the packing lock held: from the smallest up,
// every pack until each larger holds twice the objects of all before it (git repack --geometric=2), so an old large
// pack is copied seldom.
func (self *GitStore) joinPacks(ctx context.Context, packer GitStorePacker, result *gitStoreUpkeepResult) error {
	if _, err := self.refresh(); err != nil {
		return err
	}
	if self.settings.StorePackCount <= 0 || len(self.packs.list()) <= self.settings.StorePackCount {
		return nil
	}
	packs := slices.DeleteFunc(slices.Clone(self.packs.list()), func(pack *gitPack) bool { return pack.kept })
	if len(packs) < 2 {
		return nil
	}
	slices.SortFunc(packs, func(a *gitPack, b *gitPack) int {
		return cmp.Or(cmp.Compare(a.count, b.count), strings.Compare(a.name, b.name))
	})
	split := len(packs) - 1
	for ; 0 < split; split -= 1 {
		if int64(packs[split].count) < 2*int64(packs[split-1].count) {
			break
		}
	}
	if 0 < split {
		split += 1
	}
	total := int64(0)
	for _, pack := range packs[:split] {
		total += int64(pack.count)
	}
	for split < len(packs) && int64(packs[split].count) < 2*total {
		total += int64(packs[split].count)
		split += 1
	}
	if split < 2 {
		return nil
	}
	return self.replacePacks(ctx, packer, packs[:split], nil, result)
}

// Writes the objects of packs into one, those keep refuses and those another pack holds left out, then removes them.
func (self *GitStore) replacePacks(ctx context.Context, packer GitStorePacker, packs []*gitPack, keep func(oid EvsGitOid) bool, result *gitStoreUpkeepResult) error {
	others := slices.DeleteFunc(slices.Clone(self.packs.list()), func(pack *gitPack) bool { return slices.Contains(packs, pack) })
	modTime := time.Time{}
	oids := []EvsGitOid{}
	for _, pack := range packs {
		rows, err := self.packObjects(pack)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if keep != nil && !keep(row.oid) {
				continue
			}
			if _, elsewhere, err := self.packs.findIn(others, row.oid); err != nil {
				return err
			} else if !elsewhere {
				oids = append(oids, row.oid)
			}
		}
		packModTime, err := self.packModTime(pack)
		if err != nil {
			return err
		}
		if modTime.Before(packModTime) {
			modTime = packModTime
		}
	}
	slices.SortFunc(oids, func(a EvsGitOid, b EvsGitOid) int { return bytes.Compare(a[:], b[:]) })
	oids = slices.Compact(oids)
	joined := ""
	if 0 < len(oids) {
		name, packed, err := self.repack(ctx, packer, oids, packs, modTime)
		if err != nil {
			return err
		}
		if len(packed) != len(oids) {
			return fmt.Errorf("%w: a pack of %d objects where %d stand", ErrGitPackCorrupt, len(packed), len(oids))
		}
		joined = name
	}
	testHookBarrier("git.store_replaced", "")
	result.JoinedCount += len(packs)
	return self.removePacks(packs, joined)
}

// When a pack was last written or, by stock git, found again.
func (self *GitStore) packModTime(pack *gitPack) (time.Time, error) {
	info, err := self.fileSystem.Lstat(gitPacksDirectory + "/" + pack.name + ".pack")
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

// Removes packs whose objects stand elsewhere or go with them: the index first, since a pack with none is nobody's.
// joined is the pack written in their place, "" for none: objects that came out as the same bytes are one pack under
// one name, which stands.
func (self *GitStore) removePacks(packs []*gitPack, joined string) error {
	// what stock git may have made over the packs together would name one that is gone
	if err := self.fileSystem.Remove(gitPacksDirectory + "/multi-pack-index"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, pack := range packs {
		if pack.name == joined {
			continue
		}
		for _, extension := range []string{".idx", ".rev", ".bitmap", ".mtimes", ".promisor", ".pack"} {
			if err := self.fileSystem.Remove(gitPacksDirectory + "/" + pack.name + extension); err != nil && !errors.Is(err, fs.ErrNotExist) {
				if extension == ".idx" {
					// open elsewhere on Windows: the whole pack stays until the next upkeep
					break
				}
			}
		}
	}
	self.packsRead = false
	_, err := self.refresh()
	return err
}

// Packs oids into one pack, answering its name and those it holds: with packer where there is one, else in this process,
// the deltas between objects of standing copied. One gone meanwhile is left out. The pack takes modTime, the latest of
// what it replaces, so what nothing reaches does not grow young by being packed.
func (self *GitStore) repack(ctx context.Context, packer GitStorePacker, oids []EvsGitOid, standing []*gitPack, modTime time.Time) (string, []EvsGitOid, error) {
	inputs := make([]*gitPackInput, 0, len(oids))
	oidInputs := map[EvsGitOid]*gitPackInput{}
	placeInputs := map[gitPackPlace]*gitPackInput{}
	for _, oid := range oids {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		if oidInputs[oid] != nil {
			continue
		}
		input := &gitPackInput{oid: oid}
		place, found := gitPackPlace{}, false
		if 0 < len(standing) {
			var err error
			if place, found, err = self.packs.findIn(standing, oid); err != nil {
				return "", nil, err
			}
		}
		kind, size := "", int64(0)
		if found {
			var err error
			if kind, size, err = self.packs.info(ctx, place); err != nil {
				return "", nil, err
			}
			placeInputs[place] = input
		} else {
			var content io.ReadCloser
			var err error
			kind, size, content, err = self.open(ctx, oid)
			if errors.Is(err, ErrEvsGitObjectMissing) {
				continue
			}
			if err != nil {
				return "", nil, err
			}
			content.Close()
		}
		packType, err := evsGitPackType(kind)
		if err != nil {
			return "", nil, err
		}
		input.packType, input.size = packType, size
		inputs, oidInputs[oid] = append(inputs, input), input
	}
	for place, input := range placeInputs {
		entry, err := place.pack.entry(place.offset)
		if err != nil {
			return "", nil, err
		}
		switch entry.packType {
		case gitPackOfsDelta:
			input.base = placeInputs[gitPackPlace{pack: place.pack, offset: entry.baseOffset}]
		case gitPackRefDelta:
			input.base = oidInputs[entry.baseOid]
		}
		if input.base != nil {
			input.standing = place
		}
	}
	if len(inputs) == 0 {
		return "", nil, nil
	}
	if err := gitPackNames(ctx, inputs, oidInputs, self.open); err != nil {
		return "", nil, err
	}
	name := ""
	var err error
	if packer == nil {
		name, err = self.writePack(ctx, inputs, self.open)
	} else {
		name, err = self.packWith(ctx, packer, inputs)
	}
	if err != nil {
		return "", nil, err
	}
	if !modTime.IsZero() {
		if err := self.host.setModTime("objects/pack/"+name+".pack", modTime); err != nil {
			return "", nil, err
		}
	}
	packed := make([]EvsGitOid, 0, len(inputs))
	for _, input := range inputs {
		packed = append(packed, input.oid)
	}
	return name, packed, nil
}

// Packs inputs with the system git, its pack read back whole before it is given its name.
func (self *GitStore) packWith(ctx context.Context, packer GitStorePacker, inputs []*gitPackInput) (string, error) {
	// git's name hash is worked out by git from a name: ours stands for it, equal names giving equal hashes
	list := &bytes.Buffer{}
	for _, input := range inputs {
		fmt.Fprintf(list, "%s %08x\n", input.oid, input.nameHash)
	}
	prefix := "tmp_" + NewId().String()
	suffix, err := packer(ctx, self.directory, prefix, list)
	defer func() {
		entries, err := self.fileSystem.ReadDir(gitPacksDirectory)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), prefix) {
				self.fileSystem.Remove(gitPacksDirectory + "/" + entry.Name())
			}
		}
	}()
	if err != nil {
		return "", err
	}
	if _, err := hex.DecodeString(suffix); err != nil || suffix == "" {
		return "", fmt.Errorf("%w: a pack git named as no hash", ErrGitPackCorrupt)
	}
	packTemp, indexTemp := gitPacksDirectory+"/"+prefix+"-"+suffix+".pack", gitPacksDirectory+"/"+prefix+"-"+suffix+".idx"
	if err := self.checkPack(ctx, packTemp, indexTemp, len(inputs)); err != nil {
		return "", err
	}
	name := "pack-" + suffix
	return name, self.installPack(packTemp, indexTemp, name)
}

// Whether StorePruneInterval passed since the last prune looked.
func (self *GitStore) pruneDue() (bool, error) {
	info, err := self.fileSystem.Lstat(gitStorePrunedName)
	if errors.Is(err, fs.ErrNotExist) {
		// a new store has nothing of any age yet
		return false, self.markPruned()
	}
	if err != nil {
		return false, err
	}
	return self.settings.StorePruneInterval <= self.clock.Now().Sub(info.ModTime()), nil
}

// Notes that a prune looked, now.
func (self *GitStore) markPruned() error {
	if err := gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, gitStorePrunedName, nil, 0o600, false); err != nil {
		return err
	}
	return self.host.setModTime("ur/pruned", self.clock.Now())
}

// Removes what nothing reaches: see the file header's prune and forget rows.
func (self *GitStore) prune(ctx context.Context, packer GitStorePacker, result *gitStoreUpkeepResult) error {
	if self.held != nil {
		return fmt.Errorf("%w: a prune by a command that holds the store", ErrGitStoreBusy)
	}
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
	if err := self.markPruned(); err != nil {
		return err
	}
	if _, err := self.refresh(); err != nil {
		return err
	}
	reached, err := self.reached(ctx, result)
	if err != nil {
		return err
	}
	testHookBarrier("git.store_prune", "")
	before := self.clock.Now().Add(-self.settings.StorePruneAge)
	keep := func(oid EvsGitOid) bool { _, held := reached[oid]; return held }
	loose, err := gitLooseObjects(self.fileSystem)
	if err != nil {
		return err
	}
	pruned := []EvsGitOid{}
	for _, object := range loose {
		if !keep(object.oid) && object.modTime.Before(before) {
			pruned = append(pruned, object.oid)
		}
	}
	packs := []*gitPack{}
	for _, pack := range self.packs.list() {
		modTime, err := self.packModTime(pack)
		if err != nil {
			return err
		}
		if pack.kept || !modTime.Before(before) {
			continue
		}
		rows, err := self.packObjects(pack)
		if err != nil {
			return err
		}
		unreached := 0
		for _, row := range rows {
			if !keep(row.oid) {
				unreached += 1
			}
		}
		if 0 < unreached {
			packs = append(packs, pack)
			result.PrunedCount += unreached
		}
	}
	if 0 < len(packs) || 0 < len(pruned) {
		if err := self.dropCommitGraph(); err != nil {
			return err
		}
	}
	for _, pack := range packs {
		// one at a time, so a stop leaves whole packs
		if err := self.replacePacks(ctx, packer, []*gitPack{pack}, keep, &gitStoreUpkeepResult{}); err != nil {
			return err
		}
	}
	for _, oid := range pruned {
		if err := self.fileSystem.Remove(gitObjectName(oid)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		result.PrunedCount += 1
	}
	if err := self.dropTemporaries(before); err != nil {
		return err
	}
	result.Pruned = true
	return nil
}

// Removes what a stopped command left half written: spools and packs with no index, older than before.
func (self *GitStore) dropTemporaries(before time.Time) error {
	for _, directory := range []string{gitPacksDirectory, gitObjectsDirectory, gitStoreDirectory} {
		entries, err := self.fileSystem.ReadDir(directory)
		if err != nil {
			return err
		}
		names := map[string]bool{}
		for _, entry := range entries {
			names[entry.Name()] = true
		}
		for _, entry := range entries {
			name := entry.Name()
			orphan := directory == gitPacksDirectory && strings.HasSuffix(name, ".pack") && !names[strings.TrimSuffix(name, ".pack")+".idx"]
			if entry.IsDir() || !orphan && !strings.HasPrefix(name, "tmp") {
				continue
			}
			if info, err := entry.Info(); err == nil && info.ModTime().Before(before) {
				self.fileSystem.Remove(directory + "/" + name)
			}
		}
	}
	return nil
}

// Removes the commit-graph, which would name commits that go; the next upkeep writes it again.
func (self *GitStore) dropCommitGraph() error {
	if err := self.fileSystem.Remove(gitObjectsDirectory + "/info/commit-graph"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	gitRemoveAll(self.fileSystem, gitObjectsDirectory+"/info/commit-graphs")
	return nil
}

// Every object the store's roots reach, the exclusive lock held: ErrGitStoreUnproven where that cannot be told.
func (self *GitStore) reached(ctx context.Context, result *gitStoreUpkeepResult) (map[EvsGitOid]bool, error) {
	// what git keeps in a repository that names objects, and this walk does not read
	for _, name := range []string{".git/worktrees", ".git/shallow", ".git/logs", gitObjectsDirectory + "/info/alternates"} {
		info, err := self.fileSystem.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			entries, err := self.fileSystem.ReadDir(name)
			if err != nil {
				return nil, err
			}
			if len(entries) == 0 {
				continue
			}
		}
		return nil, fmt.Errorf("%w: it holds %s", ErrGitStoreUnproven, path.Base(name))
	}
	reached := map[EvsGitOid]bool{}
	worktrees, err := self.worktrees()
	if err != nil {
		return nil, err
	}
	gone := []Id{}
	for id, worktree := range worktrees {
		stands, err := self.walkWorktree(ctx, id, worktree, reached)
		if err != nil {
			return nil, err
		}
		if !stands {
			gone = append(gone, id)
		}
	}
	refs, err := self.refs.List(gitRefsPrefix)
	if err != nil {
		return nil, err
	}
	used := len(gone) < len(worktrees) || slices.ContainsFunc(refs, func(ref GitRef) bool { return !strings.HasPrefix(ref.Name, gitStoreWorktreeRefs) })
	slices.SortFunc(gone, func(a Id, b Id) int {
		return cmp.Or(cmp.Compare(worktrees[b].SeenMs, worktrees[a].SeenMs), a.Cmp(b))
	})
	for at, id := range gone {
		waits := !worktrees[id].Temporary || at == 0 && !used
		if waits && self.clock.Now().Sub(time.UnixMilli(worktrees[id].SeenMs)) < self.settings.StoreForgetAge {
			continue
		}
		if err := self.forget(id); err != nil {
			return nil, err
		}
		result.ForgottenCount += 1
	}
	// what a forgotten one registered is no root
	if refs, err = self.refs.List(gitRefsPrefix); err != nil {
		return nil, err
	}
	roots := []EvsGitOid{}
	for _, ref := range refs {
		roots = append(roots, ref.Oid)
	}
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	if head.Oid != nil {
		roots = append(roots, *head.Oid)
	}
	return reached, gitWalkReached(ctx, self.open, roots, reached)
}

// Marks what a registered worktree reaches and keeps when it was seen: false for one whose directory is gone.
func (self *GitStore) walkWorktree(ctx context.Context, id Id, worktree *gitStoreWorktree, reached map[EvsGitOid]bool) (bool, error) {
	if worktree == nil {
		return false, fmt.Errorf("%w: a worktree's registration does not read", ErrGitStoreUnproven)
	}
	repository, closeRepository, err := self.openWorktree(id, worktree)
	if err != nil {
		return false, fmt.Errorf("%w: a worktree does not read: %w", ErrGitStoreUnproven, err)
	}
	if repository == nil {
		return false, nil
	}
	defer closeRepository()
	walks, blobs, err := repository.admissionRoots(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: a worktree does not read: %w", ErrGitStoreUnproven, err)
	}
	for _, oid := range blobs {
		reached[oid] = reached[oid]
	}
	open := func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
		kind, size, content, err := repository.objects.openLoose(oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return self.open(ctx, oid)
		}
		return kind, size, content, err
	}
	if err := gitWalkReached(ctx, open, walks, reached); err != nil {
		return false, err
	}
	tips, err := self.registeredTips(id)
	if err != nil {
		return false, err
	}
	worktree.SeenMs = self.clock.Now().UnixMilli()
	return true, self.register(id, worktree, tips)
}

// The registered worktree's repository, its own objects alone, nil where its directory is gone or holds another worktree.
func (self *GitStore) openWorktree(id Id, worktree *gitStoreWorktree) (*GitRepository, func() error, error) {
	fileSystem, closeFileSystem, err := self.host.openWorktree(worktree.Directory)
	if errors.Is(err, fs.ErrNotExist) {
		// a disk that is not mounted looks the same, so a person's worktree waits; one that comes back later enrolls
		// again and fetches what went
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	repository := &GitRepository{fileSystem: fileSystem, settings: self.settings, state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
	repository.wire(&GitWorktreeHabits{})
	repository.objects.promisor = nil
	state, err := repository.readBorrowState()
	if err != nil {
		closeFileSystem()
		return nil, nil, err
	}
	if state == nil || state.Id != id.String() {
		return nil, nil, closeFileSystem()
	}
	return repository, closeFileSystem, nil
}

// Marks every object roots reach, reading each commit, tag and tree once: ErrGitStoreUnproven where one of those is
// missing or does not read, since what it names cannot be told then. A blob is in the map by the tree that names it,
// true only where it was read.
func gitWalkReached(ctx context.Context, open gitObjectOpen, roots []EvsGitOid, reached map[EvsGitOid]bool) error {
	queue := slices.Clone(roots)
	for 0 < len(queue) {
		if err := ctx.Err(); err != nil {
			return err
		}
		oid := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if reached[oid] {
			continue
		}
		kind, size, content, err := open(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return fmt.Errorf("%w: an object a root names is missing", ErrGitStoreUnproven)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrGitStoreUnproven, err)
		}
		reached[oid] = true
		if kind == evsGitBlobKind {
			content.Close()
			continue
		}
		buffer := bytes.NewBuffer(make([]byte, 0, size))
		_, err = io.Copy(buffer, content)
		content.Close()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrGitStoreUnproven, err)
		}
		switch kind {
		case evsGitTreeKind:
			entries, err := EvsGitTreeRead(buffer.Bytes())
			if err != nil {
				return fmt.Errorf("%w: %w", ErrGitStoreUnproven, err)
			}
			for _, entry := range entries {
				switch EvsGitCanonMode(entry.Mode) {
				case EvsGitModeGitlink:
				case EvsGitModeDirectory:
					queue = append(queue, entry.Oid)
				default:
					// a tree may call by a blob's mode what is none, so only a read marks it walked
					reached[entry.Oid] = reached[entry.Oid]
				}
			}
		case evsGitCommitKind:
			treeOid, parentOids, err := EvsGitCommitGraph(buffer.Bytes())
			if err != nil {
				return fmt.Errorf("%w: %w", ErrGitStoreUnproven, err)
			}
			queue = append(append(queue, treeOid), parentOids...)
		case evsGitTagKind:
			tag, err := EvsGitTagDecode(buffer.Bytes())
			if err != nil {
				return fmt.Errorf("%w: %w", ErrGitStoreUnproven, err)
			}
			queue = append(queue, tag.ObjectOid)
		}
	}
	return nil
}

// The oids erased from the store and when, by the time files are written at: no worktree settles back a copy from before.
func (self *GitStore) erased() (map[EvsGitOid]time.Time, error) {
	oidErasedAts := map[EvsGitOid]time.Time{}
	content, err := gitReadFile(self.fileSystem, gitStoreErasedName, self.settings.ReplayStateByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return oidErasedAts, nil
	}
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(content)) {
		hexOid, digits, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		oid, oidErr := evsGitOidDecodeHex([]byte(hexOid))
		nanos, err := strconv.ParseInt(digits, 10, 64)
		if oidErr != nil || err != nil {
			return nil, fmt.Errorf("%w: the list of erased objects", ErrGitStoreInvalid)
		}
		oidErasedAts[oid] = time.Unix(0, nanos)
	}
	return oidErasedAts, nil
}

// Erases every blob whose content chosen answers true for, wherever this device's git keeps it: the store's packs and
// loose objects, and the registered worktrees' own; answers how many went. chosen reads the content to its end. The
// oids are kept before anything goes, so an erase that stops part way is finished by the next.
func (self *GitStore) erase(ctx context.Context, packer GitStorePacker, chosen func(ctx context.Context, content io.Reader) (bool, error)) (int, error) {
	if self.held != nil {
		return 0, fmt.Errorf("%w: an erase by a command that holds the store", ErrGitStoreBusy)
	}
	if err := self.lock(ctx, true); err != nil {
		return 0, err
	}
	defer self.release()
	releasePack, locked, err := self.tryPackLock()
	if err != nil {
		return 0, err
	}
	if !locked {
		return 0, ErrGitStoreBusy
	}
	defer releasePack()
	if _, err := self.refresh(); err != nil {
		return 0, err
	}
	oidErasedAts, err := self.erased()
	if err != nil {
		return 0, err
	}
	looked := map[EvsGitOid]bool{}
	found := map[EvsGitOid]bool{}
	look := func(oid EvsGitOid, open gitObjectOpen) error {
		if looked[oid] {
			return nil
		}
		looked[oid] = true
		kind, _, content, err := open(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		defer content.Close()
		if kind != evsGitBlobKind {
			return nil
		}
		goes, err := chosen(ctx, content)
		if goes {
			found[oid] = true
		}
		return err
	}
	loose, err := gitLooseObjects(self.fileSystem)
	if err != nil {
		return 0, err
	}
	for _, object := range loose {
		if err := look(object.oid, self.open); err != nil {
			return 0, err
		}
	}
	for _, pack := range self.packs.list() {
		rows, err := self.packObjects(pack)
		if err != nil {
			return 0, err
		}
		// by where they stand, so a chain's bases are read once
		slices.SortFunc(rows, func(a gitPackIndexRow, b gitPackIndexRow) int { return cmp.Compare(a.offset, b.offset) })
		for _, row := range rows {
			if err := look(row.oid, self.open); err != nil {
				return 0, err
			}
		}
	}
	worktrees, err := self.worktrees()
	if err != nil {
		return 0, err
	}
	ownStores := []*GitObjectStore{}
	for id, worktree := range worktrees {
		if worktree == nil {
			continue
		}
		repository, closeRepository, err := self.openWorktree(id, worktree)
		if err != nil {
			return 0, err
		}
		if repository == nil {
			continue
		}
		defer closeRepository()
		ownStores = append(ownStores, repository.objects)
		own, err := gitLooseObjects(repository.fileSystem)
		if err != nil {
			return 0, err
		}
		for _, object := range own {
			if err := look(object.oid, func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
				return repository.objects.openLoose(oid)
			}); err != nil {
				return 0, err
			}
		}
	}
	if len(found) == 0 {
		return 0, nil
	}
	lines := []string{}
	erasedAt := self.hostClock.Now()
	for oid := range found {
		oidErasedAts[oid] = erasedAt
	}
	for oid, erasedAt := range oidErasedAts {
		lines = append(lines, fmt.Sprintf("%s %d", oid, erasedAt.UnixNano()))
	}
	slices.Sort(lines)
	if err := gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, gitStoreErasedName, []byte(strings.Join(lines, "\n")+"\n"), 0o600, true); err != nil {
		return 0, err
	}
	testHookBarrier("git.store_erase", "")
	keep := func(oid EvsGitOid) bool { return !found[oid] }
	for _, pack := range slices.Clone(self.packs.list()) {
		rows, err := self.packObjects(pack)
		if err != nil {
			return 0, err
		}
		if !slices.ContainsFunc(rows, func(row gitPackIndexRow) bool { return found[row.oid] }) {
			continue
		}
		if err := self.replacePacks(ctx, packer, []*gitPack{pack}, keep, &gitStoreUpkeepResult{}); err != nil {
			return 0, err
		}
	}
	for oid := range found {
		for _, objects := range append([]*GitObjectStore{self.loose}, ownStores...) {
			if err := objects.fileSystem.Remove(gitObjectName(oid)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return 0, err
			}
		}
	}
	// a stopped command's half-written objects may hold the bytes under no name, and nothing writes under this lock
	if err := self.dropTemporaries(self.clock.Now().Add(self.settings.StorePruneAge)); err != nil {
		return 0, err
	}
	for oid := range found {
		held, err := self.has(oid)
		if err != nil {
			return 0, err
		}
		if held {
			return 0, fmt.Errorf("%w: an erased object still stands", ErrGitStoreInvalid)
		}
	}
	return len(found), nil
}
