//go:build !ios_extension && !sidecar_http

// A worktree borrowing its repo's store on this device (DESIGN-COMPUTE §13.4's workspace row, §52.2; CO-181, D-JJ-1,
// R-JJ-6): every worktree a `ur git` command connects (GitRepository.Connect) keeps its own HEAD, refs, index, state and
// new objects, and reads its pushed history from the store (git_store.go).
//
//	when     the store is the one of the remote's network and repo id under the evs client's state directory, or for a
//	         container's worktree the one inside the container (git_container_store.go). A client with none, a worktree
//	         with no directory (the page's), or a file system with no lock leaves the worktree keeping every object
//	         itself, as before
//	reads    the worktree's own objects, then the store's, admitted (git_admission.go), then evs through the promisor. A
//	         command that only reads makes no store and enrolls nothing
//	enroll   the first command that writes gives the worktree an id (.git/ur/store), names the store in
//	         .git/objects/info/alternates, so stock git opens the worktree, and registers what the worktree reaches
//	refill   where the store did not know a worktree enrolled before and lacks some of its history (it was lost and made
//	         anew), every ref the worktree fetched or pushed is kept as lacking, whatever command found that. The next
//	         fetch of each replays it from its first version, reading only what does not stand, and only then is it
//	         registered and struck off. Until then nothing prunes what the worktree reaches of it, and what is missing
//	         ends no prune (git_store_gc.go)
//	fetch    the store takes what a fetch brings, under its shared lock: the objects stand and are durable, then the
//	         worktree's tips are registered, then its replay states and refs move (git_fetch.go)
//	settle   at the end of a command that writes, the worktree's own objects that its pushed tips reach go to the
//	         store: copied, what an object names before it, their oids checked, registered, then removed here in the
//	         same order, so a command stopped part way leaves a worktree the next one settles. A loose worktree made
//	         before the store is settled whole the same way. Unpushed objects stay
//	tips     what is registered is every tip a push the worktree replayed ever left, a forced-over one too: a later
//	         push may build on it, and a fresh clone would hold it. Those another reaches are left out
//
// Not safe for concurrent use: one command's.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	gitBorrowName     = ".git/ur/store"
	gitAlternatesName = gitObjectsDirectory + "/info/alternates"
	// Where an agents' container keeps its stores (git_container_store.go), by its own path.
	gitContainerStoreRoot = "/var/lib/ur/git"
	// The state file's one version.
	gitBorrowStateVersion = 1
)

// A worktree that borrows a store this command cannot reach.
var ErrGitStoreAway = errors.New("git: this worktree's history is in the device's store for its repo, which this command cannot reach")

// What an enrolled worktree keeps of its enrollment (.git/ur/store).
type gitBorrowState struct {
	Version int `json:"version"`
	// Its id in the store, and the directory it was enrolled at: a copy of it elsewhere enrolls as another.
	Id        string `json:"id"`
	Directory string `json:"directory"`
	// The pushed tips last settled, in hex, so a command after which none moved settles nothing.
	Settled []string `json:"settled,omitempty"`
	// The refs whose history the store lacked when it did not know the worktree, each until a fetch brought it again: a
	// replay state by its ref's id, a remote-tracking ref by its name. See the file header's refill row.
	Refill []string `json:"refill,omitempty"`
}

// The repository's place in its store, nil for a repository that borrows none.
type gitBorrow struct {
	// Where the store is or will be made, and the worktree's own directory.
	place     gitStorePlace
	directory string
	temporary bool
	// The run's taint for an object no judged history of the worktree reaches; nil refuses it.
	taint GitFetchTaint
	// nil until the worktree is enrolled
	state *gitBorrowState
	// Its id where it was enrolled before, at another directory; the zero Id for none.
	movedFrom Id
}

// Reads the enrollment, nil for none.
func (self *GitRepository) readBorrowState() (*gitBorrowState, error) {
	content, err := gitReadFile(self.fileSystem, gitBorrowName, self.settings.ReplayStateByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state := &gitBorrowState{}
	if err := json.Unmarshal(content, state); err != nil || state.Version != gitBorrowStateVersion {
		return nil, fmt.Errorf("%w: %s does not read", ErrGitNoRepository, gitBorrowName)
	}
	if _, err := ParseId(state.Id); err != nil {
		return nil, fmt.Errorf("%w: %s does not read", ErrGitNoRepository, gitBorrowName)
	}
	return state, nil
}

// Keeps the enrollment.
func (self *GitRepository) writeBorrowState() error {
	content, err := json.Marshal(self.borrow.state)
	if err != nil {
		return err
	}
	return gitWriteFileAtomic(self.fileSystem, gitUrDirectory, gitBorrowName, content, 0o644, true)
}

// Finds the store of the connected remote's repo: see the file header's when row.
func (self *GitRepository) connectStore(args *GitEvsArgs, repoId Id) error {
	state, err := self.readBorrowState()
	if err != nil {
		return err
	}
	if place := gitStorePlaceOf(self.fileSystem, args, repoId); place != nil {
		return self.borrowAt(place, args.Directory, args.Temporary, args.Taint)
	}
	if state != nil {
		return ErrGitStoreAway
	}
	return nil
}

// A worktree's file system in a container, which keeps the stores its worktrees borrow (git_container_store.go).
type gitStoreKeeper interface {
	storePlace(repoId Id) gitStorePlace
}

// Where a worktree finds its repo's store, nil for nowhere.
func gitStorePlaceOf(fileSystem GitFileSystem, args *GitEvsArgs, repoId Id) gitStorePlace {
	if !filepath.IsAbs(args.Directory) {
		return nil
	}
	if args.container != nil {
		if keeper, ok := fileSystem.(gitStoreKeeper); ok {
			return keeper.storePlace(repoId)
		}
		return nil
	}
	if directory := args.Evs.gitStoreDirectory(repoId); directory != "" {
		return &gitStoreOsPlace{directory: directory}
	}
	return nil
}

// Borrows the store at storeDirectory for the worktree at directory, opened where it stands.
func (self *GitRepository) borrowFrom(storeDirectory string, directory string, temporary bool, taint GitFetchTaint) error {
	return self.borrowAt(&gitStoreOsPlace{directory: storeDirectory}, directory, temporary, taint)
}

// Borrows the store at place: see borrowFrom.
func (self *GitRepository) borrowAt(place gitStorePlace, directory string, temporary bool, taint GitFetchTaint) error {
	state, err := self.readBorrowState()
	if err != nil {
		return err
	}
	directory = filepath.Clean(directory)
	movedFrom := Id{}
	if state != nil && state.Directory != directory {
		// a copy, or a worktree moved: what it borrows is found the same way, under an id of its own
		if movedFrom, err = ParseId(state.Id); err != nil {
			return err
		}
		state = &gitBorrowState{Version: gitBorrowStateVersion, Id: NewId().String(), Directory: directory}
	}
	self.borrow = &gitBorrow{place: place, directory: directory, temporary: temporary, taint: taint, state: state, movedFrom: movedFrom}
	if self.objects.lent == nil {
		if err := self.openStore(false); err != nil {
			return err
		}
	}
	if self.objects.admission != nil {
		self.objects.admission.taint = taint
	}
	return nil
}

// The worktree on fileSystem as the Harness itself reads it: nothing of it is written or fetched, and with no run to
// taint only what its refs reach is read. storeOf answers where its remote's store is, "" for none.
func openGitView(fileSystem GitFileSystem, settings *GitSettings, storeOf func(remote string) string) (*GitRepository, error) {
	view := &GitRepository{fileSystem: fileSystem, settings: settings, state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
	view.wire(&GitWorktreeHabits{})
	view.objects.promisor = nil
	state, err := view.readBorrowState()
	if err != nil || state == nil {
		return view, err
	}
	content, err := gitReadFile(fileSystem, gitStateName, settings.StateFileByteCount)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(content, view.state); err != nil {
		return nil, fmt.Errorf("%w: .git/ur/state does not read", ErrGitNoRepository)
	}
	storeDirectory := storeOf(view.state.Remote)
	if storeDirectory == "" {
		return nil, ErrGitStoreAway
	}
	return view, view.borrowFrom(storeDirectory, state.Directory, false, nil)
}

// Opens the store the repository was connected to, made where create is set and none stands; nothing where it is open.
func (self *GitRepository) openStore(create bool) error {
	if self.borrow == nil || self.objects.lent != nil {
		return nil
	}
	if !create {
		if stands, err := self.borrow.place.stands(); err != nil || !stands && self.borrow.state == nil {
			return err
		}
	}
	store, err := self.borrow.place.open(self.settings)
	if err != nil {
		return err
	}
	open := func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
		kind, size, content, err := self.objects.openLoose(oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return store.open(ctx, oid)
		}
		return kind, size, content, err
	}
	admission := newGitAdmission(open, self.admissionRoots)
	admission.keep, admission.taint = self.keepOutside, self.borrow.taint
	self.objects.lent, self.objects.admission = store, admission
	self.promises.lent = &gitPromisedFiles{fileSystem: store.fileSystem, settings: self.settings}
	self.refs.admit = func(oid EvsGitOid) error {
		err := self.objects.Admit(context.Background(), oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			// a ref to what nothing here holds reads as missing, as it always did
			return nil
		}
		return err
	}
	return nil
}

// Closes what the repository opened of the device's store: every command's last step.
func (self *GitRepository) Close() error {
	err := self.promises.Close()
	self.worktree.clones.Close()
	if self.objects.lent == nil {
		return err
	}
	store := self.objects.lent
	self.objects.lent, self.objects.admission, self.refs.admit, self.promises.lent = nil, nil, nil, nil
	return errors.Join(err, store.Close())
}

// What the repository's own files name, for its admission and the store's keep: the commits and tags its refs, its
// stashes, its replay states and each of its worktrees' HEAD and merge name, the tips that stand first, and the blobs
// their indexes name.
func (self *GitRepository) admissionRoots(ctx context.Context) ([]EvsGitOid, []EvsGitOid, error) {
	walks, blobs := []EvsGitOid{}, []EvsGitOid{}
	directories, err := gitWorktreeDirectories(self.fileSystem)
	if err != nil {
		return nil, nil, err
	}
	for _, directory := range directories {
		head, err := self.headOf(directory)
		if err != nil {
			return nil, nil, err
		}
		if head != nil && head.Oid != nil {
			walks = append(walks, *head.Oid)
		}
	}
	refs, err := self.refs.List(gitRefsPrefix)
	if err != nil {
		return nil, nil, err
	}
	for _, ref := range refs {
		walks = append(walks, ref.Oid)
	}
	for _, directory := range directories {
		for _, name := range []string{gitMergeHeadName, gitOrigHeadName} {
			content, err := gitReadFile(self.fileSystem, directory+"/"+path.Base(name), self.settings.RefByteCount)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			first, _, _ := strings.Cut(string(content), "\n")
			if oid, _, err := gitParseRefContents([]byte(first)); err == nil && oid != nil {
				walks = append(walks, *oid)
			}
		}
		index, err := gitReadFile(self.fileSystem, directory+"/"+path.Base(gitIndexName), self.settings.IndexByteCount)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		staged, err := GitIndexDecode(index, self.settings)
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range staged.Entries {
			if EvsGitCanonMode(entry.Mode) != EvsGitModeGitlink {
				blobs = append(blobs, entry.Oid)
			}
		}
	}
	stashes, err := self.stashEntries()
	if err != nil {
		return nil, nil, err
	}
	for _, stash := range stashes {
		walks = append(walks, stash.Oid)
	}
	pushed, err := self.replayTips()
	if err != nil {
		return nil, nil, err
	}
	return append(walks, pushed...), blobs, nil
}

// Every tip the worktree's replays passed, each ref's newest first, no oid twice.
func (self *GitRepository) replayTips() ([]EvsGitOid, error) {
	states, err := self.readReplayStates()
	if err != nil {
		return nil, err
	}
	return gitReplayStateTips(states), nil
}

// Every tip states passed, as replayTips answers them.
func gitReplayStateTips(states map[Id]*EvsGitReplayState) []EvsGitOid {
	tips := []EvsGitOid{}
	for _, state := range states {
		for _, tip := range []*EvsGitOid{state.Tip, state.LastTip} {
			if tip != nil {
				tips = append(tips, *tip)
			}
		}
	}
	for _, state := range states {
		for at := len(state.Tips) - 1; 0 <= at; at -= 1 {
			if tip := state.Tips[at].Tip; tip != nil {
				tips = append(tips, *tip)
			}
		}
	}
	seen := map[EvsGitOid]bool{}
	return slices.DeleteFunc(tips, func(tip EvsGitOid) bool {
		again := seen[tip]
		seen[tip] = true
		return again
	})
}

// The tips evs holds as this worktree knows them: its replays', and its remote-tracking refs', but for those of the
// refs in without, named as gitBorrowState.Refill names them.
func (self *GitRepository) pushedTips(without []string) ([]EvsGitOid, error) {
	states, err := self.readReplayStates()
	if err != nil {
		return nil, err
	}
	tips := gitReplayStateTips(gitStatesWithout(states, without))
	tracked, err := self.refs.List(GitRemotePrefix)
	if err != nil {
		return nil, err
	}
	for _, ref := range tracked {
		if !slices.Contains(without, ref.Name) && !slices.Contains(tips, ref.Oid) {
			tips = append(tips, ref.Oid)
		}
	}
	return tips, nil
}

// states but for those of the refs in without, by their ids.
func gitStatesWithout(states map[Id]*EvsGitReplayState, without []string) map[Id]*EvsGitReplayState {
	left := maps.Clone(states)
	maps.DeleteFunc(left, func(refId Id, _ *EvsGitReplayState) bool { return slices.Contains(without, refId.String()) })
	return left
}

// Every ref the worktree has pushed history of, as gitBorrowState.Refill names them.
func (self *GitRepository) pushedRefs() ([]string, error) {
	states, err := self.readReplayStates()
	if err != nil {
		return nil, err
	}
	names := []string{}
	for refId := range states {
		names = append(names, refId.String())
	}
	slices.Sort(names)
	tracked, err := self.refs.List(GitRemotePrefix)
	if err != nil {
		return nil, err
	}
	for _, ref := range tracked {
		names = append(names, ref.Name)
	}
	return names, nil
}

// Notes that a fetch brought the store all that these refs' history has, once the worktree's own files name it.
func (self *GitRepository) refilled(names []string) error {
	state := self.borrow.state
	left := slices.DeleteFunc(slices.Clone(state.Refill), func(name string) bool { return slices.Contains(names, name) })
	if len(left) == len(state.Refill) {
		return nil
	}
	// the next settle registers what is whole now
	state.Refill, state.Settled = left, nil
	return self.writeBorrowState()
}

// Takes the store for a command that writes: opened, made where none stands, its shared lock held until release, the
// worktree enrolled. False where the repository borrows none.
func (self *GitRepository) holdStore(ctx context.Context) (bool, func(), error) {
	none := func() {}
	if self.borrow == nil {
		return false, none, nil
	}
	if err := self.openStore(true); err != nil {
		if errors.Is(err, errors.ErrUnsupported) && self.borrow.state == nil {
			self.borrow = nil
			return false, none, nil
		}
		return false, none, err
	}
	store := self.objects.lent
	release := none
	if store.held == nil {
		if err := store.lock(ctx, false); err != nil {
			if errors.Is(err, errors.ErrUnsupported) && self.borrow.state == nil {
				// no lock between processes on this file system: the worktree keeps its objects itself
				err := self.Close()
				self.borrow = nil
				return false, none, err
			}
			return false, none, err
		}
		release = store.release
	}
	if err := self.enroll(ctx); err != nil {
		release()
		return false, none, err
	}
	return true, release, nil
}

// Gives the worktree its id, its alternates and its registration, once; the store's lock held.
func (self *GitRepository) enroll(ctx context.Context) error {
	if self.borrow.state == nil {
		self.borrow.state = &gitBorrowState{Version: gitBorrowStateVersion, Id: NewId().String(), Directory: self.borrow.directory}
	}
	// what stock git reads the history through, written anew where it says anything else (a store moved, a file edited)
	line := gitAlternatesLine(path.Join(filepath.ToSlash(self.borrow.place.storeDirectory()), "objects"))
	held, err := gitReadFile(self.fileSystem, gitAlternatesName, self.settings.StateFileByteCount)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrGitFileTooLarge) {
		return err
	}
	if string(held) != line {
		if err := self.fileSystem.MkdirAll(gitObjectsDirectory+"/info", 0o755); err != nil {
			return err
		}
		if err := gitWriteFileAtomic(self.fileSystem, gitUrDirectory, gitAlternatesName, []byte(line), 0o644, true); err != nil {
			return err
		}
	}
	id, err := ParseId(self.borrow.state.Id)
	if err != nil {
		return err
	}
	registered, err := self.objects.lent.registered(id)
	if err != nil || registered {
		return err
	}
	kept, err := self.readBorrowState()
	if err != nil {
		return err
	}
	pushed, err := self.pushedTips(nil)
	if err != nil {
		return err
	}
	self.borrow.state.Refill = nil
	if kept != nil {
		// a copy of a worktree, or one the store forgot or was made anew under
		stands, err := self.historyStands(ctx, pushed)
		if err != nil {
			return err
		}
		if !stands {
			if self.borrow.state.Refill, err = self.pushedRefs(); err != nil {
				return err
			}
			pushed = nil
		}
	}
	// what the store lacks is kept before the store knows the worktree, so no command between forgets it
	if err := self.writeBorrowState(); err != nil {
		return err
	}
	if err := self.registerPushed(ctx, pushed); err != nil {
		return err
	}
	if movedFrom := self.borrow.movedFrom; movedFrom != (Id{}) {
		self.borrow.movedFrom = Id{}
		return self.objects.lent.forgetMoved(movedFrom)
	}
	return nil
}

// Whether everything tips reach stands here, the worktree's own, borrowed or promised.
func (self *GitRepository) historyStands(ctx context.Context, tips []EvsGitOid) (bool, error) {
	reached := map[EvsGitOid]bool{}
	if err := gitWalkReached(ctx, self.objects.admission.open, tips, reached); errors.Is(err, ErrGitStoreUnproven) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	for oid, walked := range reached {
		if !walked && !self.objects.HasGitObject(oid) {
			return false, nil
		}
	}
	return true, nil
}

// Packs a container's store where a threshold is passed, which nothing else does (git_container_store.go); a device's is
// its evs client's to pack.
func (self *GitRepository) packContainerStore(ctx context.Context) error {
	evsArgs, _, err := self.connected()
	if err != nil || evsArgs.container == nil || self.objects.lent == nil {
		return nil
	}
	_, err = self.objects.lent.upkeep(ctx, &gitStoreUpkeepArgs{})
	return err
}

// A directory's line in objects/info/alternates, C-quoted where git would read it otherwise.
func gitAlternatesLine(directory string) string {
	directory = filepath.ToSlash(directory)
	if !strings.HasPrefix(directory, "\"") && !strings.HasPrefix(directory, "#") && !strings.Contains(directory, "\n") {
		return directory + "\n"
	}
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n").Replace(directory) + "\"\n"
}

// Registers an outside object with the store before the worktree uses it, so nothing prunes it from under it. A promised
// one has nothing to keep yet; one a prune took since it was found is missing, and never registered, since a root that
// is missing would end every prune.
func (self *GitRepository) keepOutside(ctx context.Context, oid EvsGitOid) error {
	borrows, release, err := self.holdStore(ctx)
	if err != nil || !borrows {
		return err
	}
	defer release()
	held, err := self.objects.lent.has(oid)
	if err != nil {
		return err
	}
	if !held {
		if self.promises.promised(oid) {
			return nil
		}
		return ErrEvsGitObjectMissing
	}
	return self.registerTips([]EvsGitOid{oid})
}

// Registers the worktree with tips beside those registered already.
func (self *GitRepository) registerTips(tips []EvsGitOid) error {
	id, err := ParseId(self.borrow.state.Id)
	if err != nil {
		return err
	}
	store := self.objects.lent
	registered, err := store.registeredTips(id)
	if err != nil {
		return err
	}
	for _, tip := range tips {
		if !slices.Contains(registered, tip) {
			registered = append(registered, tip)
		}
	}
	worktree := &gitStoreWorktree{Directory: self.borrow.directory, Temporary: self.borrow.temporary, SeenMs: store.clock.Now().UnixMilli()}
	return store.register(id, worktree, registered)
}

// Registers those of pushed the store holds as what the worktree reaches, with what it registered before, those another
// reaches left out. A root that is missing would end every prune.
func (self *GitRepository) registerPushed(ctx context.Context, pushed []EvsGitOid) error {
	id, err := ParseId(self.borrow.state.Id)
	if err != nil {
		return err
	}
	store := self.objects.lent
	registered, err := store.registeredTips(id)
	if err != nil {
		return err
	}
	standing := registered
	for _, tip := range pushed {
		held, err := store.has(tip)
		if err != nil {
			return err
		}
		if held {
			standing = append(standing, tip)
		}
	}
	tips, err := gitLeastTips(ctx, self.objects.admission.open, standing, self.settings.StoreTipWalkCount)
	if err != nil {
		return err
	}
	worktree := &gitStoreWorktree{Directory: self.borrow.directory, Temporary: self.borrow.temporary, SeenMs: store.clock.Now().UnixMilli()}
	return store.register(id, worktree, tips)
}

// Those of tips no other's history holds, walked newest first through at most commitCount commits: one the walk does
// not reach stays, which registers no less.
func gitLeastTips(ctx context.Context, open gitObjectOpen, tips []EvsGitOid, commitCount int) ([]EvsGitOid, error) {
	type walk struct {
		oid         EvsGitOid
		parents     []EvsGitOid
		timeSeconds int64
	}
	left := map[EvsGitOid]bool{}
	order := []EvsGitOid{}
	for _, tip := range tips {
		if !left[tip] {
			left[tip] = true
			order = append(order, tip)
		}
	}
	queue := []walk{}
	seen := map[EvsGitOid]bool{}
	push := func(oid EvsGitOid) error {
		for !seen[oid] {
			seen[oid] = true
			object, err := gitReadObject(ctx, open, oid)
			if errors.Is(err, ErrEvsGitObjectMissing) {
				return nil
			}
			if err != nil {
				return err
			}
			if object.kind == evsGitTagKind {
				tag, err := EvsGitTagDecode(object.content)
				if err != nil {
					return nil
				}
				oid = tag.ObjectOid
				continue
			}
			if object.kind != evsGitCommitKind {
				return nil
			}
			_, parentOids, err := EvsGitCommitGraph(object.content)
			if err != nil {
				return nil
			}
			at := walk{oid: oid, parents: parentOids}
			if commit, err := EvsGitCommitDecode(object.content); err == nil {
				if committer, err := EvsGitIdentDecode(commit.Committer); err == nil {
					at.timeSeconds = committer.TimeSeconds
				}
			}
			place, _ := slices.BinarySearchFunc(queue, at, func(a walk, b walk) int { return cmp.Compare(a.timeSeconds, b.timeSeconds) })
			queue = slices.Insert(queue, place, at)
			return nil
		}
		return nil
	}
	for _, tip := range order {
		if err := push(tip); err != nil {
			return nil, err
		}
	}
	remaining := len(order)
	for walked := 0; 0 < len(queue) && 1 < remaining && walked < commitCount; walked += 1 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, parentOid := range next.parents {
			if left[parentOid] {
				left[parentOid] = false
				remaining -= 1
			}
			if err := push(parentOid); err != nil {
				return nil, err
			}
		}
	}
	return slices.DeleteFunc(order, func(tip EvsGitOid) bool { return !left[tip] }), nil
}

// Moves the worktree's own objects that its pushed tips reach into the store: see the file header's settle row.
func (self *GitRepository) settle(ctx context.Context) error {
	borrows, release, err := self.holdStore(ctx)
	if err != nil || !borrows {
		return err
	}
	defer release()
	pushed, err := self.pushedTips(nil)
	if err != nil {
		return err
	}
	settled := make([]string, 0, len(pushed))
	for _, tip := range pushed {
		settled = append(settled, tip.String())
	}
	slices.Sort(settled)
	if slices.Equal(settled, self.borrow.state.Settled) {
		return nil
	}
	store := self.objects.lent
	writer, err := store.writer()
	if err != nil {
		return err
	}
	defer writer.Abort()
	// a person's own git commits files of any size, and all a pushed commit names goes where the commit does
	loose := self.objects
	if store.wide != store.loose {
		loose, writer.loose = self.objects.unlimited(), store.wide
	}
	// the worktree's own objects a walk from the tips meets, each after the one that led to it
	own := []EvsGitOid{}
	seen := map[EvsGitOid]bool{}
	queue := newEvsGitObjectQueue(func(oid EvsGitOid) bool { return seen[oid] }, pushed...)
	for 0 < queue.count() {
		oid := queue.takeFirst()
		seen[oid] = true
		if !self.objects.Local(oid) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := gitLooseNames(loose, oid)
		if errors.Is(err, ErrGitObjectCorrupt) || errors.Is(err, ErrGitFileTooLarge) {
			// it stays as it is, and is no one's to borrow
			continue
		}
		if err != nil {
			return err
		}
		own = append(own, oid)
		queue.push(names...)
	}
	// the last met goes first, so most of what an object names stands before it; one that is named at two depths may come
	// after the deeper tree. Nothing names any of them in the store before all stand and the tips are registered below
	copied := own[:0:0]
	for at := len(own) - 1; 0 <= at; at -= 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		oid := own[at]
		kind, size, content, err := loose.openLoose(oid)
		if err == nil {
			held := false
			if held, err = store.has(oid); err == nil && !held {
				err = gitStoreCopy(ctx, writer, kind, content, size, oid)
			}
			content.Close()
		}
		if errors.Is(err, ErrGitObjectCorrupt) {
			continue
		}
		if err != nil {
			return err
		}
		copied = append(copied, oid)
	}
	if err := writer.Finish(ctx); err != nil {
		return err
	}
	// a ref whose history the store lacks is registered by the fetch that brings it
	whole, err := self.pushedTips(self.borrow.state.Refill)
	if err != nil {
		return err
	}
	if err := self.registerPushed(ctx, whole); err != nil {
		return err
	}
	if err := self.promises.settle(self.objects.here); err != nil {
		return err
	}
	testHookBarrier("git.settle_registered", "")
	for _, oid := range copied {
		// what the store does not answer stays here
		held, err := store.has(oid)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		if err := self.fileSystem.Remove(gitObjectName(oid)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		self.objects.admission.add(oid)
		testHookBarrier("git.settle_removed", "")
	}
	before := self.borrow.state.Settled
	self.borrow.state.Settled = settled
	if err := self.writeBorrowState(); err != nil {
		// not kept, so not settled: the settle at the command's end tries again, and says so where it can't
		self.borrow.state.Settled = before
		return err
	}
	return nil
}

// What one of loose's objects names, a blob's nothing.
func gitLooseNames(loose *GitObjectStore, oid EvsGitOid) ([]EvsGitOid, error) {
	kind, _, content, err := loose.openLoose(oid)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	if kind == evsGitBlobKind {
		return nil, nil
	}
	object, err := io.ReadAll(content)
	if err != nil {
		return nil, err
	}
	return gitObjectNames(kind, object), nil
}

// Writes an object into the store, held to the oid it stood under.
func gitStoreCopy(ctx context.Context, writer *gitStoreWriter, kind string, content io.Reader, size int64, oid EvsGitOid) error {
	written, err := writer.Write(ctx, kind, content, size)
	if err != nil {
		return err
	}
	if written != oid {
		return fmt.Errorf("%w: an object that is not its oid", ErrGitObjectCorrupt)
	}
	return nil
}

// The objects a commit, a tree or a tag names, a gitlink's commit left out.
func gitObjectNames(kind string, content []byte) []EvsGitOid {
	oids := []EvsGitOid{}
	switch kind {
	case evsGitCommitKind:
		if treeOid, parentOids, err := EvsGitCommitGraph(content); err == nil {
			oids = append(append(oids, treeOid), parentOids...)
		}
	case evsGitTreeKind:
		if entries, err := EvsGitTreeRead(content); err == nil {
			for _, entry := range entries {
				if EvsGitCanonMode(entry.Mode) != EvsGitModeGitlink {
					oids = append(oids, entry.Oid)
				}
			}
		}
	case evsGitTagKind:
		if tag, err := EvsGitTagDecode(content); err == nil {
			oids = append(oids, tag.ObjectOid)
		}
	}
	return oids
}

// The objects a fetch's replay reads and writes over a store (evsGitReplayStore): what the worktree's judged history
// reaches is held, and nothing else is, whatever stands in the store.
type gitReplayObjects struct {
	objects *GitObjectStore
	writer  *gitStoreWriter
	// Whether a promised blob stands for a held one: a lazy worktree's.
	lazy bool
	// Counting every object here as held: a lazy fetch's, whose blobs the worktree's trees already name.
	here bool
}

// Whether oid's bytes are here: spooled, in the store or the worktree's own; or promised, in a lazy worktree.
func (self *gitReplayObjects) stands(oid EvsGitOid) bool {
	return self.writer.pending(oid) || self.objects.here(oid) ||
		self.lazy && self.objects.promisor != nil && self.objects.promisor.promised(oid)
}

// Whether the worktree holds oid: it stands here and the worktree's judged history reaches it.
func (self *gitReplayObjects) HasGitObject(oid EvsGitOid) bool {
	if !self.stands(oid) {
		return false
	}
	if self.here || self.objects.admission.known(oid) || self.objects.Local(oid) {
		return true
	}
	kind := evsGitBlobKind
	if self.objects.borrowed(oid) {
		var err error
		if kind, err = self.objects.lent.kind(context.Background(), oid); err != nil {
			return false
		}
	}
	reached, err := self.objects.admission.reaches(context.Background(), oid, kind)
	return err == nil && reached
}

// Whether a blob a judged push carries stands here already, so nothing of it is fetched; it is the worktree's from
// then on. One the worktree alone holds goes to the store, where its registration says it is.
func (self *gitReplayObjects) carried(ctx context.Context, oid EvsGitOid) (bool, error) {
	if !self.stands(oid) {
		return false, nil
	}
	if self.objects.borrowed(oid) {
		// a push that calls a blob what is none is read, and refused by its bytes
		if kind, err := self.objects.lent.kind(ctx, oid); err != nil || kind != evsGitBlobKind {
			return false, err
		}
	}
	self.objects.admission.add(oid)
	if self.writer.pending(oid) || self.objects.borrowed(oid) || !self.objects.Local(oid) {
		return true, nil
	}
	kind, size, content, err := self.objects.openLoose(oid)
	if err != nil {
		return false, err
	}
	defer content.Close()
	return true, gitStoreCopy(ctx, self.writer, kind, content, size, oid)
}

// Records a blob a judged push carries whose read waits: the worktree's from then on, as one written is.
func (self *gitReplayObjects) deferred(record func(locator *EvsGitBlobLocator) error) func(locator *EvsGitBlobLocator) error {
	return func(locator *EvsGitBlobLocator) error {
		if err := record(locator); err != nil {
			return err
		}
		self.objects.admission.add(locator.Oid)
		return nil
	}
}

// See EvsGitObjectSink: nothing waits.
func (self *gitReplayObjects) PendingGitObject(oid EvsGitOid) (string, []byte, bool) {
	return "", nil, false
}

// See EvsGitObjectSink: the fetch finishes the writer itself.
func (self *gitReplayObjects) Flush(ctx context.Context) error {
	return nil
}

// See EvsGitObjectSink: what a judged push wrote, and what that names, is the worktree's.
func (self *gitReplayObjects) WriteGitObject(kind string, content []byte) (EvsGitOid, error) {
	oid, err := self.writer.Write(context.Background(), kind, bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return EvsGitOid{}, err
	}
	self.objects.admission.add(oid)
	self.objects.admission.names(kind, content)
	return oid, nil
}

// See EvsGitObjectSink.
func (self *gitReplayObjects) WriteGitObjectFrom(kind string, content io.Reader, size int64) (EvsGitOid, error) {
	if kind != evsGitBlobKind {
		held, err := io.ReadAll(io.LimitReader(content, size+1))
		if err != nil {
			return EvsGitOid{}, err
		}
		if int64(len(held)) != size {
			return EvsGitOid{}, fmt.Errorf("%w: an object of %d bytes where %d were promised", ErrEvsGitObjectInvalid, len(held), size)
		}
		return self.WriteGitObject(kind, held)
	}
	oid, err := self.writer.Write(context.Background(), kind, content, size)
	if err != nil {
		return EvsGitOid{}, err
	}
	self.objects.admission.add(oid)
	return oid, nil
}

// See EvsGitObjectSource: missing for one the worktree does not hold, as a fresh clone would find it, and so never a
// reason to taint.
func (self *gitReplayObjects) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	if !self.HasGitObject(oid) {
		return "", nil, ErrEvsGitObjectMissing
	}
	if !self.writer.pending(oid) {
		return self.objects.ReadGitObject(ctx, oid)
	}
	object, err := gitReadObject(ctx, func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
		return self.writer.openEntry(oid)
	}, oid)
	if err != nil {
		return "", nil, err
	}
	return object.kind, object.content, nil
}

// See EvsGitBlobSource and ReadGitObject.
func (self *gitReplayObjects) CopyBlob(ctx context.Context, oid EvsGitOid, out io.Writer) (int64, error) {
	if !self.HasGitObject(oid) {
		return 0, ErrEvsGitObjectMissing
	}
	if !self.writer.pending(oid) {
		return self.objects.CopyBlob(ctx, oid, out)
	}
	return gitCopyBlob(out, func() (string, int64, io.ReadCloser, error) { return self.writer.openEntry(oid) })
}
