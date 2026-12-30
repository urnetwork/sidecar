//go:build !ios_extension && !sidecar_http && !js

// The kept folders on the disk (harness_kept.go): what is in them, their saves by the device itself, and their removal.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// One act in a kept folder: a save by the device, or what a person asked for.
type harnessKeptAct struct {
	cancel context.CancelFunc
	// What the folder's lock file says: on Windows nobody else can read one that is held. Nil until the act has it.
	mark *harnessFolderMark
	// Closed once the act left the folder.
	done chan struct{}
}

// The Harness's own part: which folders it is at now, and what its saves came to.
type harnessKept struct {
	// Read-held by the sweeps, which must find no lock taken by a mere look, and which don't wait for each other.
	sweepLock sync.RWMutex

	stateLock sync.Mutex
	acts      map[string]*harnessKeptAct
	// The folders whose last save was refused, by name: whether for good, so that another try would end the same. One that
	// the network's rules refused is tried again, since rights come back.
	refused map[string]bool
	// Ends the saves with the Harness; nil while none waits, and closed once they ended.
	cancel context.CancelFunc
	done   chan struct{}
	closed bool
	// A person looked, or another folder was kept: try now.
	again chan struct{}
}

// Takes a folder for one act, whose context ends as the Harness needs the folder: false while another act has it.
func (self *harnessKept) take(ctx context.Context, name string) (context.Context, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.acts[name] != nil {
		return ctx, false
	}
	if self.acts == nil {
		self.acts = map[string]*harnessKeptAct{}
	}
	ctx, cancel := context.WithCancel(ctx)
	self.acts[name] = &harnessKeptAct{cancel: cancel, done: make(chan struct{})}
	return ctx, true
}

// Ends the act that has taken the folder and wakes whoever waits for it.
func (self *harnessKept) leave(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	act := self.acts[name]
	delete(self.acts, name)
	act.cancel()
	close(act.done)
}

// Says what the lock file of the folder an act has taken says.
func (self *harnessKept) marked(name string, mark harnessFolderMark) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acts[name].mark = &mark
}

// What the lock file of a folder in an act says, nil for one in none.
func (self *harnessKept) mark(name string) *harnessFolderMark {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if act := self.acts[name]; act != nil {
		return act.mark
	}
	return nil
}

// What the lock files of the folders in an act say, by name.
func (self *harnessKept) marks() map[string]*harnessFolderMark {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	marks := map[string]*harnessFolderMark{}
	for name, act := range self.acts {
		if act.mark != nil {
			marks[name] = act.mark
		}
	}
	return marks
}

// Whether a folder is in an act now, and whether its last save was refused.
func (self *harnessKept) state(name string) (bool, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, refused := self.refused[name]
	return self.acts[name] != nil, refused
}

// Whether no other try is made for a folder.
func (self *harnessKept) stuck(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refused[name]
}

// Says what a save came to that ended with left: whether a later one may do better.
func (self *harnessKept) ended(name string, left []error) bool {
	again := slices.ContainsFunc(left, func(err error) bool { return !harnessKeptStuck(err) })
	saves := slices.ContainsFunc(left, func(err error) bool { return !harnessKeptStuck(err) && !harnessKeptUnallowed(err) })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if saves {
		delete(self.refused, name)
		return true
	}
	if self.refused == nil {
		self.refused = map[string]bool{}
	}
	self.refused[name] = !again
	return again
}

// Has the device save what it can, now and until nothing waits for it. A save that waits for its next try begins it.
func (self *harnessKept) wake(harness *Harness) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || harness.leftNetwork() {
		return
	}
	if self.cancel != nil {
		select {
		case self.again <- struct{}{}:
		default:
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	self.cancel, self.done, self.again = cancel, make(chan struct{}), make(chan struct{}, 1)
	go harness.saveKeptFolders(ctx, self.done, self.again)
}

// Ends the saves and every act, and waits until each left its folder. None begins after it.
func (self *harnessKept) close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.interrupt()
}

// Ends the saves and every act that are under way, and waits until each left its folder: the person erases what the
// folders hold. A wake begins the saves anew.
func (self *harnessKept) interrupt() {
	waits := func() []chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		waits := []chan struct{}{}
		if self.cancel != nil {
			self.cancel()
			waits = append(waits, self.done)
		}
		for _, act := range self.acts {
			act.cancel()
			waits = append(waits, act.done)
		}
		return waits
	}()
	for _, done := range waits {
		<-done
	}
}

// Saves what can be saved, again after each wait while something is left that a later try may save.
func (self *Harness) saveKeptFolders(ctx context.Context, done chan struct{}, again chan struct{}) {
	defer close(done)
	defer func() {
		self.kept.stateLock.Lock()
		defer self.kept.stateLock.Unlock()
		if self.kept.done == done && self.kept.cancel != nil {
			self.kept.cancel()
			self.kept.cancel = nil
		}
	}()
	settings := harnessKeptSettingsOr(self.settings.Kept)
	wait := settings.RetryFirst
	for ctx.Err() == nil {
		waits := self.saveKeptOnce(ctx)
		ended := func() bool {
			self.kept.stateLock.Lock()
			defer self.kept.stateLock.Unlock()
			if waits || len(again) != 0 {
				return false
			}
			// a wake after this starts anew
			self.kept.cancel()
			self.kept.cancel = nil
			return true
		}()
		if ended {
			return
		}
		select {
		case <-ctx.Done():
		case <-again:
			wait = settings.RetryFirst
		case <-self.clock.After(wait):
			wait = min(2*wait, settings.RetryMax)
		}
	}
}

// Tries each kept folder of this network once: whether one is left that a later try may save. First it marks what a
// session left whose mark couldn't be written, as on a full disk, or that nobody looked after.
func (self *Harness) saveKeptOnce(ctx context.Context) bool {
	sweep := self.folderSweep(false)
	if sweep == nil || self.threads == nil {
		return false
	}
	count, err := self.kept.sweep(ctx, sweep)
	waits, removed := err != nil, 0 < count
	names, err := sweep.names(ctx)
	waits = waits || err != nil
	for _, name := range names {
		mark, err := sweep.mark(name)
		if err != nil || !sweep.keeps(name, mark) || sweep.fate(mark) != harnessFolderMayBeOpen {
			continue
		}
		if self.kept.stuck(name) {
			continue
		}
		gone, left := self.saveKept(ctx, sweep, name)
		removed = removed || gone
		if gone || ctx.Err() != nil {
			continue
		}
		waits = self.kept.ended(name, left) || waits
	}
	if removed {
		self.foldersRemoved(ctx)
	}
	return waits && ctx.Err() == nil
}

// One round of sweep. No count tries a folder's lock meanwhile.
func (self *harnessKept) sweep(ctx context.Context, sweep *harnessFolderSweep) (int, error) {
	self.sweepLock.RLock()
	defer self.sweepLock.RUnlock()
	return sweep.run(ctx)
}

// Whether the network's own rules kept it, which can change.
func harnessKeptUnallowed(err error) bool {
	return errors.Is(err, errHarnessDesignNotAllowed) || errors.Is(err, errGitToolRepoUnlisted)
}

// Whether no later try would save what this error kept: the work itself is in the way, or its branch on the server, which
// another clone of the session has filled or nobody can write any more.
func harnessKeptStuck(err error) bool {
	for _, stuck := range []error{
		errThreadWorkAlone, ErrThreadInvalid, ErrGitHostUnpushed, ErrGitBranchExists, ErrGitSwitchMerging, ErrGitNoRepository,
		ErrGitRemoteInvalid, ErrGitPushRejected, ErrGitPushRefStopped, fs.ErrNotExist,
	} {
		if errors.Is(err, stuck) {
			return true
		}
	}
	return false
}

// Saves one folder's repositories, and removes the folder once nothing in it stands there alone. Where it stays: why, for
// each part of it.
func (self *Harness) saveKept(ctx context.Context, sweep *harnessFolderSweep, name string) (bool, []error) {
	ctx, workspace, leave, err := self.openKept(ctx, sweep, name)
	if err != nil {
		return false, []error{err}
	}
	defer leave()
	settings := threadSettingsOr(self.settings.Threads)
	ctx, cancel := context.WithTimeout(ctx, harnessKeptSettingsOr(self.settings.Kept).ActTimeout)
	defer cancel()
	found, err := threadFindFolderRepositories(ctx, workspace.HostPath())
	if err != nil {
		return false, []error{err}
	}
	saver := &harnessWorkspaceSaver{harness: self, workspace: workspace, store: self.threads.store, profile: HarnessProfileLocal, name: "agent", tainted: true}
	if session := workspace.lock.mark.Session; session != nil {
		saver.source, saver.name, saver.tainted = harnessThreadSourceOf(session.RunId, session.AgentId, nil), session.Name, session.Tainted
	}
	errs := []error{}
	for _, repository := range found.worktrees {
		if saver.source.RunId == nil {
			// nobody knows whose branch it would be
			errs = append(errs, ErrThreadInvalid)
			break
		}
		if err := saver.save(ctx, repository); err != nil {
			errs = append(errs, err)
		}
	}
	for _, directory := range found.gitDirectories {
		if count, err := threadGitDirectoryAlone(ctx, directory, workspace.lock.madeSeconds(), settings); err != nil || 0 < count {
			// a look that ran out of time says nothing of the work
			errs = append(errs, cmp.Or(ctx.Err(), errThreadWorkAlone))
		}
	}
	if slices.ContainsFunc(errs, func(err error) bool { return !harnessKeptStuck(err) }) {
		// the next try has something left to do, if only the thread that names what was pushed
		return false, errs
	}
	removed, err := self.removeSaved(ctx, workspace)
	if err == nil && !removed {
		err = ctx.Err()
	}
	if err != nil {
		errs = append(errs, err)
	}
	return removed, errs
}

// Removes a kept folder in which nothing stands alone any more.
func (self *Harness) removeSaved(ctx context.Context, workspace *harnessWorkspace) (bool, error) {
	if self.workspaceUnsaved(ctx, workspace.HostPath(), workspace.lock.madeSeconds()) || ctx.Err() != nil {
		return false, nil
	}
	if err := workspace.Remove(); err != nil {
		return false, err
	}
	return true, nil
}

// Opens a kept folder for one act, until leave: ErrHarnessKeptNotFound for one that isn't there, isn't kept, or isn't
// ours, ErrHarnessKeptBusy while something else is at it. What its lock file says stays. The act goes on in the context
// it answers.
func (self *Harness) openKept(ctx context.Context, sweep *harnessFolderSweep, name string) (context.Context, *harnessWorkspace, func(), error) {
	ctx, taken := self.kept.take(ctx, name)
	if !taken {
		return ctx, nil, nil, ErrHarnessKeptBusy
	}
	args := self.workspaceArgs()
	hostPath, lock, root, err := openHarnessFolder(args.parent(), name, func(lock *harnessFolderLock) error {
		if err := lock.read(); err != nil {
			return err
		}
		if !sweep.shows(name, &lock.mark) {
			return ErrHarnessKeptNotFound
		}
		return nil
	})
	if err != nil {
		self.kept.leave(name)
		switch {
		case errors.Is(err, errHarnessFolderHeld):
			err = ErrHarnessKeptBusy
		case errors.Is(err, fs.ErrNotExist):
			err = ErrHarnessKeptNotFound
		}
		return ctx, nil, nil, err
	}
	self.kept.marked(name, lock.mark)
	workspace := openedHarnessWorkspace(args, hostPath, root, lock)
	return ctx, workspace, func() {
		// nothing where it was removed
		workspace.closeWorkspace(false)
		self.kept.leave(name)
	}, nil
}

// The names of the folders that have a lock file.
func (self *harnessFolderSweep) names(ctx context.Context) ([]string, error) {
	entries, err := os.ReadDir(self.parent)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		name, isLock := strings.CutSuffix(entry.Name(), harnessWorkspaceLockSuffix)
		if isLock && harnessWorkspaceFolderName(name) {
			names = append(names, name)
		}
	}
	return names, ctx.Err()
}

// What a folder's lock file says, read without the lock, which whoever works in the folder has.
func (self *harnessFolderSweep) mark(name string) (*harnessFolderMark, error) {
	parent, err := os.OpenRoot(self.parent)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if _, err := statHarnessFolder(parent, name); err != nil {
		return nil, err
	}
	return readHarnessFolderMark(parent, name)
}

// Whether nobody works in the folder of that name: its lock is to be had. Never asked of one an open run names, which
// takes the lock itself, nor beside a sweep.
func (self *harnessFolderSweep) idle(name string) bool {
	parent, err := os.OpenRoot(self.parent)
	if err != nil {
		return true
	}
	defer parent.Close()
	lock, err := lockHarnessFolder(parent, name)
	if err != nil {
		return !errors.Is(err, errHarnessFolderHeld) && !errors.Is(err, fs.ErrNotExist)
	}
	lock.release()
	return true
}

// One kept folder by its lock file.
type harnessKeptFolderMark struct {
	name string
	mark *harnessFolderMark
}

// The kept folders by their lock files alone, nil and no sweep where this Harness keeps none. ErrHarnessKeptUnread where
// none was found and one may be there: the installation, the place or a lock file doesn't read, or a session left a folder
// that no sweep has looked into yet, or an open run may work in it while the registry doesn't read.
func (self *Harness) keptMarks(ctx context.Context) (*harnessFolderSweep, []harnessKeptFolderMark, error) {
	sweep := self.folderSweep(false)
	if sweep == nil {
		if self.owners != nil && self.profile() == HarnessProfileLocal {
			return nil, nil, ErrHarnessKeptUnread
		}
		return nil, nil, nil
	}
	names, err := sweep.names(ctx)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	unread := err != nil
	open, openErr := map[string]bool{}, error(nil)
	if !sweep.left {
		open, openErr = sweep.named()
	}
	atWork := self.heldFolders()
	alone := self.kept.sweepLock.TryLock()
	if alone {
		defer self.kept.sweepLock.Unlock()
	}
	// whether nobody has said yet what is in a folder that no session works in. Where the runs don't read, its lock is
	// left alone too: a run that takes its folder back tries it once
	untold := func(name string) bool {
		return atWork[name] == nil && (openErr != nil || !alone || sweep.idle(name))
	}
	marks := []harnessKeptFolderMark{}
	for _, name := range names {
		if open[name] {
			continue
		}
		mark := self.kept.mark(name)
		if mark == nil {
			mark, err = sweep.mark(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				unread = unread || untold(name)
				continue
			}
		}
		switch fate := sweep.fate(mark); {
		case fate != harnessFolderOver && fate != harnessFolderMayBeOpen:
			// somebody else's to look after, or on its way out with nothing in it to lose
		case mark.Kept:
			// its session is over, also where the runs don't read
			marks = append(marks, harnessKeptFolderMark{name: name, mark: mark})
		default:
			unread = unread || untold(name)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if unread && len(marks) == 0 {
		return nil, nil, ErrHarnessKeptUnread
	}
	return sweep, marks, nil
}

// How many folders KeptFolders has, without a look into them. ErrHarnessKeptUnread where that would be none and can't be
// told.
func (self *Harness) KeptFolderCount(ctx context.Context) (int, error) {
	_, marks, err := self.keptMarks(ctx)
	return len(marks), err
}

// The kept folders of this device, each with what in it isn't saved, and has the device save what it can. One that can't
// be read in time says so. ErrHarnessKeptUnread as KeptFolderCount has it.
func (self *Harness) KeptFolders(ctx context.Context) (*HarnessKept, error) {
	kept := &HarnessKept{Folders: []*HarnessKeptFolder{}}
	// also where none is listed: one whose mark couldn't be written isn't, until the device marks it
	defer self.kept.wake(self)
	sweep, marks, err := self.keptMarks(ctx)
	if err != nil {
		return nil, err
	}
	for _, held := range marks {
		name, mark := held.name, held.mark
		folder := &HarnessKeptFolder{Id: name, Path: filepath.Join(sweep.parent, name), KeptMs: mark.KeptMs, Former: sweep.fate(mark) == harnessFolderOver}
		if mark.Session != nil {
			folder.RunId, folder.AgentId, folder.Name = mark.Session.RunId, mark.Session.AgentId, mark.Session.Name
		}
		refused := false
		folder.Busy, refused = self.kept.state(name)
		folder.Repositories, folder.Unread = self.keptRepositories(ctx, folder.Path, mark.MadeMs/1000)
		for _, repository := range folder.Repositories {
			switch {
			case folder.Former || repository.Remote == "" || mark.Session == nil:
			case repository.Host == "" && !refused:
				repository.Way = HarnessKeptSaves
			case repository.Host != "" && 0 < repository.CommitCount:
				repository.Way = HarnessKeptPushes
			}
		}
		kept.Folders = append(kept.Folders, folder)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(kept.Folders, func(a *HarnessKeptFolder, b *HarnessKeptFolder) int {
		return cmp.Or(cmp.Compare(b.KeptMs, a.KeptMs), cmp.Compare(a.Id, b.Id))
	})
	if len(kept.Folders) != 0 {
		free, known := harnessKeptFreeByteCount(sweep.parent)
		kept.DiskLow = known && free < harnessKeptSettingsOr(self.settings.Kept).DiskLowByteCount
	}
	return kept, nil
}

// What of each repository in a folder made at since isn't saved, by its own files alone, and whether something there
// couldn't be read. The worktrees of one repository are one row, at the first of them.
func (self *Harness) keptRepositories(ctx context.Context, hostPath string, since int64) ([]*HarnessKeptRepository, bool) {
	rows := []*HarnessKeptRepository{}
	settings := threadSettingsOr(self.settings.Threads)
	ctx, cancel := context.WithTimeout(ctx, settings.EndCheckTimeout)
	defer cancel()
	found, err := threadFindFolderRepositories(ctx, hostPath)
	if err != nil {
		return rows, true
	}
	unread := false
	add := func(path string, commitCount int, fileCount int, remote string) {
		directory, err := filepath.Rel(hostPath, path)
		if err != nil || commitCount == 0 && fileCount == 0 {
			unread = unread || err != nil
			return
		}
		directory = filepath.ToSlash(directory)
		if place, ok := harnessCopyPlace(directory); ok && self.network != nil {
			// a run's own copy of a repository, which the person knows by its folder in the network
			directory = harnessPlacesOf(ctx, self.network, self.clock.Now()).File(place)
		}
		row := &HarnessKeptRepository{Directory: directory, Remote: remote, CommitCount: commitCount, FileCount: fileCount, Way: HarnessKeptStays}
		if gitHostRemote(remote) {
			// the hosts of other names than their own are the person's, and only the push needs those
			if address, err := ParseGitHostAddress(remote, nil, DefaultGitHostSettings()); err == nil {
				row.Remote, row.Host = address.Name(), address.Host
			}
		}
		rows = append(rows, row)
	}
	repositories := map[string]*HarnessKeptRepository{}
	for _, path := range found.worktrees {
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: path, Settings: settings, AloneSince: &since})
		if err != nil || scan.Unverified != nil {
			unread = true
			continue
		}
		fileCount, changeCount := 0, 0
		for _, finding := range scan.Findings {
			unread = unread || finding.Unverified
			switch {
			case finding.What == ThreadWhatUncommitted, finding.What == ThreadWhatWorktree && 0 < len(finding.Where.Paths):
				fileCount += int(finding.Where.Count)
			case finding.What == ThreadWhatChange:
				changeCount += 1
			}
		}
		if held := repositories[scan.Repository]; held != nil {
			// the scan of one worktree is of its whole repository
			continue
		}
		before := len(rows)
		add(path, max(scan.AloneCount, changeCount), fileCount, gitStateRemote(path, settings.Scan))
		if before < len(rows) {
			repositories[scan.Repository] = rows[before]
		}
	}
	for _, directory := range found.gitDirectories {
		count, err := threadGitDirectoryAlone(ctx, directory, since, settings)
		if err != nil {
			unread = true
			continue
		}
		add(directory, count, 0, "")
	}
	return rows, unread
}

// The remote of a worktree the bundled git made, "" for any other or none.
func gitStateRemote(path string, settings *ThreadScanSettings) string {
	fileSystem, err := openThreadGitFileSystem(path, settings)
	if err != nil {
		return ""
	}
	defer fileSystem.Close()
	content, err := gitReadFile(fileSystem, gitStateName, settings.Git.StateFileByteCount)
	if err != nil {
		return ""
	}
	state := &gitRepositoryState{}
	if json.Unmarshal(content, state) != nil {
		return ""
	}
	return state.Remote
}

// Deletes a kept folder with everything in it, by the person's confirmed act on this device.
func (self *Harness) DeleteKeptFolder(ctx context.Context, name string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	sweep := self.folderSweep(false)
	if sweep == nil {
		return ErrHarnessKeptNotFound
	}
	ctx, workspace, leave, err := self.openKept(ctx, sweep, name)
	if err != nil {
		return err
	}
	defer leave()
	if err := workspace.Remove(); err != nil {
		return err
	}
	self.foldersRemoved(ctx)
	return nil
}
