//go:build !ios_extension && !sidecar_http

// The device's scanner for folders the person added and for attached sessions (§36.8).
// Only the local host receives this interface. No scan is a model tool or a side effect of listing threads.
// Scans are serial, and change tracking holds only identities and fingerprints, never file contents.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var (
	// A directory that the scanner must not walk.
	ErrThreadFolderRefused = errors.New("choose one folder below the disk root, other than the home folder")
	// A Drop of work in a folder the person never added, which no removal reaches.
	ErrThreadFolderUnwatched = errors.New("work is removed only from folders you added: add this folder, then drop it")
)

// An attached session's last activity from the trusted local hook. The last assistant message must
// come from the recorded transcript. A harness without such a transcript supplies no message.
type ThreadSessionActivity struct {
	Source      ThreadSource
	LastMessage string
	// The next recorded, redacted message from the person.
	Reply string
	Ended bool
}

// The last identity observed for each finding under an added folder, and when it first appeared.
type threadFolderFinding struct {
	since time.Time
	where ThreadWhere
}

// The last activity the scanner still needs to check.
type threadSessionPending struct {
	source    ThreadSource
	questions []string
	due       time.Time
}

// One lifecycle for a daemon's local scanners. The worker alone touches its folders and sessions.
type ThreadMonitor struct {
	store      HarnessThreads
	local      threadFoldersLocal
	loaded     bool
	foreground func() bool
	clock      Clock
	log        Logger
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	requests   chan threadMonitorRequest
	reports    chan ThreadSessionActivity
	folders    map[string]map[string]threadFolderFinding
	sessions   map[string]*threadSessionPending
	nextFolder time.Time
	// when the registered folders are read again, zero once they were
	nextLoad  time.Time
	loadError bool
	drops     *threadDrops
	reminders *threadReminders
}

// One request handed to the scanner with the caller's cancellation.
type threadMonitorRequest struct {
	ctx     context.Context
	perform func(context.Context) error
	result  chan error
}

// The local desktop's monitor. Only the app and the daemon's person-only commands register a folder.
// Opening the review or running a model never starts a scan.
func (self *Harness) ThreadMonitor() (*ThreadMonitor, error) {
	threads := self.threads
	if threads == nil {
		return nil, ErrHarnessThreadsUnavailable
	}
	threads.stateLock.Lock()
	defer threads.stateLock.Unlock()
	if threads.closed {
		return nil, ErrHarnessThreadsUnavailable
	}
	if threads.monitor == nil {
		ctx, cancel := context.WithCancel(context.Background())
		monitor := &ThreadMonitor{store: threads.store, foreground: self.inForeground, clock: self.clock, log: self.log, ctx: ctx, cancel: cancel,
			done: make(chan struct{}), requests: make(chan threadMonitorRequest), reports: make(chan ThreadSessionActivity, threads.store.Settings().SessionQueueCount), folders: map[string]map[string]threadFolderFinding{}, sessions: map[string]*threadSessionPending{}}
		monitor.local, _ = threads.store.(threadFoldersLocal)
		monitor.drops = threads.work.drops
		monitor.reminders = &threads.reminders
		threads.monitor = monitor
		go monitor.run()
	}
	return threads.monitor, nil
}

// Serialize hook, timer and folder changes without holding a state lock through git or the vault.
func (self *ThreadMonitor) request(ctx context.Context, perform func(context.Context) error) error {
	request := threadMonitorRequest{ctx: ctx, perform: perform, result: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.ctx.Done():
		return ErrHarnessThreadsUnavailable
	case self.requests <- request:
	}
	// Once accepted, wait until all uses of the request and its output have ended.
	return <-request.result
}

// Wait until the first pending idle check or the next foreground sweep.
func (self *ThreadMonitor) run() {
	defer close(self.done)
	var asks <-chan struct{}
	owner, ok := self.store.(*harnessSidecarThreads)
	if ok {
		asks = owner.redactionChanges()
	}
	self.restoreFolders()
	var digest time.Time
	var scheduled <-chan struct{}
	if self.reminders != nil {
		digest = self.clock.Now()
		scheduled = self.reminders.changed
	}
	var cleanup time.Time
	var changed <-chan struct{}
	if self.drops != nil {
		cleanup = self.clock.Now()
		changed = self.drops.wake
	}
	for {
		next := self.nextLook(digest, cleanup)
		var wake <-chan time.Time
		var stop func() bool
		if !next.IsZero() {
			fire := make(chan time.Time, 1)
			stop = ClockAfterFuncAt(self.clock, next, func() { fire <- next })
			wake = fire
		}
		select {
		case <-self.ctx.Done():
			if stop != nil {
				stop()
			}
			return
		case <-asks:
			if stop != nil {
				stop()
			}
			ctx, cancel := context.WithTimeout(self.ctx, self.store.Settings().EndCheckTimeout)
			if err := owner.reconcileRedactions(ctx); err != nil && self.ctx.Err() == nil {
				self.log.Warningf("[harness]the redaction review could not refresh")
			}
			cancel()
		case <-scheduled:
			if stop != nil {
				stop()
			}
			digest = self.clock.Now()
		case <-changed:
			if stop != nil {
				stop()
			}
			cleanup = self.clock.Now()
		case report := <-self.reports:
			if stop != nil {
				stop()
			}
			ctx, cancel := context.WithTimeout(self.ctx, self.store.Settings().EndCheckTimeout)
			if err := self.observeSession(ctx, report); err != nil && self.ctx.Err() == nil {
				self.log.Warningf("[harness]a connected harness check could not finish")
			}
			cancel()
		case request := <-self.requests:
			if stop != nil {
				stop()
			}
			ctx, cancel := context.WithTimeout(request.ctx, self.store.Settings().EndCheckTimeout)
			detach := context.AfterFunc(self.ctx, cancel)
			err := ctx.Err()
			if err == nil {
				err = request.perform(ctx)
			}
			detach()
			cancel()
			request.result <- err
		case <-wake:
			ctx, cancel := context.WithTimeout(self.ctx, self.store.Settings().EndCheckTimeout)
			if !self.nextLoad.IsZero() && !self.clock.Now().Before(self.nextLoad) {
				self.restoreFolders()
			}
			// a drop made on another device waits in the vault, and nothing here fires for it
			swept := !self.nextFolder.IsZero() && !self.clock.Now().Before(self.nextFolder)
			if self.drops != nil && (swept || !cleanup.IsZero() && !self.clock.Now().Before(cleanup)) {
				cleanup = self.drops.nextCleanup(ctx)
			}
			if !digest.IsZero() && !self.clock.Now().Before(digest) {
				digest = self.reminders.poll(ctx, self.store)
			}
			if err := self.poll(ctx); err != nil && self.ctx.Err() == nil {
				self.log.Warningf("[harness]an open thread check could not finish")
			}
			cancel()
		}
	}
}

// When the monitor looks again at what is due, given the next weekly check and the next cleanup: zero for never.
func (self *ThreadMonitor) nextLook(digest time.Time, cleanup time.Time) time.Time {
	next := self.nextFolder
	if !self.nextLoad.IsZero() && (next.IsZero() || self.nextLoad.Before(next)) {
		next = self.nextLoad
	}
	if !digest.IsZero() {
		if next.IsZero() || digest.Before(next) {
			next = digest
		}
		// a timer stands still while the computer sleeps, so one that is set for days comes that much too late: the date is
		// looked at in between
		if look := self.clock.Now().Add(self.store.Settings().FolderInterval); look.Before(next) {
			next = look
		}
	}
	if !cleanup.IsZero() && (next.IsZero() || cleanup.Before(next)) {
		next = cleanup
	}
	for _, session := range self.sessions {
		if next.IsZero() || session.due.Before(next) {
			next = session.due
		}
	}
	return next
}

// Validate after resolving aliases, including a symlink to home or to the disk root.
func threadMonitorFolder(folder string) (string, error) {
	if !filepath.IsAbs(folder) {
		return "", ErrThreadFolderRefused
	}
	resolved, err := filepath.EvalSymlinks(folder)
	if err != nil || filepath.Dir(resolved) == resolved {
		return "", ErrThreadFolderRefused
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", ErrThreadFolderRefused
	}
	homes, err := personHomes()
	if err != nil {
		return "", ErrThreadFolderRefused
	}
	for _, home := range homes {
		homeInfo, err := os.Stat(home)
		if err != nil || os.SameFile(homeInfo, info) {
			return "", ErrThreadFolderRefused
		}
	}
	return resolved, nil
}

// A local desktop updates its names index only for a committed choice.
func (self *ThreadMonitor) fileFolder(folder string, added bool) {
	if host, ok := self.local.(interface{ threadFileFolder(string, bool) }); ok {
		host.threadFileFolder(folder, added)
	}
}

// Register the person's chosen directory, starting the stability window with its first observation.
func (self *ThreadMonitor) AddFolder(ctx context.Context, folder string) error {
	path, err := threadMonitorFolder(folder)
	if err != nil {
		return err
	}
	return self.request(ctx, func(ctx context.Context) error {
		if err := self.loadFolders(); err != nil {
			return err
		}
		if _, held := self.folders[path]; held {
			return nil
		}
		self.folders[path] = map[string]threadFolderFinding{}
		if err := self.saveFolders(); err != nil {
			delete(self.folders, path)
			return err
		}
		self.fileFolder(path, true)
		if self.nextFolder.IsZero() {
			self.nextFolder = self.clock.Now().Add(self.store.Settings().FolderInterval)
		}
		if !self.foreground() {
			return nil
		}
		return self.scan(ctx, ThreadSource{Kind: ThreadSourceFolder, Folder: path})
	})
}

// Stop watching even if the registered directory is gone. Existing threads still need evidence.
func (self *ThreadMonitor) RemoveFolder(ctx context.Context, folder string) error {
	path := folder
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return ErrThreadFolderRefused
	}
	return self.request(ctx, func(ctx context.Context) error {
		if err := self.loadFolders(); err != nil {
			return err
		}
		held, ok := self.folders[path]
		if !ok {
			return ErrThreadFolderRefused
		}
		// A missing directory can still be forgotten. A replacement link must never select a
		// different registration, even when it appears in an enclosing directory.
		for part := path; ; part = filepath.Dir(part) {
			info, err := os.Lstat(part)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return ErrThreadFolderRefused
				}
			} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return ErrThreadFolderRefused
			}
			if filepath.Dir(part) == part {
				break
			}
		}
		backlogs, err := readThreadBacklogs(self.local)
		if err != nil {
			return err
		}
		delete(backlogs, path)
		if err := backlogs.save(self.local); err != nil {
			return err
		}
		delete(self.folders, path)
		if err := self.saveFolders(); err != nil {
			self.folders[path] = held
			return err
		}
		self.fileFolder(path, false)
		if len(self.folders) == 0 {
			self.nextFolder = time.Time{}
		}
		return nil
	})
}

// The registered paths are local to this desktop.
func (self *ThreadMonitor) Folders(ctx context.Context) ([]string, error) {
	var result []string
	err := self.request(ctx, func(ctx context.Context) error {
		if err := self.loadFolders(); err != nil {
			return err
		}
		result = slices.Sorted(maps.Keys(self.folders))
		return nil
	})
	return result, err
}

// Scan at the end of an attached session or after an uninterrupted hour of inactivity.
// Only the two harnesses with retained transcripts can contribute prose questions.
func (self *ThreadMonitor) Session(ctx context.Context, activity ThreadSessionActivity) error {
	return self.request(ctx, func(ctx context.Context) error { return self.observeSession(ctx, activity) })
}

// Queue a sealed hook observation without delaying the hook acknowledgement for a repository scan.
// Accepted reports from the same session retain the order in which the ingest lock saw them.
func (self *ThreadMonitor) ReportSession(activity ThreadSessionActivity) error {
	if self.ctx.Err() != nil {
		return ErrHarnessThreadsUnavailable
	}
	if activity.Source.RunId != nil || activity.Source.AgentId != nil || activity.Source.SidecarId != nil {
		return ErrThreadInvalid
	}
	select {
	case self.reports <- activity:
		return nil
	default:
		return ErrHarnessThreadsUnavailable
	}
}

// Called only from the monitor's worker. Preserve the question until a recorded reply, never on a timer.
func (self *ThreadMonitor) observeSession(ctx context.Context, activity ThreadSessionActivity) error {
	source := activity.Source
	if source.Kind != ThreadSourceSession || source.Session == "" || source.Harness == "" || source.RunId != nil {
		return ErrThreadInvalid
	}
	folder, err := threadMonitorFolder(source.Folder)
	if err != nil {
		return err
	}
	source.Folder = folder
	if strings.TrimSpace(activity.Reply) != "" {
		if err := self.observeReply(ctx, source.Harness, source.Session, activity.Reply); err != nil {
			return err
		}
		activity.LastMessage = ""
	}
	pending := &threadSessionPending{source: source, due: self.clock.Now().Add(self.store.Settings().SessionIdle)}
	switch strings.ToLower(source.Harness) {
	case "claude code", "claude", "codex":
		pending.questions = harnessThreadProseQuestions(activity.LastMessage, self.store.Settings())
	}
	self.sessions[source.Harness+"\x00"+source.Session] = pending
	if !activity.Ended {
		return nil
	}
	pending.due = self.clock.Now()
	return self.poll(ctx)
}

// The recorded next message of this session, never another session's or an agent's.
func (self *ThreadMonitor) SessionReply(ctx context.Context, harness string, session string, message string) error {
	if session == "" || harness == "" || strings.TrimSpace(message) == "" {
		return ErrThreadInvalid
	}
	return self.request(ctx, func(ctx context.Context) error { return self.observeReply(ctx, harness, session, message) })
}

// Clear a pending observation and close the session's already-filed prose questions.
func (self *ThreadMonitor) observeReply(ctx context.Context, harness string, session string, message string) error {
	if pending := self.sessions[harness+"\x00"+session]; pending != nil {
		pending.questions = nil
		pending.due = self.clock.Now().Add(self.store.Settings().SessionIdle)
	}
	versions, err := self.store.List(ctx)
	if err != nil {
		return err
	}
	for _, version := range versions {
		thread := version.Thread
		if thread.Source.Kind != ThreadSourceSession || thread.Source.Session != session || thread.Source.Harness != harness || thread.What != ThreadWhatProse || !thread.State.Counted() {
			continue
		}
		evidence := &ThreadClose{By: ThreadCloserPerson, AtMillis: self.clock.Now().UnixMilli(), Evidence: ThreadEvidenceNextMessage, Text: self.store.Words(thread.Source.RunId, message, self.store.Settings().WhyMaxCharCount)}
		if _, err := self.store.Close(ctx, thread.Id, ThreadStateFinished, evidence, RecordSourceObserved); err != nil {
			return err
		}
	}
	return nil
}

// Drain due checks only. Failed session observations stay pending, with a bounded retry rate.
func (self *ThreadMonitor) poll(ctx context.Context) error {
	now := self.clock.Now()
	settings := self.store.Settings()
	var errs []error
	if !self.nextFolder.IsZero() && !now.Before(self.nextFolder) {
		self.nextFolder = now.Add(settings.FolderInterval)
		if self.foreground() {
			for _, folder := range slices.Sorted(maps.Keys(self.folders)) {
				errs = append(errs, self.scan(ctx, ThreadSource{Kind: ThreadSourceFolder, Folder: folder}))
			}
		}
	}
	for key, pending := range self.sessions {
		if now.Before(pending.due) {
			continue
		}
		err := self.scan(ctx, pending.source)
		for _, question := range pending.questions {
			thread := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Source: pending.source, Title: self.store.Words(pending.source.RunId, question, settings.TitleMaxCharCount), Next: "answer in the session", Found: true}
			_, fileErr := self.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
			err = errors.Join(err, fileErr)
		}
		if err != nil {
			pending.due = now.Add(settings.FolderInterval)
			errs = append(errs, err)
		} else {
			delete(self.sessions, key)
		}
	}
	return errors.Join(errs...)
}

// A session started in a subdirectory scans only the repository containing it.
// Stop before the home directory or root. Only an added folder authorizes looking for child repositories.
func threadSessionRepositories(ctx context.Context, folder string) ([]string, error) {
	for directory := folder; filepath.Dir(directory) != directory; directory = filepath.Dir(directory) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if resolved, err := threadMonitorFolder(directory); err != nil || resolved != directory {
			return nil, nil
		}
		if held, err := threadHoldsRepository(directory); err != nil {
			return nil, err
		} else if held {
			return []string{directory}, nil
		}
	}
	return nil, nil
}

// Each repository is read once, in order. Hold only new findings for stability. Existing threads
// still see current evidence even while another finding in that repository has not settled.
func (self *ThreadMonitor) scan(ctx context.Context, source ThreadSource) error {
	folder, err := threadMonitorFolder(source.Folder)
	if err != nil || folder != source.Folder {
		return ErrThreadFolderRefused
	}
	settings := self.store.Settings()
	var repos []string
	if source.Kind == ThreadSourceFolder {
		repos, err = ThreadFindRepositories(ctx, folder, settings.FolderDepth, settings.Scan)
	} else {
		repos, err = threadSessionRepositories(ctx, folder)
	}
	if err != nil {
		return err
	}
	var backlogs threadBacklogs
	var historical map[string]bool
	if source.Kind == ThreadSourceFolder && self.local != nil {
		backlogs, err = readThreadBacklogs(self.local)
		if err != nil {
			return err
		}
		if _, already := backlogs[folder]; !already {
			historical = map[string]bool{}
		}
	}
	prior := self.folders[folder]
	held := map[string]threadFolderFinding{}
	now := self.clock.Now()
	versions, err := self.store.List(ctx)
	if err != nil {
		return err
	}
	counted := map[string]bool{}
	tips := map[string][]EvsGitOid{}
	before := map[Id]Id{}
	device := threadDeviceOf(self.store)
	for _, version := range versions {
		thread := version.Thread
		before[thread.Id] = version.EntryId
		if !thread.State.Counted() || threadElsewhere(version, device) {
			continue
		}
		counted[thread.Key()] = true
		if thread.Where.Oid != nil {
			tips[thread.Where.Repository] = append(tips[thread.Where.Repository], *thread.Where.Oid)
		}
	}
	for _, directory := range repos {
		result, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: directory, Settings: settings, Tips: tips[directory], Reader: threadRepositoryReader(self.store), Words: threadScanWords(self.store, nil)})
		if err != nil {
			return err
		}
		if historical != nil {
			result.backlog(now, counted, historical)
		}
		args := &ThreadReconcileArgs{Store: self.store, Scan: result, Source: source, Before: before}
		if source.Kind == ThreadSourceSession {
			// a session's scan is its end check, and what its agent filed itself keeps the agent's word (§36.10)
			args.Found = func(string) bool { return true }
		}
		if source.Kind == ThreadSourceFolder {
			args.FileIf = func(thread *Thread) bool {
				key := thread.Key()
				previous, ok := prior[key]
				if !ok || !thread.sameStateAs(&Thread{Where: previous.where}) {
					previous = threadFolderFinding{since: now, where: ThreadWhere{Oid: thread.Where.Oid, Fingerprint: thread.Where.Fingerprint}}
				}
				held[key] = previous
				return counted[key] || now.Sub(previous.since) >= settings.FolderStable
			}
		}
		changed, err := ThreadReconcile(ctx, args)
		if err != nil {
			return err
		}
		// what this scan itself wrote is no one else's change to the next of its repositories
		for _, filing := range changed.Filed {
			before[filing.Version.Thread.Id] = filing.Version.EntryId
		}
		for _, version := range append(changed.Closed, changed.Gone...) {
			before[version.Thread.Id] = version.EntryId
		}
	}
	if source.Kind == ThreadSourceFolder {
		if historical != nil {
			backlogs[folder] = historical
			if err := backlogs.save(self.local); err != nil {
				return err
			}
		}
		self.folders[folder] = held
	}
	return nil
}
