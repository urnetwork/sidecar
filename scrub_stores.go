//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The files attached harnesses keep themselves, for the person's redactions (DESIGN-COMPUTE §37.13's stores and there
// rows; D-SCRUB-8, Q-SCRUB-4; SCRUB-8). One a network, beside the redaction list:
//
//	homes     a harness's home is known from the transcript its session's hooks name, and from nothing else
//	          (scrub_store_layout.go), so a harness never attached is never read
//	search    after a redaction, every store of the homes known that holds the value is named, newest first, inside a
//	          bound; the next search goes on from there. Nothing is written
//	accept    only a store the person was offered for these values, and names now, is rewritten. The answer is good for
//	          that store and those values this once: found again, it is asked about again
//	wait      a store its harness holds is rewritten once it lets go: its session ended by its hook and its process
//	          gone, or its hook alone and SettleInterval, or its process gone without one; and no other program has the
//	          file open. For a session ur does not know, the file must have been left alone for QuietInterval. The
//	          answer outlives a restart, and is tried again at each look at the list and every RetryInterval
//	capture   a transcript the ingest reads by offset moves under it when it is rewritten: its revision, raised before
//	          the swap, has the ingest find its place again by line, which a rewrite never changes
//	kept      stores, in the sealed directory beside the list: paths, session ids and process ids, ids of entries, and
//	          counts; never a value or a byte of a harness's file
//
// One search or rewrite runs at a time. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// The state file's name beside the list, and its format's version.
const (
	redactionStoresName    = "stores"
	redactionStoresVersion = 1
)

// What an attached harness's hook says of its session's own files.
type HarnessStoreSession struct {
	// the harness as `ur hook` names it
	Harness   string
	SessionId string
	// empty where the hook names none
	TranscriptPath string
	// the harness's process, zero where its place could not be read
	Process ProcessIdentity
	// what the process is looked up in
	Processes ProcessTable
	// the session's end hook
	Ended bool
}

// A harness home a session named.
type redactionStoreHome struct {
	Harness string `json:"harness"`
	Path    string `json:"path"`
	SeenMs  int64  `json:"seen_ms"`
}

// A session of a home.
type redactionStoreSession struct {
	Harness   string          `json:"harness"`
	Home      string          `json:"home"`
	SessionId string          `json:"session_id"`
	Process   ProcessIdentity `json:"process"`
	SeenMs    int64           `json:"seen_ms"`
	// 0 while its end hook has not come
	EndedMs int64 `json:"ended_ms,omitempty"`
}

// A store the person accepted, waiting or finished.
type redactionStoreRow struct {
	Home string `json:"home"`
	// its slash path under the home
	File string `json:"file"`
	// Path is empty: a view makes it, masked
	Store *RedactionStore `json:"store"`
}

// The state file.
type redactionStoresFile struct {
	Version  int                      `json:"version"`
	Homes    []*redactionStoreHome    `json:"homes"`
	Sessions []*redactionStoreSession `json:"sessions"`
	Rows     []*redactionStoreRow     `json:"rows"`
	// raised at each swap of a transcript, and what it was at each one's last
	Revision  uint64            `json:"revision,omitempty"`
	Revisions map[string]uint64 `json:"revisions,omitempty"`
}

// One file a search takes up.
type redactionStoreFile struct {
	id     string
	home   *redactionStoreHome
	layout *scrubStoreLayout
	name   string
	place  scrubStorePlace
	size   int64
	time   time.Time
}

// What a search found, for the answer that may follow it.
type redactionStoreOffer struct {
	file  *redactionStoreFile
	store *RedactionStore
}

// The newest search, which the next one for the same entries goes on from. Whoever holds the work token reads and
// writes it.
type redactionStoreSearch struct {
	entryIds []string
	// the files read to their end, by id
	read map[string]*redactionStoreFile
	// what holds a value, by id
	offers map[string]*redactionStoreOffer
}

// What the stores are built from.
type redactionStoresArgs struct {
	settings *ScrubStoreSettings
	clock    Clock
	log      Logger
	// the sealed directory the list is in
	store func() (SidecarStore, error)
	list  *RedactionList
	// ends every search and rewrite
	ctx context.Context
}

// The files attached harnesses keep, for one network (the file's comment).
type redactionStores struct {
	redactionStoresArgs
	releases *attachedPathManifest
	// whether another program has a file open, and whether that could be read; a test's own
	openElsewhere func(name string) (held bool, known bool)

	// holds one token: one search or rewrite at a time, across their file reads
	work chan struct{}

	// a transcript is opened for the capture, or swapped, never both
	swapLock sync.Mutex

	stateLock sync.Mutex
	file      *redactionStoresFile
	processes ProcessTable
	search    *redactionStoreSearch
	retryStop func() bool
}

// The stores over args.
func newRedactionStores(args redactionStoresArgs) (*redactionStores, error) {
	if args.settings == nil {
		args.settings = DefaultScrubStoreSettings()
	}
	if err := args.settings.validate(); err != nil {
		return nil, err
	}
	releases, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		return nil, err
	}
	args.clock = clockOrReal(args.clock)
	self := &redactionStores{redactionStoresArgs: args, releases: releases, openElsewhere: scrubStoreOpenElsewhere,
		work: make(chan struct{}, 1), processes: SystemProcessTable()}
	self.work <- struct{}{}
	return self, nil
}

// Reads the state file, or starts one where none is kept. One that does not read is an error, so nothing is taken for
// answered or for closed.
func (self *redactionStores) loadWithLock() error {
	if self.file != nil {
		return nil
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	file := &redactionStoresFile{}
	reader, err := store.Open(redactionStoresName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		self.file = &redactionStoresFile{Version: redactionStoresVersion, Revisions: map[string]uint64{}}
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, self.settings.StateByteCount+1))
	if err != nil {
		return err
	}
	if self.settings.StateByteCount < int64(len(data)) || json.Unmarshal(data, file) != nil || file.Version != redactionStoresVersion ||
		slices.Contains(file.Homes, nil) || slices.Contains(file.Sessions, nil) ||
		slices.ContainsFunc(file.Rows, func(row *redactionStoreRow) bool { return row == nil || row.Store == nil }) {
		return ErrRedactionListUnavailable
	}
	if file.Revisions == nil {
		file.Revisions = map[string]uint64{}
	}
	self.file = file
	return nil
}

// Writes the state file, its lists cut to their bounds, the oldest first.
func (self *redactionStores) saveWithLock() error {
	file := self.file
	slices.SortStableFunc(file.Homes, func(a *redactionStoreHome, b *redactionStoreHome) int { return cmp.Compare(b.SeenMs, a.SeenMs) })
	file.Homes = file.Homes[:min(len(file.Homes), self.settings.HomeCount)]
	slices.SortStableFunc(file.Sessions, func(a *redactionStoreSession, b *redactionStoreSession) int { return cmp.Compare(b.SeenMs, a.SeenMs) })
	file.Sessions = file.Sessions[:min(len(file.Sessions), self.settings.SessionCount)]
	finished := 0
	rows := []*redactionStoreRow{}
	for _, row := range slices.Backward(file.Rows) {
		if row.Store.State != RedactionStoreWaiting {
			finished += 1
			if self.settings.FinishedCount < finished {
				continue
			}
		}
		rows = append(rows, row)
	}
	slices.Reverse(rows)
	file.Rows = rows
	if self.settings.SessionCount < len(file.Revisions) {
		// a transcript with no revision reads as moved, which costs its next tail a count of its lines
		clear(file.Revisions)
	}
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(redactionStoresName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Notes a session's hook: its home, where its transcript is one the harness writes, and whether the session is open.
func (self *redactionStores) note(session *HarnessStoreSession) error {
	layout := scrubStoreLayouts[session.Harness]
	if layout == nil || session.SessionId == "" {
		return nil
	}
	home := ""
	if transcript := filepath.Clean(session.TranscriptPath); session.TranscriptPath != "" && filepath.IsAbs(transcript) {
		home = layout.home(transcript, session.SessionId)
	}
	if user, err := os.UserHomeDir(); err == nil && home == filepath.Clean(user) || home == filepath.Dir(home) {
		// a transcript that makes a home of everything the person has
		home = ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	if session.Processes != nil {
		self.processes = session.Processes
	}
	now := self.clock.Now().UnixMilli()
	changed := false
	at := slices.IndexFunc(self.file.Sessions, func(kept *redactionStoreSession) bool {
		return kept.Harness == session.Harness && kept.SessionId == session.SessionId && (home == "" || kept.Home == home)
	})
	if at < 0 {
		if home == "" {
			return nil
		}
		at, changed = len(self.file.Sessions), true
		self.file.Sessions = append(self.file.Sessions, &redactionStoreSession{Harness: session.Harness, Home: home, SessionId: session.SessionId})
	}
	kept := self.file.Sessions[at]
	kept.SeenMs = now
	if session.Process.Known() && kept.Process != session.Process {
		kept.Process, changed = session.Process, true
	}
	if session.Ended != (kept.EndedMs != 0) {
		kept.EndedMs, changed = 0, true
		if session.Ended {
			kept.EndedMs = now
		}
	}
	if index := slices.IndexFunc(self.file.Homes, func(known *redactionStoreHome) bool {
		return known.Harness == kept.Harness && known.Path == kept.Home
	}); 0 <= index {
		self.file.Homes[index].SeenMs = now
	} else {
		self.file.Homes, changed = append(self.file.Homes, &redactionStoreHome{Harness: kept.Harness, Path: kept.Home, SeenMs: now}), true
	}
	self.retryWithLock()
	if !changed {
		return nil
	}
	return self.saveWithLock()
}

// Opens a transcript for the capture, with its revision: a rewrite never swaps it in between.
func (self *redactionStores) openTranscript(name string) (*os.File, uint64, error) {
	self.swapLock.Lock()
	defer self.swapLock.Unlock()
	revision := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.loadWithLock() != nil {
			return 0
		}
		return self.file.Revisions[filepath.Clean(name)]
	}()
	file, err := os.Open(name)
	return file, revision, err
}

// Whether a session may still write its files. certain is false where neither its end nor its process is known.
func (self *redactionStores) openWithLock(session *redactionStoreSession, now time.Time) (open bool, certain bool) {
	alive, known := true, session.Process.Known()
	if known {
		process, err := self.processes.Process(session.Process.Pid)
		alive = err == nil && process.Identity == session.Process || err != nil && !errors.Is(err, ErrProcessUnknown)
	}
	if session.EndedMs != 0 {
		return alive && now.Before(time.UnixMilli(session.EndedMs).Add(self.settings.SettleInterval)), true
	}
	return alive, known
}

// Whether the file is held: by a session of its harness's, by another program, or, where neither can be told, by having
// been written lately.
func (self *redactionStores) held(home *os.Root, file *redactionStoreFile) bool {
	now := self.clock.Now()
	open, certain := func() (bool, bool) {
		if file.place.hold == scrubStoreHoldMoment {
			return false, true
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		certain := false
		for _, session := range self.file.Sessions {
			if session.Harness != file.home.Harness || session.Home != file.home.Path ||
				file.place.hold == scrubStoreHoldSession && !file.layout.names(file.place.session, session.SessionId) {
				continue
			}
			sessionOpen, sessionCertain := self.openWithLock(session, now)
			if sessionOpen && sessionCertain {
				return true, true
			}
			if sessionOpen {
				return false, false
			}
			certain = true
		}
		return false, certain
	}()
	if open {
		return true
	}
	elsewhere, known := self.openElsewhere(filepath.Join(file.home.Path, filepath.FromSlash(file.name)))
	if elsewhere {
		return true
	}
	// Claude Code marks a file it is about to append to with a lock beside it, stale after a few seconds
	if lock, err := home.Lstat(file.name + ".lock"); err == nil && now.Before(lock.ModTime().Add(self.settings.SettleInterval)) {
		return true
	}
	if certain && known {
		return false
	}
	info, err := home.Lstat(file.name)
	return err == nil && now.Before(info.ModTime().Add(self.settings.QuietInterval))
}

// A store's id: its harness and its place, hashed.
func redactionStoreId(harness string, home string, name string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{harness, home, name}, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// The file at name under home, false for one that is no store.
func (self *redactionStores) fileOf(home *redactionStoreHome, name string) (*redactionStoreFile, bool) {
	layout := scrubStoreLayouts[home.Harness]
	if layout == nil {
		return nil, false
	}
	place, ok := layout.place(name)
	if !ok && scrubStoreIsDatabase(name) {
		place, ok = scrubStorePlace{kind: RedactionStoreDatabase, format: scrubStoreFormatDatabase, hold: scrubStoreHoldHome}, true
	}
	return &redactionStoreFile{id: redactionStoreId(home.Harness, home.Path, name), home: home, layout: layout, name: name, place: place}, ok
}

// Every store of the homes known, newest first; complete is false where one could not be read or there are too many.
func (self *redactionStores) files(ctx context.Context, homes []*redactionStoreHome) (files []*redactionStoreFile, complete bool) {
	complete = true
	for _, home := range homes {
		layout := scrubStoreLayouts[home.Harness]
		root, err := os.OpenRoot(home.Path)
		if err != nil {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		take := func(name string, info fs.FileInfo) {
			if strings.HasPrefix(path.Base(name), scrubStoreTempPrefix) {
				return
			}
			if info.Mode()&fs.ModeSymlink != 0 || scrubStoreIsPacked(name) {
				// named by nothing here: a link is not followed, and a packed file is not read into
				complete = false
				return
			}
			if file, ok := self.fileOf(home, name); ok && info.Mode().IsRegular() {
				file.size, file.time = info.Size(), info.ModTime()
				files = append(files, file)
			}
		}
		walk := func(start string, below bool, databases bool) {
			err := fs.WalkDir(root.FS(), start, func(name string, entry fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					complete = complete && errors.Is(err, fs.ErrNotExist)
					return nil
				}
				if entry.IsDir() {
					if name != start && !below {
						return fs.SkipDir
					}
					return nil
				}
				if databases && !scrubStoreIsDatabase(name) {
					return nil
				}
				info, err := entry.Info()
				if err != nil {
					complete = complete && errors.Is(err, fs.ErrNotExist)
					return nil
				}
				take(name, info)
				return nil
			})
			complete = complete && err == nil
		}
		for _, start := range layout.roots {
			walk(start, true, false)
		}
		for start, below := range layout.databaseRoots {
			walk(start, below, true)
		}
		root.Close()
	}
	slices.SortStableFunc(files, func(a *redactionStoreFile, b *redactionStoreFile) int {
		return cmp.Or(b.time.Compare(a.time), strings.Compare(a.home.Path+a.name, b.home.Path+b.name))
	})
	if self.settings.FileCount < len(files) {
		files, complete = files[:self.settings.FileCount], false
	}
	return files, complete
}

// The version a home's newest transcript names last, empty where none names one.
func (self *redactionStores) homeVersion(ctx context.Context, home *redactionStoreHome, files []*redactionStoreFile, matcher *scrubStoreMatcher) string {
	for _, file := range files {
		if file.home != home || file.place.kind != RedactionStoreTranscript {
			continue
		}
		pass, err := self.pass(ctx, file, matcher)
		if err != nil {
			continue
		}
		if 0 < len(pass.versions) {
			return pass.versions[len(pass.versions)-1]
		}
	}
	return ""
}

// Why a file's versions keep it from being rewritten, empty where this release knows each: a file that names none is
// its home's.
func (self *redactionStores) versionRefusal(harness string, versions []string, homeVersion string) string {
	if len(versions) == 0 {
		versions = []string{homeVersion}
	}
	if slices.ContainsFunc(versions, func(version string) bool { return !self.releases.knownRelease(harness, version) }) {
		return RedactionStoreReasonVersion
	}
	return ""
}

// Opens a file under its home, no link followed out of it.
func (self *redactionStores) open(file *redactionStoreFile) (*os.File, error) {
	root, err := os.OpenRoot(file.home.Path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(file.name)
}

// Reads a file as a rewrite would, writing nothing.
func (self *redactionStores) pass(ctx context.Context, file *redactionStoreFile, matcher *scrubStoreMatcher) (*scrubStorePass, error) {
	opened, err := self.open(file)
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	return matcher.pass(ctx, opened, io.Discard, file.place, file.layout.shape)
}

// Whether a file holds a value as written.
func (self *redactionStores) quick(ctx context.Context, file *redactionStoreFile, matcher *scrubStoreMatcher) (bool, error) {
	opened, err := self.open(file)
	if err != nil {
		return false, err
	}
	defer opened.Close()
	return matcher.quick(ctx, opened)
}

// Takes the work token, answering how to give it back.
func (self *redactionStores) begin(ctx context.Context) (func(), error) {
	select {
	case <-self.work:
		return func() { self.work <- struct{}{} }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Names every store that holds a value of the entries named, first trying what the person accepted before. timeout
// bounds it: what it does not reach is Remaining, and the next call goes on from there.
func (self *redactionStores) find(ctx context.Context, entryIds []string, timeout time.Duration) (*RedactionStoresView, error) {
	matcher, err := self.list.storeMatcher(entryIds, self.settings)
	if err != nil {
		return nil, err
	}
	workCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	end, err := self.begin(workCtx)
	if err != nil {
		return nil, err
	}
	defer end()
	self.settleOwned(workCtx)
	homes, search, err := func() ([]*redactionStoreHome, *redactionStoreSearch, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return nil, nil, err
		}
		if self.search == nil || !slices.Equal(self.search.entryIds, matcher.entryIds) {
			self.search = &redactionStoreSearch{entryIds: matcher.entryIds, read: map[string]*redactionStoreFile{}, offers: map[string]*redactionStoreOffer{}}
		}
		return slices.Clone(self.file.Homes), self.search, nil
	}()
	if err != nil {
		return nil, err
	}
	files, complete := self.files(workCtx, homes)
	pending := []*redactionStoreFile{}
	stands := map[string]bool{}
	for _, file := range files {
		stands[file.id] = true
		if read := search.read[file.id]; read == nil || read.size != file.size || !read.time.Equal(file.time) {
			pending = append(pending, file)
		}
	}
	// the files that hold it as written come first, so a search cut short still names the likeliest
	hits, others := []*redactionStoreFile{}, []*redactionStoreFile{}
	for i, file := range pending {
		held, err := self.quick(workCtx, file, matcher)
		if workCtx.Err() != nil {
			others = append(others, pending[i:]...)
			break
		}
		switch {
		case err != nil:
			complete = complete && errors.Is(err, fs.ErrNotExist)
		case held:
			hits = append(hits, file)
		case file.place.format == scrubStoreFormatDatabase:
			// a database's pages are looked at as written alone
			search.read[file.id] = file
		default:
			others = append(others, file)
		}
	}
	versions := map[*redactionStoreHome]string{}
	remaining := append(hits, others...)
	for 0 < len(remaining) && workCtx.Err() == nil {
		file := remaining[0]
		pass, err := self.pass(workCtx, file, matcher)
		if workCtx.Err() != nil {
			break
		}
		remaining = remaining[1:]
		delete(search.offers, file.id)
		if err != nil {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		if pass.holds() {
			if _, ok := versions[file.home]; !ok && len(pass.versions) == 0 {
				versions[file.home] = self.homeVersion(workCtx, file.home, files, matcher)
				if workCtx.Err() != nil {
					remaining = append([]*redactionStoreFile{file}, remaining...)
					break
				}
			}
			pass.refuse(self.versionRefusal(file.home.Harness, pass.versions, versions[file.home]))
			search.offers[file.id] = &redactionStoreOffer{file: file, store: redactionStoreOf(file, pass)}
		}
		search.read[file.id] = file
	}
	// the person's own request may have ended rather than the bound
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	view := &RedactionStoresView{Stores: []*RedactionStore{}, Checked: complete && len(remaining) == 0 && !matcher.blind, Remaining: len(remaining),
		Unsearched: self.unsearched(matcher.entryIds, homes)}
	view.Stores, err = self.view(matcher.entryIds, func(id string) bool { return stands[id] }, search)
	return view, err
}

// The store a pass found.
func redactionStoreOf(file *redactionStoreFile, pass *scrubStorePass) *RedactionStore {
	store := &RedactionStore{Id: file.id, Harness: file.home.Harness, Name: scrubHarnessReaders[file.home.Harness].name, Kind: file.place.kind,
		Count: pass.count, Left: pass.left, Sealed: pass.sealed, EntryIds: slices.Sorted(slices.Values(pass.entryIds)), State: RedactionStoreOffered}
	if pass.count == 0 {
		// nothing in it takes a marker
		pass.refuse(RedactionStoreReasonFormat)
	}
	if pass.refused != "" {
		store.State, store.Reason = RedactionStoreRefused, pass.refused
	}
	return store
}

// The stores a person reads for entryIds: what the search found that still stands, and what they accepted for these
// values, one a store, the newest first within its harness.
func (self *redactionStores) view(entryIds []string, stands func(id string) bool, search *redactionStoreSearch) ([]*RedactionStore, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stores := []*RedactionStore{}
	listed := map[string]bool{}
	add := func(store *RedactionStore, home string, name string) {
		copied := *store
		copied.EntryIds = slices.Clone(store.EntryIds)
		copied.Path = scrubHistory{RedactionList: self.list}.historyName(filepath.Join(home, filepath.FromSlash(name)))
		stores, listed[store.Id] = append(stores, &copied), true
	}
	if search != nil {
		for _, offer := range search.offers {
			waiting := slices.ContainsFunc(self.file.Rows, func(row *redactionStoreRow) bool {
				return row.Store.Id == offer.store.Id && row.Store.State == RedactionStoreWaiting && !slices.ContainsFunc(offer.store.EntryIds, func(id string) bool { return !slices.Contains(row.Store.EntryIds, id) })
			})
			if !waiting && stands(offer.store.Id) {
				add(offer.store, offer.file.home.Path, offer.file.name)
			}
		}
	}
	for _, row := range slices.Backward(self.file.Rows) {
		if !listed[row.Store.Id] && (entryIds == nil || slices.ContainsFunc(row.Store.EntryIds, func(id string) bool { return slices.Contains(entryIds, id) })) {
			add(row.Store, row.Home, row.File)
		}
	}
	slices.SortStableFunc(stores, func(a *RedactionStore, b *RedactionStore) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Path, b.Path))
	})
	return stores, nil
}

// The harnesses that met one of entryIds and keep files this release does not read, or whose home no hook has named.
func (self *redactionStores) unsearched(entryIds []string, homes []*redactionStoreHome) []string {
	searched := map[string]bool{}
	for _, home := range homes {
		searched[scrubHarnessReaders[home.Harness].name] = true
	}
	names := []string{}
	self.list.stateLock.Lock()
	defer self.list.stateLock.Unlock()
	for _, id := range entryIds {
		entry := self.list.entries[id]
		if entry == nil {
			continue
		}
		for _, sent := range entry.SentTo {
			if sent.Kind == RedactionSentToHarness && sent.Model != "" && !searched[sent.Model] && !slices.Contains(names, sent.Model) {
				names = append(names, sent.Model)
			}
		}
	}
	slices.Sort(names)
	return names
}

// The person's answer: each store named is rewritten for the entries named, or waits until its harness lets go of it.
// ErrRedactionStoreUnknown, and nothing done, where one was not offered for these entries by the newest search.
func (self *redactionStores) accept(ctx context.Context, entryIds []string, storeIds []string) (*RedactionStoresView, error) {
	if len(storeIds) == 0 {
		return nil, ErrRedactionStoreUnknown
	}
	matcher, err := self.list.storeMatcher(entryIds, self.settings)
	if err != nil {
		return nil, err
	}
	end, err := self.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return err
		}
		offers := []*redactionStoreOffer{}
		for _, id := range storeIds {
			if self.search == nil || self.search.offers[id] == nil || slices.ContainsFunc(matcher.entryIds, func(entryId string) bool { return !slices.Contains(self.search.entryIds, entryId) }) {
				return ErrRedactionStoreUnknown
			}
			if offer := self.search.offers[id]; offer.store.State == RedactionStoreOffered && !slices.Contains(offers, offer) {
				offers = append(offers, offer)
			}
		}
		for _, offer := range offers {
			accepted := *offer.store
			accepted.EntryIds = slices.Clone(matcher.entryIds)
			accepted.State, accepted.Reason, accepted.AcceptedMs = RedactionStoreWaiting, "", self.clock.Now().UnixMilli()
			self.file.Rows = slices.DeleteFunc(self.file.Rows, func(row *redactionStoreRow) bool {
				if row.Store.Id != accepted.Id {
					return false
				}
				if row.Store.State == RedactionStoreWaiting {
					// an answer still waiting for other values is one rewrite with this one
					for _, entryId := range row.Store.EntryIds {
						if !slices.Contains(accepted.EntryIds, entryId) {
							accepted.EntryIds = append(accepted.EntryIds, entryId)
						}
					}
				}
				return true
			})
			self.file.Rows = append(self.file.Rows, &redactionStoreRow{Home: offer.file.home.Path, File: offer.file.name, Store: &accepted})
		}
		// the answer is kept before the first file changes, so a restart finishes it
		return self.saveWithLock()
	}(); err != nil {
		return nil, err
	}
	// what this does not reach is tried again soon: the answer stands
	settleCtx, cancel := context.WithTimeout(ctx, self.settings.SearchTimeout)
	defer cancel()
	self.settleOwned(settleCtx)
	view := &RedactionStoresView{}
	view.Stores, err = self.view(matcher.entryIds, func(string) bool { return true }, func() *redactionStoreSearch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.search
	}())
	return view, err
}

// Tries every accepted store that waits, and the next try is armed where one still does. The work token is held.
func (self *redactionStores) settleOwned(ctx context.Context) {
	waiting := func() []*redactionStoreRow {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.loadWithLock() != nil {
			return nil
		}
		return self.waitingWithLock()
	}()
	for _, row := range waiting {
		if ctx.Err() != nil {
			break
		}
		pass, err := self.rewrite(ctx, row)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			store := row.Store
			switch {
			case errors.Is(err, errScrubStoreHeld):
				store.Reason = RedactionStoreReasonOpen
				return
			case errors.Is(err, errScrubStoreRefused):
				store.State, store.Reason = RedactionStoreRefused, pass.refused
			case errors.Is(err, fs.ErrNotExist):
				// its harness cleaned it up: nothing of it is left to rewrite
				store.State, store.Reason, store.Count, store.Left = RedactionStoreRedacted, "", 0, 0
			case err != nil:
				store.Reason = RedactionStoreReasonChanged
				if ctx.Err() == nil && self.log != nil {
					self.log.Warningf("[redaction]a harness's file could not be rewritten yet: %s", redactionStoreErrorWord(err))
				}
				return
			default:
				store.State, store.Reason, store.Count, store.Left, store.Sealed = RedactionStoreRedacted, "", pass.count, pass.left, pass.sealed
			}
			store.FinishedMs = self.clock.Now().UnixMilli()
			if self.search != nil {
				// what the last search said of the file is over
				delete(self.search.offers, store.Id)
				delete(self.search.read, store.Id)
			}
			if err := self.saveWithLock(); err != nil && self.log != nil {
				self.log.Warningf("[redaction]a rewritten file's note was not kept: %s", redactionStoreErrorWord(err))
			}
		}()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.file != nil {
		self.retryWithLock()
	}
}

// An error without the path in it, which may hold what the person redacted.
func redactionStoreErrorWord(err error) string {
	if held := (*fs.PathError)(nil); errors.As(err, &held) {
		return held.Op + ": " + held.Err.Error()
	}
	if held := (*os.LinkError)(nil); errors.As(err, &held) {
		return held.Op + ": " + held.Err.Error()
	}
	return err.Error()
}

// Rewrites one accepted store now, where nothing holds it.
func (self *redactionStores) rewrite(ctx context.Context, row *redactionStoreRow) (*scrubStorePass, error) {
	matcher, err := self.list.storeMatcher(row.Store.EntryIds, self.settings)
	if err != nil {
		return nil, err
	}
	home := &redactionStoreHome{Harness: row.Store.Harness, Path: row.Home}
	file, ok := self.fileOf(home, row.File)
	if !ok {
		return &scrubStorePass{refused: RedactionStoreReasonFormat}, errScrubStoreRefused
	}
	root, err := os.OpenRoot(row.Home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return matcher.rewrite(ctx, &scrubStoreRewrite{home: root, name: file.name, id: file.id, place: file.place, shape: file.layout.shape,
		versions: func(pass *scrubStorePass) string {
			homeVersion := ""
			if len(pass.versions) == 0 {
				files, _ := self.files(ctx, []*redactionStoreHome{home})
				homeVersion = self.homeVersion(ctx, home, files, matcher)
			}
			return self.versionRefusal(home.Harness, pass.versions, homeVersion)
		},
		free: func() bool { return !self.held(root, file) },
		commit: func(swap func() error) error {
			self.swapLock.Lock()
			defer self.swapLock.Unlock()
			if file.place.kind == RedactionStoreTranscript {
				if err := self.move(filepath.Join(row.Home, filepath.FromSlash(row.File))); err != nil {
					return errors.Join(errScrubStoreHeld, err)
				}
			}
			return swap()
		},
	})
}

// Notes, before a transcript is swapped, that its bytes move.
func (self *redactionStores) move(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.file.Revision += 1
	self.file.Revisions[filepath.Clean(name)] = self.file.Revision
	return self.saveWithLock()
}

// The accepted stores that wait.
func (self *redactionStores) waitingWithLock() []*redactionStoreRow {
	waiting := []*redactionStoreRow{}
	for _, row := range self.file.Rows {
		if row.Store.State == RedactionStoreWaiting {
			waiting = append(waiting, row)
		}
	}
	return waiting
}

// Arms the next try while an accepted store waits, and none otherwise.
func (self *redactionStores) retryWithLock() {
	if self.retryStop != nil || len(self.waitingWithLock()) == 0 || self.ctx.Err() != nil {
		return
	}
	self.retryStop = self.clock.AfterFunc(self.settings.RetryInterval, func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.retryStop = nil
		}()
		self.settle(self.settings.SearchTimeout)
	})
}

// Arms the next try of what an earlier process left waiting. A state file that does not read is read again at the next
// use.
func (self *redactionStores) resume() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.file == nil && self.loadWithLock() == nil {
		self.retryWithLock()
	}
}

// Tries what waits, for at most timeout.
func (self *redactionStores) settle(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(self.ctx, timeout)
	defer cancel()
	end, err := self.begin(ctx)
	if err != nil {
		return
	}
	defer end()
	self.settleOwned(ctx)
}

// What the person accepted, waiting and finished, for the list's own view; what waits is tried first.
func (self *redactionStores) accepted() ([]*RedactionStore, error) {
	waiting, err := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return false, err
		}
		return 0 < len(self.waitingWithLock()), nil
	}()
	if err != nil {
		return nil, err
	}
	if waiting {
		self.settle(self.settings.DecideTimeout)
	}
	return self.view(nil, nil, nil)
}
