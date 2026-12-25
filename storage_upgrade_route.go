//go:build !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

const (
	storageHostedReposFileName     = "storage.hosted"
	storageHostedReposVersion      = 1
	storageHostedReposMaxByteCount = 4 * 1024 * 1024
	// The hosted store is asked again at most once in this time, whatever asks.
	storageHostedReposAskInterval = time.Minute
	// How long one question may take. A caller whose store at home does not answer waits for it.
	storageHostedReposAskTimeout = 10 * time.Second
)

// What the device's verified log says of a storage that moves to the hosted store.
type storageHostedView struct {
	configRepoId Id
	// Every repo the log names, the config repo among them.
	repoIds []Id
	// The devices that storage still comes from.
	sources []Id
}

type storageHostedReposArgs struct {
	// Where the list is kept.
	Store func() (SidecarStore, error)
	// nil while the device has verified no log.
	View func() *storageHostedView
	// Which of repoIds the hosted store holds.
	Ask func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error)
	// Reads the log on from where it is now.
	CatchUp func(ctx context.Context) error
	// The hosted store has the log and the settings, and by the log nothing comes from a device any more. An error has
	// the hosted store asked again.
	Settled func() error
	Ctx     context.Context
	Clock   Clock
	Log     Logger
}

// Where a network's repos are while its storage moves to the hosted store: one that is active there is there, and any
// other is still in the store at home. The device keeps the list of the first kind. It learns one from the hosted store's
// answer (POST /evs/v1/active-repos), or from the store at home, which says of a repo that it moved. A list that is
// behind costs a second request: neither store takes a write for a repo that is in the other.
type storageHostedRepos struct {
	args *storageHostedReposArgs
	// Holds the one question that runs.
	asking chan struct{}

	stateLock sync.Mutex
	loaded    bool
	repoIds   map[Id]bool
	// The log is with the hosted store.
	logThere bool
	// When the hosted store was asked last, and the sources the log named then.
	askedAt      time.Time
	askedSources []Id
}

// The list as it is on the disk.
type storageHostedReposFile struct {
	Version  int  `json:"version"`
	LogThere bool `json:"log_there,omitempty"`
	// 16 bytes for each repo.
	RepoIds []byte `json:"repo_ids,omitempty"`
}

func newStorageHostedRepos(args *storageHostedReposArgs) *storageHostedRepos {
	return &storageHostedRepos{args: args, asking: make(chan struct{}, 1), repoIds: map[Id]bool{}}
}

// Reads the kept list once. One that can't be read is none: the stores say where each repo is.
func (self *storageHostedRepos) loadWithLock() {
	if self.loaded {
		return
	}
	store, err := self.args.Store()
	if err != nil {
		return
	}
	self.loaded = true
	file, err := readStorageHostedRepos(store)
	if err != nil {
		self.args.Log.Warningf("[storage]the list of what moved: %s", err)
		return
	}
	self.logThere = self.logThere || file.LogThere
	for ids := file.RepoIds; 16 <= len(ids); ids = ids[16:] {
		self.repoIds[Id(ids[:16])] = true
	}
}

func readStorageHostedRepos(store SidecarStore) (*storageHostedReposFile, error) {
	reader, err := store.Open(storageHostedReposFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &storageHostedReposFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, storageHostedReposMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	file := &storageHostedReposFile{}
	if storageHostedReposMaxByteCount < len(content) || json.Unmarshal(content, file) != nil ||
		file.Version != storageHostedReposVersion || len(file.RepoIds)%16 != 0 {
		return nil, fmt.Errorf("%w: %s does not decode", ErrSidecarStoreFailed, storageHostedReposFileName)
	}
	return file, nil
}

func (self *storageHostedRepos) keepWithLock() {
	err := func() error {
		store, err := self.args.Store()
		if err != nil {
			return err
		}
		if len(self.repoIds) == 0 && !self.logThere {
			return store.Remove(storageHostedReposFileName)
		}
		file := &storageHostedReposFile{Version: storageHostedReposVersion, LogThere: self.logThere}
		repoIds := make([]Id, 0, len(self.repoIds))
		for repoId := range self.repoIds {
			repoIds = append(repoIds, repoId)
		}
		slices.SortFunc(repoIds, Id.Cmp)
		for _, repoId := range repoIds {
			file.RepoIds = append(file.RepoIds, repoId[:]...)
		}
		content, err := json.Marshal(file)
		if err != nil {
			return err
		}
		writer, err := store.Create(storageHostedReposFileName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if _, err := writer.Write(content); err != nil {
			return err
		}
		return writer.Commit()
	}()
	if err != nil {
		// it holds in memory, and is learned again after a start
		self.args.Log.Warningf("[storage]the list of what moved was not kept: %s", err)
	}
}

// Whether the repo is with the hosted store, as far as this device knows.
func (self *storageHostedRepos) has(repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.repoIds[repoId]
}

// Whether any repo is.
func (self *storageHostedRepos) any() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return len(self.repoIds) != 0
}

func (self *storageHostedRepos) add(repoIds ...Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	changed := false
	for _, repoId := range repoIds {
		if !self.repoIds[repoId] {
			self.repoIds[repoId] = true
			changed = true
		}
	}
	if changed {
		self.keepWithLock()
	}
}

// Takes out a repo that the store at home served while the hosted store didn't.
func (self *storageHostedRepos) remove(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	if self.repoIds[repoId] {
		delete(self.repoIds, repoId)
		self.keepWithLock()
	}
}

// Whether the log is with the hosted store, as far as this device knows.
func (self *storageHostedRepos) hasLog() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.logThere
}

func (self *storageHostedRepos) setLog(there bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	if self.logThere != there {
		self.logThere = there
		self.keepWithLock()
	}
}

// Drops the list: the device uses the hosted store for everything.
func (self *storageHostedRepos) clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loaded = true
	self.repoIds, self.logThere = map[Id]bool{}, false
	self.keepWithLock()
}

// Whether a move is known of, from the log or from what a store said. Without one the hosted store is never asked.
func (self *storageHostedRepos) moving(view *storageHostedView) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	return self.logThere || len(self.repoIds) != 0 || view != nil && len(view.sources) != 0
}

// Asks the hosted store in the background where that is due: at the first use after a start, and when a source came or
// went in the log.
func (self *storageHostedRepos) wake() {
	view := self.args.View()
	if view == nil || !self.moving(view) {
		return
	}
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.askedAt.IsZero() || !slices.Equal(self.askedSources, view.sources) && self.restedWithLock()
	}()
	if !due {
		return
	}
	select {
	case self.asking <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-self.asking }()
		err := self.askHeld(self.args.Ctx, view)
		if err == nil {
			err = self.settle(self.args.Ctx, view)
		}
		if err != nil {
			self.args.Log.Infof("[storage]the hosted store was not asked what moved: %s", err)
			self.askAgain()
		}
	}()
}

func (self *storageHostedRepos) restedWithLock() bool {
	return self.askedAt.IsZero() || storageHostedReposAskInterval <= self.args.Clock.Now().Sub(self.askedAt)
}

// Asks the hosted store and waits, for a call that the store at home didn't answer. Nothing where it was asked within
// storageHostedReposAskInterval, or where no move is known of.
func (self *storageHostedRepos) ask(ctx context.Context) {
	view := self.args.View()
	if view == nil || !self.moving(view) {
		return
	}
	select {
	case self.asking <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-self.asking }()
	rested := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.restedWithLock()
	}()
	if !rested {
		return
	}
	if err := self.askHeld(ctx, view); err != nil && ctx.Err() == nil {
		self.args.Log.Infof("[storage]the hosted store was not asked what moved: %s", err)
	}
}

// One question, by the caller that holds asking. The answer adds to the list. Without one the list stays as it was.
func (self *storageHostedRepos) askHeld(ctx context.Context, view *storageHostedView) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.askedAt, self.askedSources = self.args.Clock.Now(), slices.Clone(view.sources)
	}()
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer self.args.Clock.AfterFunc(storageHostedReposAskTimeout, cancel)()
	there, err := self.args.Ask(askCtx, view.configRepoId, view.repoIds)
	if err != nil {
		return err
	}
	repoIds := make([]Id, 0, len(there))
	for repoId := range there {
		repoIds = append(repoIds, repoId)
	}
	self.add(repoIds...)
	if there[view.configRepoId] {
		// the settings go only after the log
		self.setLog(true)
	}
	return nil
}

// Tells Settled once the move is over. While the settings are with the hosted store the log is too, so what it says there
// now is the whole of it, and the last source ends only once its store is empty. Never on the goroutine of a call: a read
// of the log can wait for one.
func (self *storageHostedRepos) settle(ctx context.Context, view *storageHostedView) error {
	if len(view.sources) != 0 || !self.has(view.configRepoId) {
		return nil
	}
	if err := self.args.CatchUp(ctx); err != nil {
		return err
	}
	if view = self.args.View(); view == nil || len(view.sources) != 0 {
		return nil
	}
	return self.args.Settled()
}

// Has a wake ask again once storageHostedReposAskInterval has passed.
func (self *storageHostedRepos) askAgain() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askedSources = []Id{{}}
}
