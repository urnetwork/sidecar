//go:build !ios_extension

// Where a device's writers read the versioning rules of a path they create (§11.7's choose row, §7.9; owner decisions
// 164, 167): the composition binds a client to its Sidecar's verified config state, as BindEvsFormat2 binds the gate.
//
//	repo      the repo's own rules, from its newest RepoVersioning: only a repo whose row says unlocked can have some that
//	          count, so no other repo's write reads the config's head for them
//	network   else the network's record, `ur admin versioning --rules`'s, else the platform's (ConfigState.VersioningFor)
//	unread    a forked log, no verified state, a head this device can't read and rules it can't open keep every version:
//	          a version dropped under the wrong rule never comes back, and one kept too long can go later. So a repo's
//	          sealed rules that don't open here are never passed over for the network's
//
// What a repo's rules read is kept for as long as the state stands, one that did not read for
// evsVersioningRulesRetry, so a push of many files opens them once. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// How long a repo's rules that did not open stand before they are tried again.
	evsVersioningRulesRetry = time.Minute
	// How long opening a repo's rules may wait for the config's head and the key that seals them.
	evsVersioningRulesReadTimeout = 10 * time.Second
)

// One client's reader of the rules, as its Sidecar's config state holds them.
type evsVersioningRulesReader struct {
	sidecar *Sidecar
	client  *EvsClient

	stateLock sync.Mutex
	// the state the opened rules below were read at
	state  *ConfigState
	opened map[Id]*evsRepoVersioningRules
}

// What a repo's own RepoVersioning read as: its rules, nil for none, or why they are not known.
type evsRepoVersioningRules struct {
	rules  *protocol.VersioningRules
	err    error
	readAt time.Time
}

// Has client's writes read the versioning rules of the paths they create from this Sidecar's verified config state.
func (self *Sidecar) BindEvsVersioningRules(client *EvsClient) {
	reader := &evsVersioningRulesReader{sidecar: self, client: client, opened: map[Id]*evsRepoVersioningRules{}}
	client.SetVersioningRules(reader.setting)
}

// The rules' setting for a path about to be created: EvsClient.SetVersioningRules' function. ErrConfigVersioningUnknown
// where the rules can't be read, which keeps every version (EvsVersioningFor).
func (self *evsVersioningRulesReader) setting(repoId Id, filePath string, size uint64) (uint32, error) {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok || authority.client == nil || authority.client.Fork() != nil {
		return 0, fmt.Errorf("%w: no config log to read them from", ErrConfigVersioningUnknown)
	}
	state := authority.client.State()
	if state == nil || state.NetworkId() != self.client.NetworkId() {
		return 0, fmt.Errorf("%w: no verified state", ErrConfigVersioningUnknown)
	}
	repoRules, err := self.repoRules(authority.client, state, repoId)
	if err != nil {
		return 0, err
	}
	return EvsConfigVersioningRules(state, repoRules)(repoId, filePath, size)
}

// The repo's own rules at state, nil for none and for a locked repo, which keeps every version under any rule.
func (self *evsVersioningRulesReader) repoRules(client *ConfigClient, state *ConfigState, repoId Id) (*protocol.VersioningRules, error) {
	if state.Repo(repoId).GetLock() != protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED {
		return nil, nil
	}
	now := self.sidecar.clock.Now()
	held := func() *evsRepoVersioningRules {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.state != state {
			self.state, self.opened = state, map[Id]*evsRepoVersioningRules{}
		}
		if opened := self.opened[repoId]; opened != nil && (opened.err == nil || now.Sub(opened.readAt) < evsVersioningRulesRetry) {
			return opened
		}
		return nil
	}()
	if held != nil {
		return held.rules, held.err
	}
	rules, err := self.openRepoRules(client, state, repoId)
	if err != nil {
		err = fmt.Errorf("%w: the repo's own: %w", ErrConfigVersioningUnknown, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state == state {
		self.opened[repoId] = &evsRepoVersioningRules{rules: rules, err: err, readAt: now}
	}
	return rules, err
}

// Opens the repo's newest RepoVersioning, from the head that state's base names and the entries after that head's folds.
func (self *evsVersioningRulesReader) openRepoRules(client *ConfigClient, state *ConfigState, repoId Id) (*protocol.VersioningRules, error) {
	ctx, cancel := context.WithTimeout(context.Background(), evsVersioningRulesReadTimeout)
	defer cancel()
	var head *ConfigHead
	if base := state.Base(); base != nil {
		if held := client.localHead.Load(); held != nil && base.GetConfigVersion() == held.version && bytes.Equal(base.GetConfigHeadSha256(), held.chain[:]) {
			head = held.head
		} else if client.args.Heads != nil {
			read, err := client.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
			if err != nil {
				return nil, err
			}
			head = read
		}
		if head == nil {
			return nil, ErrConfigHeadUnavailable
		}
	}
	statement, err := AclNewestRepoVersioning(head, state, repoId)
	if err != nil {
		return nil, err
	}
	if statement == nil || statement.GetLock() != state.Repo(repoId).GetLock() {
		// the row says that one was filed, and this is not it
		return nil, ErrConfigHeadUnavailable
	}
	keyRepoId, ok := AclRepoVersioningKeyRepo(state, repoId)
	if !ok {
		return nil, ErrConfigVersioningNotCovered
	}
	return AclRepoVersioningRules(statement, func(generation uint64) *EvsRepoKey {
		key, err := self.client.args.Gkm.RepoKey(ctx, keyRepoId, generation)
		if err != nil {
			return nil
		}
		return key
	})
}
