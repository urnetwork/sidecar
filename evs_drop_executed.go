//go:build !ios_extension

// Executed drops on a device with no full mirror (§11.7's rule and states rows, §11.11's Drops; D-CORE-19, FI-27): what
// it holds of a repo is its disk cache, where another device holds the store (evs_mirror_cache.go), and its search
// index's cache, and nothing else tells it that an owner's drop ran. The host an evs client is bound to
// (Sidecar.BindEvsFormat2) follows its drops:
//
//	when     behind a read this device made anyway, once a repo each EvsSettings.DropFollowInterval, at the end of a
//	         pending drop's window where that is sooner, and after DropFollowRetryInterval where a pass left something.
//	         It has no timer: a device that reads nothing asks nothing, and a paused app's pass waits for its next grant
//	         (Sidecar.awaitWorkItem), a repo at a time
//	which    the repos it holds content of. With none, nothing is asked
//	asks     a repo: evs's table of its drops, one request. A drop there not followed yet: the ref's head, the DROP's
//	         statement and its push's record. At most DropFollowCount such drops a pass, those left before last
//	checks   evs reports the drop done, as a mirror waits for (evs_mirror_format2.go), and its window passed by this
//	         device's clock; its statement verifies, its signer is shown to be one who may drop (evsDropSignerProved)
//	         and its body is the one signed. Where it stands on its ref, and that no cancel names it, are evs's word, as
//	         they are to the list a person sees. One that may never apply is raised as history_drop invalid; one this
//	         device cannot show is left
//	takes    from the disk cache, each version the DROP covers and what of its chain no other cached version names,
//	         never a queued write's (evs_mirror_cache_sweep.go); then, through Sidecar.ApplyExecutedDrop, the repo's
//	         open searches, its retained index buckets and the index files the DROP replaced; then what this process
//	         keeps of reads in memory. All of it is a copy of what the store holds, so one taken by mistake is read
//	         again
//	stays    a segment this device wrote and no cached version names, until the cache evicts it; an index file whose
//	         rewrite the DROP left to the backfill; and what a device away more than the 30 days evs lists an ended drop
//	         holds, until a read meets the drop or the cache evicts it
//	restart  what was followed is kept sealed beside the DROP bodies, so a restart repeats nothing, and a pass stopped
//	         part way begins its drop again
//
// Nothing of a path is logged (I-13): a drop's ids and counts.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The follower's file on the evs component's store.
const evsDropFollowName = "evs-drops-followed"

// The disk cache's part (evs_mirror_cache_sweep.go), nil on the legs whose reads keep no version there: the repos it
// holds versions of, and what a followed DROP takes of it.
var (
	evsDropCachedRepoIds func(client *EvsClient) ([]Id, error)
	evsDropSweepCache    func(ctx context.Context, client *EvsClient, head *EvsVerifiedHead, walked *EvsVerifiedStatement, drop *EvsCheckedDrop) (*evsCacheSwept, error)
)

// What a sweep of the disk cache took and left.
type evsCacheSwept struct {
	versionCount int
	objectCount  int
	// Objects left for another cached version, and for a queued write.
	sharedCount int
	queuedCount int
	// Versions left because this device holds no key to compare their names in an epoch the DROP lists.
	unprovedCount int
}

// What the follower did of each repo, by its id.
type evsDropsFollowed struct {
	Repos map[string]*evsRepoDropsFollowed `json:"repos"`
}

// How far one repo's drops are followed, as the record keeps it.
type evsRepoDropsFollowed struct {
	// When its drops are asked for next, by this device's clock.
	NextMs int64 `json:"next_ms"`
	// The drops followed to their end, and the ones tried and left, which go behind those not tried yet: each of those
	// evs still lists.
	DropIds []Id `json:"drop_ids,omitempty"`
	LeftIds []Id `json:"left_ids,omitempty"`
}

// One bound client's follower. It runs only while a pass does.
type evsExecutedDropFollower struct {
	host   *Sidecar
	client *EvsClient
	// ends with the host and the client
	ctx    context.Context
	cancel context.CancelFunc

	stateLock sync.Mutex
	// the pass running now, closed at its end, nil between passes
	running chan struct{}
	// the earliest a pass may do anything, zero before the first
	nextAt time.Time
}

// Follows client's drops until the host or the client closes.
func (self *Sidecar) followDrops(client *EvsClient) {
	if self.ctx == nil || client.settings.DropFollowInterval <= 0 {
		return
	}
	follower := &evsExecutedDropFollower{host: self, client: client}
	follower.ctx, follower.cancel = context.WithCancel(self.ctx)
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.dropFollow = follower
}

// Ends the pass running and begins no more. It waits for that pass's end, so that nothing is written to a store whose
// client has closed.
func (self *evsExecutedDropFollower) stop() {
	self.cancel()
	self.stateLock.Lock()
	running := self.running
	self.stateLock.Unlock()
	if running != nil {
		<-running
	}
}

// Begins a pass behind a read of the client's, where one is due and none runs. It never waits.
func (self *evsExecutedDropFollower) read() {
	now := self.client.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a clock set back past the last pass asks again rather than waiting it out
	waits := now.Before(self.nextAt) && !now.Add(self.client.settings.DropFollowInterval).Before(self.nextAt)
	if self.running != nil || waits || self.ctx.Err() != nil {
		return
	}
	running := make(chan struct{})
	self.running = running
	go func() {
		defer close(running)
		next, err := self.pass(self.ctx)
		if err != nil {
			if self.ctx.Err() == nil {
				self.client.log.Warningf("[evs]following drops: %s", err)
			}
			next = self.client.clock.Now().Add(self.client.settings.DropFollowRetryInterval)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.running, self.nextAt = nil, next
	}()
}

// The repos this device holds content of, in order.
func (self *evsExecutedDropFollower) heldRepoIds() ([]Id, error) {
	repoIds := []Id{}
	if evsDropCachedRepoIds != nil {
		cached, err := evsDropCachedRepoIds(self.client)
		if err != nil {
			return nil, err
		}
		repoIds = cached
	}
	cache, err := self.host.SearchCache()
	if err != nil {
		return nil, err
	}
	searched, err := cache.HeldRepoIds()
	if err != nil {
		return nil, err
	}
	repoIds = append(repoIds, searched...)
	slices.SortFunc(repoIds, func(a Id, b Id) int { return a.Cmp(b) })
	return slices.Compact(repoIds), nil
}

// One pass over the repos that are due, the longest waiting first: when the next may do anything.
func (self *evsExecutedDropFollower) pass(ctx context.Context) (time.Time, error) {
	settings := self.client.settings
	now := self.client.clock.Now()
	next := now.Add(settings.DropFollowInterval)
	repoIds, err := self.heldRepoIds()
	if err != nil {
		return time.Time{}, err
	}
	stored, err := evsCacheReadJson[evsDropsFollowed](self.client.args.Store, evsDropFollowName)
	if err != nil {
		// what was followed is followed again, which takes nothing more
		self.client.log.Warningf("[evs]the drops followed so far do not read: %s", err)
	}
	followed := &evsDropsFollowed{Repos: map[string]*evsRepoDropsFollowed{}}
	for _, repoId := range repoIds {
		repo := &evsRepoDropsFollowed{}
		if stored != nil && stored.Repos[repoId.String()] != nil {
			repo = stored.Repos[repoId.String()]
		}
		followed.Repos[repoId.String()] = repo
	}
	slices.SortStableFunc(repoIds, func(a Id, b Id) int {
		return int(max(-1, min(1, followed.Repos[a.String()].NextMs-followed.Repos[b.String()].NextMs)))
	})
	left := settings.DropFollowCount
	for _, repoId := range repoIds {
		repo := followed.Repos[repoId.String()]
		at := evsTime(repo.NextMs)
		if now.Before(at) && !now.Add(settings.DropFollowInterval).Before(at) {
			next = evsEarlier(next, at)
			continue
		}
		release, err := self.host.awaitWorkItem(ctx)
		if err != nil {
			return time.Time{}, err
		}
		at, err = self.followRepo(ctx, repoId, repo, &left)
		release()
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		if err != nil {
			self.client.log.Warningf("[evs]the drops of repo %s are followed later: %s", repoId, err)
		}
		repo.NextMs = at.UnixMilli()
		next = evsEarlier(next, at)
		if err := evsCacheWriteJson(self.client.args.Store, evsDropFollowName, followed); err != nil {
			return time.Time{}, err
		}
	}
	return next, nil
}

// The earlier of two times.
func evsEarlier(a time.Time, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Follows one repo's done drops, of at most left: when it is due next, and what kept a drop from its end.
func (self *evsExecutedDropFollower) followRepo(ctx context.Context, repoId Id, followed *evsRepoDropsFollowed, left *int) (time.Time, error) {
	settings := self.client.settings
	repo := self.client.Repo(repoId)
	now := self.client.clock.Now()
	next, retry := now.Add(settings.DropFollowInterval), now.Add(settings.DropFollowRetryInterval)
	table, err := repo.dropTable(ctx)
	if err != nil {
		if evsDropRefused(err) {
			// as for a repo this device left
			return next, err
		}
		return retry, err
	}
	statuses := table.statuses
	slices.SortStableFunc(statuses, func(a *protocol.EvsDropStatus, b *protocol.EvsDropStatus) int {
		tried := func(status *protocol.EvsDropStatus) int {
			if slices.ContainsFunc(followed.LeftIds, func(dropId Id) bool { return bytes.Equal(dropId.Bytes(), status.GetDropId()) }) {
				return 1
			}
			return 0
		}
		return tried(a) - tried(b)
	})
	heads := map[Id]*EvsVerifiedHead{}
	listed, tried := []Id{}, []Id{}
	errs := []error{}
	for _, status := range statuses {
		dropId, err := IdFromBytes(status.GetDropId())
		if err != nil {
			continue
		}
		if slices.Contains(followed.DropIds, dropId) {
			listed = append(listed, dropId)
			continue
		}
		notBefore := evsTime(status.GetNotBeforeMs())
		switch status.GetState() {
		case protocol.EvsDropState_EVS_DROP_PENDING:
			next = evsEarlier(next, notBefore)
			continue
		case protocol.EvsDropState_EVS_DROP_DONE:
		default:
			// one cancelled or refused takes nothing, ever, and one at work or observed may still end so
			continue
		}
		if now.Before(notBefore) {
			// this device's clock runs behind evs's
			next = evsEarlier(next, notBefore)
			continue
		}
		if *left <= 0 {
			next = retry
			if slices.Contains(followed.LeftIds, dropId) {
				tried = append(tried, dropId)
			}
			continue
		}
		*left -= 1
		err = self.followDrop(ctx, repo, heads, status)
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("drop %s: %w", dropId, err))
		}
		if err == nil || errors.Is(err, ErrEvsDropInvalid) {
			listed = append(listed, dropId)
			continue
		}
		tried = append(tried, dropId)
		waits := evsDropRefused(err) || errors.Is(err, ErrEvsDropUnproved) || errors.Is(err, ErrEvsDropNotPending) || errors.Is(err, ErrEvsStatementRefused)
		if !waits {
			next = evsEarlier(next, retry)
		}
	}
	followed.DropIds, followed.LeftIds = listed, tried
	if next.Before(retry) {
		next = retry
	}
	return next, errors.Join(errs...)
}

// Whether evs answered that it will not serve what was asked, which asking again soon does not change.
func evsDropRefused(err error) bool {
	evsError, ok := EvsErrorOf(err)
	return ok && 400 <= evsError.Status && evsError.Status < 500 && evsError.Status != http.StatusTooManyRequests
}

// One done drop, checked and then taken out of what this device holds: see the file header.
func (self *evsExecutedDropFollower) followDrop(ctx context.Context, repo *EvsRepo, heads map[Id]*EvsVerifiedHead, status *protocol.EvsDropStatus) error {
	client := self.client
	refId, err := IdFromBytes(status.GetRefId())
	if err != nil {
		return fmt.Errorf("%w: a drop's ref", ErrEvsReplyInvalid)
	}
	head := heads[refId]
	if head == nil {
		if head, err = repo.readHeadAlone(ctx, refId, true); err != nil {
			return err
		}
		heads[refId] = head
	}
	statement, content, err := repo.dropContent(ctx, head, status)
	if err != nil {
		return err
	}
	defer content.Close()
	drop := content.Payload.Drop
	dropId := Id(drop.History.GetDropId())
	if err := evsDropSignerProved(client.verifier, statement.Statement, repo.repoId); err != nil {
		if errors.Is(err, ErrEvsStatementRefused) {
			if signerId, signerErr := IdFromBytes(statement.Statement.Push.GetSignerSidecarId()); signerErr == nil {
				client.raiseHistoryDropOnce(&SidecarHistoryDrop{
					RepoId: repo.repoId, RefId: refId, DropId: dropId, State: SidecarDropInvalid, SignerSidecarId: &signerId,
				})
			}
			return fmt.Errorf("%w: its signer: %w", ErrEvsDropInvalid, err)
		}
		return err
	}
	executed, err := EvsExecutedDropOf(repo.repoId, refId, statement.Statement, drop.Body, nil, nil)
	if err != nil {
		return err
	}
	if !executed.Executed(client.clock.Now()) {
		// the window its signer signed is not the one evs's table gives
		return fmt.Errorf("%w: its window has not passed", ErrEvsDropUnproved)
	}
	if executed.IndexReplaced, err = self.replacedIndex(ctx, repo, refId, statement.Statement, content); err != nil {
		return err
	}
	swept, sweepErr := &evsCacheSwept{}, error(nil)
	if evsDropSweepCache != nil {
		swept, sweepErr = evsDropSweepCache(ctx, client, head, statement, drop)
	}
	applyErr := client.ApplyExecutedDrop(ctx, executed)
	if client.sharing != nil {
		client.sharing.forget()
	}
	if err := errors.Join(sweepErr, applyErr); err != nil {
		return err
	}
	if 0 < swept.unprovedCount {
		return fmt.Errorf("%w: %d cached versions of names this device holds no key to compare", ErrEvsDropUnproved, swept.unprovedCount)
	}
	client.log.Infof("[evs]drop %s of repo %s: %d cached versions and %d objects gone, %d objects kept for other versions, %d for queued writes",
		dropId, repo.repoId, swept.versionCount, swept.objectCount, swept.sharedCount, swept.queuedCount)
	return nil
}

// The index files this device caches that the DROP's own push replaced (§11.14's drop row).
func (self *evsExecutedDropFollower) replacedIndex(ctx context.Context, repo *EvsRepo, refId Id, statement *EvsStatement, content *evsPushContent) ([]SearchCacheKey, error) {
	cache, err := self.host.SearchCache()
	if err != nil {
		return nil, err
	}
	ref, err := cache.Ref(repo.repoId, refId)
	if err != nil || ref == nil {
		return nil, err
	}
	keys := newEvsReadKeys(repo)
	epoch := max(1, statement.Push.GetPathEpoch())
	cachedFiles := map[string][]SearchCacheKey{}
	for _, file := range ref.Files {
		names, err := evsReadPathNames(file.Key.Path)
		if err != nil {
			return nil, err
		}
		tokenPath, err := keys.tokenPathIn(ctx, names, epoch)
		if err != nil {
			return nil, err
		}
		name := string(tokenPath.Bytes())
		cachedFiles[name] = append(cachedFiles[name], file.Key)
	}
	replaced := []SearchCacheKey{}
	if len(cachedFiles) == 0 {
		return replaced, nil
	}
	// a push in parts gives its changes one at a time
	err = content.EachChange(func(change *EvsCheckedChange) error {
		for _, key := range cachedFiles[string(change.TokenPath.Bytes())] {
			if key.Version <= change.Change.GetBaseEntryVersion() {
				replaced = append(replaced, key)
			}
		}
		return nil
	})
	return replaced, err
}
