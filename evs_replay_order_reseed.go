//go:build !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
)

// A re-seed's git-mode refs in their order (evs_replay_order.go). Every ref starts at its first version again, so
// nothing of the order is kept past the walk.
type evsReseedOrderWalk struct {
	run  *evsReseedRun
	refs map[Id]*EvsReseedRef
	// the newest entry version at each path of a cited ref
	paths *evsReplayOrderPaths
}

// A token path of one ref, by its SHA-256.
type evsReseedOrderPath struct {
	refId      Id
	pathSha256 [sha256.Size]byte
}

// Whether the mirror holds a ref that is in git mode. One whose first statement it lacks sends nothing.
func (self *evsReseedRun) holdsGitRef(refId Id) bool {
	isGit, err := self.isGitRef(refId)
	return err == nil && isGit
}

// Sends the mirror's git-mode refs, each version after what it names of the others. A ref that stops says why, and the
// others go on: evs refuses those that need what it didn't bring.
func (self *evsReseedRun) reseedGitRefs(ctx context.Context, refs []*EvsReseedRef) error {
	settings := self.repo.client.settings
	paths, err := newEvsReplayOrderPaths(self.store.store, settings.ReplayOrderMaxEntryCount)
	if err != nil {
		return err
	}
	defer paths.close()
	walk := &evsReseedOrderWalk{run: self, refs: map[Id]*EvsReseedRef{}, paths: paths}
	order := newEvsReplayOrder(walk, true, settings.ReplayOrderMaxPathCount)
	for _, ref := range refs {
		walk.refs[ref.RefId] = ref
		order.add(ref.RefId, ref.MirrorVersion, 0)
	}
	for _, ref := range order.refs {
		links := []evsReplayOrderLink{}
		for version := uint64(1); version <= ref.through; version += 1 {
			if err := ctx.Err(); err != nil {
				return err
			}
			statement, content, err := self.orderPush(ref.refId, version)
			if err != nil {
				// the walk stops there too, and says why
				break
			}
			named, err := evsReplayOrderLinks(version, statement, content.Payload)
			content.Close()
			if err != nil {
				break
			}
			links = append(links, named...)
		}
		if err := order.link(ref, links, func(Id) (bool, error) { return true, nil }); err != nil {
			return err
		}
	}
	self.order = order
	defer func() { self.order = nil }()
	return order.run(ctx)
}

// See evsReplayOrderWalk. A push that no longer reads waits for nothing: its ref stops there and says why.
func (self *evsReseedOrderWalk) orderPush(ref *evsReplayOrderRef, version uint64) (*EvsStatement, *evsPushContent, error) {
	statement, content, err := self.run.orderPush(ref.refId, version)
	if err != nil {
		return nil, &evsPushContent{Payload: &EvsCheckedPayload{}}, nil
	}
	return statement, content, nil
}

// See evsReplayOrderWalk. A git-mode ref has no versionless content, so nothing that it names was replaced.
func (self *evsReseedOrderWalk) orderSend(ctx context.Context, ordered *evsReplayOrderRef, version uint64) (bool, error) {
	ref := self.refs[ordered.refId]
	ref.Stopped = self.run.reseedNext(ctx, ref, version, newEvsReseedHistory())
	return ref.Stopped != nil, ctx.Err()
}

// See evsReplayOrderWalk.
func (self *evsReseedOrderWalk) orderEntryVersion(refId Id, pathSha256 [sha256.Size]byte) (uint64, error) {
	return self.paths.entryVersion(evsReseedOrderPath{refId: refId, pathSha256: pathSha256})
}

// See evsReplayOrderWalk.
func (self *evsReseedOrderWalk) keepOrderEntryVersion(refId Id, pathSha256 [sha256.Size]byte, entryVersion uint64) error {
	return self.paths.keep(evsReseedOrderPath{refId: refId, pathSha256: pathSha256}, entryVersion)
}

// Whether a path map's part isn't held whole, so that the paths it moves aren't followed.
func evsReseedMapUnread(err error) bool {
	return errors.Is(err, ErrSidecarStoreAbsent) || errors.Is(err, errEvsMapPartUnread)
}
