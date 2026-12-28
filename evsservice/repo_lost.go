// The refs of a repo that a re-seed brought back without some of their content, kept in repo/ (DESIGN §11.13's re-seed
// row, §19.10's close; owner decision 1612), so that what is lost is in the audit record whatever becomes of the device
// that sent the history. §19.10's close step reads repo/ of every repo and no person's content, so it needs no other
// right to say which came back in part.
//
//	named    before a version with absent content commits: what explains it, or its content, may still come, and a
//	         re-seed that is never ended leaves the ref named
//	cleared  once a look at the ref's losses finds none (reseed_absent.go), at the end of a re-seed or with a Signed
//	         EvsReseed or EvsMoved over its head. A look that finds one names the ref again
//	bound    64 refs. Past them lost_refs_more says so for good, and the refs after them are not named
//
// Each write is one transition of repo/ (repo_state.go), which changes nothing else of it, and none is made where
// repo/ says so already.

package evsservice

import (
	"bytes"
	"context"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Names the ref in repo/, or clears it.
func decideLostRef(refId sidecar.Id, lost bool) repoDecide {
	return func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
		refIds := read.Object.GetLostRefIds()
		at := slices.IndexFunc(refIds, func(named []byte) bool { return bytes.Equal(named, refId.Bytes()) })
		full := sidecar.EvsRepoLostRefMaxCount <= len(refIds)
		if (0 <= at) == lost || (lost && full && read.Object.GetLostRefsMore()) {
			return nil, nil
		}
		next := cloneEvsRepoObject(read.Object)
		switch {
		case !lost:
			next.LostRefIds = slices.Delete(next.LostRefIds, at, at+1)
		case full:
			next.LostRefsMore = true
		default:
			next.LostRefIds = append(next.LostRefIds, refId.Bytes())
		}
		return next, nil
	}
}

// Before a re-seeded push whose version has absent content commits, under the push's own grant. The ref's head does not
// tell whether repo/ names it: a look that found nothing lost cleared it.
func (self *pushAttempt) noteLostRef() error {
	if self.reseed == nil || len(self.reseed.absentBytes) == 0 {
		return nil
	}
	classify := func(ctx context.Context, objectByteCount int) context.Context { return ctx }
	read, err := transitionRepo(self.writeCtx, self.cluster, self.engine.repos, self.repoId, self.settings.RepoTransitionRetryCount, classify, decideLostRef(self.refId, true))
	if err == nil {
		self.reads.repo = read
	}
	return err
}

// Keeps in repo/ what a look found of the ref; false once the request has been answered.
func (self *EvsEngine) keepLostRef(request *EvsRequest, refId sidecar.Id, lost bool) bool {
	decide := decideLostRef(refId, lost)
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		request.Unavailable(nil)
		return false
	}
	if next, err := decide(read); err == nil && next == nil {
		return true
	}
	grant, ok := self.admitOne(request, WriteOperationOverwrite, sidecar.EvsRepoObjectMaxByteCount)
	if !ok {
		return false
	}
	defer grant.Close()
	classify := func(ctx context.Context, objectByteCount int) context.Context { return grant.Context() }
	if _, err := transitionRepo(request.Ctx, request.Cluster, self.repos, request.RepoId, self.settings.RepoTransitionRetryCount, classify, decide); err != nil {
		request.Unavailable(nil)
		return false
	}
	return true
}
