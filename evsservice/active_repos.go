// POST /evs/v1/active-repos: which of the repos a device names are in this store. A device of a network whose storage is
// moving here asks it at each start (STORE-MOVE), since a repo that is active here is here and any other is still on the
// device it comes from. The repos are named by the caller, who knows its network's from the log, and each is looked up
// only where the caller's network holds it.
package evsservice

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	evsActiveReposRequestMaxByteCount = 16 * 1024
	// Reads of repo/ that one request issues at once.
	evsActiveReposReadCount = 16
)

func (self *EvsEngine) activeReposRoutes() []*EvsRoute {
	return []*EvsRoute{
		{
			Method:  http.MethodPost,
			Pattern: evsRoutePrefix + "active-repos",
			Name:    "POST /evs/v1/active-repos",
			Serve:   self.serveActiveRepos,
		},
	}
}

func (self *EvsEngine) serveActiveRepos(request *EvsRequest) {
	body := &protocol.EvsActiveReposRequest{}
	if !request.ReadMessage(body, evsActiveReposRequestMaxByteCount) {
		return
	}
	if len(body.GetRepoIds()) == 0 || sidecar.EvsActiveReposMaxCount < len(body.GetRepoIds()) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	repoIds := []sidecar.Id{}
	for _, idBytes := range body.GetRepoIds() {
		repoId, err := sidecar.IdFromBytes(idBytes)
		if err != nil || repoId == (sidecar.Id{}) {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		switch _, answer := self.deps.AuthState.Repo(request.Principal, repoId); answer {
		case EvsAuthAllowed:
			repoIds = append(repoIds, repoId)
		case EvsAuthDenied:
			// no repo of the caller's network
		default:
			request.Unavailable(nil)
			return
		}
	}
	served := make([]bool, len(repoIds))
	readErrs := make([]error, len(repoIds))
	slots := make(chan struct{}, evsActiveReposReadCount)
	var group sync.WaitGroup
	for i, repoId := range repoIds {
		slots <- struct{}{}
		group.Add(1)
		go func() {
			defer group.Done()
			defer func() { <-slots }()
			served[i], readErrs[i] = self.repoServed(request.Ctx, repoId)
		}()
	}
	group.Wait()
	reply := &protocol.EvsActiveReposReply{}
	for i, repoId := range repoIds {
		if readErrs[i] != nil {
			// a repo left out would read as one that isn't here
			request.Unavailable(nil)
			return
		}
		if served[i] {
			reply.RepoIds = append(reply.RepoIds, repoId.Bytes())
		}
	}
	request.Reply(reply)
}

// Whether the repo is in this store. One without a place or without repo/ isn't.
func (self *EvsEngine) repoServed(ctx context.Context, repoId sidecar.Id) (bool, error) {
	cluster, _, err := self.places.Cluster(ctx, repoId)
	if errors.Is(err, sidecar.ErrEvsRepoNotPlaced) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	read, err := self.repos.Read(ctx, cluster, repoId)
	if errors.Is(err, sidecar.ErrEvsRepoNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return sidecar.EvsRepoServed(read.Object), nil
}
