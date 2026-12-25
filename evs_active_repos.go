//go:build !ios_extension

package sidecar

import (
	"context"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

// The repos that one POST /evs/v1/active-repos names at most.
const EvsActiveReposMaxCount = 256

// Which of the network's repos the store serves (POST /evs/v1/active-repos): those that were activated there and
// haven't moved away. The call presents a read of readableId, a repo that this device reads.
func (self *evsHttp) activeRepos(ctx context.Context, readableId Id, repoIds []Id) (map[Id]bool, error) {
	active := map[Id]bool{}
	for start := 0; start < len(repoIds); start += EvsActiveReposMaxCount {
		request := &protocol.EvsActiveReposRequest{}
		asked := map[Id]bool{}
		for _, repoId := range repoIds[start:min(len(repoIds), start+EvsActiveReposMaxCount)] {
			request.RepoIds = append(request.RepoIds, repoId.Bytes())
			asked[repoId] = true
		}
		reply := &protocol.EvsActiveReposReply{}
		call := &evsCall{
			route: "POST /evs/v1/active-repos", method: http.MethodPost, path: "/evs/v1/active-repos",
			repoId: readableId, role: evsScopeRead, body: request, retry: true,
		}
		if err := self.callMessage(ctx, call, reply); err != nil {
			return nil, err
		}
		for _, idBytes := range reply.GetRepoIds() {
			repoId, err := IdFromBytes(idBytes)
			if err != nil || !asked[repoId] {
				return nil, fmt.Errorf("%w: %s: a repo that was not asked for", ErrEvsReplyInvalid, call.route)
			}
			active[repoId] = true
		}
	}
	return active, nil
}
