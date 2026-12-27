//go:build !sidecar_http && !ios_extension

// What a store at home leaves to the hosted store while the network's storage moves there: a repo that is in use there is
// there, whatever the disk here says. The two agree unless this disk is from a backup, or the opening there had no answer
// here. So the store asks once after it opens, before it serves anybody but its own device by the log it reads there.
//
//	evs    a request that names such a repo is answered as moved, with the hosted store as where to go
//	gkm    nobody holds a right on it here
//	mover  the move's own calls pass: it compares what is here with what is there, and frees it only then
//
// Nothing of it is written: the move marks each repo once it compared equal (storageUpgradeRun.meetOpened).

package sidecar

import (
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Asks the hosted store which of the network's repos it has in use, unless that was answered since the store opened.
func (self *StorageService) askMovedRepos(ctx context.Context, state *ConfigState) error {
	if self.hostedRepos == nil || self.movedRepos.Load() != nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	configRepoId, ok := acl.ConfigRepoId()
	if !ok {
		return nil
	}
	moved, err := self.hostedRepos(ctx, configRepoId, acl.RepoIds())
	if err != nil {
		return err
	}
	self.movedRepos.Store(&moved)
	return nil
}

// The repos that peer finds at the hosted store alone, nil for none.
func (self *StorageService) movedReposFor(peer *StoragePeer) map[Id]bool {
	moved := self.movedRepos.Load()
	if moved == nil || !self.logAtHosted.Load() || peer.InProcess && peer.mover {
		return nil
	}
	return *moved
}

// Answers a request about a repo that is with the hosted store. False for every other one.
func (self *StorageService) answerMovedRepo(writer http.ResponseWriter, peer *StoragePeer, request *http.Request) bool {
	moved := self.movedReposFor(peer)
	if len(moved) == 0 {
		return false
	}
	rest, ok := strings.CutPrefix(request.URL.Path, "/evs/v1/repos/")
	if !ok {
		return false
	}
	idText, _, _ := strings.Cut(rest, "/")
	idBytes, err := hex.DecodeString(idText)
	if err != nil {
		return false
	}
	repoId, err := IdFromBytes(idBytes)
	if err != nil || !moved[repoId] {
		return false
	}
	writeStorageMovedToHosted(writer)
	return true
}

// evs's answer for a repo that is with the hosted store.
func writeStorageMovedToHosted(writer http.ResponseWriter) {
	code := protocol.EvsRefusalCode_EVS_REFUSAL_MOVED
	status, _ := EvsRefusalStatus(code)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsRefusalReply{
		Code: code, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED,
	})
	if err != nil {
		http.Error(writer, "the repo is with the hosted store", http.StatusServiceUnavailable)
		return
	}
	writer.Header().Set("Content-Type", evsHttpContentType)
	writer.WriteHeader(status)
	writer.Write(body)
}

// scopes without those on moved repos.
func storageScopesWithout(scopes []string, moved map[Id]bool) []string {
	if len(moved) == 0 {
		return scopes
	}
	return slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool {
		repoId, _, ok := parseAclExchangeRepoScope(scope)
		return ok && moved[repoId]
	})
}
