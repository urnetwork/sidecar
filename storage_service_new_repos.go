//go:build !sidecar_http && !ios_extension

// The end of new repos in a store whose storage moves to the hosted store (storage_upgrade_run.go). Once every repo that
// was here moved, the store takes no other one, so that the last look at what is still here stays true. storage.state
// names the store it is said of, and a restart says it again before anybody reaches the store.
//
//	create    refused as moved, with the hosted store as where to go. A repo that the store holds in use answers as ever,
//	          and so does a create whose repo opened just before
//	activate  refused alike for a repo that isn't in use here yet, so one that was being made here is made there

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

type storageNewRepos struct {
	// held for reading by each request that could bring a new repo into use
	stateLock sync.RWMutex
	closed    bool
}

// The repo that a request would make or bring into use, false for every other request.
func storageRequestNewRepo(request *http.Request) (Id, bool) {
	rest, ok := strings.CutPrefix(request.URL.Path, "/evs/v1/repos/")
	if !ok {
		return Id{}, false
	}
	switch request.Method {
	case http.MethodPut:
	case http.MethodPost:
		if rest, ok = strings.CutSuffix(rest, "/activate"); !ok {
			return Id{}, false
		}
	default:
		return Id{}, false
	}
	idBytes, err := hex.DecodeString(rest)
	if err != nil {
		return Id{}, false
	}
	repoId, err := IdFromBytes(idBytes)
	return repoId, err == nil
}

// Answers a request for a new repo where the store takes none. leave ends one that goes on to its engine.
func (self *StorageService) admitNewRepo(writer http.ResponseWriter, request *http.Request) (leave func(), ok bool) {
	repoId, isNew := storageRequestNewRepo(request)
	if !isNew {
		return func() {}, true
	}
	self.newRepos.stateLock.RLock()
	if !self.newRepos.closed {
		return self.newRepos.stateLock.RUnlock, true
	}
	self.newRepos.stateLock.RUnlock()
	cluster, err := self.backend.BlobStore().FirstCluster()
	var object *protocol.EvsRepoObject
	if err == nil {
		object, _, err = ReadEvsRepoObject(request.Context(), cluster, repoId)
	}
	switch {
	case err != nil && !errors.Is(err, ErrEvsRepoNotFound):
		http.Error(writer, "the store can't read the repo", http.StatusServiceUnavailable)
		return nil, false
	case object.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE, object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVING:
		return func() {}, true
	}
	code := protocol.EvsRefusalCode_EVS_REFUSAL_MOVED
	status, _ := EvsRefusalStatus(code)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsRefusalReply{
		Code: code, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED,
	})
	if err != nil {
		http.Error(writer, "the store takes no new repos", http.StatusServiceUnavailable)
		return nil, false
	}
	writer.Header().Set("Content-Type", evsHttpContentType)
	writer.WriteHeader(status)
	writer.Write(body)
	return nil, false
}

// Has the store take no new repo from now on, once those that are being answered have been. The caller has written it to
// storage.state.
func (self *StorageService) CloseToNewRepos(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	self.newRepos.stateLock.Lock()
	defer self.newRepos.stateLock.Unlock()
	self.newRepos.closed = true
	return nil
}

// Closes a store that opens to new repos where storage.state says so of it.
func (self *storageComponent) openNewRepos(ctx context.Context, service *StorageService) error {
	record, err := self.sidecar.storageStateRecord()
	if err != nil || len(record.NewReposAtHosted) == 0 {
		return err
	}
	genesisSha256, _, begun, err := service.ownGenesis(ctx)
	if err != nil {
		return err
	}
	if !begun || !bytes.Equal(genesisSha256[:], record.NewReposAtHosted) {
		return nil
	}
	return service.CloseToNewRepos(ctx)
}
