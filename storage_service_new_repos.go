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
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The most that a request for a new repo holds. Neither kind has a body today.
	storageNewRepoRequestMaxByteCount = 64 * 1024
	// The most that one takes in the store, the read of its body aside.
	storageNewRepoTimeout = 30 * time.Second
)

type storageNewRepos struct {
	stateLock sync.Mutex
	closed    bool
	// the requests that went on to the engine and could bring a new repo into use, and what closes once there are none
	admittedCount int
	drained       chan struct{}
}

// Counts a request that goes on to the engine, unless the store takes no new repo.
func (self *storageNewRepos) admit() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.admittedCount += 1
	return true
}

func (self *storageNewRepos) leave() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.admittedCount -= 1
	if self.admittedCount == 0 && self.drained != nil {
		close(self.drained)
		self.drained = nil
	}
}

// Takes nobody in from now on, and answers what closes once those before are gone, nil for none.
func (self *storageNewRepos) close() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	if self.admittedCount == 0 {
		return nil
	}
	if self.drained == nil {
		self.drained = make(chan struct{})
	}
	return self.drained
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

// Answers a request for a new repo where the store takes none. admitted is the request that goes on to the engine, nil for
// one that is answered, and leave ends it. Its body is read before it counts, and its time is bounded from then on, so a
// slow device holds up neither the store's end nor anybody else's repo.
func (self *StorageService) admitNewRepo(writer http.ResponseWriter, request *http.Request) (admitted *http.Request, leave func()) {
	repoId, isNew := storageRequestNewRepo(request)
	if !isNew {
		return request, func() {}
	}
	if request.Body != nil {
		body, err := io.ReadAll(io.LimitReader(request.Body, storageNewRepoRequestMaxByteCount+1))
		if err != nil || storageNewRepoRequestMaxByteCount < len(body) {
			http.Error(writer, "the request can't be read", http.StatusBadRequest)
			return nil, nil
		}
		request = request.WithContext(request.Context())
		request.Body = io.NopCloser(bytes.NewReader(body))
	}
	if self.newRepos.admit() {
		ctx, cancel := context.WithTimeout(request.Context(), storageNewRepoTimeout)
		return request.WithContext(ctx), func() {
			cancel()
			self.newRepos.leave()
		}
	}
	cluster, err := self.backend.BlobStore().FirstCluster()
	var object *protocol.EvsRepoObject
	if err == nil {
		object, _, err = ReadEvsRepoObject(request.Context(), cluster, repoId)
	}
	switch {
	case err != nil && !errors.Is(err, ErrEvsRepoNotFound):
		http.Error(writer, "the store can't read the repo", http.StatusServiceUnavailable)
		return nil, nil
	case object.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE, object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVING:
		return request, func() {}
	}
	code := protocol.EvsRefusalCode_EVS_REFUSAL_MOVED
	status, _ := EvsRefusalStatus(code)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsRefusalReply{
		Code: code, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED,
	})
	if err != nil {
		http.Error(writer, "the store takes no new repos", http.StatusServiceUnavailable)
		return nil, nil
	}
	writer.Header().Set("Content-Type", evsHttpContentType)
	writer.WriteHeader(status)
	writer.Write(body)
	return nil, nil
}

// Has the store take no new repo from now on, and waits for those that are being answered. The caller has written it to
// storage.state, and an error leaves the store closed to new ones: the next call waits for what is left.
func (self *StorageService) CloseToNewRepos(ctx context.Context) error {
	drained := self.newRepos.close()
	if drained == nil {
		return ctx.Err()
	}
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
