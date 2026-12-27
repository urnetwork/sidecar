//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"net/http"
	"strings"
	"sync"
)

// Whether a store takes writes while its storage is merged into the hosted store (storage_merge_home.go): every request
// that writes passes here, the holder's own too. A refused one gets the plain 503 of a store that can't be reached, so
// whoever sent it keeps the write and sends it again, or hands it over at the hosted store.
type storageWriteGate struct {
	stateLock sync.Mutex
	// closed by the judgement, for as long as it stands
	held bool
	// the store's own log stopped for good, so it answers an append itself, with where it went
	logStopped bool
	// the change-over's own closings, which end with it
	closings int
	writes   int
	// closed once no write is under way, nil while nobody waits for that
	idle chan struct{}
}

// Lets a write in, false where the store takes none. leave ends it. toLog is an append to the store's log.
func (self *storageWriteGate) enter(toLog bool) (leave func(), ok bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.closings || self.held && !(toLog && self.logStopped) {
		return nil, false
	}
	self.writes += 1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.writes -= 1
		if self.writes == 0 && self.idle != nil {
			close(self.idle)
			self.idle = nil
		}
	}, true
}

// Sets what the judgement says. Writes under way end by themselves: a home that was in use until now has settled them
// in the change-over, and one that a disk from a backup brought back sends them nowhere else.
func (self *storageWriteGate) judge(held bool, logStopped bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held, self.logStopped = held, logStopped
}

// Whether the judgement keeps writes out.
func (self *storageWriteGate) isHeld() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held
}

// Closes the store to writes for the change-over and waits until none is under way. open ends the closing; the
// judgement's own stands beside it. A ctx that ends first opens it again.
func (self *storageWriteGate) close(ctx context.Context) (open func(), err error) {
	self.stateLock.Lock()
	self.closings += 1
	var idle chan struct{}
	if 0 < self.writes {
		if self.idle == nil {
			self.idle = make(chan struct{})
		}
		idle = self.idle
	}
	self.stateLock.Unlock()
	open = sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closings -= 1
	})
	if idle != nil {
		select {
		case <-idle:
		case <-ctx.Done():
			open()
			return nil, ctx.Err()
		}
	}
	return open, nil
}

// Whether a request writes into the store: every method but GET and HEAD, except the POSTs that only read.
func storageRequestWrites(request *http.Request) bool {
	switch request.Method {
	case http.MethodGet, http.MethodHead:
		return false
	case http.MethodPost:
		path := request.URL.Path
		if strings.HasPrefix(path, "/evs/v1/repos/") && (strings.HasSuffix(path, "/read") || strings.HasSuffix(path, "/drops/preview")) {
			return false
		}
		return path != "/gkm/reader-keys" && path != "/evs/v1/subscriptions"
	}
	return true
}

// The gate's answer for a request: leave ends one that was let in. The merge's own calls pass, since they alone close
// this store's repos and free them.
func (self *StorageService) admitWrite(peer *StoragePeer, request *http.Request) (leave func(), ok bool) {
	if peer.InProcess && peer.mover || !storageRequestWrites(request) {
		return func() {}, true
	}
	return self.writes.enter(strings.HasPrefix(request.URL.Path, "/network/config/"))
}
