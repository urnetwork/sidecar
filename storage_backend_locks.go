//go:build !sidecar_http && !sidecar_page && !ios_extension

// The locks that put a store's requests in order (§11.13.1's backend row). A write has its key to itself, and reads of a
// key share it. A list shares with every read, waits for the writes under its scope, and holds back new ones. One process
// holds a store, so these locks are enough for §19.6's settle rule: a write keeps its key until it has landed or never
// will, and no later request on that key is served before then.
//
// Requests that conflict are served in the order they came, so none waits forever. A request holds one lock at a time, so
// no two can wait for each other. Safe for concurrent use.

package sidecar

import (
	"slices"
	"strings"
	"sync"
)

// What a request asks of its key.
type storageLockMode int

const (
	// a read of one key
	storageLockShared storageLockMode = iota + 1
	// a write of one key
	storageLockExclusive
	// a LIST of every key under a scope, which is empty or ends in '/'
	storageLockList
)

// One request's lock, waiting or held.
type storageLockRequest struct {
	mode storageLockMode
	// the key, or a LIST's scope
	key string
	// when it came, against the others
	sequence uint64
	isHeld   bool
	// closes once the lock is held, for one that had to wait
	held chan struct{}
}

// Every request of one store.
type storageLocks struct {
	stateLock    sync.Mutex
	lastSequence uint64
	// the reads and writes of each key, in the order they came
	keyRequests map[string][]*storageLockRequest
	// the writes of every key
	exclusiveRequests map[*storageLockRequest]bool
	// the LISTs, in the order they came
	listRequests []*storageLockRequest
}

// No request yet.
func newStorageLocks() *storageLocks {
	return &storageLocks{
		keyRequests:       map[string][]*storageLockRequest{},
		exclusiveRequests: map[*storageLockRequest]bool{},
	}
}

// Asks for a lock. It is held when this returns, or its held channel closes once it is. The caller releases it either
// way, a wait it gave up among them.
func (self *storageLocks) request(mode storageLockMode, key string) (request *storageLockRequest, isHeld bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastSequence += 1
	request = &storageLockRequest{
		mode:     mode,
		key:      key,
		sequence: self.lastSequence,
		held:     make(chan struct{}),
	}
	switch mode {
	case storageLockList:
		self.listRequests = append(self.listRequests, request)
	default:
		self.keyRequests[key] = append(self.keyRequests[key], request)
		if mode == storageLockExclusive {
			self.exclusiveRequests[request] = true
		}
	}
	self.grantWithLock(request)
	return request, request.isHeld
}

// Gives up a lock, held or still waited for, and grants what it kept waiting.
func (self *storageLocks) release(request *storageLockRequest) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	isRequest := func(other *storageLockRequest) bool { return other == request }
	if request.mode == storageLockList {
		self.listRequests = slices.DeleteFunc(self.listRequests, isRequest)
		for exclusive := range self.exclusiveRequests {
			if strings.HasPrefix(exclusive.key, request.key) {
				self.grantWithLock(exclusive)
			}
		}
		return
	}
	remaining := slices.DeleteFunc(self.keyRequests[request.key], isRequest)
	if len(remaining) == 0 {
		delete(self.keyRequests, request.key)
	} else {
		self.keyRequests[request.key] = remaining
	}
	for _, other := range remaining {
		self.grantWithLock(other)
	}
	if request.mode == storageLockExclusive {
		delete(self.exclusiveRequests, request)
		for _, list := range self.listRequests {
			if strings.HasPrefix(request.key, list.key) {
				self.grantWithLock(list)
			}
		}
	}
}

// Holds the lock if nothing that came before it conflicts with it.
func (self *storageLocks) grantWithLock(request *storageLockRequest) {
	if request.isHeld {
		return
	}
	before := func(other *storageLockRequest) bool { return other.sequence < request.sequence }
	switch request.mode {
	case storageLockList:
		for exclusive := range self.exclusiveRequests {
			if before(exclusive) && strings.HasPrefix(exclusive.key, request.key) {
				return
			}
		}
	default:
		for _, other := range self.keyRequests[request.key] {
			if !before(other) {
				break
			}
			if request.mode == storageLockExclusive || other.mode == storageLockExclusive {
				return
			}
		}
		if request.mode == storageLockExclusive {
			for _, list := range self.listRequests {
				if before(list) && strings.HasPrefix(request.key, list.key) {
					return
				}
			}
		}
	}
	request.isHeld = true
	close(request.held)
}
