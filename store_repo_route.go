package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// Which repos of a store at home are with the hosted store by now, while the network's storage moves there
// (storage_upgrade_route.go). An endpoint without one keeps every call.
type storageRepoRoute interface {
	// Whether this device can tell its repos apart, by the network's log or by what it kept of a move. One that can't
	// follows a store's answer as a whole.
	follows() bool
	// Asks the hosted store in the background where that is due.
	wake()
	// Whether the repo is with the hosted store, as far as this device knows.
	has(repoId Id) bool
	// Whether any repo is.
	any() bool
	// Whether the repo is with the hosted store after all, by the error that a call about it got at home.
	left(ctx context.Context, repoId Id, err error) bool
	// Asks the hosted store about every repo, once home was silent.
	ask(ctx context.Context)
	// Takes out a repo that home served while the hosted store didn't.
	remove(repoId Id)
	// Whether err, the hosted store's own answer, says that the storage went on from there to a device.
	wentOn(err error) bool
	// The hosted store's endpoints.
	hostedEvs() (StorageEndpoint, error)
	hostedGkm() (StorageEndpoint, error)
}

// How often repos came to the hosted store while the network's storage moves there. The zero value is ready. Safe for
// concurrent use.
type storageReposCame struct {
	stateLock sync.Mutex
	count     int
	// Closes at the next one, nil while nobody waits.
	changed chan struct{}
}

// Repos came.
func (self *storageReposCame) add() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.count += 1
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
}

// The count, and a channel that closes at the next one.
func (self *storageReposCame) get() (count int, changed <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return self.count, self.changed
}

// Sends one repo's call where the repo is. Where that isn't known the store at home is asked first. A store never takes a
// write for a repo that is in the other one, so a list that is behind costs a second request and nothing else.
func sendByRepo[T any](ctx context.Context, route storageRepoRoute, repoId Id, send func(hosted bool) (T, error)) (T, error) {
	route.wake()
	if !route.has(repoId) {
		answer, err := send(false)
		if err == nil || !route.left(ctx, repoId, err) {
			return answer, err
		}
		return send(true)
	}
	answer, err := send(true)
	if !evsRepoElsewhere(err) {
		return answer, err
	}
	homeAnswer, homeErr := send(false)
	if evsRepoElsewhere(homeErr) || storeSilent(homeErr) || IsEvsRefusal(homeErr, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		return answer, err
	}
	route.remove(repoId)
	return homeAnswer, homeErr
}

// Whether evs refused a call because the repo isn't in that store: it moved away, or is on its way there.
func evsRepoElsewhere(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}

// Whether err is no answer of the store at all.
func storeSilent(err error) bool {
	if _, offline := EvsHolderOfflineOf(err); offline {
		return true
	}
	var failure storeTransportFailure
	return errors.As(err, &failure)
}

// Whether gkm refused a call about a repo as it does for one that moved away: it names no reason.
func gkmRepoRefused(err error) bool {
	return IsGkmStatus(err, http.StatusForbidden) || IsGkmStatus(err, http.StatusNotFound)
}
