//go:build !sidecar_http

// The platform's listing of this device's client key, put back when the platform loses it. A client publishes its key
// once, as it starts, and the platform keeps a key with no signed history in Redis alone
// (server/model/network_client_key_model.go), so a lost Redis takes the key of every connected client with it. A peer
// cannot check an identity proof without it: each device this one has no session with yet then finds no way to it, its
// dial ending "socket has no listener", until the app starts again (WEB-4).
//
// The platform makes a client's resident again after such a loss, and a reset follows each resident's start (§6.8). So
// at every reset the device reads whether its own key is still listed, both halves, and publishes it again when it is
// not. The key never changes here, only its listing does.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"

	"github.com/urnetwork/connect"
)

// What a listing needs of the client's key: *connect.ClientKeyManager, or a test's. Safe for concurrent use.
type clientKeyPublisher interface {
	PublicKey() ed25519.PublicKey
	Seed() []byte
	// The key of seed, published until the platform takes it.
	SetSeed(seed []byte) error
	// Waits until the platform took the newest publication.
	WaitForPublication(ctx context.Context) error
}

// One generation's watch on its key's listing. newClientKeyListing makes one, which run keeps until its ctx ends.
type clientKeyListing struct {
	keys clientKeyPublisher
	// The platform's answer for this client: GET /key/<client_id>.
	read func() (*connect.GetClientKeyResult, error)
	// Whether the client publishes a post-quantum key beside its key.
	postQuantum bool
	log         Logger
	// Holds one look that is due; more resets before it runs ask the same.
	due  chan struct{}
	done chan struct{}
}

// A listing that has read nothing yet: read asks for the keys the platform serves for this client.
func newClientKeyListing(keys clientKeyPublisher, postQuantum bool, log Logger, read func() (*connect.GetClientKeyResult, error)) *clientKeyListing {
	return &clientKeyListing{
		keys:        keys,
		read:        read,
		postQuantum: postQuantum,
		log:         log,
		due:         make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
}

// The client has a new resident. Called on its frames' worker, so it does not block.
func (self *clientKeyListing) residentStarted() {
	select {
	case self.due <- struct{}{}:
	default:
	}
}

// Looks at each new resident until ctx ends.
func (self *clientKeyListing) run(ctx context.Context) {
	defer close(self.done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.due:
		}
		republished, err := self.restore(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			self.log.Warningf("[sidecar]the client key was not published again: %s\n", err)
		case republished:
			self.log.Infof("[sidecar]the platform did not show this device's client key; it is published again\n")
		}
	}
}

// Publishes the key again unless the platform lists it whole. Whether it did. No answer reads as no listing: publishing
// replaces the listing with the same key, and is retried until the platform takes it.
func (self *clientKeyListing) restore(ctx context.Context) (republished bool, err error) {
	// the start's own publication, or the last one here, may still be on its way
	if err := self.keys.WaitForPublication(ctx); err != nil {
		return false, err
	}
	listed, err := self.read()
	if err == nil && listed != nil && bytes.Equal(listed.PublicKey, self.keys.PublicKey()) && (listed.PostQuantumKey != nil || !self.postQuantum) {
		return false, nil
	}
	seed := self.keys.Seed()
	defer clear(seed)
	testHookSecret("ClientKey", seed)
	return true, self.keys.SetSeed(seed)
}
