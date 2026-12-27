//go:build !sidecar_http

// §6.8's client on the connect legs: the resident's PushReset and PushHint frames from ControlId, which
// the dispatcher's source guard admits only over platform carriers (D-PROTO-8), fed to the machine in
// push_state.go. One PushClient serves one client generation's Subprotocol, keeping its versions in the
// network's store, so the next generation's starts from what this one applied.
//
// A frame that does not decode is a lost hint: the client resyncs. The resident's frames arrive on
// ControlId's one worker, in order, and a subscriber's callback runs there, so it must not block. A
// Community device's holder lanes (HolderLane, push_holder.go) feed the same machine and subscribers from
// its holders' evs/store hints streams.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// Subscribe on a Subprotocol no PushClient serves.
	ErrSidecarPushUnattached = errors.New("push: no client attached")
)

// What NewPushClient takes.
type PushClientEnv struct {
	// The generation's dispatcher, whose ControlId frames carry the resident's push.
	Subprotocol *Subprotocol
	// Where applied versions are kept (§6.8): the network's store.
	Store SidecarStore
	// GET /sidecar/sync/versions for a resync.
	Api *SidecarApi
	// nil takes the defaults.
	Settings *PushClientSettings
	// nil is real time.
	Clock Clock
	Log   Logger
	// head_alarm for a durable topic a versions page showed below the version held. nil drops it.
	Event SidecarEventFunction
	// Called at the end of each reset the resident sends, one of which follows each resident's start, and for a part of
	// one that was lost here, which may have been its end. It runs on the frames' worker or as a frame is received, so it
	// must not block. nil calls none.
	ResidentStarted func()
	// Called where api refuses a versions page's credential, a 401. It runs on the resync loop, so it must not block.
	// nil calls none: the platform tells a client it admits of a refused credential itself.
	Refused func()
}

// The resident's push for one generation. NewPushClient makes one, running. Safe for concurrent use.
type PushClient struct {
	subprotocol     *Subprotocol
	feed            *pushFeed
	residentStarted func()
	removes         []func()
}

// A running client on env.Subprotocol: it takes the dispatcher's PUSH_RESET and PUSH_HINT, answers
// Subprotocol.Subscribe, and resyncs at once, at each Resync and each SyncRefetchInterval.
func NewPushClient(ctx context.Context, env *PushClientEnv) (*PushClient, error) {
	if env == nil || env.Subprotocol == nil || env.Store == nil || env.Api == nil {
		return nil, fmt.Errorf("%w: a push client needs its Subprotocol, Store and Api", errInvalidSettings)
	}
	return newPushClient(ctx, env, env.Api.SyncVersions)
}

// NewPushClient with the versions route's function.
func newPushClient(ctx context.Context, env *PushClientEnv, versions pushVersionsFunction) (*PushClient, error) {
	settings := env.Settings
	if settings == nil {
		settings = DefaultPushClientSettings()
	}
	if env.Refused != nil {
		page := versions
		versions = func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
			response, err := page(ctx, cursor)
			var apiError *SidecarApiError
			if errors.As(err, &apiError) && apiError.Status == http.StatusUnauthorized {
				env.Refused()
			}
			return response, err
		}
	}
	feed, err := newPushFeed(ctx, settings, env.Store, env.Clock, env.Log, env.Event, versions)
	if err != nil {
		return nil, err
	}
	self := &PushClient{
		subprotocol:     env.Subprotocol,
		feed:            feed,
		residentStarted: env.ResidentStarted,
	}
	for _, registration := range []struct {
		messageType protocol.MessageType
		function    subprotocolDispatchFunction
	}{
		{messageType: protocol.MessageType_PUSH_RESET, function: self.dispatchReset},
		{messageType: protocol.MessageType_PUSH_HINT, function: self.dispatchHint},
	} {
		remove, err := env.Subprotocol.setMessageTypeDispatch(registration.messageType, registration.function)
		if err != nil {
			self.Close()
			return nil, err
		}
		self.removes = append(self.removes, remove)
	}
	if !env.Subprotocol.pushClient.CompareAndSwap(nil, self) {
		self.Close()
		return nil, fmt.Errorf("%w: a second push client on one Subprotocol", errInvalidSettings)
	}
	return self, nil
}

// Takes the client off its dispatcher, stops its resync loop and waits for accepted version writes.
func (self *PushClient) Close() {
	for _, remove := range self.removes {
		remove()
	}
	self.removes = nil
	self.subprotocol.pushClient.CompareAndSwap(self, nil)
	self.feed.close()
}

// Whether no durable topic is held in alarm (I-16). The state verified before the alarm stays in force, for §8's gates
// too: nothing of a lower one is taken (§6.8).
func (self *PushClient) Consistent() bool {
	return self.feed.consistent()
}

// See Subprotocol.Subscribe.
func (self *PushClient) Subscribe(topic string, callback PushNoticeFunction) (remove func(), err error) {
	return self.feed.subscribe(topic, callback)
}

// See pushFeed.subscribeFirst.
func (self *PushClient) subscribeFirst(topic string, callback PushNoticeFunction, reconnected func()) (remove func(), err error) {
	return self.feed.subscribeFirst(topic, callback, reconnected)
}

// The topic's owner verified its state at version: applied, and its alarm ended.
func (self *PushClient) Reconcile(topic string, version uint64) {
	self.feed.reconcile(topic, version)
}

// Asks for a versions refetch now: what the generation calls at each reconnect. A reconnect also ends a
// failed refetch's pending retry wait at once (§6.8).
func (self *PushClient) Resync() {
	self.feed.reconnect()
}

// Tells the client whether a person waits at it while no resident can push to it: versions pages then stand in
// for the hints, every PushClientSettings.UnhintedRefetchInterval (push_state.go). False until told.
func (self *PushClient) SetUnhinted(unhinted bool) {
	self.feed.setUnhinted(unhinted)
}

// Tells the client whether its resident can push to it. False until told, and told before SetUnhinted: the hints it
// brings need no page, and those of a time it did not come, which api may have forgotten since, do (push_state.go).
func (self *PushClient) SetReached(reached bool) {
	self.feed.setReached(reached)
}

// The version applied for topic, 0 when none.
func (self *PushClient) Version(topic string) uint64 {
	return self.feed.version(topic)
}

// One PushReset part from the resident.
func (self *PushClient) dispatchReset(ctx context.Context, message *subprotocolMessage) {
	part := &protocol.PushReset{}
	if err := proto.Unmarshal(message.envelope.Body, part); err != nil {
		self.lost(protocol.MessageType_PUSH_RESET)
		return
	}
	self.feed.applyResetPart(part)
	if part.Complete && self.residentStarted != nil {
		self.residentStarted()
	}
}

// One PushHint from the resident.
func (self *PushClient) dispatchHint(ctx context.Context, message *subprotocolMessage) {
	hint := &protocol.PushHint{}
	if err := proto.Unmarshal(message.envelope.Body, hint); err != nil {
		self.lost(protocol.MessageType_PUSH_HINT)
		return
	}
	self.feed.applyHint(hint)
}

// A frame of the resident's told nothing: the versions are asked for, and a reset's may have been the last of its run,
// which says that the client has a new resident, so that is told too, and at worst once too often. It does not block.
func (self *PushClient) lost(messageType protocol.MessageType) {
	self.feed.resync()
	if messageType == protocol.MessageType_PUSH_RESET && self.residentStarted != nil {
		self.residentStarted()
	}
}

// The push's queue had no place for a frame of messageType, as while a burst arrives and the versions of its first hints
// are being kept. The resident counts the frame as delivered, and the last of a burst leaves no gap in seq that a later
// one would show, so the client asks for the versions. Inline: it only counts the ask.
func (self *Subprotocol) notePushDropped(messageType protocol.MessageType) {
	if client := self.pushClient.Load(); client != nil {
		client.lost(messageType)
	}
}

// Calls callback with each notice for topic, an exact one of §6.8's registry or the family gkm: or
// evs:, through the PushClient serving this Subprotocol: a hint that raised it, or a resync notice that
// its state may have moved, either of which the subscriber answers by fetching over HTTPS. callback
// runs on the push's goroutine and must not block. ErrSidecarPushUnattached while no client serves it.
func (self *Subprotocol) Subscribe(topic string, callback PushNoticeFunction) (remove func(), err error) {
	client := self.pushClient.Load()
	if client == nil {
		return nil, ErrSidecarPushUnattached
	}
	return client.Subscribe(topic, callback)
}

// Subscribe, told of each notice before every subscriber that Subscribe added, and of each reconnect
// (pushFeed.subscribeFirst).
func (self *Subprotocol) subscribeFirst(topic string, callback PushNoticeFunction, reconnected func()) (remove func(), err error) {
	client := self.pushClient.Load()
	if client == nil {
		return nil, ErrSidecarPushUnattached
	}
	return client.subscribeFirst(topic, callback, reconnected)
}

// Subscribe for a component of a generation, whose push client may have applied the start's versions before the
// component attached: callback is first told of each of its topics that moved since the client began
// (pushFeed.subscribeCaughtUp).
func (self *Subprotocol) subscribeCaughtUp(topic string, callback PushNoticeFunction) (remove func(), err error) {
	client := self.pushClient.Load()
	if client == nil {
		return nil, ErrSidecarPushUnattached
	}
	return client.feed.subscribeCaughtUp(topic, callback)
}
