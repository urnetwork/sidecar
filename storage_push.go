//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store's ServiceHost.Push (§11.13.1's hints row, D-EVS-74; §6.8's local stores, D-PROTO-24): a Community
// store belongs to no owning service, so its holder sends its own hints, the topics, kinds and bytes hosted evs and
// gkm would write and its log's `team` positions, to each subscriber's open hints stream on `evs/store` (§9.9).
// StorageHintRouter keeps, in memory, what pushservice's hint script keeps in Redis per client, and fans each hint out
// to the client's streams:
//
//	table     per client, each topic's newest version, as {scp_<C>}ver holds it: a hint raises it and never lowers
//	          it, a clock topic (PushTopicRaisesClock) not above it is raised one past it, and any other carries the
//	          version stored, so a client never takes a hint below what it holds (hint_script.go's order); every hint
//	          goes out with the version the table then holds, as the script's XADD carries it
//	streams   a stream opened for an admitted peer (OpenStream) starts with a reset, the client's table as PushReset
//	          parts of at most ResetPartVersionMaxCount versions under one epoch, the last complete, then carries each
//	          later hint in order, its seq one past the last the stream sent, so the client's machine (push_state.go)
//	          takes every one; a stream that falls StreamQueueMaxCount hints behind ends with
//	          ErrStorageHintStreamReset, and its client opens another and starts again from a reset, a holder that
//	          must reset closing the stream (a reading, STORAGE-814.md section 7)
//	sidecars  HintSidecars, which gkm and the log's sequencer call (§7.9's rows name sidecar_ids), reaches each
//	          sidecar's current client, the one its newest stream named; a sidecar no stream has named is lost,
//	          counted, and its hourly resync covers it, as the hosted host's unresolved hint is
//
// At M2 every stream is in process, the holder's own sidecar's (§11.13.1's socket row); storage-socket-hints carries
// the same streams over `evs/store`'s kind 2 at M5, framed as the frames Next gives, and a sleeping phone's wake
// through POST /sidecar/hint is storage-hints-wake's, at M8. Hints are lossy state sync, never a mailbox: nothing here
// waits on a stream, and a stream's consumer that falls behind costs its client a reset. A hint carries ids, kinds
// and versions, never content (R-PROTO-8), at most HintMaxByteCount of it.
//
// The barriers storage_push.hint.before and .after sit around each call's table raise and fan-out, keyed by topic, the
// linearization point a fault schedule orders a hint at. Safe for concurrent use. Lock order: the router's, then a
// stream's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// The router's tunables. HintMaxByteCount and ResetPartVersionMaxCount are §6.8's wire limits, the values
// pushservice's PushFormatSettings carries for the hosted writer, which the root cannot import.
type StorageHintRouterSettings struct {
	// The most a hint's bytes hold: §6.8's 256 B. A larger hint is the caller's bug, refused. Positive.
	HintMaxByteCount int
	// The most versions one PushReset part carries: §6.8's 48. Non-positive reads as 1.
	ResetPartVersionMaxCount int
	// The most topics one client's table keeps: 65,536, PushClientSettings.MaxTopicCount's, the most a client
	// tracks. A topic past it still goes out to the client's streams and is not kept for its next reset, which its
	// resync covers. Positive.
	ClientTopicMaxCount int
	// The most clients the table keeps: 4,096, past every device and agent a Community store serves. Past it the
	// client hinted longest ago with no open stream is forgotten, and its next stream starts from an empty reset.
	// Positive.
	ClientMaxCount int
	// The most hints one stream holds unsent: 1,024, which an in-process consumer never nears. Past it the stream
	// ends with ErrStorageHintStreamReset. Positive.
	StreamQueueMaxCount int
}

// The defaults: §6.8's limits, and bounds a phone's memory holds.
func DefaultStorageHintRouterSettings() *StorageHintRouterSettings {
	return &StorageHintRouterSettings{
		HintMaxByteCount:         256,
		ResetPartVersionMaxCount: 48,
		ClientTopicMaxCount:      64 * 1024,
		ClientMaxCount:           4 * 1024,
		StreamQueueMaxCount:      1024,
	}
}

var (
	// A hint whose topic §6.8's registry does not hold, whose version is 0, or whose bytes pass HintMaxByteCount.
	ErrStorageHintInvalid = errors.New("storage hint invalid")
	// The stream fell too far behind, or the router dropped it: its client opens another, which starts from a reset.
	ErrStorageHintStreamReset = errors.New("storage hint stream reset")
	// The stream's consumer closed it.
	ErrStorageHintStreamClosed = errors.New("storage hint stream closed")
)

// One client's table and its open streams.
type storageHintClient struct {
	topicVersions map[string]uint64
	streams       map[*StorageHintStream]bool
	// the router's tick when a hint last reached it, for the table's bound
	touchedTick uint64
}

// What the router has counted.
type StorageHintRouterStats struct {
	// Hints fanned out, one per client reached.
	HintCount uint64
	// HintSidecars' hints for a sidecar no stream had named.
	UnresolvedCount uint64
	// Streams ended for falling behind.
	ResetCount uint64
}

// See the file header.
type StorageHintRouter struct {
	settings *StorageHintRouterSettings

	stateLock sync.Mutex
	clients   map[Id]*storageHintClient
	// each sidecar's newest stream's client
	sidecarClientIds map[Id]Id
	// the newest reset run's epoch
	epoch uint64
	tick  uint64
	stats StorageHintRouterStats
}

var _ Push = (*StorageHintRouter)(nil)

// A router with nothing in its table. settings may be nil for the defaults.
func NewStorageHintRouter(settings *StorageHintRouterSettings) *StorageHintRouter {
	if settings == nil {
		settings = DefaultStorageHintRouterSettings()
	}
	return &StorageHintRouter{
		settings:         settings,
		clients:          map[Id]*storageHintClient{},
		sidecarClientIds: map[Id]Id{},
	}
}

// Whether hint is one a stream may carry: a registry topic, a version above 0, its bytes within HintMaxByteCount.
func (self *StorageHintRouter) checkHint(hint *ClientHint) error {
	if hint == nil || PushTopicClassOf(hint.Topic) == PushTopicUnknown || hint.Version == 0 {
		return ErrStorageHintInvalid
	}
	if self.settings.HintMaxByteCount < len(hint.Body) {
		return fmt.Errorf("%w: %d bytes past %d", ErrStorageHintInvalid, len(hint.Body), self.settings.HintMaxByteCount)
	}
	return nil
}

// See Push and the file header. In memory, so no client's hint fails once the hint is valid.
func (self *StorageHintRouter) Hint(ctx context.Context, clientIds []connect.Id, hint *ClientHint) error {
	if err := self.checkHint(hint); err != nil {
		return err
	}
	testHookBarrier("storage_push.hint.before", hint.Topic)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, clientId := range clientIds {
			self.hintClientWithLock(Id(clientId), hint)
		}
	}()
	testHookBarrier("storage_push.hint.after", hint.Topic)
	return nil
}

// See Push and the file header: each sidecar's current client, the one its newest stream named.
func (self *StorageHintRouter) HintSidecars(ctx context.Context, sidecarIds []connect.Id, hint *ClientHint) error {
	if err := self.checkHint(hint); err != nil {
		return err
	}
	testHookBarrier("storage_push.hint.before", hint.Topic)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, sidecarId := range sidecarIds {
			clientId, ok := self.sidecarClientIds[Id(sidecarId)]
			if !ok {
				self.stats.UnresolvedCount += 1
				continue
			}
			self.hintClientWithLock(clientId, hint)
		}
	}()
	testHookBarrier("storage_push.hint.after", hint.Topic)
	return nil
}

// The client's table, made when the router keeps none, forgetting the client hinted longest ago with no open stream
// past ClientMaxCount. nil when every client kept has a stream open, and none can be forgotten.
func (self *StorageHintRouter) clientWithLock(clientId Id) *storageHintClient {
	if client, ok := self.clients[clientId]; ok {
		return client
	}
	if self.settings.ClientMaxCount <= len(self.clients) {
		var oldestId Id
		var oldest *storageHintClient
		for id, client := range self.clients {
			if len(client.streams) == 0 && (oldest == nil || client.touchedTick < oldest.touchedTick) {
				oldestId, oldest = id, client
			}
		}
		if oldest == nil {
			return nil
		}
		delete(self.clients, oldestId)
		maps.DeleteFunc(self.sidecarClientIds, func(sidecarId Id, id Id) bool { return id == oldestId })
	}
	client := &storageHintClient{topicVersions: map[string]uint64{}, streams: map[*StorageHintStream]bool{}}
	self.clients[clientId] = client
	return client
}

// The script's order for one client (hint_script.go): raise, or raise a clock past, or carry the stored version;
// then every open stream of the client takes the hint at the version the table holds.
func (self *StorageHintRouter) hintClientWithLock(clientId Id, hint *ClientHint) {
	client := self.clientWithLock(clientId)
	if client == nil {
		return
	}
	self.tick += 1
	client.touchedTick = self.tick
	version := hint.Version
	stored, ok := client.topicVersions[hint.Topic]
	switch {
	case !ok || stored < version:
		if ok || len(client.topicVersions) < self.settings.ClientTopicMaxCount {
			client.topicVersions[hint.Topic] = version
		}
	case PushTopicRaisesClock(hint.Topic) && stored < ^uint64(0):
		version = stored + 1
		client.topicVersions[hint.Topic] = version
	default:
		version = stored
	}
	self.stats.HintCount += 1
	for stream := range client.streams {
		pushHint := &protocol.PushHint{
			Topic:   hint.Topic,
			Version: version,
			Kind:    hint.Kind,
			Hint:    slices.Clone(hint.Body),
		}
		if !stream.enqueue(pushHint, self.settings.StreamQueueMaxCount) {
			delete(client.streams, stream)
			self.stats.ResetCount += 1
		}
	}
}

// What the router has counted.
func (self *StorageHintRouter) Stats() StorageHintRouterStats {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stats
}

// A hints stream for peer, an admitted peer of the store (the holder's own sidecar among them), its client's
// current one for HintSidecars from now: its reset first, the client's table, then every later hint. Any other class
// of peer gets no stream, since a hint names the store's repos and groups.
func (self *StorageHintRouter) OpenStream(peer *StoragePeer) (*StorageHintStream, error) {
	if peer == nil || peer.ClientId == (Id{}) {
		return nil, errors.New("storage hint stream: no client")
	}
	if peer.Class != StoragePeerAdmitted {
		return nil, fmt.Errorf("storage hint stream: a %s peer takes no hints", peer.Class)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client := self.clientWithLock(peer.ClientId)
	if client == nil {
		return nil, fmt.Errorf("storage hint stream: %d clients hold streams", len(self.clients))
	}
	self.epoch += 1
	stream := &StorageHintStream{
		router:   self,
		clientId: peer.ClientId,
		notify:   make(chan struct{}),
	}
	topics := slices.Sorted(maps.Keys(client.topicVersions))
	partVersionCount := max(self.settings.ResetPartVersionMaxCount, 1)
	for start := 0; start == 0 || start < len(topics); start += partVersionCount {
		part := &protocol.PushReset{Epoch: self.epoch}
		for _, topic := range topics[start:min(start+partVersionCount, len(topics))] {
			part.Versions = append(part.Versions, &protocol.TopicVersion{Topic: topic, Version: client.topicVersions[topic]})
		}
		part.Complete = len(topics) <= start+partVersionCount
		stream.resetParts = append(stream.resetParts, part)
	}
	client.streams[stream] = true
	if peer.SidecarId != (Id{}) {
		self.sidecarClientIds[peer.SidecarId] = peer.ClientId
	}
	return stream, nil
}

// One frame of a hints stream: a reset part, or one hint with its seq set.
type StorageHintFrame struct {
	Reset *protocol.PushReset
	Hint  *protocol.PushHint
}

// One subscriber's hints: see the router's file header. Next and Close may be called from any goroutine.
type StorageHintStream struct {
	router   *StorageHintRouter
	clientId Id

	stateLock  sync.Mutex
	resetParts []*protocol.PushReset
	hints      []*protocol.PushHint
	// the seq of the last hint Next gave
	seq uint64
	// why the stream ended, nil while open
	endErr error
	// closed and replaced at each change
	notify chan struct{}
}

// Queues hint unless the stream ended; false when it is past maxCount, which ends the stream with a reset.
func (self *StorageHintStream) enqueue(hint *protocol.PushHint, maxCount int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.endErr != nil {
		return false
	}
	if maxCount <= len(self.hints) {
		self.endWithLock(ErrStorageHintStreamReset)
		return false
	}
	self.hints = append(self.hints, hint)
	self.notifyWithLock()
	return true
}

// Wakes a waiting Next: closes the channel it waits on and arms a new one.
func (self *StorageHintStream) notifyWithLock() {
	close(self.notify)
	self.notify = make(chan struct{})
}

// Ends the stream with err, dropping what it held unsent, unless it has ended already.
func (self *StorageHintStream) endWithLock(err error) {
	if self.endErr != nil {
		return
	}
	self.endErr = err
	self.resetParts = nil
	self.hints = nil
	self.notifyWithLock()
}

// The next frame: the reset's parts in order, then each hint with its seq, waiting until one is queued. The stream's
// end is its error, ErrStorageHintStreamReset or ErrStorageHintStreamClosed, and ctx's end is ctx's error.
func (self *StorageHintStream) Next(ctx context.Context) (*StorageHintFrame, error) {
	for {
		frame, notify, err := func() (*StorageHintFrame, chan struct{}, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.endErr != nil {
				return nil, nil, self.endErr
			}
			if 0 < len(self.resetParts) {
				part := self.resetParts[0]
				self.resetParts = self.resetParts[1:]
				return &StorageHintFrame{Reset: part}, nil, nil
			}
			if 0 < len(self.hints) {
				hint := self.hints[0]
				self.hints = self.hints[1:]
				self.seq += 1
				hint.Seq = self.seq
				return &StorageHintFrame{Hint: hint}, nil, nil
			}
			return nil, self.notify, nil
		}()
		if frame != nil || err != nil {
			return frame, err
		}
		select {
		case <-notify:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Ends the stream and drops it from the router; a waiting Next answers ErrStorageHintStreamClosed.
func (self *StorageHintStream) Close() {
	func() {
		self.router.stateLock.Lock()
		defer self.router.stateLock.Unlock()
		if client, ok := self.router.clients[self.clientId]; ok {
			delete(client.streams, self)
		}
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endWithLock(ErrStorageHintStreamClosed)
}
