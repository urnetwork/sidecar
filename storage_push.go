//go:build !sidecar_http && !ios_extension

// A held store's ServiceHost.Push (§11.13.1's hints row, D-EVS-74; §6.8's local stores, D-PROTO-24): a Community
// store belongs to no owning service, so its holder sends its own hints, the topics, kinds and bytes hosted evs and
// gkm would write and its log's `team` positions, to each subscriber's open hints stream on `evs/store` (§9.9).
// StorageHintRouter keeps, in memory, what pushservice's hint script keeps in Redis per client, and fans each hint out
// to the client's streams:
//
//	table     per client, each topic's newest version, as {scp_<C>}ver holds it: a hint raises it and never lowers
//	          it, a clock topic (PushTopicRaisesClock) not above it is raised one past it, and any other carries the
//	          version stored, so a client never takes a hint below what it holds (hint_script.go's order); every hint
//	          goes out with the version the table then holds, as the script's XADD carries it. A client with no open
//	          stream is forgotten ClientIdleLifetime after its newest hint, as {scp_<C>}ver's key lapses, and sooner,
//	          the one hinted longest ago first, where TableMaxByteCount needs its room; its next stream then starts
//	          from an empty reset, and its resync covers what it missed
//	streams   a stream opened for an admitted peer (OpenStream) starts with a reset, the client's table as PushReset
//	          parts of at most ResetPartVersionMaxCount versions under one epoch, the last complete, then carries each
//	          later hint in order, its seq one past the last the stream sent, so the client's machine (push_state.go)
//	          takes every one; a stream that falls StreamQueueMaxCount hints behind ends with
//	          ErrStorageHintStreamReset, and its client opens another and starts again from a reset, a holder that
//	          must reset closing the stream (a reading, STORAGE-814.md section 7); so does a client's oldest stream
//	          past ClientStreamMaxCount, which its client has replaced
//	batches   a stream's hints wait CoalesceInterval (100 ms) from the first of a batch, a wait for that time on the
//	          router's clock (QD-1425), as the resident's listener coalesces (§6.8's Hints): a hint a later one of its
//	          topic in the batch repeats, the same kind and the same bytes, is superseded and dropped, the later copy
//	          carrying the topic, version and bytes; since a stream numbers its hints as it sends them, no gap shows
//	          where the resident would send the superseded seq alone. Distinct hints each keep their bytes, the newest
//	          TopicHintBodyCount (64) of a topic, past which the older keep their topic, version and kind and lose
//	          their bytes (owner decision 782)
//	team      HintTeam carries the store's log position under team (§6.8's Local stores) to every open stream and
//	          every later reset, never lowered: one log serves every client of the store. LogLanded is the store's
//	          sequencer's Landed hook, each landed entry's position with the kind api's sequencer gives it (§7.17)
//	sidecars  HintSidecars, which gkm and the log's sequencer call (§7.9's rows name sidecar_ids), reaches each
//	          sidecar's current client, the one its newest stream named; a sidecar no stream has named is lost,
//	          counted, and its hourly resync covers it, as the hosted host's unresolved hint is
//
// At M2 every stream is in process, the holder's own sidecar's (§11.13.1's socket row); at M5 the same streams ride
// `evs/store`'s kind 2 (storage_stream.go's serveHints), framed as the frames Next gives, a device's dialer keeping one
// per holder (storage_hints.go), and a sleeping phone's wake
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
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The router's tunables. HintMaxByteCount and ResetPartVersionMaxCount are §6.8's wire limits, the values
// pushservice's PushFormatSettings carries for the hosted writer, which the root cannot import.
type StorageHintRouterSettings struct {
	// The most a hint's bytes hold: §6.8's 256 B. A larger hint is the caller's bug, refused. Positive.
	HintMaxByteCount int
	// The most versions one PushReset part carries: §6.8's 48. Non-positive reads as 1.
	ResetPartVersionMaxCount int
	// How long a client with no open stream is kept past its newest hint: 1 h, {scp_<C>}ver's life. Non-positive keeps
	// it while TableMaxByteCount has room.
	ClientIdleLifetime time.Duration
	// What the clients' tables hold at most, each topic its name with TopicOverheadByteCount and each client
	// ClientOverheadByteCount: 8 MiB on a daemon host, about 60,000 topics; the storage service sets less on an app
	// host, within its Storage.MemoryByteCount (§5.4). Past it clients with no open stream are forgotten, and with none
	// left to forget a topic goes out to the client's streams and is not kept for its next reset, which its resync
	// covers. Positive.
	TableMaxByteCount int64
	// What one topic costs beyond its name: its map slot and its name's header, about 96 B on a 64-bit host, which a
	// child-process measure of the real heap holds the bound to (storage_host_heap_test.go). Positive.
	TopicOverheadByteCount int64
	// What one client costs beyond its topics: its table, its streams' list and its sidecar's entry, about 512 B on a
	// 64-bit host, measured with the topics'. Positive.
	ClientOverheadByteCount int64
	// The most streams open at once: 1,024, the holder's evs/store max_streams (§5.4's ListenStreamCount), so a remote
	// stream meets that first. A stream past it is refused. Positive.
	StreamMaxCount int
	// The most streams one client holds open: 2, its one hints stream (§9.9) and the one it opens as it reconnects,
	// before the holder sees the old one end. Past it the client's oldest ends with ErrStorageHintStreamReset. Positive.
	ClientStreamMaxCount int
	// The most hints one stream holds unsent: 1,024, at most about 0.5 MiB, which an in-process consumer never nears.
	// Past it the stream ends with ErrStorageHintStreamReset. Positive.
	StreamQueueMaxCount int
	// How long a stream's batch waits from its first hint before it goes, coalesced: §6.8's 100 ms. Non-positive sends
	// each hint at once, uncoalesced.
	CoalesceInterval time.Duration
	// The most hints of one topic in a batch that keep their bytes, the newest: §6.8's TopicHintBodyCount, 64 (owner
	// decision 782). Non-positive keeps every hint's bytes.
	TopicHintBodyCount int
}

// The defaults: §6.8's limits, and a daemon host's bounds.
func DefaultStorageHintRouterSettings() *StorageHintRouterSettings {
	return &StorageHintRouterSettings{
		HintMaxByteCount:         256,
		ResetPartVersionMaxCount: 48,
		ClientIdleLifetime:       1 * time.Hour,
		TableMaxByteCount:        8 * 1024 * 1024,
		TopicOverheadByteCount:   96,
		ClientOverheadByteCount:  512,
		StreamMaxCount:           1024,
		ClientStreamMaxCount:     2,
		StreamQueueMaxCount:      1024,
		CoalesceInterval:         100 * time.Millisecond,
		TopicHintBodyCount:       64,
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
	// what the table counts for it (TableMaxByteCount)
	byteCount int64
	// its open streams, oldest first
	streams        []*StorageHintStream
	lastResetEpoch uint64
	// when a hint last reached it or a stream of its opened or ended, and the router's tick then, for its life and the
	// table's bound
	touchedAt   time.Time
	touchedTick uint64
}

// What the router has counted.
type StorageHintRouterStats struct {
	// Hints fanned out, one per client reached.
	HintCount uint64
	// HintSidecars' hints for a sidecar no stream had named.
	UnresolvedCount uint64
	// Streams ended with a reset: for falling behind, or replaced by their client's newer ones.
	ResetCount uint64
	// Clients forgotten, their life over or the table needing their room.
	ForgottenCount uint64
	// Topics the table had no room to keep.
	UnkeptCount uint64
	// The clients and streams there are now, and what the table counts for the clients.
	ClientCount    int
	StreamCount    int
	TableByteCount int64
}

// See the file header.
type StorageHintRouter struct {
	clock    Clock
	settings *StorageHintRouterSettings

	stateLock sync.Mutex
	clients   map[Id]*storageHintClient
	// what the clients count together, and the streams they hold open
	tableByteCount int64
	streamCount    int
	// each sidecar's newest stream's client
	sidecarClientIds map[Id]Id
	// when the clients whose life is over are next forgotten
	sweepAt time.Time
	// the newest reset run's epoch
	epoch uint64
	tick  uint64
	// the log's newest position HintTeam gave; 0 before any
	teamVersion uint64
	stats       StorageHintRouterStats
	// what hears of a client whose stream was lost (StorageHintStream.Lose), nil for none
	lost func(clientId Id)
}

var _ Push = (*StorageHintRouter)(nil)

// Has lost hear of each client whose stream is lost from here on.
func (self *StorageHintRouter) setLost(lost func(clientId Id)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lost = lost
}

// A router with nothing in its table, reading time on clock (nil: real time). settings may be nil for the defaults.
func NewStorageHintRouter(clock Clock, settings *StorageHintRouterSettings) *StorageHintRouter {
	if settings == nil {
		settings = DefaultStorageHintRouterSettings()
	}
	return &StorageHintRouter{
		clock:            clockOrReal(clock),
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
		now := self.clock.Now()
		self.sweepWithLock(now)
		for _, clientId := range clientIds {
			self.hintClientWithLock(Id(clientId), hint, now)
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
		now := self.clock.Now()
		self.sweepWithLock(now)
		for _, sidecarId := range sidecarIds {
			clientId, ok := self.sidecarClientIds[Id(sidecarId)]
			if !ok {
				self.stats.UnresolvedCount += 1
				continue
			}
			self.hintClientWithLock(clientId, hint, now)
		}
	}()
	testHookBarrier("storage_push.hint.after", hint.Topic)
	return nil
}

// Forgets a client with no open stream: its table, and the sidecars whose client it was.
func (self *StorageHintRouter) forgetClientWithLock(clientId Id, client *storageHintClient) {
	delete(self.clients, clientId)
	self.tableByteCount -= client.byteCount
	maps.DeleteFunc(self.sidecarClientIds, func(sidecarId Id, id Id) bool { return id == clientId })
	self.stats.ForgottenCount += 1
}

// Forgets each client whose life is over, at most once a ClientIdleLifetime.
func (self *StorageHintRouter) sweepWithLock(now time.Time) {
	if self.settings.ClientIdleLifetime <= 0 || now.Before(self.sweepAt) {
		return
	}
	self.sweepAt = now.Add(self.settings.ClientIdleLifetime)
	for clientId, client := range self.clients {
		if len(client.streams) == 0 && self.settings.ClientIdleLifetime <= now.Sub(client.touchedAt) {
			self.forgetClientWithLock(clientId, client)
		}
	}
}

// Whether the table has room for byteCount more, forgetting the clients touched longest ago with no open stream, keep
// never among them, to make it.
func (self *StorageHintRouter) makeRoomWithLock(byteCount int64, keep *storageHintClient) bool {
	for self.settings.TableMaxByteCount < self.tableByteCount+byteCount {
		var oldestId Id
		var oldest *storageHintClient
		for id, client := range self.clients {
			if client != keep && len(client.streams) == 0 && (oldest == nil || client.touchedTick < oldest.touchedTick) {
				oldestId, oldest = id, client
			}
		}
		if oldest == nil {
			return false
		}
		self.forgetClientWithLock(oldestId, oldest)
	}
	return true
}

// The client's table, touched at now, made when the router keeps none or its life is over. nil when the table has no
// room for it.
func (self *StorageHintRouter) clientWithLock(clientId Id, now time.Time) *storageHintClient {
	client, ok := self.clients[clientId]
	if ok && 0 < self.settings.ClientIdleLifetime && len(client.streams) == 0 && self.settings.ClientIdleLifetime <= now.Sub(client.touchedAt) {
		self.forgetClientWithLock(clientId, client)
		ok = false
	}
	if !ok {
		if !self.makeRoomWithLock(self.settings.ClientOverheadByteCount, nil) {
			return nil
		}
		client = &storageHintClient{
			topicVersions: map[string]uint64{},
			byteCount:     self.settings.ClientOverheadByteCount,
		}
		self.clients[clientId] = client
		self.tableByteCount += client.byteCount
	}
	self.tick += 1
	client.touchedTick = self.tick
	client.touchedAt = now
	return client
}

// Keeps version as topic's newest, a topic the client's table holds or has room for.
func (self *StorageHintRouter) keepTopicWithLock(client *storageHintClient, topic string, version uint64) {
	if _, ok := client.topicVersions[topic]; !ok {
		byteCount := int64(len(topic)) + self.settings.TopicOverheadByteCount
		if !self.makeRoomWithLock(byteCount, client) {
			self.stats.UnkeptCount += 1
			return
		}
		client.byteCount += byteCount
		self.tableByteCount += byteCount
	}
	client.topicVersions[topic] = version
}

// The script's order for one client (hint_script.go): raise, or raise a clock past, or carry the stored version;
// then every open stream of the client takes the hint at the version the table holds.
func (self *StorageHintRouter) hintClientWithLock(clientId Id, hint *ClientHint, now time.Time) {
	client := self.clientWithLock(clientId, now)
	if client == nil {
		return
	}
	version := hint.Version
	stored, ok := client.topicVersions[hint.Topic]
	switch {
	case !ok || stored < version:
		self.keepTopicWithLock(client, hint.Topic, version)
	case PushTopicRaisesClock(hint.Topic) && stored < ^uint64(0):
		version = stored + 1
		self.keepTopicWithLock(client, hint.Topic, version)
	default:
		version = stored
	}
	self.stats.HintCount += 1
	client.streams = slices.DeleteFunc(client.streams, func(stream *StorageHintStream) bool {
		pushHint := &protocol.PushHint{
			Topic:   hint.Topic,
			Version: version,
			Kind:    hint.Kind,
			Hint:    slices.Clone(hint.Body),
		}
		if stream.enqueue(pushHint, self.settings.StreamQueueMaxCount, now) {
			return false
		}
		self.streamCount -= 1
		self.stats.ResetCount += 1
		return true
	})
}

// What the router has counted.
func (self *StorageHintRouter) Stats() StorageHintRouterStats {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stats := self.stats
	stats.ClientCount = len(self.clients)
	stats.StreamCount = self.streamCount
	stats.TableByteCount = self.tableByteCount
	return stats
}

// A hints stream for peer, an admitted peer of the store (the holder's own sidecar among them), its client's
// current one for HintSidecars from now: its reset first, the client's table, then every later hint. Any other class
// of peer gets no stream, since a hint names the store's repos and groups.
func (self *StorageHintRouter) OpenStream(peer *StoragePeer) (*StorageHintStream, error) {
	return self.openStream(peer, nil)
}

// cancel interrupts the transport's blocked I/O if the router ends its stream.
func (self *StorageHintRouter) openStream(peer *StoragePeer, cancel context.CancelFunc) (*StorageHintStream, error) {
	if peer == nil || peer.ClientId == (Id{}) {
		return nil, errors.New("storage hint stream: no client")
	}
	if peer.Class != StoragePeerAdmitted {
		return nil, fmt.Errorf("storage hint stream: a %s peer takes no hints", peer.Class)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	self.sweepWithLock(now)
	client := self.clientWithLock(peer.ClientId, now)
	if client == nil {
		return nil, errors.New("storage hint stream: no room for the client")
	}
	if 0 < len(client.streams) && self.settings.ClientStreamMaxCount <= len(client.streams) {
		// the client's oldest, which this one replaces
		oldest := client.streams[0]
		client.streams = slices.Delete(client.streams, 0, 1)
		self.streamCount -= 1
		self.stats.ResetCount += 1
		oldest.end(ErrStorageHintStreamReset)
	}
	if self.settings.StreamMaxCount <= self.streamCount {
		return nil, fmt.Errorf("storage hint stream: %d streams are open", self.streamCount)
	}
	self.epoch += 1
	stream := &StorageHintStream{
		router:       self,
		clientId:     peer.ClientId,
		cancel:       cancel,
		resetEpoch:   self.epoch,
		resetPending: true,
		resetTopics:  slices.Sorted(maps.Keys(client.topicVersions)),
		notify:       make(chan struct{}),
	}
	topicVersions := client.topicVersions
	if 0 < self.teamVersion && topicVersions[PushTopicTeam] < self.teamVersion {
		// the log's position, which no client's table keeps
		topicVersions = maps.Clone(topicVersions)
		topicVersions[PushTopicTeam] = self.teamVersion
		stream.resetTopics = slices.Sorted(maps.Keys(topicVersions))
	}
	stream.resetVersions = make([]uint64, 0, len(stream.resetTopics))
	for _, topic := range stream.resetTopics {
		stream.resetVersions = append(stream.resetVersions, topicVersions[topic])
	}
	client.streams = append(client.streams, stream)
	self.streamCount += 1
	if peer.SidecarId != (Id{}) {
		self.sidecarClientIds[peer.SidecarId] = peer.ClientId
	}
	return stream, nil
}

// Drops stream from its client's, unless it has gone already.
func (self *StorageHintRouter) removeStream(clientId Id, stream *StorageHintStream) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client, ok := self.clients[clientId]
	if !ok {
		return
	}
	index := slices.Index(client.streams, stream)
	if index < 0 {
		return
	}
	client.streams = slices.Delete(client.streams, index, index+1)
	self.streamCount -= 1
	// its life starts as its last stream ends
	self.tick += 1
	client.touchedTick = self.tick
	client.touchedAt = self.clock.Now()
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
	cancel   context.CancelFunc

	stateLock sync.Mutex
	// the reset's parts still to give: the table as it stood at the open, its topics sorted
	resetEpoch    uint64
	resetPending  bool
	resetTopics   []string
	resetVersions []uint64
	// the open batch, waiting until batchDue, and the coalesced hints Next gives in order
	hints    []*protocol.PushHint
	batchDue time.Time
	ready    []*protocol.PushHint
	// the seq of the last hint Next gave
	seq uint64
	// why the stream ended, nil while open
	endErr error
	// closed and replaced at each change
	notify chan struct{}
}

// Queues hint at now unless the stream ended; false when it holds maxCount unsent, which ends the stream with a reset.
func (self *StorageHintStream) enqueue(hint *protocol.PushHint, maxCount int, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.endErr != nil {
		return false
	}
	if maxCount <= len(self.hints)+len(self.ready) {
		self.endWithLock(ErrStorageHintStreamReset)
		return false
	}
	if len(self.hints) == 0 {
		self.batchDue = now.Add(self.router.settings.CoalesceInterval)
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
	self.resetPending = false
	self.resetTopics = nil
	self.resetVersions = nil
	self.hints = nil
	self.ready = nil
	self.notifyWithLock()
	if self.cancel != nil {
		self.cancel()
	}
}

// endWithLock, taking the lock.
func (self *StorageHintStream) end(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endWithLock(err)
}

// The reset's next part: at most ResetPartVersionMaxCount of its versions, the last part complete.
func (self *StorageHintStream) resetPartWithLock() *protocol.PushReset {
	count := min(max(self.router.settings.ResetPartVersionMaxCount, 1), len(self.resetTopics))
	part := &protocol.PushReset{Epoch: self.resetEpoch}
	for i := range count {
		part.Versions = append(part.Versions, &protocol.TopicVersion{Topic: self.resetTopics[i], Version: self.resetVersions[i]})
	}
	self.resetTopics = self.resetTopics[count:]
	self.resetVersions = self.resetVersions[count:]
	if len(self.resetTopics) == 0 {
		part.Complete = true
		self.resetPending = false
		self.resetTopics = nil
		self.resetVersions = nil
	}
	return part
}

// The next frame: the reset's parts in order, then each hint with its seq, waiting until one is queued. The stream's
// end is its error, ErrStorageHintStreamReset or ErrStorageHintStreamClosed, and ctx's end is ctx's error.
func (self *StorageHintStream) Next(ctx context.Context) (*StorageHintFrame, error) {
	frame, err := self.next(ctx)
	if err == nil && frame.Reset.GetComplete() {
		self.markResetDelivered()
	}
	return frame, err
}

// Records a reset after its last part reached the subscriber.
func (self *StorageHintStream) markResetDelivered() {
	self.router.stateLock.Lock()
	defer self.router.stateLock.Unlock()
	if client := self.router.clients[self.clientId]; client != nil {
		client.lastResetEpoch = max(client.lastResetEpoch, self.resetEpoch)
	}
}

// Reads the next frame without treating it as written on the socket.
func (self *StorageHintStream) next(ctx context.Context) (*StorageHintFrame, error) {
	// the wait for the open batch's end, armed once for the batch however often a hint wakes this: a wait for a time,
	// never a timeout from a reading (QD-1425)
	var dueAt time.Time
	var due <-chan time.Time
	for {
		// when the open batch goes, while it waits
		var batchDue time.Time
		frame, notify, err := func() (*StorageHintFrame, chan struct{}, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.endErr != nil {
				return nil, nil, self.endErr
			}
			if self.resetPending {
				return &StorageHintFrame{Reset: self.resetPartWithLock()}, nil, nil
			}
			if len(self.ready) == 0 && 0 < len(self.hints) {
				if self.router.clock.Now().Before(self.batchDue) {
					batchDue = self.batchDue
				} else {
					self.ready = self.hints
					if 0 < self.router.settings.CoalesceInterval {
						self.ready = coalesceStorageHints(self.hints, self.router.settings.TopicHintBodyCount)
					}
					self.hints = nil
				}
			}
			if 0 < len(self.ready) {
				hint := self.ready[0]
				// the sent hint is not held by the queue's array
				self.ready[0] = nil
				self.ready = self.ready[1:]
				self.seq += 1
				hint.Seq = self.seq
				return &StorageHintFrame{Hint: hint}, nil, nil
			}
			return nil, self.notify, nil
		}()
		if frame != nil || err != nil {
			return frame, err
		}
		switch {
		case batchDue.IsZero():
			due, dueAt = nil, time.Time{}
		case !batchDue.Equal(dueAt):
			due, dueAt = ClockAfterAt(self.router.clock, batchDue), batchDue
		}
		select {
		case <-notify:
		case <-due:
			// spent: a batch still waiting arms another
			due, dueAt = nil, time.Time{}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Ends the stream and drops it from the router; a waiting Next answers ErrStorageHintStreamClosed.
func (self *StorageHintStream) Close() {
	self.router.removeStream(self.clientId, self)
	self.end(ErrStorageHintStreamClosed)
}

// Close for a stream whose device went without closing it, as a phone the system suspends does: what the stream was given
// at the end may never have reached it, so the router's lost hook hears of the client (StorageWakePush's wakes).
func (self *StorageHintStream) Lose() {
	self.Close()
	lost := func() func(clientId Id) {
		self.router.stateLock.Lock()
		defer self.router.stateLock.Unlock()
		return self.router.lost
	}()
	if lost != nil {
		lost(self.clientId)
	}
}

// A batch as it goes (the file header's batches): each hint a later one of its topic repeats, the same kind and bytes,
// dropped, and past the newest bodyCount of a topic the older lose their bytes; the order kept.
func coalesceStorageHints(batch []*protocol.PushHint, bodyCount int) []*protocol.PushHint {
	type repeat struct {
		topic string
		kind  uint32
		body  string
	}
	seen := map[repeat]bool{}
	bodies := map[string]int{}
	kept := make([]*protocol.PushHint, 0, len(batch))
	for i := len(batch) - 1; 0 <= i; i -= 1 {
		hint := batch[i]
		key := repeat{topic: hint.Topic, kind: hint.Kind, body: string(hint.Hint)}
		if seen[key] {
			continue
		}
		seen[key] = true
		if 0 < len(hint.Hint) {
			if 0 < bodyCount && bodyCount <= bodies[hint.Topic] {
				hint.Hint = nil
			} else {
				bodies[hint.Topic] += 1
			}
		}
		kept = append(kept, hint)
	}
	slices.Reverse(kept)
	return kept
}

// The kind a landed entry's team hint carries, as api's sequencer names it (server's configLogHintKind, §7.17):
// MEMBERSHIP_CHANGED for a tick's reaps or a statement of who belongs, AUTHORITY_HEAD_CHANGED for every other entry
// and for bytes that do not decode.
func storageLogHintKind(entry []byte) uint32 {
	authEntry := &bridge.AuthEntry{}
	if proto.Unmarshal(entry, authEntry) != nil {
		return uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED)
	}
	switch authEntry.GetKind() {
	case bridge.AuthEntryKindTick:
		return uint32(protocol.MessageType_MEMBERSHIP_CHANGED)
	case bridge.AuthEntryKindStatement:
		signed := &bridge.Signed{}
		if proto.Unmarshal(authEntry.GetBody(), signed) != nil {
			break
		}
		switch bridge.SignedType(signed.GetType()) {
		case bridge.SignedType_SIGNED_MEMBER_ADMIT, bridge.SignedType_SIGNED_MEMBER_REVOKE,
			bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_SIDECAR_REVOKE:
			return uint32(protocol.MessageType_MEMBERSHIP_CHANGED)
		}
	}
	return uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED)
}

// The held store's sequencer's Landed hook (ConfigSequencerHooks.Landed): each entry the store's log lands goes out
// as HintTeam at its position, with the kind api's sequencer gives it, as api's team hint does for a hosted log
// (§7.17). A pin of another network than the store's is the caller's bug; the router serves one store, so it reads
// only the position.
func (self *StorageHintRouter) LogLanded(ctx context.Context, networkId Id, pin *bridge.AuthPin, state *ConfigState, entry []byte) {
	self.HintTeam(pin.GetVersion(), storageLogHintKind(entry))
}

// Carries the store's log position under team (§6.8's Local stores) to every open stream, and into every later
// stream's reset: the hosted sequencer's team hint for each landed entry, kind as it names the entry. A version not
// above the newest given is dropped, so team never falls. In memory: a holder's restart gives the log's tip again.
func (self *StorageHintRouter) HintTeam(version uint64, kind uint32) {
	if version == 0 {
		return
	}
	testHookBarrier("storage_push.hint.before", PushTopicTeam)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if version <= self.teamVersion {
			return
		}
		self.teamVersion = version
		now := self.clock.Now()
		for _, client := range self.clients {
			client.streams = slices.DeleteFunc(client.streams, func(stream *StorageHintStream) bool {
				pushHint := &protocol.PushHint{Topic: PushTopicTeam, Version: version, Kind: kind}
				if stream.enqueue(pushHint, self.settings.StreamQueueMaxCount, now) {
					return false
				}
				self.streamCount -= 1
				self.stats.ResetCount += 1
				return true
			})
		}
	}()
	testHookBarrier("storage_push.hint.after", PushTopicTeam)
}

// The log's newest position HintTeam gave, 0 before any.
func (self *StorageHintRouter) TeamVersion() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.teamVersion
}
