//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageMemory's one key-event subscriber (host_redis.go's AddKeyEventCallback): one goroutine, every callback on it
// in order, as server/connect/key_event_subscriber.go runs a process's. A callback hears only what fired after it was
// added, and only for keys its pattern matches, in Redis's glob. The memory publishes with its own stateLock held, so
// an event fires as its write applies; this lock is the inner of the two, and nothing here calls into the memory.
//
// A subscriber that falls KeyEventQueueCount events behind drops them and tells every callback Resync, as a
// subscription that falls behind loses its connection, and a Resync tells the callback to read again what it watches.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// One callback AddKeyEventCallback added, with its pattern.
type storageMemoryCallback struct {
	pattern  string
	callback RedisKeyEventFunction
}

// One event on its way, with who was listening when it fired.
type storageMemoryDelivery struct {
	event     RedisKeyEvent
	callbacks []*storageMemoryCallback
}

// The memory's one subscriber: its callbacks, and the events queued for them.
type storageMemorySubscriber struct {
	ctx        context.Context
	queueCount int

	stateLock sync.Mutex
	callbacks []*storageMemoryCallback
	queue     []*storageMemoryDelivery
	// closed and replaced when the queue grows
	changed chan struct{}
}

// A subscriber running until ctx ends.
func newStorageMemorySubscriber(ctx context.Context, queueCount int) *storageMemorySubscriber {
	self := &storageMemorySubscriber{
		ctx:        ctx,
		queueCount: queueCount,
		changed:    make(chan struct{}),
	}
	go self.run()
	return self
}

// Queues key's event for every callback whose pattern matches it, and nothing when none does.
func (self *storageMemorySubscriber) publish(key string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	callbacks := []*storageMemoryCallback{}
	for _, callback := range self.callbacks {
		if redisGlobMatch(callback.pattern, key) {
			callbacks = append(callbacks, callback)
		}
	}
	if len(callbacks) == 0 {
		return
	}
	if self.queueCount <= len(self.queue) {
		// fallen behind: what was queued is lost, and every callback reads again what it watches
		clear(self.queue)
		self.queue = []*storageMemoryDelivery{{event: RedisKeyEvent{Resync: true}, callbacks: slices.Clone(self.callbacks)}}
	}
	self.queue = append(self.queue, &storageMemoryDelivery{event: RedisKeyEvent{Key: key}, callbacks: callbacks})
	close(self.changed)
	self.changed = make(chan struct{})
}

// Whether a callback that was listening still is: one removed since hears nothing more.
func (self *storageMemorySubscriber) stillListening(callback *storageMemoryCallback) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.callbacks, callback)
}

// Delivers each queued event, in order, to the callbacks that were listening when it fired and still are, until ctx
// ends.
func (self *storageMemorySubscriber) run() {
	for {
		var delivery *storageMemoryDelivery
		var changed chan struct{}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.queue) == 0 {
				changed = self.changed
				return
			}
			delivery = self.queue[0]
			self.queue[0] = nil
			self.queue = self.queue[1:]
		}()
		if delivery == nil {
			select {
			case <-changed:
				continue
			case <-self.ctx.Done():
				return
			}
		}
		for _, callback := range delivery.callbacks {
			if self.stillListening(callback) {
				callback.callback(delivery.event)
			}
		}
	}
}

// Redis's glob, the part a family pattern uses: * and ?, with braces literal.
func redisGlobMatch(pattern string, text string) bool {
	if pattern == "" {
		return text == ""
	}
	switch pattern[0] {
	case '*':
		for start := 0; start <= len(text); start += 1 {
			if redisGlobMatch(pattern[1:], text[start:]) {
				return true
			}
		}
		return false
	case '?':
		return text != "" && redisGlobMatch(pattern[1:], text[1:])
	}
	return text != "" && pattern[0] == text[0] && redisGlobMatch(pattern[1:], text[1:])
}

// Adds callback for keys matching keyPattern, a family with a * in it, never one key, and returns the call that
// removes it.
func (self *StorageMemory) AddKeyEventCallback(keyPattern string, callback RedisKeyEventFunction) (func(), error) {
	if !strings.Contains(keyPattern, "*") {
		return nil, fmt.Errorf("pattern %q names one key: watch a family, never one client", keyPattern)
	}
	entry := &storageMemoryCallback{pattern: keyPattern, callback: callback}
	subscriber := self.subscriber
	func() {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		subscriber.callbacks = append(subscriber.callbacks, entry)
	}()
	return func() {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		subscriber.callbacks = slices.DeleteFunc(subscriber.callbacks, func(other *storageMemoryCallback) bool {
			return other == entry
		})
	}, nil
}
