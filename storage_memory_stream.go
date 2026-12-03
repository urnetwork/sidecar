//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageMemory's streams: XADD, XRANGE and the consumer groups behind §19.4's push sender, as production's Redis
// keeps them. An entry's id is the clock's ms and a sequence, ascending however fast entries arrive; MAXLEN ~ trims
// whole radix nodes of StreamNodeEntryCount entries, so it keeps at least the length asked and never fewer; a group's
// pending entries go with the entries a trim removed. Every entry, group and pending delivery counts against
// MemoryByteCount.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A stream entry's id, <ms>-<seq>, its parts compared as integers (§6.8).
type storageMemoryStreamId struct {
	ms  uint64
	seq uint64
}

// <ms>-<seq>, as Redis spells it.
func (self storageMemoryStreamId) String() string {
	return strconv.FormatUint(self.ms, 10) + "-" + strconv.FormatUint(self.seq, 10)
}

// Whether this id comes after other.
func (self storageMemoryStreamId) after(other storageMemoryStreamId) bool {
	return other.ms < self.ms || (self.ms == other.ms && other.seq < self.seq)
}

// <ms>-<seq>, or <ms>, as XRANGE and XAUTOCLAIM take. Parts compare as integers (§6.8).
func parseStorageMemoryStreamId(entryId string) (storageMemoryStreamId, error) {
	msText, seqText, hasSeq := strings.Cut(entryId, "-")
	ms, err := strconv.ParseUint(msText, 10, 64)
	if err != nil {
		return storageMemoryStreamId{}, fmt.Errorf("ERR Invalid stream ID specified: %q", entryId)
	}
	seq := uint64(0)
	if hasSeq {
		if seq, err = strconv.ParseUint(seqText, 10, 64); err != nil {
			return storageMemoryStreamId{}, fmt.Errorf("ERR Invalid stream ID specified: %q", entryId)
		}
	}
	return storageMemoryStreamId{ms: ms, seq: seq}, nil
}

// One entry of a stream.
type storageMemoryStreamEntry struct {
	id          storageMemoryStreamId
	fieldValues map[string][]byte
}

// A copy of the entry, as XRANGE answers it.
func (self *storageMemoryStreamEntry) reply() *RedisStreamEntry {
	fieldValues := make(map[string][]byte, len(self.fieldValues))
	for field, value := range self.fieldValues {
		fieldValues[field] = slices.Clone(value)
	}
	return &RedisStreamEntry{Id: self.id.String(), FieldValues: fieldValues}
}

// An entry delivered to a group's consumer and not yet acknowledged.
type storageMemoryPending struct {
	id          storageMemoryStreamId
	consumer    string
	deliveredAt time.Time
}

// A consumer group: the last entry it delivered and what waits for an acknowledgement.
type storageMemoryGroup struct {
	lastDelivered storageMemoryStreamId
	pending       []*storageMemoryPending
}

// A stream: its entries, oldest first, the last id it gave and its groups.
type storageMemoryStream struct {
	entries []*storageMemoryStreamEntry
	lastId  storageMemoryStreamId
	groups  map[string]*storageMemoryGroup
}

// The bytes one stream entry costs.
func (self *StorageMemory) streamEntryByteCount(streamEntry *storageMemoryStreamEntry) int64 {
	byteCount := self.settings.ElementOverheadByteCount
	for field, value := range streamEntry.fieldValues {
		byteCount += int64(len(field) + len(value))
	}
	return byteCount
}

// The bytes one pending delivery costs.
func (self *StorageMemory) pendingByteCount(pending *storageMemoryPending) int64 {
	return self.settings.ElementOverheadByteCount + int64(len(pending.consumer))
}

// The stream at key, nil when absent unless create makes it, and ErrRedisWrongType for a key of another kind.
func (self *StorageMemory) streamEntryWithLock(key string, create bool) (*storageMemoryEntry, error) {
	entry, ok := self.entries[key]
	if ok {
		if entry.kind != storageMemoryKindStream {
			return nil, ErrRedisWrongType
		}
		self.touchWithLock(entry)
		return entry, nil
	}
	if !create {
		return nil, nil
	}
	return self.addEntryWithLock(key, storageMemoryKindStream), nil
}

// Refuses what host_redis.go calls a caller's bug: COUNT 0 means something else on each stream command.
func checkStorageMemoryCount(count int64) error {
	if count <= 0 {
		return fmt.Errorf("a count of %d", count)
	}
	return nil
}

// XADD with MAXLEN ~ maxLength, zero for none, waking a blocked group read.
func (self *StorageMemory) streamAddWithLock(key string, maxLength int64, fieldValues map[string][]byte) (string, error) {
	if maxLength < 0 {
		return "", fmt.Errorf("a stream length of %d", maxLength)
	}
	if len(fieldValues) == 0 {
		return "", errors.New("ERR wrong number of arguments for 'xadd' command")
	}
	entry, err := self.streamEntryWithLock(key, true)
	if err != nil {
		return "", err
	}
	stream := entry.stream
	id := storageMemoryStreamId{ms: uint64(self.clock.Now().UnixMilli())}
	if !id.after(stream.lastId) {
		id = storageMemoryStreamId{ms: stream.lastId.ms, seq: stream.lastId.seq + 1}
	}
	stream.lastId = id
	stored := make(map[string][]byte, len(fieldValues))
	for field, value := range fieldValues {
		stored[field] = slices.Clone(value)
	}
	streamEntry := &storageMemoryStreamEntry{id: id, fieldValues: stored}
	stream.entries = append(stream.entries, streamEntry)
	self.resizeWithLock(entry, self.streamEntryByteCount(streamEntry))

	// MAXLEN ~ drops whole nodes only, so it may keep more than maxLength and never fewer
	if 0 < maxLength {
		nodeEntryCount := self.settings.StreamNodeEntryCount
		for maxLength <= int64(len(stream.entries)-nodeEntryCount) {
			for _, trimmed := range stream.entries[:nodeEntryCount] {
				self.resizeWithLock(entry, -self.streamEntryByteCount(trimmed))
			}
			stream.entries = slices.Delete(stream.entries, 0, nodeEntryCount)
		}
	}
	close(self.streamAdded)
	self.streamAdded = make(chan struct{})
	return id.String(), nil
}

// XADD with MAXLEN ~ maxLength, zero for none: the new entry's id.
func (self *StorageMemory) StreamAdd(ctx context.Context, key string, maxLength int64, fieldValues map[string][]byte) (string, error) {
	var entryId string
	err := self.call(ctx, []string{key}, true, func() error {
		var err error
		entryId, err = self.streamAddWithLock(key, maxLength, fieldValues)
		return err
	})
	if err != nil {
		return "", err
	}
	return entryId, nil
}

// XRANGE of the entries after afterEntryId, from the start when it is empty, at most count.
func (self *StorageMemory) StreamRange(ctx context.Context, key string, afterEntryId string, count int64) ([]*RedisStreamEntry, error) {
	if err := checkStorageMemoryCount(count); err != nil {
		return nil, err
	}
	var after storageMemoryStreamId
	if afterEntryId != "" {
		var err error
		if after, err = parseStorageMemoryStreamId(afterEntryId); err != nil {
			return nil, err
		}
	}
	entries := []*RedisStreamEntry{}
	err := self.call(ctx, []string{key}, false, func() error {
		entry, err := self.streamEntryWithLock(key, false)
		if err != nil || entry == nil {
			return err
		}
		for _, streamEntry := range entry.stream.entries {
			if int64(len(entries)) == count {
				break
			}
			if afterEntryId == "" || streamEntry.id.after(after) {
				entries = append(entries, streamEntry.reply())
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// XGROUP CREATE MKSTREAM, for entries from now on; an existing group is no error.
func (self *StorageMemory) StreamGroupCreate(ctx context.Context, key string, group string) error {
	return self.call(ctx, []string{key}, true, func() error {
		entry, err := self.streamEntryWithLock(key, true)
		if err != nil {
			return err
		}
		if _, exists := entry.stream.groups[group]; !exists {
			entry.stream.groups[group] = &storageMemoryGroup{lastDelivered: entry.stream.lastId}
			self.resizeWithLock(entry, self.settings.ElementOverheadByteCount+int64(len(group)))
		}
		return nil
	})
}

// The stream and its group, ErrRedisNoGroup when either is absent.
func (self *StorageMemory) groupWithLock(key string, group string) (*storageMemoryEntry, *storageMemoryGroup, error) {
	entry, err := self.streamEntryWithLock(key, false)
	if err != nil {
		return nil, nil, err
	}
	if entry == nil {
		return nil, nil, ErrRedisNoGroup
	}
	groupState, ok := entry.stream.groups[group]
	if !ok {
		return nil, nil, ErrRedisNoGroup
	}
	return entry, groupState, nil
}

// New entries for consumer, up to count, each moved to the group's pending list.
func (self *StorageMemory) groupReadWithLock(key string, group string, consumer string, count int64) ([]*RedisStreamEntry, error) {
	entry, groupState, err := self.groupWithLock(key, group)
	if err != nil {
		return nil, err
	}
	entries := []*RedisStreamEntry{}
	for _, streamEntry := range entry.stream.entries {
		if int64(len(entries)) == count {
			break
		}
		if !streamEntry.id.after(groupState.lastDelivered) {
			continue
		}
		groupState.lastDelivered = streamEntry.id
		pending := &storageMemoryPending{id: streamEntry.id, consumer: consumer, deliveredAt: self.clock.Now()}
		groupState.pending = append(groupState.pending, pending)
		self.resizeWithLock(entry, self.pendingByteCount(pending))
		entries = append(entries, streamEntry.reply())
	}
	return entries, nil
}

// XREADGROUP of entries no consumer was given, waiting up to block on the clock for one; zero does not wait.
func (self *StorageMemory) StreamGroupRead(ctx context.Context, key string, group string, consumer string, count int64, block time.Duration) ([]*RedisStreamEntry, error) {
	if err := checkStorageMemoryCount(count); err != nil {
		return nil, err
	}
	if err := checkStorageMemoryTtl(block); err != nil {
		return nil, err
	}
	var timedOut <-chan time.Time
	if 0 < block {
		timedOut = self.clock.After(block)
	}
	for {
		var added chan struct{}
		var entries []*RedisStreamEntry
		err := self.call(ctx, []string{key}, true, func() error {
			added = self.streamAdded
			var err error
			entries, err = self.groupReadWithLock(key, group, consumer, count)
			return err
		})
		if err != nil {
			return nil, err
		}
		if 0 < len(entries) || block <= 0 {
			return entries, nil
		}
		select {
		case <-added:
		case <-timedOut:
			return []*RedisStreamEntry{}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.ctx.Done():
			return nil, ErrStorageMemoryClosed
		}
	}
}

// XACK; a group that is gone has nothing to acknowledge.
func (self *StorageMemory) StreamGroupAck(ctx context.Context, key string, group string, entryIds []string) error {
	ids := make([]storageMemoryStreamId, 0, len(entryIds))
	for _, entryId := range entryIds {
		id, err := parseStorageMemoryStreamId(entryId)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	return self.call(ctx, []string{key}, false, func() error {
		entry, groupState, err := self.groupWithLock(key, group)
		if errors.Is(err, ErrRedisNoGroup) {
			// XACK counts what it acknowledged, and a group that is gone has nothing to count
			return nil
		}
		if err != nil {
			return err
		}
		groupState.pending = slices.DeleteFunc(groupState.pending, func(pending *storageMemoryPending) bool {
			if !slices.Contains(ids, pending.id) {
				return false
			}
			self.resizeWithLock(entry, -self.pendingByteCount(pending))
			return true
		})
		return nil
	})
}

// XAUTOCLAIM of entries idle at least minIdle, from cursor, empty at first: the next cursor comes back, and 0-0
// means the pending list is done.
func (self *StorageMemory) StreamGroupClaim(ctx context.Context, key string, group string, consumer string, minIdle time.Duration, cursor string, count int64) ([]*RedisStreamEntry, string, error) {
	if err := checkStorageMemoryCount(count); err != nil {
		return nil, "", err
	}
	if err := checkStorageMemoryTtl(minIdle); err != nil {
		return nil, "", err
	}
	start := storageMemoryStreamId{}
	if cursor != "" {
		var err error
		if start, err = parseStorageMemoryStreamId(cursor); err != nil {
			return nil, "", err
		}
	}
	entries := []*RedisStreamEntry{}
	nextCursor := "0-0"
	err := self.call(ctx, []string{key}, true, func() error {
		entry, groupState, err := self.groupWithLock(key, group)
		if err != nil {
			return err
		}
		now := self.clock.Now()
		live := map[storageMemoryStreamId]*storageMemoryStreamEntry{}
		for _, streamEntry := range entry.stream.entries {
			live[streamEntry.id] = streamEntry
		}
		// an entry trimmed from the stream leaves the pending list too (Redis 7's XAUTOCLAIM)
		groupState.pending = slices.DeleteFunc(groupState.pending, func(pending *storageMemoryPending) bool {
			if _, ok := live[pending.id]; ok {
				return false
			}
			self.resizeWithLock(entry, -self.pendingByteCount(pending))
			return true
		})
		for _, pending := range groupState.pending {
			if start.after(pending.id) {
				continue
			}
			if int64(len(entries)) == count {
				nextCursor = pending.id.String()
				break
			}
			if now.Sub(pending.deliveredAt) < minIdle {
				continue
			}
			self.resizeWithLock(entry, int64(len(consumer)-len(pending.consumer)))
			pending.consumer = consumer
			pending.deliveredAt = now
			entries = append(entries, live[pending.id].reply())
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return entries, nextCursor, nil
}
