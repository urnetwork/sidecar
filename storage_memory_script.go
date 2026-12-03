//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageMemory's scripts. It runs no Lua: each script's Go twin (host_redis.go's RedisTwin) runs in its place, under
// the memory's lock for the whole run, which is what atomic on its slot means, reaching only the keys its call
// declared. evs's twins (storage_memory_twins.go) are registered at construction, the ones hosted evs's scripts have,
// so a held store's evs runs the scripts a hosted cluster runs (§11.13.1's memory row); RegisterScript adds others.
//
// evs_push_sequence_raise is wrapped by name (§11.10's closing paragraph, FS-127's restart clause). Its key is never
// evicted, and the values it hands out stay above every value handed out before, across a restart, a lost or expired
// key and a clock set back:
//
//	seed     a key with no value seeds from the larger of the clock, in µs x 1,000 as the hosted script reads TIME,
//	         and sequenceHigh, at or above every value handed out before: the ceiling read at the start, then the
//	         highest value handed out since; then INCR, PEXPIRE of the ttl asked and GET's bulk reply, as hosted
//	ceiling  no value is handed out at or past the ceiling last written: a raise that reaches it first moves it
//	         SequenceCeilingStep (2^20) past its value and writes it through StorageSequenceCeiling, which answers
//	         once a restart would read it back, and only then hands its value out; the write runs outside the
//	         memory's lock, so other calls go on, and a raise that waited on it keeps the clock it read, so a slow
//	         disk is no reason to write again
//	failure  a ceiling write that fails hands out nothing, and its caller has a gap, which clients' resync covers
//	         (§11.10's gap row), never a value a restart could repeat; a later write never goes below one that
//	         failed, which may have landed, so the ceiling on the disk only rises
//
// The ceiling's write is a linearization point, with a barrier before and after it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"
)

// Binds a script's twin to its Name. A second twin for one name, or one for evs_push_sequence_raise, which the memory
// runs itself, is refused.
func (self *StorageMemory) RegisterScript(name string, twin RedisTwin) error {
	if twin == nil {
		return fmt.Errorf("no twin for script %q", name)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, exists := self.twins[name]; exists || name == EvsPushSequenceRaiseScriptName {
		return fmt.Errorf("a second twin for script %q", name)
	}
	self.twins[name] = twin
	return nil
}

// Runs script's twin atomically on its keys' slot, or the memory's own raise for evs_push_sequence_raise.
func (self *StorageMemory) RunScript(ctx context.Context, script *RedisScript, keys []string, args []string) (*RedisReply, error) {
	if script.Name == EvsPushSequenceRaiseScriptName {
		return self.raisePushSequence(ctx, keys, args)
	}
	var reply *RedisReply
	err := self.call(ctx, keys, true, func() error {
		twin, ok := self.twins[script.Name]
		if !ok {
			return fmt.Errorf("%w: %q", ErrRedisNoTwin, script.Name)
		}
		var err error
		reply, err = twin(NewRedisTwinCall(&storageMemoryTwinStore{memory: self}, slices.Clone(keys), slices.Clone(args)))
		return err
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// See the file header. KEYS[1] the repo's {evsq_}; ARGV[1] the ttl in ms. Replies with the new value as a bulk string.
func (self *StorageMemory) raisePushSequence(ctx context.Context, keys []string, args []string) (*RedisReply, error) {
	if len(keys) != 1 || len(args) != 1 {
		return nil, fmt.Errorf("%s takes one key and one argument", EvsPushSequenceRaiseScriptName)
	}
	key := keys[0]
	ttlMs, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return nil, err
	}
	if ttlMs <= 0 {
		// PEXPIRE of zero or less would delete the key the raise just wrote
		return nil, fmt.Errorf("a push sequence ttl of %d ms", ttlMs)
	}
	// the clock in µs x 1,000, as the hosted script reads TIME, read once, so a raise that waited on a ceiling write
	// does not chase a clock the write let move on
	now := self.clock.Now()
	timeSequence := uint64(now.Unix())*1000*1000*1000 + uint64(now.Nanosecond()/1000)*1000
	for {
		var reply *RedisReply
		ceiling := uint64(0)
		err := self.call(ctx, keys, true, func() error {
			entry, err := self.stringEntryWithLock(key)
			if err != nil {
				return err
			}
			seeded := entry == nil
			current := max(timeSequence, self.sequenceHigh)
			if !seeded {
				value, err := strconv.ParseInt(string(entry.value), 10, 64)
				if err != nil || value < 0 {
					return errors.New("ERR value is not an integer or out of range")
				}
				current = uint64(value)
			}
			if math.MaxInt64 <= current {
				return errors.New("ERR increment or decrement would overflow")
			}
			next := current + 1
			if self.sequenceCeiling <= next {
				ceiling = next + self.settings.SequenceCeilingStep
				if ceiling < next {
					ceiling = math.MaxUint64
				}
				return nil
			}
			raised := strconv.AppendUint(nil, next, 10)
			if seeded {
				// SET of the seed, then INCR: the two events the hosted script's commands fire
				entry = self.setWithLock(key, strconv.AppendUint(nil, current, 10), 0)
			}
			self.replaceValueWithLock(entry, raised)
			self.subscriber.publish(key)
			self.setKeyExpiryWithLock(entry, self.clock.Now().Add(time.Duration(ttlMs)*time.Millisecond))
			self.subscriber.publish(key)
			self.sequenceHigh = max(self.sequenceHigh, next)
			reply = RedisBulkReply(raised)
			return nil
		})
		if err != nil {
			return nil, err
		}
		if reply != nil {
			return reply, nil
		}
		if err := self.raiseSequenceCeiling(ctx, ceiling); err != nil {
			return nil, err
		}
	}
}

// Writes ceiling durably unless one at least as high is written already, and only then lets the memory hand out
// values below it. Holds no stateLock across the write.
func (self *StorageMemory) raiseSequenceCeiling(ctx context.Context, ceiling uint64) error {
	self.ceilingLock.Lock()
	defer self.ceilingLock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	written := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		written = ceiling <= self.sequenceCeiling
	}()
	if written {
		return nil
	}
	// never below a write that may have landed with its answer lost, so the ceiling on the disk only rises
	ceiling = max(ceiling, self.sequenceCeilingTried)
	self.sequenceCeilingTried = ceiling
	key := strconv.FormatUint(ceiling, 10)
	testHookBarrier("storage_memory.sequence_ceiling.before", key)
	if err := self.ceiling.WriteSequenceCeiling(ceiling); err != nil {
		return fmt.Errorf("the push sequence's ceiling: %w", err)
	}
	testHookBarrier("storage_memory.sequence_ceiling.after", key)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sequenceCeiling = max(self.sequenceCeiling, ceiling)
	return nil
}

// The memory as a twin's call reaches it, its lock held for the run (RedisTwinStore).
type storageMemoryTwinStore struct {
	memory *StorageMemory
}

// TIME, on the memory's clock.
func (self *storageMemoryTwinStore) NowWithLock() time.Time {
	return self.memory.clock.Now()
}

// Counts the stray key in Stats.
func (self *storageMemoryTwinStore) UndeclaredWithLock(key string) {
	self.memory.undeclaredKeyCount += 1
}

// A copy of the string's value.
func (self *storageMemoryTwinStore) GetWithLock(key string) ([]byte, bool, error) {
	entry, err := self.memory.stringEntryWithLock(key)
	if err != nil || entry == nil {
		return nil, false, err
	}
	return slices.Clone(entry.value), true, nil
}

// SET on the memory, firing its events.
func (self *storageMemoryTwinStore) SetWithLock(key string, value []byte, ttl time.Duration) error {
	self.memory.setWithLock(key, value, ttl)
	return nil
}

// INCRBY on the memory, firing its events.
func (self *storageMemoryTwinStore) IncrementWithLock(key string, delta int64, ttl time.Duration) (int64, error) {
	return self.memory.incrementWithLock(key, delta, ttl)
}

// DEL on the memory, firing its event.
func (self *storageMemoryTwinStore) DeleteWithLock(key string) error {
	self.memory.deleteWithLock(key)
	return nil
}

// PEXPIRE on the memory, firing its event.
func (self *storageMemoryTwinStore) ExpireWithLock(key string, ttl time.Duration) (bool, error) {
	return self.memory.expireWithLock(key, ttl), nil
}

// PEXPIRE NX on the memory, firing its event only when it sets the ttl.
func (self *storageMemoryTwinStore) ExpireIfNoneWithLock(key string, ttl time.Duration) (bool, error) {
	entry, ok := self.memory.entries[key]
	if !ok || entry.expiry != nil {
		return false, nil
	}
	return self.memory.expireWithLock(key, ttl), nil
}

// Whether the memory holds the key, of any kind.
func (self *storageMemoryTwinStore) ExistsWithLock(key string) bool {
	_, ok := self.memory.entries[key]
	return ok
}

// The key's ttl's end, the zero time for none.
func (self *storageMemoryTwinStore) ExpireTimeWithLock(key string) (time.Time, bool) {
	entry, ok := self.memory.entries[key]
	if !ok {
		return time.Time{}, false
	}
	if entry.expiry == nil {
		return time.Time{}, true
	}
	return entry.expiry.at, true
}

// A copy of the field's value.
func (self *storageMemoryTwinStore) HashGetWithLock(key string, field string) ([]byte, bool, error) {
	entry, err := self.memory.hashEntryWithLock(key)
	if err != nil || entry == nil {
		return nil, false, err
	}
	value, ok := entry.fields[field]
	if !ok {
		return nil, false, nil
	}
	return slices.Clone(value.value), true, nil
}

// Copies of every field's value.
func (self *storageMemoryTwinStore) HashGetAllWithLock(key string) (map[string][]byte, error) {
	entry, err := self.memory.hashEntryWithLock(key)
	if err != nil {
		return nil, err
	}
	fieldValues := map[string][]byte{}
	if entry != nil {
		for field, value := range entry.fields {
			fieldValues[field] = slices.Clone(value.value)
		}
	}
	return fieldValues, nil
}

// HSET on the memory.
func (self *storageMemoryTwinStore) HashSetWithLock(key string, fieldValues map[string][]byte) error {
	return self.memory.hashSetWithLock(key, fieldValues)
}

// HDEL on the memory.
func (self *storageMemoryTwinStore) HashDeleteWithLock(key string, fields []string) error {
	return self.memory.hashDeleteWithLock(key, fields)
}

// HPEXPIRE on the memory.
func (self *storageMemoryTwinStore) HashExpireWithLock(key string, fields []string, ttl time.Duration) error {
	return self.memory.hashExpireWithLock(key, fields, ttl)
}

// HINCRBY on the memory.
func (self *storageMemoryTwinStore) HashIncrementWithLock(key string, field string, delta int64) (int64, error) {
	return self.memory.hashIncrementWithLock(key, field, delta)
}

// XADD on the memory, waking a blocked group read.
func (self *storageMemoryTwinStore) StreamAddWithLock(key string, maxLength int64, fieldValues map[string][]byte) (string, error) {
	return self.memory.streamAddWithLock(key, maxLength, fieldValues)
}

// A copy of the stream's last entry.
func (self *storageMemoryTwinStore) StreamLastWithLock(key string) (*RedisStreamEntry, bool, error) {
	entry, err := self.memory.streamEntryWithLock(key, false)
	if err != nil || entry == nil || len(entry.stream.entries) == 0 {
		return nil, false, err
	}
	return entry.stream.entries[len(entry.stream.entries)-1].reply(), true, nil
}
