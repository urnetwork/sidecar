// FakeRedis's scripts. This fake runs no Lua: each RedisScript has a Go twin, registered by the same Name, that does
// what its Source does. The twin and its call are the root's (host_redis.go's RedisTwin and RedisTwinCall), which a
// Community holder's StorageMemory runs too, so evs's twins (the root's storage_memory_twins.go) and this package's
// own run alike on both stores. A twin holds the fake's lock for its whole run, which is what atomic on its slot
// means, and reaches only the keys its call declared, which is what the rule in RedisScript.Source says a script may
// touch.
//
// A twin is only as true as its author made it, so T3 runs the real Source through the same scenario (Q-TEST-1), and
// a divergence fails.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
)

// What a script does: the root's RedisTwin. A twin returns the reply the Lua would, and an error for its error_reply.
type FakeRedisScriptFunction = sidecar.RedisTwin

// One run of a script: its KEYS, its ARGV and the fake's data, for the length of the run alone. The root's
// RedisTwinCall.
type FakeRedisScriptCall = sidecar.RedisTwinCall

// Binds a script's twin to its Name. Registering one twice is a bug in the test, so it panics.
func (self *FakeRedis) RegisterScript(name string, function FakeRedisScriptFunction) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, exists := self.twins[name]; exists {
		panic(fmt.Sprintf("a second twin for script %q", name))
	}
	self.twins[name] = function
}

func (self *FakeRedis) RunScript(ctx context.Context, script *sidecar.RedisScript, keys []string, args []string) (*sidecar.RedisReply, error) {
	var reply *sidecar.RedisReply
	err := self.call(ctx, "script:"+script.Name, keys, func() error {
		twin, ok := self.twins[script.Name]
		if !ok {
			return fmt.Errorf("%w: %q", ErrRedisNoTwin, script.Name)
		}
		var err error
		reply, err = twin(sidecar.NewRedisTwinCall(&fakeRedisTwinStore{redis: self}, slices.Clone(keys), slices.Clone(args)))
		return err
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// The fake's data as a twin's call reaches it, the fake's lock held for the run (sidecar.RedisTwinStore).
type fakeRedisTwinStore struct {
	redis *FakeRedis
}

func (self *fakeRedisTwinStore) NowWithLock() time.Time {
	return self.redis.clock.Now()
}

func (self *fakeRedisTwinStore) UndeclaredWithLock(key string) {
	self.redis.violateWithLock(fmt.Sprintf("a script reached %q, which its KEYS do not name", key))
}

func (self *fakeRedisTwinStore) GetWithLock(key string) ([]byte, bool, error) {
	entry, err := self.redis.stringEntryWithLock(key)
	if err != nil || entry == nil {
		return nil, false, err
	}
	return slices.Clone(entry.value), true, nil
}

func (self *fakeRedisTwinStore) SetWithLock(key string, value []byte, ttl time.Duration) error {
	self.redis.setWithLock(key, value, ttl)
	return nil
}

func (self *fakeRedisTwinStore) IncrementWithLock(key string, delta int64, ttl time.Duration) (int64, error) {
	return self.redis.incrementWithLock(key, delta, ttl)
}

func (self *fakeRedisTwinStore) DeleteWithLock(key string) error {
	if _, exists := self.redis.entries[key]; exists {
		delete(self.redis.entries, key)
		self.redis.subscriber.publish(key)
	}
	return nil
}

func (self *fakeRedisTwinStore) ExpireWithLock(key string, ttl time.Duration) (bool, error) {
	entry, exists := self.redis.entries[key]
	if exists {
		self.redis.setExpiryWithLock(key, entry, ttl)
		self.redis.subscriber.publish(key)
	}
	return exists, nil
}

func (self *fakeRedisTwinStore) ExpireIfNoneWithLock(key string, ttl time.Duration) (bool, error) {
	entry, exists := self.redis.entries[key]
	if !exists || !entry.expiresAt.IsZero() {
		return false, nil
	}
	self.redis.setExpiryWithLock(key, entry, ttl)
	self.redis.subscriber.publish(key)
	return true, nil
}

func (self *fakeRedisTwinStore) ExistsWithLock(key string) bool {
	_, exists := self.redis.entries[key]
	return exists
}

func (self *fakeRedisTwinStore) ExpireTimeWithLock(key string) (time.Time, bool) {
	entry, exists := self.redis.entries[key]
	if !exists {
		return time.Time{}, false
	}
	return entry.expiresAt, true
}

func (self *fakeRedisTwinStore) HashGetWithLock(key string, field string) ([]byte, bool, error) {
	entry, err := self.redis.hashEntryWithLock(key)
	if err != nil || entry == nil {
		return nil, false, err
	}
	value, ok := entry.fields[field]
	if !ok {
		return nil, false, nil
	}
	return slices.Clone(value.value), true, nil
}

func (self *fakeRedisTwinStore) HashGetAllWithLock(key string) (map[string][]byte, error) {
	entry, err := self.redis.hashEntryWithLock(key)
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

func (self *fakeRedisTwinStore) HashSetWithLock(key string, fieldValues map[string][]byte) error {
	return self.redis.hashSetWithLock(key, fieldValues)
}

func (self *fakeRedisTwinStore) HashDeleteWithLock(key string, fields []string) error {
	return self.redis.hashDeleteWithLock(key, fields)
}

func (self *fakeRedisTwinStore) HashExpireWithLock(key string, fields []string, ttl time.Duration) error {
	return self.redis.hashExpireWithLock(key, fields, ttl)
}

func (self *fakeRedisTwinStore) HashIncrementWithLock(key string, field string, delta int64) (int64, error) {
	entry, err := self.redis.hashEntryWithLock(key)
	if err != nil {
		return 0, err
	}
	if entry == nil {
		entry = &fakeRedisEntry{kind: fakeRedisHash, fields: map[string]*fakeRedisField{}}
		self.redis.entries[key] = entry
	}
	current, ok := entry.fields[field]
	if !ok {
		current = &fakeRedisField{value: []byte("0")}
		entry.fields[field] = current
	}
	value, err := strconv.ParseInt(string(current.value), 10, 64)
	if err != nil {
		return 0, errors.New("ERR hash value is not an integer")
	}
	value += delta
	current.value = []byte(strconv.FormatInt(value, 10))
	return value, nil
}

func (self *fakeRedisTwinStore) StreamAddWithLock(key string, maxLength int64, fieldValues map[string][]byte) (string, error) {
	return self.redis.streamAddWithLock(key, maxLength, fieldValues)
}

func (self *fakeRedisTwinStore) StreamGroupCreateFromStartWithLock(key string, group string) (bool, error) {
	entry, err := self.redis.streamEntryWithLock(key, true)
	if err != nil {
		return false, err
	}
	if _, exists := entry.stream.groups[group]; exists {
		return false, nil
	}
	entry.stream.groups[group] = &fakeRedisGroup{}
	return true, nil
}

func (self *fakeRedisTwinStore) StreamGroupKeepWithLock(key string, group string, consumer string, entryId string) (bool, error) {
	id, err := parseRedisStreamId(entryId)
	if err != nil {
		return false, err
	}
	entry, groupState, err := self.redis.groupWithLock(key, group)
	if err != nil {
		return false, err
	}
	at := slices.IndexFunc(groupState.pending, func(pending *fakeRedisPending) bool {
		return pending.id == id && pending.consumer == consumer
	})
	if at < 0 {
		return false, nil
	}
	if !slices.ContainsFunc(entry.stream.entries, func(streamEntry *fakeRedisStreamEntry) bool { return streamEntry.id == id }) {
		// an entry trimmed from the stream leaves the pending list too (Redis 7's XCLAIM)
		groupState.pending = slices.Delete(groupState.pending, at, at+1)
		return false, nil
	}
	groupState.pending[at].deliveredAt = self.redis.clock.Now()
	return true, nil
}

func (self *fakeRedisTwinStore) StreamLastWithLock(key string) (*sidecar.RedisStreamEntry, bool, error) {
	entry, err := self.redis.streamEntryWithLock(key, false)
	if err != nil || entry == nil || len(entry.stream.entries) == 0 {
		return nil, false, err
	}
	return entry.stream.entries[len(entry.stream.entries)-1].reply(), true, nil
}

func (self *FakeRedis) violateWithLock(violation string) {
	self.violations = append(self.violations, violation)
	if self.settings.Report != nil {
		self.settings.Report(violation)
	}
}

// A bulk reply, as a script's string or a version comes back.
func RedisBulkReply(value []byte) *sidecar.RedisReply {
	return sidecar.RedisBulkReply(value)
}

func RedisIntegerReply(value int64) *sidecar.RedisReply {
	return sidecar.RedisIntegerReply(value)
}

func RedisNilReply() *sidecar.RedisReply {
	return sidecar.RedisNilReply()
}

func RedisArrayReply(replies ...*sidecar.RedisReply) *sidecar.RedisReply {
	return sidecar.RedisArrayReply(replies...)
}

// A version as a script must return one: a canonical decimal string in a bulk reply, never a Lua number
// (D-PROTO-12).
func RedisVersionReply(version uint64) *sidecar.RedisReply {
	return sidecar.RedisVersionReply(version)
}
