//go:build !sidecar_http && !ios_extension

// ServiceHost.Redis: the Redis Cluster behind engines, with go-redis kept in server (§4.5). The
// interface and its value types are operator-core's (owner decision 251); the key-tag rule's helpers
// stay here. It holds soft state only. Every key is rebuildable (D-OPS-7), from Postgres or a
// cluster, by re-registration, or by restarting above its old values, so a lost key costs a resync,
// never correctness, and evs and gkm keep nothing durable here (owner decision 136).
//
// Rules every caller keeps:
//
//   - Keys of one call share one hash tag, since production's cluster answers CROSSSLOT otherwise and
//     a one-node Redis would not (§22.4's lint). RedisKeysShareTag states the rule. No script or MULTI
//     spans two slots (§18.7's WK1).
//   - What has no method here runs as a script: a family's sorted sets and hash arithmetic, and every
//     read-then-write that must be atomic. A hot path stays at one script a call, which §22.5 counts
//     with an op-counting Redis (a Find is one, §9.8).
//   - A large number never passes through Lua, which holds numbers as doubles, exact only below 2^53:
//     versions and sequences travel as canonical decimal strings, compared as §6.8 says, and come back
//     as bulk replies (§6.8, §11.10). A stream id compares as its two integer parts.
//   - Inline packet and frame paths never wait on this interface (I-12), and an unset or unavailable
//     projection refuses (connect/CODESTYLE.md:107).
//
// An absent key or field is an answer, reported by found, never an error. An error means Redis did not
// answer, so the caller does not know what a write did. Each section says what then fails open or
// closed.
//
// A store that runs no Lua runs each script's Go twin (RedisTwin) instead: a Community holder's StorageMemory
// (§11.13.1's memory row), and sidecartest's FakeRedis. Both run the same twins through RedisTwinCall, so evs
// keeps one code path over a hosted cluster and a holder's memory (owner decision 816's answer 2), and the
// scripts' Names below are the one spelling the engines' scripts and their twins share.

package sidecar

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

var (
	// What production's cluster answers a call whose keys are on two slots, and what a store that runs no Lua
	// answers keys that share a slot only by luck, with no shared hash tag: §22.4's lint at run time.
	ErrRedisCrossSlot = errors.New("CROSSSLOT Keys in request don't hash to the same slot")
	// An operation on a key of another kind.
	ErrRedisWrongType = errors.New("WRONGTYPE Operation against a key holding the wrong kind of value")
	// A read of a stream group that does not exist.
	ErrRedisNoGroup = errors.New("NOGROUP No such consumer group for this key")
	// A script whose Name has no twin registered in a store that runs no Lua.
	ErrRedisNoTwin = errors.New("no Go twin registered for this script")
	// A script reached a key its KEYS do not name.
	ErrRedisKeyNotDeclared = errors.New("ERR Script attempted to access a key not in KEYS")
)

// evs's scripts' Names (evsservice's sequence.go, head_cache.go, subscribe.go, budget_loop.go and nightly_sums.go),
// which the scripts and their twins (storage_memory_twins.go) both take from here, so neither can drift from the
// other.
const (
	EvsPushSequenceRaiseScriptName  = "evs_push_sequence_raise"
	EvsHeadCachePutScriptName       = "evs_head_cache_put"
	EvsLeasePutScriptName           = "evs_lease_put"
	EvsLeaseDeleteScriptName        = "evs_lease_delete"
	EvsLeaseSweepScriptName         = "evs_lease_sweep"
	EvsClientRepoPutScriptName      = "evs_client_repo_put"
	EvsClientRepoRemoveScriptName   = "evs_client_repo_remove"
	EvsBudgetLeaseTakeScriptName    = "evs_budget_lease_take"
	EvsBudgetLeaseReleaseScriptName = "evs_budget_lease_release"
	EvsNightlySumsWriteScriptName   = "evs_nightly_sums_write"
	EvsNightlySumsMissingScriptName = "evs_nightly_sums_missing"
)

// What lies between key's first { and the next }, and whether it has that. An empty {} is no tag.
func redisKeyTag(key string) (string, bool) {
	if start := strings.IndexByte(key, '{'); 0 <= start {
		if length := strings.IndexByte(key[start+1:], '}'); 0 < length {
			return key[start+1 : start+1+length], true
		}
	}
	return "", false
}

// The part of a key Redis Cluster hashes: its tag, else the whole key. {scp_c}ver and {scp_c}n share
// "scp_c".
func RedisHashTag(key string) string {
	if tag, tagged := redisKeyTag(key); tagged {
		return tag
	}
	return key
}

// Whether one call may name these keys, by §22.4's rule: a call of two or more keys shares one hash
// tag, and each key carries it. A key with no tag fails, even one that hashes alike, as scp_c does
// beside {scp_c}n, since that is the luck of a shared slot and not the rule. One key needs no tag.
// What a fake checks to fail as production's cluster does.
func RedisKeysShareTag(keys []string) bool {
	if len(keys) < 2 {
		return true
	}
	firstTag, tagged := redisKeyTag(keys[0])
	if !tagged {
		return false
	}
	for _, key := range keys[1:] {
		if tag, tagged := redisKeyTag(key); !tagged || tag != firstTag {
			return false
		}
	}
	return true
}

// A Lua script, a package-level value run by its SHA-1.
type RedisScript = operator.RedisScript

// What a RedisReply holds. The zero value is a nil reply.
type RedisReplyKind = operator.RedisReplyKind

const (
	// A Lua nil or false, or a command's nil.
	RedisReplyNil = operator.RedisReplyNil
	// Exact as an int64.
	RedisReplyInteger = operator.RedisReplyInteger
	// A string, binary safe, and what a version must come back as.
	RedisReplyBulk  = operator.RedisReplyBulk
	RedisReplyArray = operator.RedisReplyArray
)

// What a script returned.
type RedisReply = operator.RedisReply

// A stream entry, as XRANGE and XREADGROUP give it.
type RedisStreamEntry = operator.RedisStreamEntry

// One keyspace event from the process's shared subscriber.
type RedisKeyEvent = operator.RedisKeyEvent

// Runs on the shared subscriber's goroutine, so it never blocks or does I/O.
type RedisKeyEventFunction = operator.RedisKeyEventFunction

// See the rules above.
type Redis = operator.Redis

// A bulk reply, as a script's string or a version comes back.
func RedisBulkReply(value []byte) *RedisReply {
	return &RedisReply{Kind: RedisReplyBulk, Bulk: value}
}

// An integer reply, exact as an int64.
func RedisIntegerReply(value int64) *RedisReply {
	return &RedisReply{Kind: RedisReplyInteger, Integer: value}
}

// A nil reply: a Lua nil or false, or a command's nil.
func RedisNilReply() *RedisReply {
	return &RedisReply{Kind: RedisReplyNil}
}

// An array reply of replies, in order.
func RedisArrayReply(replies ...*RedisReply) *RedisReply {
	return &RedisReply{Kind: RedisReplyArray, Replies: replies}
}

// A version as a script must return one: a canonical decimal string in a bulk reply, never a Lua number (D-PROTO-12).
func RedisVersionReply(version uint64) *RedisReply {
	return RedisBulkReply(strconv.AppendUint(nil, version, 10))
}

// A script's Go twin, which a store that runs no Lua runs in its place, registered under the script's Name. It does
// what its Source does and returns the reply the Lua would, and an error for its error_reply; writes made before an
// error stay, as Redis keeps a script's writes. A twin is only as true as its author made it, so T3 runs the real
// Source through the same scenarios (Q-TEST-1), and a divergence fails.
type RedisTwin func(call *RedisTwinCall) (*RedisReply, error)

// What a twin's call reaches: one store's keys, which the store holds locked for the whole run, so a run is atomic
// as a script is on its slot. Each method is the command it is named for, on a key the call has checked its KEYS
// name and with a ttl the call has checked, so StorageMemory and FakeRedis implement only the commands.
type RedisTwinStore interface {
	// TIME: the store's clock, read inside the script.
	NowWithLock() time.Time
	// The script reached key, which its KEYS do not name: the store records the broken rule.
	UndeclaredWithLock(key string)
	// GET: an absent key is no error, a key of another kind is ErrRedisWrongType.
	GetWithLock(key string) ([]byte, bool, error)
	// SET, replacing a key of any kind; a ttl of zero sets no expiry.
	SetWithLock(key string, value []byte, ttl time.Duration) error
	// INCRBY of delta, then EXPIRE NX of a positive ttl: an absent key counts from 0, a key's ttl stays.
	IncrementWithLock(key string, delta int64, ttl time.Duration) (int64, error)
	// DEL of one key.
	DeleteWithLock(key string) error
	// PEXPIRE of a positive ttl. false when the key is absent.
	ExpireWithLock(key string, ttl time.Duration) (bool, error)
	// PEXPIRE NX of a positive ttl: only while the key has none. false when it is absent or has one.
	ExpireIfNoneWithLock(key string, ttl time.Duration) (bool, error)
	// EXISTS of one key, of any kind.
	ExistsWithLock(key string) bool
	// PEXPIRETIME: when the key expires, the zero time for no expiry, and false when it is absent.
	ExpireTimeWithLock(key string) (time.Time, bool)
	HashGetWithLock(key string, field string) ([]byte, bool, error)
	// HGETALL: an absent key is an empty map.
	HashGetAllWithLock(key string) (map[string][]byte, error)
	// HSET, clearing each field's own ttl.
	HashSetWithLock(key string, fieldValues map[string][]byte) error
	// HDEL; a hash losing its last field is deleted, with the DEL's event.
	HashDeleteWithLock(key string, fields []string) error
	// HPEXPIRE of a positive ttl on each field present.
	HashExpireWithLock(key string, fields []string, ttl time.Duration) error
	// HINCRBY of delta, keeping the field's own ttl: an absent field counts from 0.
	HashIncrementWithLock(key string, field string, delta int64) (int64, error)
	// XADD with MAXLEN ~ maxLength, zero for none.
	StreamAddWithLock(key string, maxLength int64, fieldValues map[string][]byte) (string, error)
	// XREVRANGE + - COUNT 1: found false while the stream is absent or empty.
	StreamLastWithLock(key string) (*RedisStreamEntry, bool, error)
}

// One run of a twin: its KEYS, its ARGV and its store, for the length of the run alone. Every key it reaches must be
// one of Keys, as the rule in RedisScript.Source says, or the call fails with ErrRedisKeyNotDeclared.
type RedisTwinCall struct {
	// KEYS, as declared. Read a key from here, as the Lua reads KEYS[n], and never build one.
	Keys []string
	// ARGV.
	Args  []string
	store RedisTwinStore
}

// A run of keys and args on store, which the store builds with its lock held.
func NewRedisTwinCall(store RedisTwinStore, keys []string, args []string) *RedisTwinCall {
	return &RedisTwinCall{Keys: keys, Args: args, store: store}
}

// Fails a key the call's KEYS do not name, telling the store, as a script that reaches past its keys fails.
func (self *RedisTwinCall) check(key string) error {
	if !slices.Contains(self.Keys, key) {
		self.store.UndeclaredWithLock(key)
		return ErrRedisKeyNotDeclared
	}
	return nil
}

// A ttl Redis would read as something else, which a call refuses before its store sees it: a negative one anywhere,
// and zero where it would delete (PEXPIRE 0, HPEXPIRE 0).
func checkRedisTwinTtl(ttl time.Duration, positive bool) error {
	if ttl < 0 || (positive && ttl == 0) {
		return errors.New("ERR invalid expire time in '" + ttl.String() + "'")
	}
	return nil
}

// TIME: the store's clock, read inside the script.
func (self *RedisTwinCall) Now() time.Time {
	return self.store.NowWithLock()
}

// GET: an absent key is no error, and a key of another kind is ErrRedisWrongType.
func (self *RedisTwinCall) Get(key string) ([]byte, bool, error) {
	if err := self.check(key); err != nil {
		return nil, false, err
	}
	return self.store.GetWithLock(key)
}

// SET, replacing a key of any kind: a ttl of zero sets none, and a negative one is an error.
func (self *RedisTwinCall) Set(key string, value []byte, ttl time.Duration) error {
	if err := self.check(key); err != nil {
		return err
	}
	if err := checkRedisTwinTtl(ttl, false); err != nil {
		return err
	}
	return self.store.SetWithLock(key, value, ttl)
}

// INCR with EXPIRE NX of ttl, zero for none, so the first increment sets the key's life.
func (self *RedisTwinCall) Increment(key string, ttl time.Duration) (int64, error) {
	if err := self.check(key); err != nil {
		return 0, err
	}
	if err := checkRedisTwinTtl(ttl, false); err != nil {
		return 0, err
	}
	return self.store.IncrementWithLock(key, 1, ttl)
}

// INCRBY or DECRBY of delta, in place: an absent key counts from 0 with no ttl, and a key's ttl stays.
func (self *RedisTwinCall) IncrementBy(key string, delta int64) (int64, error) {
	if err := self.check(key); err != nil {
		return 0, err
	}
	return self.store.IncrementWithLock(key, delta, 0)
}

// DEL of one key; an absent one is no error.
func (self *RedisTwinCall) Delete(key string) error {
	if err := self.check(key); err != nil {
		return err
	}
	return self.store.DeleteWithLock(key)
}

// PEXPIRE of a positive ttl, zero being an error since it would delete the key. false when the key is absent.
func (self *RedisTwinCall) Expire(key string, ttl time.Duration) (bool, error) {
	if err := self.check(key); err != nil {
		return false, err
	}
	if err := checkRedisTwinTtl(ttl, true); err != nil {
		return false, err
	}
	return self.store.ExpireWithLock(key, ttl)
}

// EXPIRE NX: sets the key's ttl only while it has none, and fires the g event only then, as a master does, so a key's
// expiry starts once per key generation (§6.8).
func (self *RedisTwinCall) ExpireIfNone(key string, ttl time.Duration) (bool, error) {
	if err := self.check(key); err != nil {
		return false, err
	}
	if err := checkRedisTwinTtl(ttl, true); err != nil {
		return false, err
	}
	return self.store.ExpireIfNoneWithLock(key, ttl)
}

// EXISTS of one key, of any kind.
func (self *RedisTwinCall) Exists(key string) (bool, error) {
	if err := self.check(key); err != nil {
		return false, err
	}
	return self.store.ExistsWithLock(key), nil
}

// PEXPIRETIME, which a script's PTTL reads against TIME: when the key expires, the zero time for none, and found false
// while it is absent.
func (self *RedisTwinCall) ExpireTime(key string) (time.Time, bool, error) {
	if err := self.check(key); err != nil {
		return time.Time{}, false, err
	}
	expiresAt, found := self.store.ExpireTimeWithLock(key)
	return expiresAt, found, nil
}

// HGET of one field.
func (self *RedisTwinCall) HashGet(key string, field string) ([]byte, bool, error) {
	if err := self.check(key); err != nil {
		return nil, false, err
	}
	return self.store.HashGetWithLock(key, field)
}

// HGETALL: an absent key is an empty map.
func (self *RedisTwinCall) HashGetAll(key string) (map[string][]byte, error) {
	if err := self.check(key); err != nil {
		return nil, err
	}
	return self.store.HashGetAllWithLock(key)
}

// HSET, clearing each field's own ttl.
func (self *RedisTwinCall) HashSet(key string, fieldValues map[string][]byte) error {
	if err := self.check(key); err != nil {
		return err
	}
	return self.store.HashSetWithLock(key, fieldValues)
}

// HDEL; a hash losing its last field is deleted.
func (self *RedisTwinCall) HashDelete(key string, fields []string) error {
	if err := self.check(key); err != nil {
		return err
	}
	return self.store.HashDeleteWithLock(key, fields)
}

// HPEXPIRE of a positive ttl on each field present.
func (self *RedisTwinCall) HashExpire(key string, fields []string, ttl time.Duration) error {
	if err := self.check(key); err != nil {
		return err
	}
	if err := checkRedisTwinTtl(ttl, true); err != nil {
		return err
	}
	return self.store.HashExpireWithLock(key, fields, ttl)
}

// HINCRBY of one: the field raised in place, its own ttl kept as Redis keeps it, where HashSet clears it. An absent
// field counts from 0, and one that is no integer is Redis's error.
func (self *RedisTwinCall) HashIncrement(key string, field string) (int64, error) {
	if err := self.check(key); err != nil {
		return 0, err
	}
	return self.store.HashIncrementWithLock(key, field, 1)
}

// HINCRBY of delta: as HashIncrement, by any amount.
func (self *RedisTwinCall) HashIncrementBy(key string, field string, delta int64) (int64, error) {
	if err := self.check(key); err != nil {
		return 0, err
	}
	return self.store.HashIncrementWithLock(key, field, delta)
}

// XADD with MAXLEN ~ maxLength, zero for none.
func (self *RedisTwinCall) StreamAdd(key string, maxLength int64, fieldValues map[string][]byte) (string, error) {
	if err := self.check(key); err != nil {
		return "", err
	}
	return self.store.StreamAddWithLock(key, maxLength, fieldValues)
}

// XGROUP CREATE with 0-0 and MKSTREAM. False means the group existed and retained its cursor.
func (self *RedisTwinCall) StreamGroupCreateFromStart(key string, group string) (bool, error) {
	if err := self.check(key); err != nil {
		return false, err
	}
	store, ok := self.store.(interface {
		StreamGroupCreateFromStartWithLock(key string, group string) (bool, error)
	})
	if !ok {
		return false, errors.New("redis twin store does not support creating stream groups")
	}
	return store.StreamGroupCreateFromStartWithLock(key, group)
}

// XCLAIM entryId JUSTID for consumer where XPENDING shows it as consumer's, which counts it as idle from now. False means
// that it is not consumer's, or gone from the stream.
func (self *RedisTwinCall) StreamGroupKeep(key string, group string, consumer string, entryId string) (bool, error) {
	if err := self.check(key); err != nil {
		return false, err
	}
	store, ok := self.store.(interface {
		StreamGroupKeepWithLock(key string, group string, consumer string, entryId string) (bool, error)
	})
	if !ok {
		return false, errors.New("redis twin store does not support keeping a group's entries")
	}
	return store.StreamGroupKeepWithLock(key, group, consumer, entryId)
}

// XREVRANGE + - COUNT 1: the stream's last entry, found false while the stream is absent or empty.
func (self *RedisTwinCall) StreamLast(key string) (*RedisStreamEntry, bool, error) {
	if err := self.check(key); err != nil {
		return nil, false, err
	}
	return self.store.StreamLastWithLock(key)
}
