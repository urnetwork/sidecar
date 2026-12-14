//go:build !sidecar_http && !sidecar_page && !ios_extension

// The Go twins of evsservice's Redis scripts (host_redis.go's RedisTwin), which a store that runs no Lua runs in their
// place: a Community holder's StorageMemory, whose evs runs the same scripts hosted evs runs (§11.13.1's memory row;
// owner decision 816's answer 2), and sidecartest's FakeRedis, whose RegisterEvsTwins registers these. Each is
// registered under its script's Name from host_redis.go, the one the script itself names, so neither drifts from the
// other, and StorageMemory wraps evs_push_sequence_raise by name to keep its sequence above every value it sent
// before (storage_memory_script.go).
//
// A twin is only as true as its author made it, so T3 runs the real Source through the same scenarios (Q-TEST-1),
// and a divergence fails.

package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Shred retries check that an ack key is absent, without loading its fields.
const GkmAckExistsScriptName = "gkm_ack_exists"

// Mirrors Redis EXISTS for a single group acknowledgement key, including one with no creation time.
func GkmAckExistsTwin(call *RedisTwinCall) (*RedisReply, error) {
	if len(call.Keys) != 1 {
		return nil, fmt.Errorf("%s takes one key", GkmAckExistsScriptName)
	}
	exists, err := call.Exists(call.Keys[0])
	if err != nil {
		return nil, err
	}
	if exists {
		return RedisIntegerReply(1), nil
	}
	return RedisIntegerReply(0), nil
}

// Binds each evs script's twin to its Name through register: FakeRedis's RegisterScript, or StorageMemory's at its
// construction.
func RegisterEvsRedisTwins(register func(name string, twin RedisTwin)) {
	register(EvsHeadCachePutScriptName, evsHeadCachePutTwin)
	register(EvsBudgetLeaseTakeScriptName, evsBudgetLeaseTakeTwin)
	register(EvsBudgetLeaseReleaseScriptName, evsBudgetLeaseReleaseTwin)
	register("evs_budget_publish_epoch", evsBudgetPublishEpochTwin)
	register(EvsPushSequenceRaiseScriptName, evsPushSequenceRaiseTwin)
	register(EvsLeasePutScriptName, evsLeasePutTwin)
	register(EvsLeaseDeleteScriptName, evsLeaseDeleteTwin)
	register(EvsLeaseSweepScriptName, evsLeaseSweepTwin)
	register(EvsClientRepoPutScriptName, evsClientRepoPutTwin)
	register(EvsClientRepoRemoveScriptName, evsClientRepoRemoveTwin)
	register(EvsNightlySumsWriteScriptName, evsNightlySumsWriteTwin)
	register(EvsNightlySumsMissingScriptName, evsNightlySumsMissingTwin)
}

// A ttl argument in ms, as the scripts take PEXPIRE's.
func evsTwinTtl(text string) (time.Duration, error) {
	ttlMs, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(ttlMs) * time.Millisecond, nil
}

// One field of a night written whole, and the night's key given its ttl while it has none (PEXPIRE NX). KEYS[1]
// {evsn_<night>}; ARGV the field, its value, the ttl in ms. 1.
func evsNightlySumsWriteTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	field, value, ttlText := call.Args[0], call.Args[1], call.Args[2]
	if err := call.HashSet(key, map[string][]byte{field: []byte(value)}); err != nil {
		return nil, err
	}
	ttl, err := evsTwinTtl(ttlText)
	if err != nil {
		return nil, err
	}
	if _, err := call.ExpireIfNone(key, ttl); err != nil {
		return nil, err
	}
	return RedisIntegerReply(1), nil
}

// The fields of ARGV the night's key lacks, in ARGV's order, as HEXISTS finds them. KEYS[1] {evsn_<night>}.
func evsNightlySumsMissingTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	missing := []*RedisReply{}
	for _, field := range call.Args {
		_, found, err := call.HashGet(key, field)
		if err != nil {
			return nil, err
		}
		if !found {
			missing = append(missing, RedisBulkReply([]byte(field)))
		}
	}
	return RedisArrayReply(missing...), nil
}

// The holder commits its saved state and published allowance under the same lease check.
func evsBudgetPublishEpochTwin(call *RedisTwinCall) (*RedisReply, error) {
	key, args := call.Keys[0], call.Args
	current, found, err := call.HashGet(key, args[0])
	if err != nil {
		return nil, err
	}
	if !found || string(current) != args[1] {
		return RedisIntegerReply(0), nil
	}
	stateMs, err := strconv.ParseInt(args[4], 10, 64)
	if err != nil {
		return nil, err
	}
	allowanceMs, err := strconv.ParseInt(args[7], 10, 64)
	if err != nil {
		return nil, err
	}
	if err := call.HashSet(key, map[string][]byte{args[2]: []byte(args[3]), args[5]: []byte(args[6])}); err != nil {
		return nil, err
	}
	if err := call.HashExpire(key, []string{args[2]}, time.Duration(stateMs)*time.Millisecond); err != nil {
		return nil, err
	}
	if err := call.HashExpire(key, []string{args[5]}, time.Duration(allowanceMs)*time.Millisecond); err != nil {
		return nil, err
	}
	return RedisIntegerReply(1), nil
}

// A lease field taken or renewed: set to the holder while absent or already the holder's, with its own ttl. KEYS[1]
// the cluster's {nvb_} key; ARGV the field, the holder, the ttl in ms. 2 taken, 1 renewed.
func evsBudgetLeaseTakeTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	field, holder, ttlText := call.Args[0], call.Args[1], call.Args[2]
	current, found, err := call.HashGet(key, field)
	if err != nil {
		return nil, err
	}
	if found && string(current) != holder {
		return RedisIntegerReply(0), nil
	}
	if err := call.HashSet(key, map[string][]byte{field: []byte(holder)}); err != nil {
		return nil, err
	}
	ttl, err := evsTwinTtl(ttlText)
	if err != nil {
		return nil, err
	}
	if err := call.HashExpire(key, []string{field}, ttl); err != nil {
		return nil, err
	}
	if !found {
		return RedisIntegerReply(2), nil
	}
	return RedisIntegerReply(1), nil
}

// A lease field released only while the holder holds it. KEYS[1] the key; ARGV the field, the holder.
func evsBudgetLeaseReleaseTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	field, holder := call.Args[0], call.Args[1]
	current, found, err := call.HashGet(key, field)
	if err != nil {
		return nil, err
	}
	if !found || string(current) != holder {
		return RedisIntegerReply(0), nil
	}
	if err := call.HashDelete(key, []string{field}); err != nil {
		return nil, err
	}
	return RedisIntegerReply(1), nil
}

// Whether canonical decimal a is above b, compared by length then by bytes, as the Lua compares them.
func evsDecimalAbove(a string, b string) bool {
	if len(a) != len(b) {
		return len(b) < len(a)
	}
	return b < a
}

// {evsh_<repo_id>}'s write: the ref's entry and version field set only if the version rises, the key's ttl extended.
// KEYS[1] the key; ARGV the ref, the version, the entry, the ttl in ms.
func evsHeadCachePutTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	ref, version, entry, ttlText := call.Args[0], call.Args[1], call.Args[2], call.Args[3]
	current, found, err := call.HashGet(key, "v:"+ref)
	if err != nil {
		return nil, err
	}
	if found && !evsDecimalAbove(version, string(current)) {
		return RedisIntegerReply(0), nil
	}
	if err := call.HashSet(key, map[string][]byte{"v:" + ref: []byte(version), ref: []byte(entry)}); err != nil {
		return nil, err
	}
	ttl, err := evsTwinTtl(ttlText)
	if err != nil {
		return nil, err
	}
	if _, err := call.Expire(key, ttl); err != nil {
		return nil, err
	}
	return RedisIntegerReply(1), nil
}

// {evsq_<repo_id>}'s raise: SET to the master's TIME in µs x 1,000 as joined strings when absent, then INCR, PEXPIRE,
// and GET's bulk string. KEYS[1] the key; ARGV[1] the ttl in ms. StorageMemory runs its own raise in this one's place,
// which also seeds from its ceiling and keeps every value below it (storage_memory_script.go).
func evsPushSequenceRaiseTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	exists, err := call.Exists(key)
	if err != nil {
		return nil, err
	}
	if !exists {
		// TIME's seconds, its microseconds zero-padded to six digits and "000", joined as strings: µs x 1,000
		now := call.Now()
		seed := strconv.FormatInt(now.Unix(), 10) + fmt.Sprintf("%06d", now.Nanosecond()/1000) + "000"
		if err := call.Set(key, []byte(seed), 0); err != nil {
			return nil, err
		}
	}
	value, _, err := call.Get(key)
	if err != nil {
		return nil, err
	}
	// INCR in Redis's own 64-bit integers, as the real command does: never through a double
	current, err := strconv.ParseInt(string(value), 10, 64)
	if err != nil {
		return nil, err
	}
	raised := []byte(strconv.FormatInt(current+1, 10))
	if err := call.Set(key, raised, 0); err != nil {
		return nil, err
	}
	ttl, err := evsTwinTtl(call.Args[0])
	if err != nil {
		return nil, err
	}
	if _, err := call.Expire(key, ttl); err != nil {
		return nil, err
	}
	return RedisBulkReply(raised), nil
}

// {evsl_<repo_id>}'s write: refuses a new holder at the cap, else sets each field, extends both keys and raises the
// version. KEYS[1] the leases, KEYS[2] the version; ARGV now ms, holder, cap, ttl ms, then field and expiry pairs.
func evsLeasePutTwin(call *RedisTwinCall) (*RedisReply, error) {
	leaseKey, versionKey := call.Keys[0], call.Keys[1]
	now, err := strconv.ParseInt(call.Args[0], 10, 64)
	if err != nil {
		return nil, err
	}
	holder := call.Args[1]
	limit, err := strconv.ParseInt(call.Args[2], 10, 64)
	if err != nil {
		return nil, err
	}
	ttl, err := evsTwinTtl(call.Args[3])
	if err != nil {
		return nil, err
	}
	fields, err := call.HashGetAll(leaseKey)
	if err != nil {
		return nil, err
	}
	holders := map[string]bool{}
	for field, value := range fields {
		fieldHolder, _, found := strings.Cut(field, "|")
		expiry, err := strconv.ParseInt(string(value), 10, 64)
		if !found || err != nil || expiry <= now {
			continue
		}
		holders[fieldHolder] = true
	}
	if !holders[holder] && limit <= int64(len(holders)) {
		return RedisIntegerReply(0), nil
	}
	set := map[string][]byte{}
	for i := 4; i+1 < len(call.Args); i += 2 {
		set[call.Args[i]] = []byte(call.Args[i+1])
	}
	if err := call.HashSet(leaseKey, set); err != nil {
		return nil, err
	}
	if _, err := call.Expire(leaseKey, ttl); err != nil {
		return nil, err
	}
	if _, err := call.Increment(versionKey, 0); err != nil {
		return nil, err
	}
	if _, err := call.Expire(versionKey, ttl); err != nil {
		return nil, err
	}
	return RedisIntegerReply(1), nil
}

// {evsl_<repo_id>}'s removal: exact fields, or every field under a prefix; the version raised when any went.
func evsLeaseDeleteTwin(call *RedisTwinCall) (*RedisReply, error) {
	leaseKey, versionKey := call.Keys[0], call.Keys[1]
	fields, err := call.HashGetAll(leaseKey)
	if err != nil {
		return nil, err
	}
	remove := []string{}
	for _, name := range call.Args[1:] {
		if call.Args[0] == "prefix" {
			for field := range fields {
				if strings.HasPrefix(field, name) {
					remove = append(remove, field)
				}
			}
			continue
		}
		if _, ok := fields[name]; ok {
			remove = append(remove, name)
		}
	}
	if 0 < len(remove) {
		if err := call.HashDelete(leaseKey, remove); err != nil {
			return nil, err
		}
		if _, err := call.Increment(versionKey, 0); err != nil {
			return nil, err
		}
	}
	return RedisIntegerReply(int64(len(remove))), nil
}

// {evsl_<repo_id>}'s sweep: every field whose expiry has passed, the version raised when any went.
func evsLeaseSweepTwin(call *RedisTwinCall) (*RedisReply, error) {
	leaseKey, versionKey := call.Keys[0], call.Keys[1]
	now, err := strconv.ParseInt(call.Args[0], 10, 64)
	if err != nil {
		return nil, err
	}
	fields, err := call.HashGetAll(leaseKey)
	if err != nil {
		return nil, err
	}
	remove := []string{}
	for field, value := range fields {
		if expiry, err := strconv.ParseInt(string(value), 10, 64); err == nil && expiry <= now {
			remove = append(remove, field)
		}
	}
	if 0 < len(remove) {
		if err := call.HashDelete(leaseKey, remove); err != nil {
			return nil, err
		}
		if _, err := call.Increment(versionKey, 0); err != nil {
			return nil, err
		}
	}
	return RedisIntegerReply(int64(len(remove))), nil
}

// {evsc_<client_id>}'s count: drops the members whose score has lapsed, refuses a new repo at the cap, else scores the
// repo now and extends the key. KEYS[1] the client's repos; ARGV now ms, the repo, the cap, the newest lapsed score in
// ms, the ttl in ms. 0 refused, 1 added, 2 renewed. A store that runs no Lua has no sorted set, so the twin keeps the
// set as a hash of member to score, which no caller reads but these twins; the real Source's ZADD, ZCARD and
// ZREMRANGEBYSCORE run on the private Redis in server's evshost tests.
func evsClientRepoPutTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	if _, err := strconv.ParseInt(call.Args[0], 10, 64); err != nil {
		return nil, err
	}
	repo := call.Args[1]
	limit, err := strconv.ParseInt(call.Args[2], 10, 64)
	if err != nil {
		return nil, err
	}
	lapsed, err := strconv.ParseInt(call.Args[3], 10, 64)
	if err != nil {
		return nil, err
	}
	ttl, err := evsTwinTtl(call.Args[4])
	if err != nil {
		return nil, err
	}
	members, err := call.HashGetAll(key)
	if err != nil {
		return nil, err
	}
	remove := []string{}
	for member, value := range members {
		if score, err := strconv.ParseInt(string(value), 10, 64); err != nil || score <= lapsed {
			remove = append(remove, member)
			delete(members, member)
		}
	}
	if 0 < len(remove) {
		if err := call.HashDelete(key, remove); err != nil {
			return nil, err
		}
	}
	_, held := members[repo]
	if !held && limit <= int64(len(members)) {
		return RedisIntegerReply(0), nil
	}
	if err := call.HashSet(key, map[string][]byte{repo: []byte(call.Args[0])}); err != nil {
		return nil, err
	}
	if _, err := call.Expire(key, ttl); err != nil {
		return nil, err
	}
	if held {
		return RedisIntegerReply(2), nil
	}
	return RedisIntegerReply(1), nil
}

// {evsc_<client_id>}'s removal of one repo: how many went. KEYS[1] the client's repos; ARGV the repo.
func evsClientRepoRemoveTwin(call *RedisTwinCall) (*RedisReply, error) {
	key := call.Keys[0]
	if _, held, err := call.HashGet(key, call.Args[0]); err != nil {
		return nil, err
	} else if !held {
		return RedisIntegerReply(0), nil
	}
	if err := call.HashDelete(key, []string{call.Args[0]}); err != nil {
		return nil, err
	}
	return RedisIntegerReply(1), nil
}
