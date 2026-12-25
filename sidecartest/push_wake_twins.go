// Go twins of the push sender's group creation, rate and keep scripts, holding the fake's lock for the whole run.
// RunPushStoreSuite runs the rate twin and the Lua through the same cases (push_wake_suite.go, D-TEST-2).

package sidecartest

import (
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
)

// Starts a group at the stream's beginning or reopens it without changing its cursor or pending list.
func pushWakeGroupCreateTwin(call *FakeRedisScriptCall) (*sidecar.RedisReply, error) {
	if len(call.Keys) != 1 || len(call.Args) != 1 {
		return nil, errPushTwinArguments
	}
	created, err := call.StreamGroupCreateFromStart(call.Keys[0], call.Args[0])
	if err != nil {
		return nil, err
	}
	if !created {
		return RedisIntegerReply(0), nil
	}
	return RedisIntegerReply(1), nil
}

// pushservice.WakeKeepScript.
func pushWakeKeepTwin(call *FakeRedisScriptCall) (*sidecar.RedisReply, error) {
	if len(call.Keys) != 1 || len(call.Args) < 3 {
		return nil, errPushTwinArguments
	}
	keptCount := int64(0)
	for _, entryId := range call.Args[2:] {
		kept, err := call.StreamGroupKeep(call.Keys[0], call.Args[0], call.Args[1], entryId)
		if err != nil {
			return nil, err
		}
		if kept {
			keptCount += 1
		}
	}
	return RedisIntegerReply(keptCount), nil
}

var errPushWakeRateTwinArguments = errors.New("ERR wake rate arguments malformed")

// The Lua's '^fcm:[a-z]+$'.
var pushWakeRateFcmFieldPattern = regexp.MustCompile(`^fcm:[a-z]+$`)

// The Lua's decimal: 1 to 15 digits, the first not 0.
func pushWakeRateTwinDecimal(text string) (int64, bool) {
	if text == "" || 15 < len(text) || text[0] < '1' || '9' < text[0] {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

// pushservice.WakeRateScript.
func pushWakeRateTwin(call *FakeRedisScriptCall) (*sidecar.RedisReply, error) {
	if len(call.Keys) != 1 {
		return nil, errPushTwinArguments
	}
	if len(call.Args) != 5 {
		return nil, errPushWakeRateTwinArguments
	}
	key := call.Keys[0]
	now, capField := call.Args[0], call.Args[2]
	_, nowOk := pushWakeRateTwinDecimal(now)
	windowMs, windowOk := pushWakeRateTwinDecimal(call.Args[1])
	capWindowMs, capWindowOk := pushWakeRateTwinDecimal(call.Args[3])
	capMaxCount, capMaxCountOk := pushWakeRateTwinDecimal(call.Args[4])
	if !nowOk || !windowOk || !capWindowOk || !capMaxCountOk || (capField != "apns" && !pushWakeRateFcmFieldPattern.MatchString(capField)) {
		return nil, errPushWakeRateTwinArguments
	}
	start, found, err := call.HashGet(key, "w")
	if err != nil {
		return nil, err
	}
	if found {
		return RedisArrayReply(RedisIntegerReply(0), RedisBulkReply(start)), nil
	}
	countedText, found, err := call.HashGet(key, capField)
	if err != nil {
		return nil, err
	}
	if found {
		if counted, err := strconv.ParseInt(string(countedText), 10, 64); err == nil && capMaxCount <= counted {
			return RedisArrayReply(RedisIntegerReply(2), RedisIntegerReply(counted)), nil
		}
	}
	if err := call.HashSet(key, map[string][]byte{"w": []byte(now)}); err != nil {
		return nil, err
	}
	if err := call.HashExpire(key, []string{"w"}, time.Duration(windowMs)*time.Millisecond); err != nil {
		return nil, err
	}
	count, err := call.HashIncrement(key, capField)
	if err != nil {
		return nil, err
	}
	if count == 1 {
		if err := call.HashExpire(key, []string{capField}, time.Duration(capWindowMs)*time.Millisecond); err != nil {
			return nil, err
		}
	}
	return RedisArrayReply(RedisIntegerReply(1), RedisIntegerReply(count)), nil
}
