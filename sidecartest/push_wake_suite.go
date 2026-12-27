// RunPushStoreSuite's cases for §19.4's rate row (SDK-M8-10): pushservice.WakeRateScript taking a client's
// window and counting its wake against a vendor's cap in one step on {wake_<C>}, on FakeRedis with the twin in
// push_wake_twins.go and on server's real Redis with the Lua, so the twin stays honest (D-TEST-2). Windows and
// caps run on the target's KeyTimeout, so a real store waits seconds, and each case uses a client id no other
// case shares.

package sidecartest

import (
	"fmt"
	"strconv"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/pushservice"
)

func pushWakeSuiteCases() []pushSuiteCase {
	return []pushSuiteCase{
		{name: "the rate script takes the window and counts the wake, then answers the held window's start", run: casePushWakeRateTakesTheWindow},
		{name: "a lapsed window is taken again while the cap counts on", run: casePushWakeRateCapCountsOn},
		{name: "a cap's field lapses on its own", run: casePushWakeRateCapLapses},
		{name: "each fcm topic's cap is a field of its own beside apns's", run: casePushWakeRateFcmTopics},
		{name: "a cap whose most is reached takes no window, so another topic's wake still goes", run: casePushWakeRateCapTakesNoWindow},
		{name: "the rate script refuses malformed arguments and writes nothing", run: casePushWakeRateRefuses},
	}
}

// The most wakes of one cap window the cases that count on give the script.
const pushWakeSuiteCapMaxCount = int64(3)

// Runs the rate script for clientId at nowMs, the window windowMs, capField's cap window capWindowMs with
// capMaxCount its most: 0, 1 or 2 as the script answers, and the held window's start or the cap's count.
func (self *pushSuiteEnv) wakeRateAnswer(clientId connect.Id, nowMs int64, window time.Duration, capField string, capWindow time.Duration, capMaxCount int64) (int64, int64, error) {
	reply, err := self.target.Redis.RunScript(self.ctx, pushservice.WakeRateScript, []string{pushservice.WakeRateKey(clientId)}, []string{
		strconv.FormatInt(nowMs, 10),
		strconv.FormatInt(window.Milliseconds(), 10),
		capField,
		strconv.FormatInt(capWindow.Milliseconds(), 10),
		strconv.FormatInt(capMaxCount, 10),
	})
	if err != nil {
		return 0, 0, err
	}
	if reply == nil || reply.Kind != sidecar.RedisReplyArray || len(reply.Replies) != 2 || reply.Replies[0].Kind != sidecar.RedisReplyInteger {
		return 0, 0, fmt.Errorf("a reply of %+v", reply)
	}
	answer, value := reply.Replies[0].Integer, reply.Replies[1]
	switch {
	case answer == 0 && value.Kind == sidecar.RedisReplyBulk:
		start, err := strconv.ParseInt(string(value.Bulk), 10, 64)
		return answer, start, err
	case (answer == 1 || answer == 2) && value.Kind == sidecar.RedisReplyInteger:
		return answer, value.Integer, nil
	}
	return 0, 0, fmt.Errorf("a reply of %+v", reply)
}

// wakeRateAnswer under a cap no case that calls it reaches: whether it took the window.
func (self *pushSuiteEnv) wakeRate(clientId connect.Id, nowMs int64, window time.Duration, capField string, capWindow time.Duration) (bool, int64, error) {
	answer, value, err := self.wakeRateAnswer(clientId, nowMs, window, capField, capWindow, pushWakeSuiteCapMaxCount)
	if err != nil {
		return false, 0, err
	}
	if answer == 2 {
		return false, 0, fmt.Errorf("%s capped at %d", capField, value)
	}
	return answer == 1, value, nil
}

// Fails unless the rate script answers taken and value.
func (self *pushSuiteEnv) expectWakeRate(clientId connect.Id, nowMs int64, window time.Duration, capField string, capWindow time.Duration, wantTaken bool, wantValue int64) error {
	taken, value, err := self.wakeRate(clientId, nowMs, window, capField, capWindow)
	if err != nil {
		return err
	}
	if taken != wantTaken || value != wantValue {
		return fmt.Errorf("at %d %s answered taken %t value %d, want %t and %d", nowMs, capField, taken, value, wantTaken, wantValue)
	}
	return nil
}

// A time well past any a test clock starts at, and distinct per call, so a held window's start is told apart.
const pushWakeSuiteNowMs = int64(1_800_000_000_000)

func casePushWakeRateTakesTheWindow(env *pushSuiteEnv) error {
	clientId := pushSuiteClientId()
	window := env.target.KeyTimeout
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs, window, "apns", 30*window, true, 1); err != nil {
		return err
	}
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs+1, window, "apns", 30*window, false, pushWakeSuiteNowMs); err != nil {
		return err
	}
	fieldValues, err := env.target.Redis.HashGetAll(env.ctx, pushservice.WakeRateKey(clientId))
	if err != nil {
		return err
	}
	if len(fieldValues) != 2 || string(fieldValues["w"]) != strconv.FormatInt(pushWakeSuiteNowMs, 10) || string(fieldValues["apns"]) != "1" {
		return fmt.Errorf("the hash holds %q", fieldValues)
	}
	return nil
}

func casePushWakeRateCapCountsOn(env *pushSuiteEnv) error {
	clientId := pushSuiteClientId()
	window := env.target.KeyTimeout
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs, window, "apns", 30*window, true, 1); err != nil {
		return err
	}
	env.target.Pass(window + window/2)
	return env.expectWakeRate(clientId, pushWakeSuiteNowMs+2, window, "apns", 30*window, true, 2)
}

func casePushWakeRateCapLapses(env *pushSuiteEnv) error {
	clientId := pushSuiteClientId()
	window := env.target.KeyTimeout
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs, window, "apns", window, true, 1); err != nil {
		return err
	}
	env.target.Pass(window + window/2)
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs+3, window, "apns", window, true, 1); err != nil {
		return err
	}
	return nil
}

func casePushWakeRateFcmTopics(env *pushSuiteEnv) error {
	clientId := pushSuiteClientId()
	window := env.target.KeyTimeout
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs, window, "fcm:mail", 30*window, true, 1); err != nil {
		return err
	}
	env.target.Pass(window + window/2)
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs+4, window, "fcm:team", 30*window, true, 1); err != nil {
		return err
	}
	env.target.Pass(window + window/2)
	if err := env.expectWakeRate(clientId, pushWakeSuiteNowMs+5, window, "fcm:mail", 30*window, true, 2); err != nil {
		return err
	}
	fieldValues, err := env.target.Redis.HashGetAll(env.ctx, pushservice.WakeRateKey(clientId))
	if err != nil {
		return err
	}
	if string(fieldValues["fcm:mail"]) != "2" || string(fieldValues["fcm:team"]) != "1" || fieldValues["apns"] != nil {
		return fmt.Errorf("the hash holds %q", fieldValues)
	}
	return nil
}

func casePushWakeRateCapTakesNoWindow(env *pushSuiteEnv) error {
	clientId := pushSuiteClientId()
	window := env.target.KeyTimeout
	expect := func(nowMs int64, capField string, wantAnswer int64, wantValue int64) error {
		answer, value, err := env.wakeRateAnswer(clientId, nowMs, window, capField, 30*window, 1)
		if err != nil {
			return err
		}
		if answer != wantAnswer || value != wantValue {
			return fmt.Errorf("at %d %s answered %d and %d, want %d and %d", nowMs, capField, answer, value, wantAnswer, wantValue)
		}
		return nil
	}
	if err := expect(pushWakeSuiteNowMs, "fcm:mail", 1, 1); err != nil {
		return err
	}
	env.target.Pass(window + window/2)
	if err := expect(pushWakeSuiteNowMs+6, "fcm:mail", 2, 1); err != nil {
		return err
	}
	// the capped wake left nothing behind: the other topic's takes the window as its own
	if err := expect(pushWakeSuiteNowMs+7, "fcm:evs", 1, 1); err != nil {
		return err
	}
	return expect(pushWakeSuiteNowMs+8, "fcm:mail", 0, pushWakeSuiteNowMs+7)
}

func casePushWakeRateRefuses(env *pushSuiteEnv) error {
	clientId := pushSuiteClientId()
	key := pushservice.WakeRateKey(clientId)
	for _, args := range [][]string{
		{"0", "10000", "apns", "3600000", "3"},
		{"1800000000000", "-1", "apns", "3600000", "3"},
		{"1800000000000", "10000", "apns", "", "3"},
		{"1800000000000", "10000", "fcm:MAIL", "60000", "1"},
		{"1800000000000", "10000", "w", "60000", "1"},
		{"1800000000000", "10000", "fcm:", "60000", "1"},
		{"18000000000000000", "10000", "apns", "3600000", "3"},
		{"1800000000000", "10000", "apns", "3600000", "0"},
		{"1800000000000", "10000", "apns", "3600000"},
	} {
		if _, err := env.target.Redis.RunScript(env.ctx, pushservice.WakeRateScript, []string{key}, args); err == nil {
			return fmt.Errorf("arguments %q were taken", args)
		}
	}
	fieldValues, err := env.target.Redis.HashGetAll(env.ctx, key)
	if err != nil {
		return err
	}
	if len(fieldValues) != 0 {
		return fmt.Errorf("a refused call wrote %q", fieldValues)
	}
	return nil
}
