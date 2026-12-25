//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// When a join that waits is due again: soon after a post api did not take, later with each further one, up to an hour,
// and long after one it took.
func TestAJoinIsDueLaterWithEachPostThatApiDoesNotTake(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := DefaultSidecarSettings()
	sidecar := &Sidecar{clock: clock, settings: settings}
	at := clock.Now().UnixMilli()
	missed, taken := &sidecarMemberAsk{TriedAtMs: at}, &sidecarMemberAsk{TriedAtMs: at, SentAtMs: at}
	for _, test := range []struct {
		ask         *sidecarMemberAsk
		missedCount int
		wait        time.Duration
	}{
		{&sidecarMemberAsk{}, 0, 0},
		{&sidecarMemberAsk{TriedAtMs: at + time.Hour.Milliseconds()}, 0, 0},
		{missed, 0, time.Minute},
		{missed, 1, 2 * time.Minute},
		{missed, 5, 32 * time.Minute},
		{missed, 6, time.Hour},
		{missed, 1000, time.Hour},
		{taken, 0, 6 * time.Hour},
		{taken, 3, 6 * time.Hour},
	} {
		wait := sidecar.memberAskWait(test.ask, test.missedCount)
		if diff := test.wait - wait; diff < 0 || time.Millisecond < diff {
			t.Errorf("%+v after %d: due in %s, want %s", test.ask, test.missedCount, wait, test.wait)
		}
	}
	connect.AssertEqual(t, settings.MemberJoinRetryInterval, time.Minute)
}
