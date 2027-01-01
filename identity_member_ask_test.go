//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// When a join that waits is due again: soon after a post api did not take, later with each further one, up to an hour,
// and long after one it took.
func TestAJoinIsDueLaterWithEachPostThatApiDoesNotTake(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := testDefaultSettings()
	sidecar := &Sidecar{clock: clock, settings: settings}
	at := clock.Now().UnixMilli()
	missed, taken := &sidecarMemberAsk{TriedAtMs: at}, &sidecarMemberAsk{TriedAtMs: at, SentAtMs: at}
	for _, test := range []struct {
		ask         *sidecarMemberAsk
		missedCount int
		wait        time.Duration
	}{
		{ask: &sidecarMemberAsk{}, missedCount: 0, wait: 0},
		{ask: &sidecarMemberAsk{TriedAtMs: at + time.Hour.Milliseconds()}, missedCount: 0, wait: 0},
		{ask: missed, missedCount: 0, wait: time.Minute},
		{ask: missed, missedCount: 1, wait: 2 * time.Minute},
		{ask: missed, missedCount: 5, wait: 32 * time.Minute},
		{ask: missed, missedCount: 6, wait: time.Hour},
		{ask: missed, missedCount: 1000, wait: time.Hour},
		{ask: taken, missedCount: 0, wait: 6 * time.Hour},
		{ask: taken, missedCount: 3, wait: 6 * time.Hour},
	} {
		wait := sidecar.memberAskWait(test.ask, test.missedCount)
		if diff := test.wait - wait; diff < 0 || time.Millisecond < diff {
			t.Errorf("%+v after %d: due in %s, want %s", test.ask, test.missedCount, wait, test.wait)
		}
	}
	connect.AssertEqual(t, settings.MemberJoinRetryInterval, time.Minute)
}

// A transport that answers as a function does.
type memberAskTestTransport func(request *http.Request) (*http.Response, error)

func (self memberAskTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// The device signs out while its join is on its way: the answer's time stays with the ask, in the network it was made in.
func TestAJoinIsAnsweredAfterTheDeviceSignedOut(t *testing.T) {
	sidecar, _, _ := newIdentityTestSidecar(t)
	identity, secrets := sidecar.currentIdentity(), sidecar.currentCoreSecrets()
	posts := 0
	api, err := newSidecarApi(sidecar.settings, memberAskTestTransport(func(request *http.Request) (*http.Response, error) {
		posts += 1
		sidecar.stateLock.Lock()
		defer sidecar.stateLock.Unlock()
		sidecar.identity, sidecar.coreSecrets = nil, nil
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}), sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-join-test")
	sidecar.sidecarApi = api
	if err := putMemberAsk(secrets, &sidecarMemberAsk{
		Version: sidecarMemberAskVersion, NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, InviteId: NewId(), MemberId: NewId(),
		Mac: make([]byte, 32), AskedAtMs: sidecar.clock.Now().UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.ResendJoin(t.Context()); err != nil || posts != 1 {
		t.Fatalf("%d posts, %v", posts, err)
	}
	if record, err := secrets.Get(sidecarMemberAskRecordName); err != nil || !strings.Contains(string(record), `"sent_at_ms"`) {
		t.Errorf("the ask: %s, %v", record, err)
	}
	requireError(t, sidecar.ResendJoin(t.Context()), ErrSidecarNoIdentity)
}

// A look at the join while the device has no token yet, as in a start before its client runs, sends nothing and puts
// nothing off: the join goes as soon as the token is there, not a retry's wait later.
func TestAJoinThatHadNoTokenIsStillDue(t *testing.T) {
	sidecar, _, _ := newIdentityTestSidecar(t)
	identity, secrets := sidecar.currentIdentity(), sidecar.currentCoreSecrets()
	posts := 0
	api, err := newSidecarApi(sidecar.settings, memberAskTestTransport(func(request *http.Request) (*http.Response, error) {
		posts += 1
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}), sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.sidecarApi = api
	if err := putMemberAsk(secrets, &sidecarMemberAsk{
		Version: sidecarMemberAskVersion, NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, InviteId: NewId(), MemberId: NewId(),
		Mac: make([]byte, 32), AskedAtMs: sidecar.clock.Now().UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	requireError(t, sidecar.ResendJoin(t.Context()), ErrSidecarApiNoToken)
	connect.AssertEqual(t, posts, 0)

	api.SetByJwt("a-synthetic-client-token-for-the-join-test")
	wait, missed := sidecar.sendDueJoin(t.Context(), 0)
	if posts != 1 || missed {
		t.Fatalf("%d posts once the token is there, the next in %s", posts, wait)
	}
	ask, err := sidecar.memberAsk()
	if err != nil || ask == nil || ask.SentAtMs == 0 {
		t.Fatalf("the device keeps %+v, %v", ask, err)
	}
}
