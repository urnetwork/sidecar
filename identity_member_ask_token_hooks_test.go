//go:build sidecar_testhooks && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/connect"
)

// A person who joins a team by its link asks to be let in as soon as the enrollment has answered. The run loop may hold
// the new identity by then and not have installed its token yet: the ask waits for that too, and api has the join when
// it ends. Before, the ask found no token, and the join went a minute later.
func TestAJoinRightAfterTheEnrollmentWaitsForTheToken(t *testing.T) {
	testAJoinWaitsForTheToken(t, false)
}

// The same of a join the device asks for as the member it is enrolled for.
func TestAJoinAsTheEnrolledMemberWaitsForTheToken(t *testing.T) { testAJoinWaitsForTheToken(t, true) }

func testAJoinWaitsForTheToken(t *testing.T, asBound bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	bearer, _ := testMemberInviteBearer(t)
	text, err := FormatMemberInvite(bearer, testMemberInviteFragment(t, newTestConfigNet(t)))
	if err != nil {
		t.Fatal(err)
	}
	invite, err := ParseMemberInvite(text, nil)
	if err != nil {
		t.Fatal(err)
	}

	world := newTestEnrollWorld(t)
	memberId := NewId()
	world.api.memberId = &memberId
	joins := make(chan string, 4)
	world.sidecar.sidecarApi.setTransport(memberAskTestTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/network/member-invite-join" {
			return world.api.RoundTrip(request)
		}
		joins <- strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
		return testApiAnswer(http.StatusOK, map[string]any{})
	}))

	installing, released := make(chan struct{}), make(chan struct{})
	var installingOnce, releasedOnce sync.Once
	release := func() { releasedOnce.Do(func() { close(released) }) }
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "api.set_by_jwt.before" {
			installingOnce.Do(func() { close(installing) })
			<-released
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	// before the sidecar's close, which waits for its loop
	t.Cleanup(release)
	if err := world.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	testAwait(t, installing, "the run loop to bring the token")
	identity, secrets := world.sidecar.currentIdentity(), world.sidecar.currentCoreSecrets()
	if identity == nil || world.sidecar.sidecarApi.currentByJwt() != "" {
		t.Fatalf("the held pass has the identity %+v, and its token: %t", identity, world.sidecar.sidecarApi.currentByJwt() != "")
	}

	asking := &testWaitedContext{Context: ctx, waited: make(chan struct{})}
	asked := make(chan error, 1)
	go func() {
		if asBound {
			asked <- world.sidecar.AskToJoinAsBound(asking, invite)
		} else {
			asked <- world.sidecar.AskToJoin(asking, invite, memberId, false)
		}
	}()
	select {
	case <-asking.waited:
	case err := <-asked:
		t.Fatalf("the ask ended before the token was there: %v", err)
	}
	// the ask anchors the device before it takes its turn to post, the first wait of one that is past the run loop's
	if _, err := readSidecarAnchor(secrets); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("the ask went on without the token and ended with: %v", <-asked)
	}
	release()
	if err := <-asked; err != nil {
		t.Fatalf("the ask: %v", err)
	}
	select {
	case byJwt := <-joins:
		if _, clientId, ok := sidecarJwtClient(byJwt); !ok || clientId != identity.ClientId {
			t.Fatalf("the join came with a token of %s, want %s", clientId, identity.ClientId)
		}
	default:
		t.Fatal("the ask ended and api has no join")
	}
	ask, err := world.sidecar.memberAsk()
	if err != nil || ask == nil || ask.SentAtMs == 0 {
		t.Fatalf("the device keeps %+v, %v", ask, err)
	}
	connect.AssertEqual(t, ask.MemberId, memberId)
}
