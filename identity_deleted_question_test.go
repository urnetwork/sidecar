//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"
)

// The world of the erase whose device was away until its token expired, and comes back to a server that answers with
// status and code. The token it then holds is the expired one, in the keychain too, as after a start.
func newTestExpiredWorld(t *testing.T, status int, code string) (*testNetworkEraseWorld, *testDeletionApi, string) {
	t.Helper()
	world := newTestNetworkEraseWorld(t)
	api := &testDeletionApi{testEnrollApi: world.api}
	api.answers(status, code)
	world.sidecar.sidecarApi.setTransport(api)
	identity := world.sidecar.Identity()
	issued := time.Now().Add(-9 * 24 * time.Hour)
	expired := testClientJwt(fmt.Sprintf(`{"jti":%q,"iat":%d,"exp":%d,"network_id":%q,"client_id":%q,"device_id":%q,"user_id":%q}`,
		NewId().String(), issued.Unix(), issued.Add(7*24*time.Hour).Unix(), identity.NetworkId, identity.ClientId, NewId(), identity.NetworkId))
	if err := persistSidecarByJwt(world.sidecar.currentCoreSecrets(), expired); err != nil {
		t.Fatal(err)
	}
	world.sidecar.sidecarApi.SetByJwt(expired)
	world.sidecar.runningGeneration().tokenManager.Load().requestRefresh()
	return world, api, expired
}

func endedFor(reason SidecarStateReason) func(status SidecarStatus) bool {
	return func(status SidecarStatus) bool {
		return status.State == SidecarStateUnenrolled && status.Reason == reason
	}
}

// A device that comes back with an expired token asks once whether its account was deleted, with that token. Only the
// server's own word for a deletion says so here, whatever else answers, and nothing is erased by any of it.
func TestAnExpiredDeviceAsksWhetherItsAccountWasDeleted(t *testing.T) {
	vectors := slices.Clone(testDeletionRefusals)
	vectors = append(vectors, struct {
		status int
		code   string
		want   error
	}{status: http.StatusUnauthorized, code: SidecarApiCodeNetworkDeleted})
	for _, vector := range vectors {
		world, api, expired := newTestExpiredWorld(t, vector.status, vector.code)
		want := SidecarReasonExpired
		if vector.want == nil {
			want = SidecarReasonNetworkDeleted
		}
		status := awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateUnenrolled })
		if status.Reason != want {
			t.Fatalf("%d %q: ended as %q, want %q", vector.status, vector.code, status.Reason, want)
		}
		if asked := api.askedWith(); !slices.Equal(asked, []string{expired}) {
			t.Fatalf("%d %q: asked %d times, want once with the expired token", vector.status, vector.code, len(asked))
		}
		world.assertOwn(t, true)
		if world.instance.networkErasePending(world.networkId) {
			t.Fatalf("%d %q: an erase began that nobody asked for", vector.status, vector.code)
		}
	}
}

// Where the server wasn't heard, the question is asked again as the connection returns, and the device then says that
// its account was deleted. It still erases nothing by itself.
func TestAnUnheardQuestionIsAskedAsTheConnectionReturns(t *testing.T) {
	world, api, expired := newTestExpiredWorld(t, 0, "")
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonExpired))
	api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
	world.sidecar.ConnectionReturned()
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonNetworkDeleted))
	if asked := api.askedWith(); !slices.Equal(asked, []string{expired}) {
		t.Fatalf("asked %d times, want once with the expired token", len(asked))
	}
	world.assertOwn(t, true)
	// the person's yes finds it as it finds one that heard at once
	if err := world.sidecar.HearNetworkDeleted(t.Context(), world.networkId, ""); err != nil || len(api.askedWith()) != 1 {
		t.Fatalf("heard before: %v, %d asked", err, len(api.askedWith()))
	}
}

// Locked while it is away, the device asks nothing until its keychain is open, says expired once it is, and then hears.
func TestAnUnheardQuestionOutlastsALock(t *testing.T) {
	world, api, expired := newTestExpiredWorld(t, 0, "")
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonExpired))
	api.answers(0, "")
	world.instance.Lock()
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
	if err := world.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonExpired))
	if asked := api.askedWith(); len(asked) != 0 {
		t.Fatalf("a lock and an unlock asked %d times", len(asked))
	}
	api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
	world.sidecar.ConnectionReturned()
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonNetworkDeleted))
	if asked := api.askedWith(); !slices.Equal(asked, []string{expired}) {
		t.Fatalf("asked %d times, want once with the expired token", len(asked))
	}
	// and what it heard outlasts the next lock
	world.instance.Lock()
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
	if err := world.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonNetworkDeleted))
	world.assertOwn(t, true)
}

// An answer that says no deletion closes the question, and one return of the connection asks a bounded number of times.
func TestAnAnswerClosesTheQuestion(t *testing.T) {
	world, api, _ := newTestExpiredWorld(t, http.StatusUnauthorized, "")
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonExpired))
	generation, count := world.sidecar.Status().Generation, world.sidecar.connectionReturns.Value()
	world.sidecar.ConnectionReturned()
	api.answers(http.StatusUnauthorized, "")
	// returns by itself once it is answered
	world.sidecar.askExpiredAgain(generation, count)
	if asked := api.askedWith(); len(asked) != 1 {
		t.Fatalf("asked %d times, want once", len(asked))
	}
	if status := world.sidecar.Status(); status.Reason != SidecarReasonExpired {
		t.Fatalf("an account that stands: %+v", status)
	}
	world.assertOwn(t, true)
}

// The manager ends a generation for what the question answered, and one that is closed over the question ends for
// nothing.
func TestTheTokenManagerEndsForTheAnswer(t *testing.T) {
	expired := testClientJwtAt("synthetic-expired", sdkScheduleNow.Add(-8*24*time.Hour), 7*24*time.Hour)
	for _, deleted := range []bool{false, true} {
		fixture := newTokenTestFixture(t, expired, refreshAnswer(newTokenTestClock(), "late"))
		asked := []string{}
		fixture.start(t, 1, func(args *sidecarTokenManagerArgs) {
			args.Deleted = func(ctx context.Context, byJwt string) bool {
				asked = append(asked, byJwt)
				return deleted
			}
		})
		fixture.awaitEvents(t, 1)
		want := SidecarReasonExpired
		if deleted {
			want = SidecarReasonNetworkDeleted
		}
		if !slices.Equal(fixture.refused, []SidecarStateReason{want}) || !slices.Equal(asked, []string{expired}) || fixture.refreshCount() != 0 {
			t.Fatalf("deleted %t: refused %v, asked %d, refreshes %d", deleted, fixture.refused, len(asked), fixture.refreshCount())
		}
	}

	fixture := newTokenTestFixture(t, expired, refreshAnswer(newTokenTestClock(), "late"))
	asking := make(chan struct{})
	fixture.start(t, 1, func(args *sidecarTokenManagerArgs) {
		args.Deleted = func(ctx context.Context, byJwt string) bool {
			close(asking)
			<-ctx.Done()
			return false
		}
	})
	<-asking
	fixture.manager.closeAndWait()
	if len(fixture.refused) != 0 {
		t.Fatalf("closed over the question: refused %v", fixture.refused)
	}
}

// Beside the daemon, which hears of no network, an app that opens has the question asked again. One that goes on
// following it doesn't.
func TestAnAppThatOpensBesideTheDaemonAsksAgain(t *testing.T) {
	world, api, _ := newTestExpiredWorld(t, 0, "")
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonExpired))
	events := newTestDaemonEvents(nil, newTokenTestClock())
	defer events.Attach(world.sidecar)()
	call := func(after string) {
		params, err := json.Marshal(&DaemonEventsParams{After: after})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DaemonEventsMethod(events).Handler(t.Context(), &DaemonCall{Params: params}); err != nil {
			t.Fatal(err)
		}
	}
	count := world.sidecar.connectionReturns.Value()
	call(events.cursorOf(0))
	if world.sidecar.connectionReturns.Value() != count {
		t.Fatal("an app that goes on following asked again")
	}
	api.answers(http.StatusUnauthorized, SidecarApiCodeNetworkDeleted)
	call("")
	awaitSidecarStatus(t, world.sidecar, endedFor(SidecarReasonNetworkDeleted))
	world.assertOwn(t, true)
}
