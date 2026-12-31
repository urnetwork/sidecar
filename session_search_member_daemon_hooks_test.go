//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"strconv"
	"testing"
)

// A config entry that arrives while the daemon searches starts the search again: the desktop app has the answer of the
// new state, where it was told that the search failed. A state that moves under every search still ends as an error.
func TestDaemonSessionSearchForMemberStartsAgainWhereItsStateMoved(t *testing.T) {
	core, net, held := newTestDaemonMemberSearch(t)
	method := testDaemonMemberSearchMethod()
	deliveryCount, movedCount := 0, 1
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name != "session.search.member.delivery.before" || key != "daemon" {
			return
		}
		deliveryCount += 1
		if deliveryCount <= movedCount {
			testSessionSearchMovesConfig(net, "moved under a daemon's search "+strconv.Itoa(movedCount)+" "+strconv.Itoa(deliveryCount))
		}
	}})
	defer SetTestHooks(nil)
	value, err := method.Handler(t.Context(), testDaemonMemberSearchCall(t, core, net.ownerMemberId, "fixture"))
	result, ok := value.(*SessionSearchResult)
	if err != nil || !ok || len(result.Runs) != 1 || result.Runs[0].RunId != held.runId || deliveryCount != 2 {
		t.Fatalf("a search whose state moved once answered %#v, %v after %d searches", value, err, deliveryCount)
	}
	attemptCount := DefaultSessionSettings().SearchAttemptCount
	deliveryCount, movedCount = 0, attemptCount
	value, err = method.Handler(t.Context(), testDaemonMemberSearchCall(t, core, net.ownerMemberId, "fixture"))
	if result, _ := value.(*SessionSearchResult); result != nil || !errors.Is(err, errSessionSearchSnapshot) || deliveryCount != attemptCount {
		t.Fatalf("a search whose state always moved answered %#v, %v after %d searches", value, err, deliveryCount)
	}
}
