//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// A store that is read-only until the network pays is asked for a claim once (harness_session_unpaid.go).

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Has the store refuse the first device's writes until the network pays, and say so in its answers to reads, until pay. refused counts
// the pushes that it refused.
func (self *testOfflineSession) unpaid(t *testing.T) (refused *atomic.Int64, pay func()) {
	t.Helper()
	since := time.Time{}
	set := func(at time.Time) {
		self.writer.world.stateLock.Lock()
		defer self.writer.world.stateLock.Unlock()
		since = at
		self.writer.world.takesWrites = func() time.Duration {
			if since.IsZero() {
				return 0
			}
			return self.clock.Now().Sub(since)
		}
	}
	set(time.Time{})
	refused = &atomic.Int64{}
	refuse := testLinkRefuses(t, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	self.link.set(func(request *http.Request) (*http.Response, error) {
		if !evsTestIsPush(request) {
			return nil, nil
		}
		refused.Add(1)
		return refuse(request)
	})
	return refused, func() {
		self.link.set(nil)
		set(self.clock.Now())
	}
}

// PAY-3. The credit runs out while an agent's session is given up. Its next turn goes on through every step, and the session through more
// renewals than the store has room to refuse, on one refused write. Once the network has paid the claim is taken again.
func TestSessionAtRestGoesOnUnpaid(t *testing.T) {
	spec := harnessLoopTool("work", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: "done", Trust: HarnessToolTrusted}, nil
	})
	session, world, agent := newTestRestingAgent(t, map[string]*HarnessToolSpec{spec.Name: spec})
	session.rests(t, agent)
	refused, pay := session.unpaid(t)
	script := []*harnessScriptedCall{}
	for _, callId := range []string{"call_1", "call_2", "call_3", "call_4", "call_5"} {
		script = append(script, harnessToolsCall([3]string{callId, spec.Name, "{}"}))
	}
	world.router.script(append(script, harnessTextCall("Done."))...)
	if reason, _ := testPromptEnd(t, agent, "Work on it."); reason != HarnessStopEnded {
		t.Fatalf("the prompt ended with %q", reason)
	}
	end := session.clock.Now().Add(10 * time.Minute)
	session.await(t, "ten minutes", agent.lease, func() bool { return !session.clock.Now().Before(end) })
	world.router.script(harnessTextCall("Still here."))
	if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopEnded || !agent.lease.admitsAction(t.Context()) {
		t.Fatalf("ten minutes later the prompt ended with %q", reason)
	}
	if count := refused.Load(); count != 1 {
		t.Fatalf("the store refused %d writes", count)
	}

	pay()
	session.await(t, "the claim", agent.lease, func() bool {
		agent.lease.stateLock.Lock()
		defer agent.lease.stateLock.Unlock()
		return !agent.lease.away
	})
	if _, err := session.second.acquire(t.Context(), session.runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("another device gets it:", err)
	}
}

// Each kind of session goes on through ten minutes of renewals on one refused write: one with its claim and one that no device had yet,
// the person's own and a scheduled run's.
func TestSessionGoesOnUnpaid(t *testing.T) {
	for _, isNew := range []bool{false, true} {
		for _, isOwn := range []bool{false, true} {
			session := newTestOfflineSession(t, NewId())
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			acquire := session.first.acquire
			if isOwn {
				acquire = session.first.acquireOwn
			}
			begin := func() *harnessSessionLease {
				lease, err := acquire(ctx, session.runId)
				if err != nil {
					t.Fatalf("new %t, own %t: %v", isNew, isOwn, err)
				}
				t.Cleanup(lease.release)
				return lease
			}
			var lease *harnessSessionLease
			if !isNew {
				lease = begin()
			}
			refused, pay := session.unpaid(t)
			if isNew {
				lease = begin()
			}
			version := lease.version
			testSessionClaimHolderAway(t, ctx, lease, 20)
			if count := refused.Load(); count != 1 {
				t.Fatalf("new %t, own %t: the store refused %d writes", isNew, isOwn, count)
			}
			pay()
			session.clock.Advance(session.first.settings.SessionClaimRenewAfter)
			awaitSessionClaimRenewal(t, ctx, lease, version)
		}
	}
}

// What says that the store still refuses claims: its last answer to a write, for a moment, and after that its answers to reads. Only a
// refused write begins it, and an answer that no write was refused since then ends it.
func TestSessionClaimUnpaidWords(t *testing.T) {
	_, claims, _ := testSessionClaimPair(t, NewId())
	clock := claims.clock.(*harnessTestClock)
	vault, err := claims.open()
	if err != nil {
		t.Fatal(err)
	}
	other := *vault
	other.enrollment = &testNetworkId
	require := func(when string, want bool) {
		t.Helper()
		if claims.isUnpaid(vault) != want || claims.isUnpaid(&other) {
			t.Fatalf("%s: want %t", when, want)
		}
	}
	const hour = uint64(time.Hour / time.Millisecond)
	refuse := func() { claims.wrote(vault, errSessionClaimStoreReadOnly) }
	claims.heard(vault, 1)
	require("no write was refused", false)
	refuse()
	require("a write was refused", true)
	claims.heard(vault, 0)
	require("the read said nothing", true)
	clock.Advance(claims.settings.SessionClaimAskAgainAfter - time.Millisecond)
	claims.heard(vault, hour)
	require("another host has not heard yet", true)
	clock.Advance(time.Millisecond)
	require("nothing confirmed the refusal", false)
	claims.heard(vault, 1)
	clock.Advance(time.Hour)
	require("the last read confirmed it", true)
	claims.heard(&other, hour/2)
	require("another store takes writes", true)
	claims.heard(vault, hour/2)
	require("it took writes since", false)
	claims.heard(vault, 1)
	require("no write was refused since", false)
	refuse()
	claims.wrote(vault, nil)
	require("a write landed", false)
}
