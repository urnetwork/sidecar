package evsservice

import (
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Another evs host of the fixture's store, just started: its gate has read no list yet.
func (self *quotaGateFixture) startHost(settings *QuotaGateSettings) *QuotaGate {
	self.t.Helper()
	gate, err := newQuotaGate(self.ctx, self.host.ServiceHost(), settings)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(gate.Close)
	return gate
}

func requireTakesWrites(t *testing.T, state string, gate *QuotaGate, networkId connect.Id, want time.Duration) {
	t.Helper()
	if takes, known := gate.TakesWritesFor(networkId); !known || takes != want {
		t.Fatalf("%s: the gate says %v (known %t), want %v", state, takes, known, want)
	}
}

// How long the store has taken a network's writes is counted from the list that first left the network out, less the
// time another host may have gone on by the list before (QD-2094).
func TestQuotaGateTakesWritesSinceTheLastRefusal(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	settings := DefaultQuotaGateSettings()
	spread := settings.OverLimitSpread
	networkId, other := connect.NewId(), connect.NewId()
	if takes, known := fixture.gate.TakesWritesFor(networkId); known {
		t.Fatalf("a host that has read no list says %v", takes)
	}
	fixture.gate.refresh(fixture.ctx)
	requireTakesWrites(t, "a host's first list", fixture.gate, networkId, 0)
	fixture.clock.Advance(spread + time.Minute)
	requireTakesWrites(t, "a minute past the spread", fixture.gate, networkId, time.Minute)

	refusals := []struct {
		name string
		set  func(refused bool)
	}{
		{"storage", func(refused bool) {
			var refusal *sidecar.QuotaRefusal
			if refused {
				refusal = &sidecar.QuotaRefusal{LimitKey: "storage", Upgrade: true}
			}
			fixture.host.Quota.SetStorageRefusal(networkId, refusal)
		}},
		{"spent", func(refused bool) {
			var refusal *sidecar.QuotaRefusal
			if refused {
				refusal = &sidecar.QuotaRefusal{LimitKey: "transfer", Upgrade: true}
			}
			fixture.host.Quota.SetSpentRefusal(networkId, refusal)
		}},
	}
	for _, refusal := range refusals {
		before, _ := fixture.gate.TakesWritesFor(other)
		refusal.set(true)
		fixture.gate.refresh(fixture.ctx)
		requireTakesWrites(t, refusal.name+" refused", fixture.gate, networkId, 0)
		fixture.clock.Advance(time.Hour / 2)
		requireTakesWrites(t, refusal.name+" refused for long", fixture.gate, networkId, 0)
		// paid, and counted only from the list that says so
		refusal.set(false)
		requireTakesWrites(t, refusal.name+" paid, not reread", fixture.gate, networkId, 0)
		fixture.gate.refresh(fixture.ctx)
		requireTakesWrites(t, refusal.name+" paid", fixture.gate, networkId, 0)
		fixture.clock.Advance(spread)
		requireTakesWrites(t, refusal.name+" at the spread", fixture.gate, networkId, 0)
		fixture.clock.Advance(90 * time.Second)
		fixture.gate.refresh(fixture.ctx)
		requireTakesWrites(t, refusal.name+" a term later", fixture.gate, networkId, 90*time.Second)
		requireTakesWrites(t, "a network never refused", fixture.gate, other, before+time.Hour/2+spread+90*time.Second)
	}
}

// A host that restarts knows of no refusal before its first list, so it says no more than it saw, and a wait that
// begins anew for that ends.
func TestQuotaGateTakesWritesOverARestart(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	spread := DefaultQuotaGateSettings().OverLimitSpread
	networkId := connect.NewId()
	fixture.atLimit(networkId)
	fixture.clock.Advance(time.Hour)
	fixture.host.Quota.SetStorageRefusal(networkId, nil)
	fixture.gate.refresh(fixture.ctx)
	fixture.clock.Advance(time.Second)
	restarted := fixture.startHost(nil)
	if takes, known := restarted.TakesWritesFor(networkId); known {
		t.Fatalf("a restarted host says %v before its first list", takes)
	}
	restarted.refresh(fixture.ctx)
	requireTakesWrites(t, "restarted", restarted, networkId, 0)
	fixture.clock.Advance(spread + 90*time.Second)
	requireTakesWrites(t, "a term after the restart", restarted, networkId, 90*time.Second)
	// a list that can't be read any more leaves the last one standing, for what is said as for what is refused
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpHost, KeyPrefix: "quota.OverLimit", Result: sidecartest.FailBeforeApply, Repeat: -1,
	}); err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(time.Minute)
	restarted.refresh(fixture.ctx)
	requireTakesWrites(t, "with api away", restarted, networkId, 90*time.Second+time.Minute)
}

// Two hosts of one store hear of a payment one interval apart. Neither ever says a longer time than the slower one has
// taken writes, also where that one's reread failed once.
func TestQuotaGateTakesWritesNoLongerThanAnotherHost(t *testing.T) {
	for _, failed := range []int{0, 1} {
		fixture := newQuotaGateFixture(t)
		settings := DefaultQuotaGateSettings()
		networkId := connect.NewId()
		fast, slow := fixture.gate, fixture.startHost(nil)
		fixture.clock.Advance(time.Hour)
		fixture.atLimit(networkId)
		slow.refresh(fixture.ctx)
		fixture.clock.Advance(time.Minute)

		fixture.host.Quota.SetStorageRefusal(networkId, nil)
		fast.refresh(fixture.ctx)
		push := &QuotaPush{NetworkId: networkId, NewSegmentCount: 1}
		for range failed + 1 {
			// a reread that fails takes its whole timeout and an interval more
			fixture.clock.Advance(settings.OverLimitInterval + settings.OverLimitTimeout)
			if fast.CheckPush(push) != nil || slow.CheckPush(push) == nil {
				t.Fatal("the hosts do not disagree")
			}
			requireTakesWrites(t, "the faster host while the slower refuses", fast, networkId, 0)
		}
		slow.refresh(fixture.ctx)
		taken := fixture.clock.Now()
		for range 200 {
			fixture.clock.Advance(time.Second)
			for _, gate := range []*QuotaGate{fast, slow} {
				if takes, known := gate.TakesWritesFor(networkId); !known || fixture.clock.Now().Sub(taken) < takes {
					t.Fatalf("a host says %v (known %t), but another refused %v ago", takes, known, fixture.clock.Now().Sub(taken))
				}
			}
		}
		if takes, _ := fast.TakesWritesFor(networkId); takes < 90*time.Second {
			t.Fatalf("a claim's term never passes: %v", takes)
		}
	}
}

// The device that holds a Community store judges it alone, at every check: it says the time since its own last refusal,
// and since its start before one.
func TestQuotaGateTakesWritesOfAHeldStore(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	settings := DefaultQuotaGateSettings()
	settings.OverLimitEveryCheck = true
	gate := fixture.startHost(settings)
	networkId := connect.NewId()
	requireTakesWrites(t, "just started", gate, networkId, 0)
	fixture.clock.Advance(time.Minute)
	requireTakesWrites(t, "a minute later", gate, networkId, time.Minute)
	fixture.host.Quota.SetStorageRefusal(networkId, &sidecar.QuotaRefusal{LimitKey: "store_cap", Used: 100, Limit: 100})
	requireTakesWrites(t, "over its cap", gate, networkId, 0)
	fixture.clock.Advance(time.Minute)
	fixture.host.Quota.SetStorageRefusal(networkId, nil)
	requireTakesWrites(t, "under its cap", gate, networkId, 0)
	fixture.clock.Advance(90 * time.Second)
	requireTakesWrites(t, "a term later", gate, networkId, 90*time.Second)
}

// A network that left the list long ago is remembered no more by itself, and no answer grows longer for that.
func TestQuotaGateTakesWritesForgetsWhoLeftLongAgo(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	settings := DefaultQuotaGateSettings()
	fixture.gate.refresh(fixture.ctx)
	left := []connect.Id{}
	for range 3 {
		networkId := connect.NewId()
		left = append(left, networkId)
		fixture.clock.Advance(time.Minute)
		fixture.atLimit(networkId)
		fixture.host.Quota.SetStorageRefusal(networkId, nil)
		fixture.gate.refresh(fixture.ctx)
	}
	lastLeft := fixture.clock.Now()
	fixture.clock.Advance(settings.OverLimitLeftDuration - time.Second)
	fixture.gate.refresh(fixture.ctx)
	// the first two left more than an hour ago
	if remembered := len(fixture.gate.networkIdLeftTimes); remembered != 1 {
		t.Fatalf("the gate remembers %d networks", remembered)
	}
	most := fixture.clock.Now().Sub(lastLeft.Add(-time.Minute)) - settings.OverLimitSpread
	for _, networkId := range []connect.Id{left[0], left[1], connect.NewId()} {
		requireTakesWrites(t, "after the second left", fixture.gate, networkId, most)
	}
	requireTakesWrites(t, "the last that left", fixture.gate, left[2], most-time.Minute)
	fixture.clock.Advance(2 * time.Second)
	fixture.gate.refresh(fixture.ctx)
	if remembered := len(fixture.gate.networkIdLeftTimes); remembered != 0 {
		t.Fatalf("the gate remembers %d networks", remembered)
	}
}

// evs says it beside a fresh read's head, to the repo's own network: 1 while it refuses, and nothing to a read that
// is not fresh, to another network's device, or before it knows.
func TestReadSaysHowLongTheStoreTakesWrites(t *testing.T) {
	fixture := newPushFixture(t, nil)
	quota := fixture.check.quota
	networkId := connect.Id(fixture.check.networkId)
	fixture.auth.setRepo(fixture.check.repoId, &EvsRepoFacts{Kind: protocol.RepoKind_REPO_KIND_GENERAL, NetworkId: fixture.check.networkId})
	token := fixture.token(fixture.check.signerId)
	fresh := &protocol.EvsReadRequest{RefId: fixture.check.refId.Bytes(), Fresh: true}
	require := func(state string, token string, request *protocol.EvsReadRequest, want uint64) {
		t.Helper()
		reply := fixture.read(token, request)
		if reply.head == nil || !reply.ended || reply.takesWritesMs != want {
			t.Fatalf("%s: a read says %d ms, want %d", state, reply.takesWritesMs, want)
		}
	}
	require("before a first list", token, fresh, 0)
	quota.gate.refresh(fixture.ctx)
	quota.clock.Advance(DefaultQuotaGateSettings().OverLimitSpread + time.Minute)
	require("taking writes", token, fresh, uint64(time.Minute/time.Millisecond))
	require("not fresh", token, &protocol.EvsReadRequest{RefId: fixture.check.refId.Bytes()}, 0)
	quota.atLimit(networkId)
	require("read-only", token, fresh, 1)
	quota.host.Quota.SetStorageRefusal(networkId, nil)
	quota.gate.refresh(fixture.ctx)
	require("just paid", token, fresh, 1)
	quota.clock.Advance(DefaultQuotaGateSettings().OverLimitSpread + 5*time.Second)
	require("paid", token, fresh, 5000)

	fixture.auth.setRepo(fixture.check.repoId, &EvsRepoFacts{Kind: protocol.RepoKind_REPO_KIND_GENERAL, NetworkId: testId("network-b")})
	require("another network's repo", token, fresh, 0)
}
