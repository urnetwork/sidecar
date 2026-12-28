package sidecar

// After a restore of api's database on Community the device that signed a removal sends it again (§19.10): its own ones
// alone, from the backup's time on, as its verified log has them; once in a run, but for one whose device api doesn't know
// yet; and it hears of the restore with its limits.

import (
	"fmt"
	"net/http"
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Which removals go again: those that this device signed, that took effect, and that the log dates from then on.
func TestOwnRemovesSinceAreThisDevicesAlone(t *testing.T) {
	net := newTestConfigNet(t)
	device := func(label string) testConfigDevice {
		device := net.device(label, net.ownerMemberId)
		net.admitDevice(net.owner, device, 0)
		return device
	}
	second, before, after, unpaired, others := device("second"), device("before"), device("after"), net.admitPaired("unpaired"), device("others")
	lost := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	revoke := func(signer testConfigDevice, removed testConfigDevice, reason bridge.SidecarRevokeReason) int64 {
		net.mustPost(signer, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(removed, reason))
		return net.log.keptEntry(net.n).entry.GetTimeMs()
	}
	beforeMs := revoke(net.owner, before, lost)
	net.timeMs += time.Hour.Milliseconds()
	afterMs := revoke(net.owner, after, lost)
	revoke(net.owner, unpaired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
	revoke(second, others, lost)
	if afterMs <= beforeMs {
		t.Fatal("the log's clock stood still")
	}

	client := &ConfigClient{}
	authority := &ConfigAuthority{client: client}
	if removes := authority.ownRemovesSince(net.owner.sidecarId, 0); len(removes) != 0 {
		t.Fatalf("with no log: %d", len(removes))
	}
	client.configLog.Store(net.log)
	removed := func(signer testConfigDevice, sinceMs int64) []Id {
		t.Helper()
		sidecarIds := []Id{}
		for _, remove := range authority.ownRemovesSince(signer.sidecarId, sinceMs) {
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(remove.signed, signed); err != nil {
				t.Fatal(err)
			}
			if id, err := (&sidecarPendingStatement{signed: remove.signed}).id(); err != nil || id != remove.id {
				t.Errorf("the statement's id: %s, want %s, %v", remove.id, id, err)
			}
			sidecarId, _ := sidecarRemovesLost(bridge.SignedType(signed.GetType()), signed.GetBody())
			sidecarIds = append(sidecarIds, sidecarId)
		}
		return sidecarIds
	}
	for name, one := range map[string]struct {
		signer  testConfigDevice
		sinceMs int64
		want    []Id
	}{
		"all of its own":     {signer: net.owner, sinceMs: beforeMs, want: []Id{before.sidecarId, after.sidecarId}},
		"since the backup":   {signer: net.owner, sinceMs: beforeMs + 1, want: []Id{after.sidecarId}},
		"none since":         {signer: net.owner, sinceMs: afterMs + 1, want: nil},
		"the second's":       {signer: second, sinceMs: 0, want: []Id{others.sidecarId}},
		"one that signed no": {signer: after, sinceMs: 0, want: nil},
	} {
		got := removed(one.signer, one.sinceMs)
		if len(got) != len(one.want) {
			t.Errorf("%s: %v, want %v", name, got, one.want)
			continue
		}
		for i := range got {
			if got[i] != one.want[i] {
				t.Errorf("%s: %v, want %v", name, got, one.want)
			}
		}
	}
}

// The revoke world's authority with removals of its own in its log.
type removeAgainTestAuthority struct {
	*revokeTestAuthority
	removes []*sidecarPendingRemove
	sinceMs []int64
}

func (self *removeAgainTestAuthority) ownRemovesSince(signerId Id, sinceMs int64) []*sidecarPendingRemove {
	self.sinceMs = append(self.sinceMs, sinceMs)
	removes := []*sidecarPendingRemove{}
	for _, remove := range self.removes {
		removes = append(removes, &sidecarPendingRemove{id: remove.id, signed: remove.signed})
	}
	return removes
}

func newRemoveAgainTestAuthority(t *testing.T, world *revokeTestWorld, count int) *removeAgainTestAuthority {
	t.Helper()
	authority := &removeAgainTestAuthority{revokeTestAuthority: world.authority}
	for range count {
		body, err := proto.Marshal(&bridge.SidecarRevoke{SidecarId: NewId().Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE), Body: body, SignerId: world.selfId.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		id, err := (&sidecarPendingStatement{signed: signed}).id()
		if err != nil {
			t.Fatal(err)
		}
		authority.removes = append(authority.removes, &sidecarPendingRemove{id: id, signed: signed})
	}
	world.sidecar.setAuthority(authority)
	networkId := world.sidecar.currentIdentity().NetworkId
	world.sidecar.stateLock.Lock()
	defer world.sidecar.stateLock.Unlock()
	world.sidecar.ctx, world.sidecar.networkId = t.Context(), &networkId
	return authority
}

// Has noted what api said, and waits for the round.
func removeAgainRound(t *testing.T, sidecar *Sidecar, sinceMs int64) {
	t.Helper()
	sidecar.noteRestoredSince(sinceMs)
	deadline := time.Now().Add(removeTestAwaitTimeout)
	for {
		again := &sidecar.removesAgain
		again.stateLock.Lock()
		running := again.running
		again.stateLock.Unlock()
		if !running {
			return
		}
		if deadline.Before(time.Now()) {
			t.Fatal("the round did not end")
		}
		runtime.Gosched()
	}
}

func TestRemovalsGoAgainOnceAfterARestore(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	authority := newRemoveAgainTestAuthority(t, world, 3)
	removeApi.answers = []string{"ok", "no_subject", "refused"}
	sinceMs := world.clock.Now().UnixMilli()

	removeAgainRound(t, world.sidecar, 0)
	if len(removeApi.removesSoFar()) != 0 || len(authority.sinceMs) != 0 {
		t.Fatal("nothing was restored, and removals went")
	}
	removeAgainRound(t, world.sidecar, sinceMs)
	if posts := removeApi.removesSoFar(); len(posts) != 3 {
		t.Fatalf("%d removals went", len(posts))
	}
	if len(authority.sinceMs) != 1 || authority.sinceMs[0] != sinceMs-(24*time.Hour).Milliseconds() {
		t.Errorf("read since %v, with api's %d", authority.sinceMs, sinceMs)
	}
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals pending once api answered: %v", len(left), err)
	}

	// api may know the devices of the two that it refused a while later
	removeAgainRound(t, world.sidecar, sinceMs)
	if posts := removeApi.removesSoFar(); len(posts) != 3 {
		t.Fatalf("at once: %d removals went", len(posts))
	}
	world.clock.advance(sidecarRemoveAgainRetryTimeout)
	removeAgainRound(t, world.sidecar, sinceMs)
	posts := removeApi.removesSoFar()
	if len(posts) != 5 || string(posts[3]) != string(authority.removes[1].signed) || string(posts[4]) != string(authority.removes[2].signed) {
		t.Fatalf("a while later: %d removals went", len(posts))
	}
	world.clock.advance(sidecarRemoveAgainRetryTimeout)
	removeAgainRound(t, world.sidecar, sinceMs)
	if posts := removeApi.removesSoFar(); len(posts) != 5 {
		t.Fatalf("api took all: %d removals went", len(posts))
	}

	// another restore
	removeAgainRound(t, world.sidecar, sinceMs+time.Hour.Milliseconds())
	if posts := removeApi.removesSoFar(); len(posts) != 8 {
		t.Fatalf("a later restore: %d removals went", len(posts))
	}
}

// One that api leaves unanswered is kept for the retry loop, as a new one is, and goes at the next look too.
func TestARemovalAgainWithNoAnswerIsKept(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	authority := newRemoveAgainTestAuthority(t, world, 1)
	removeApi.answers = []string{"lost"}
	sinceMs := world.clock.Now().UnixMilli()
	removeAgainRound(t, world.sidecar, sinceMs)
	left, err := world.sidecar.pendingRemoves()
	if err != nil || len(left) != 1 || left[0].id != authority.removes[0].id {
		t.Fatalf("%d removals pending after a lost answer: %v", len(left), err)
	}
	removeAgainRound(t, world.sidecar, sinceMs)
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 || len(removeApi.removesSoFar()) != 2 {
		t.Fatalf("%d removals pending after the next look: %v", len(left), err)
	}
}

// Where our servers hold the log they apply its removals themselves, so nothing goes.
func TestRemovalsDontGoAgainWhereOurServersHoldTheLog(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, false)
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	authority := newRemoveAgainTestAuthority(t, world, 1)
	removeAgainRound(t, world.sidecar, world.clock.Now().UnixMilli())
	if len(authority.sinceMs) != 0 || len(removeApi.removesSoFar()) != 0 {
		t.Fatalf("read %d times, %d removals went", len(authority.sinceMs), len(removeApi.removesSoFar()))
	}
}

// The limits are asked for by every device, with an engine or none, and say since when.
func TestTheLimitsTellOfARestore(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	newRemoveAgainTestAuthority(t, world, 1)
	limits := func(more string) *SidecarApi {
		return newTestSidecarApi(t, answerWith(http.StatusOK, `{"tier":"free","limits":{},"enforced":false,"storage_hosted":false`+more+`}`))
	}
	if err := world.sidecar.refreshStorageLimits(t.Context(), limits("")); err != nil {
		t.Fatal(err)
	}
	removeAgainRound(t, world.sidecar, 0)
	if posts := removeApi.removesSoFar(); len(posts) != 0 {
		t.Fatalf("nothing was restored, and %d removals went", len(posts))
	}
	sinceMs := world.clock.Now().UnixMilli()
	if err := world.sidecar.refreshStorageLimits(t.Context(), limits(fmt.Sprintf(`,"restored_since_ms":%d`, sinceMs))); err != nil {
		t.Fatal(err)
	}
	removeAgainRound(t, world.sidecar, sinceMs)
	if posts := removeApi.removesSoFar(); len(posts) != 1 {
		t.Fatalf("%d removals went", len(posts))
	}
}
