package gkmschedule

// §22.7's revocation suite, gkm's legs, on T2 (KEYS-M2-28; D-TEST-6, I-15, FI-3, FI-4): X loses access by a device
// revoke, a read loss and, for an agent, a revoke and a grant's expiry, keeping its local state and raw store
// access, as a malicious server allows. Each case runs with evs's gate off, which here is no gate at all: what holds
// is the writers' own rule and the members' checks (§8.12, D-TEST-6).
//
//   - writers seal nothing to a generation X holds: the first EnsureWritable after the drop claims a REMOVE
//     generation, and answers only that;
//   - after members write at g+1, every ReaderWrap of g+1 fails under all X's keys, however much of the store it
//     fetches;
//   - members refuse a rotation that still counts a device the projection dropped, and one that counts a device that
//     reads nothing, each claimed by a hostile writer past every client check and taken by gkm, which judges no holder
//     set: the refusal names the signer and poisons the generation, no member seals to it, and gkm takes neither
//     rotation's wrap to the device it should not reach;
//   - X's tokens, once rev/ voids them, reach no route of gkm (401), and X's claim of a generation is refused (403) as
//     X's revocation stands in gkm's state;
//   - a covered agent's Suspend and a DelegationRevoke are delegation.go's schedules (FS-18), each a REMOVE
//     generation that the agent's keys and the Delegation's seed open nothing of.

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One way X loses access, and whether X is a member device.
type revocationSuiteKeysCase struct {
	name   string
	member bool
	drop   func(world *FsKeysWorld, x *FsKeysDevice)
}

// The revocation suite's causes for a member device and for an uncovered agent.
var revocationSuiteKeysCases = []revocationSuiteKeysCase{
	{name: "a member device revoked", member: true, drop: func(world *FsKeysWorld, x *FsKeysDevice) { world.Revoke(x) }},
	{name: "a member device's read lost", member: true, drop: func(world *FsKeysWorld, x *FsKeysDevice) { world.Drop(x) }},
	{name: "an uncovered agent revoked", member: false, drop: func(world *FsKeysWorld, x *FsKeysDevice) { world.Revoke(x) }},
	{name: "an uncovered agent's grant expired", member: false, drop: func(world *FsKeysWorld, x *FsKeysDevice) {
		world.ExpireAt(x, world.Clock.Now().Add(time.Minute))
		world.Clock.Advance(2 * time.Minute)
	}},
}

// For each cause: the writer's EnsureWritable answers a REMOVE generation X does not hold, and X reaches nothing
// of it from all gkm stores.
func TestRevocationSuiteKeysXOpensNothingOfTheNextGeneration(t *testing.T) {
	for _, c := range revocationSuiteKeysCases {
		world := NewFsKeysWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
		a := world.AddMember("a", false)
		b := world.AddMember("b", false)
		var x *FsKeysDevice
		if c.member {
			x = world.AddMember("x", false)
		} else {
			x = world.AddAgent("x")
		}
		world.Grant(true, a, b, x)
		world.Admin(a)
		world.Advance()
		world.Publish()
		world.Create(a)
		if held, err := x.Client.CurrentRepoKey(world.Ctx, world.RepoId); err != nil || held.Generation() != 1 {
			t.Fatalf("%s: X does not hold generation 1: %v", c.name, err)
		}

		c.drop(world, x)
		x.Offline = true
		world.Advance()
		key, err := a.Client.EnsureWritable(world.Ctx, world.RepoId)
		if err != nil {
			t.Fatalf("%s: the writer's EnsureWritable: %v", c.name, err)
		}
		if key.Generation() != 2 || key.Cause() != sidecar.GkmCauseRemove {
			t.Errorf("%s: the writer seals to generation %d, cause %d", c.name, key.Generation(), key.Cause())
		}
		if world.WrapRecipients(2)[x.SidecarId()] {
			t.Errorf("%s: a ReaderWrap of generation 2 to X", c.name)
		}
		if reached := world.RemovedReach(x); reached != 1 {
			t.Errorf("%s: X reaches generation %d from all gkm stores", c.name, reached)
		}
		if err := b.Client.SyncRepo(world.Ctx, world.RepoId); err != nil {
			t.Fatalf("%s: b's sync: %v", c.name, err)
		}
		if held, err := b.Client.CurrentRepoKey(world.Ctx, world.RepoId); err != nil || held.Generation() != 2 {
			t.Errorf("%s: b does not follow to generation 2: %v", c.name, err)
		}
	}
}

// A hostile writer's rotation whose holders still count a revoked device, and one whose holders count a device that
// reads nothing, each taken by gkm with its wraps, whose recipients are the members' to judge (10.6's wrap checks): a member
// that judges it refuses it, alarms naming the signer, and seals past it to a REMOVE generation of its own, no key of which
// that device opens.
func TestRevocationSuiteKeysMembersRefuseARotationThatKeepsADroppedReaderOrAddsANonReader(t *testing.T) {
	for _, adds := range []bool{false, true} {
		world := NewFsKeysWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
		a := world.AddMember("a", false)
		hostile := world.AddMember("h", false)
		x := world.AddMember("x", false)
		outsider := world.AddMember("y", false)
		world.Grant(true, a, hostile, x)
		world.Admin(a)
		// a config repo, so the outsider, which reads nothing of the repo, holds a ReaderKey a wrap can be sealed to
		world.ConfigWriters(a)
		before := world.Advance()
		world.Publish()
		world.Create(a)
		world.convergesOn(hostile, 1)
		pin, holders, target, cause := before.Pin(), world.HoldersAt(before.Pin()), x, sidecar.GkmCauseRemove
		if adds {
			// y reads nothing, and the hostile writer counts it and wraps to it
			target, cause = outsider, sidecar.GkmCauseRequest
			holders = append(slices.Clone(holders), sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: outsider.SidecarId().Bytes()})
			slices.SortFunc(holders, func(a sidecar.GkmHolder, b sidecar.GkmHolder) int { return slices.Compare(a.Identity(), b.Identity()) })
		} else {
			// x is revoked, and the hostile writer goes on counting it and wraps to it
			world.Revoke(x)
			pin = world.Advance().Pin()
		}
		status, wraps := world.InjectRotationTo(hostile, pin, holders, cause, a, target)
		if status != http.StatusOK || wraps[0] != http.StatusCreated {
			t.Fatalf("gkm refused the hostile rotation (adds %v): %d, its wrap to a holder %d", adds, status, wraps[0])
		}
		if wraps[1] != http.StatusCreated {
			t.Fatalf("gkm judged the recipient of the hostile rotation's wrap to %s (adds %v): %d", target.Label, adds, wraps[1])
		}
		// the sync takes the generation as refused, whatever it answers
		a.Client.SyncRepo(world.Ctx, world.RepoId)
		if !a.refusedDelivery(hostile, 2) {
			t.Errorf("the member raised no refusal naming the signer (adds %v): %+v", adds, a.Alarms)
		}
		if held, err := a.Client.CurrentRepoKey(world.Ctx, world.RepoId); err == nil && held.Generation() == 2 {
			t.Errorf("the member holds the hostile generation as the repo's key (adds %v)", adds)
		}
		key, err := a.Client.EnsureWritable(world.Ctx, world.RepoId)
		if err != nil {
			t.Fatalf("the member's write past the hostile rotation (adds %v): %v", adds, err)
		}
		if key.Generation() != 3 || key.Cause() != sidecar.GkmCauseRemove {
			t.Errorf("the member seals to generation %d, cause %d (adds %v)", key.Generation(), key.Cause(), adds)
		}
		recipients := world.WrapRecipients(3)
		if !recipients[hostile.SidecarId()] || recipients[target.SidecarId()] {
			t.Errorf("generation 3's wraps (adds %v): to h %v, to %s %v", adds, recipients[hostile.SidecarId()], target.Label, recipients[target.SidecarId()])
		}
		if reached := world.RemovedReach(target); reached != 2 {
			t.Errorf("%s reaches generation %d, not the hostile writer's 2 alone, and the member writes under %d (adds %v)", target.Label, reached, key.Generation(), adds)
		}
	}
}

// X revoked keeps its tokens and its local state. While gkm's state trails the revocation, X's writes still pass the
// standing check, as the twin's ReaderKey upload shows, until api's rev/ voids X's tokens: gkm reads rev/ before every
// write and answers 401 for X's next upload. Once gkm's state holds the revocation, X's reads and its claim of the next
// generation are refused (403), and its claim stands nowhere.
func TestRevocationSuiteKeysARevokedDevicesTokensAndClaimsAreRefused(t *testing.T) {
	world := NewFsKeysWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	x := world.AddMember("x", false)
	world.Grant(true, a, x)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.convergesOn(x, 1)
	readerKey := func() *bridge.Signed {
		// gkm takes a device's next ReaderKey a day after its last
		world.Clock.Advance(25 * time.Hour)
		now := world.Clock.Now()
		signed, _, err := sidecar.NewGkmReaderKey(x.SidecarId(), now, now.Add(6*24*time.Hour), x.signer.Sign)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	world.Revoke(x)
	world.GkmBehind = 1
	revoked := world.Advance()
	if err := x.Api.UploadReaderKey(world.Ctx, readerKey()); err != nil {
		t.Fatalf("the twin: X's write while gkm's state trails its revocation and no rev/ voids it: %v", err)
	}
	world.VoidTokens(x)
	if err := x.Api.UploadReaderKey(world.Ctx, readerKey()); !errors.Is(err, sidecar.ErrGkmTokenRefused) {
		t.Errorf("a write under a token rev/ voids, not the 401 of a refused token: %v", err)
	}
	// gkm's state reaches the revocation, X's tokens standing again: its read and its claim are refused by the state alone
	world.GkmBehind = 0
	delete(world.voided, x.SidecarId())
	if _, err := x.Api.Generations(world.Ctx, world.RepoId, world.GroupId, 0); !sidecar.IsGkmStatus(err, http.StatusForbidden) {
		t.Errorf("a revoked device's read: %v", err)
	}
	if status := world.InjectRotation(x, revoked.Pin(), sidecar.GkmCauseRemove); status != http.StatusForbidden && status != http.StatusUnauthorized {
		t.Errorf("a revoked device's claim: %d", status)
	}
	if count := world.GenerationCount(); count != 1 {
		t.Fatalf("the revoked device's claim stands: %d generations", count)
	}
}
