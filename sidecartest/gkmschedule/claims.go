package gkmschedule

// FS-15 on T2 and T3 (KEYS-M2-27; §22.7's schedule rows, D-TEST-10, FI-4, DESIGN-DETAILS 6.2.3 and 6.6's added rows): gkm's
// group client, every device its own identity key, ReaderKeys and keychain, against gkmservice's engine on the world's
// host, the fake one on T2 and the local stack's stores on T3, both over one log of fixture states read at its tip as a
// gate's state reads §8.9's cache (FsKeysWorld). Each schedule drives the flows in an order it fixes, its interleavings
// made at the transport, which holds a request while another device runs or loses an answer the engine gave, so nothing
// here sleeps or depends on the scheduler.
//
//   - a device removed with every member device offline: an agent's REMOVE rotation by ReaderWraps to every remaining
//     holder reopens the gate; each returning device takes the generation by its ReaderWrap; and the removed one,
//     fetching everything, opens nothing of the generation that excludes it;
//   - a member device's and an agent's rotation race for g+1: one gen/<g+1>, every holder converging on it;
//   - a claim's lost answer, retried: one success, the same commitment;
//   - a rotation killed before its claim resumes from its keychain draft with the same bytes after a restart, which
//     reaches another gkm instance over the same stores;
//   - a delivery to a non-holder: a hostile writer claims a generation past a removal with the removed device still
//     counted among its holders and wrapped to; gkm, judging no holder set, takes the wrap and the claim; every
//     member judging it poisons it, alarms naming the hostile writer, and rotates REMOVE past it, the removed device
//     reaching the poisoned generation, as the hostile writer meant, and nothing past it;
//   - kills before and after the wrap and gen/ writes of a REMOVE rotation, the writer and gkm killed there, each
//     restart resuming from its keychain: one REMOVE generation, every holder converging and the removed device
//     reaching nothing of it;
//   - 6.6's added rows: a rotator at a stale tip refuses to claim past a generation pinned above its state, and gkm
//     refuses a claim whose auth is below gen/<g>'s;
//   - QD-956: a writer's removal outrun by another writer's REMOVE rotation: the loser takes the winner, which covers
//     the removal, with no alarm and claims nothing past it, and one that landed before the writer's run is taken by
//     the run's own read of gen/, with no claim.

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// FS-15: x is revoked while every member device is offline, the agent d alone taking the state. d's EnsureWritable
// rotates REMOVE by ReaderWraps to every remaining holder, a, b and the read_only c, and none to x;
// the gate reopens at the REMOVE generation. Each member device returns, takes the state and the generation by its
// ReaderWrap; x, fetching every delivery gkm holds, opens generation 1 and nothing of 2.
func FsKeysScheduleRemovalWithEveryDeviceOffline(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	c := world.AddMember("c", true)
	x := world.AddMember("x", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, x, d)
	world.Grant(false, c)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	for _, device := range []*FsKeysDevice{b, c, x, d} {
		world.Again(device.Label+"'s first wrap", func() error {
			_, err := device.Client.CurrentRepoKey(world.Ctx, world.RepoId)
			return err
		})
	}

	world.Revoke(x)
	for _, device := range []*FsKeysDevice{a, b, c, x} {
		device.Offline = true
	}
	view := world.Advance()
	var key2 *sidecar.EvsRepoKey
	world.Again("the agent's rotation", func() (err error) {
		key2, err = d.Client.EnsureWritable(world.Ctx, world.RepoId)
		return err
	})
	if world.GenerationCount() != 2 {
		t.Fatalf("the agent's rotation left %d generations", world.GenerationCount())
	}
	generation2 := world.Generation(2)
	if key2.Generation() != 2 || sidecar.GkmCause(generation2.Rotate.GetCause()) != sidecar.GkmCauseRemove {
		t.Fatalf("the agent's rotation is generation %d, cause %d", key2.Generation(), generation2.Rotate.GetCause())
	}
	if !sidecar.GkmGatePasses(view, world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Errorf("the gate does not reopen at the REMOVE generation")
	}
	recipients := world.WrapRecipients(2)
	for _, device := range []*FsKeysDevice{a, b, c} {
		if !recipients[device.SidecarId()] {
			t.Errorf("no ReaderWrap of generation 2 to %s", device.Label)
		}
	}
	if recipients[x.SidecarId()] {
		t.Fatalf("a ReaderWrap of generation 2 to the removed device")
	}

	// the member devices return one at a time, the read_only one first: each takes generation 2 by its ReaderWrap
	for _, device := range []*FsKeysDevice{c, a, b} {
		device.Offline = false
		device.Take(world.Log.Tip())
		world.convergesOn(device, 2)
	}
	if count := world.GenerationCount(); count != 2 {
		t.Errorf("the returning devices rotated again: %d generations", count)
	}
	if reached := world.RemovedReach(x); reached != 1 {
		t.Errorf("the removed device reaches generation %d", reached)
	}
	if fsKeysAlarmCount(a, b, c, d) != 0 {
		t.Errorf("the removal alarmed")
	}
}

// FS-15: the member device a's rotation and the agent d's race for gen/2, the agent's claim held at the transport
// while a rotates and claims: one gen/2, a's, the agent's 412 judged and adopted, since it covers what the agent rotated
// for, and every holder converging on it.
func FsKeysScheduleRotationRace(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddAgent("d")
	world.Grant(true, a, b, d)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.Again("the agent's first wrap", func() error {
		_, err := d.Client.CurrentRepoKey(world.Ctx, world.RepoId)
		return err
	})
	var memberKey *sidecar.EvsRepoKey
	held := false
	d.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method != http.MethodPost || !FsKeysGenerationClaim(request.URL.Path, 2) || held {
			return FsKeysFaultNone
		}
		held = true
		key, err := a.Client.RotateRepo(world.Ctx, world.RepoId)
		if err != nil {
			t.Errorf("the member device's rotation: %v", err)
		}
		memberKey = key
		return FsKeysFaultNone
	}
	agentKey, err := d.Client.RotateRepo(world.Ctx, world.RepoId)
	d.Transport.Before = nil
	if err != nil {
		t.Fatalf("the agent's rotation: %v", err)
	}
	if !held || memberKey == nil {
		t.Fatal("the race did not happen")
	}
	if world.GenerationCount() != 2 {
		t.Fatalf("gkm holds %d generations", world.GenerationCount())
	}
	if agentKey.Generation() != 2 || !bytes.Equal(agentKey.Commitment(), memberKey.Commitment()) {
		t.Errorf("the agent did not adopt the winner")
	}
	if !bytes.Equal(world.Generation(2).Rotate.GetCommitment(), memberKey.Commitment()) {
		t.Errorf("gen/2 is not the member device's")
	}
	for _, device := range []*FsKeysDevice{a, b, d} {
		world.convergesOn(device, 2)
	}
}

// FS-15: a claim gkm takes whose answer is lost is sent again, and the retry is one success with the same
// commitment; a rotation killed before its claim leaves its draft in the keychain, and its device's restart, whose
// client reaches another gkm instance over the same stores, claims with the same bytes.
func FsKeysScheduleLostAndKilledClaims(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	world.Grant(true, a, b)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.convergesOn(b, 1)

	// the lost answer: gkm claims gen/2, the answer never reaches a
	dropped := 0
	a.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method == http.MethodPost && FsKeysGenerationClaim(request.URL.Path, 2) && dropped == 0 {
			dropped += 1
			return FsKeysFaultDropAnswer
		}
		return FsKeysFaultNone
	}
	key2, err := a.Client.RotateRepo(world.Ctx, world.RepoId)
	if err != nil {
		t.Fatalf("the rotation whose claim's answer was lost: %v", err)
	}
	if dropped != 1 || world.GenerationCount() != 2 || !bytes.Equal(world.Generation(2).Rotate.GetCommitment(), key2.Commitment()) {
		t.Fatalf("one gen/2, the rotator's: %d dropped, %d generations", dropped, world.GenerationCount())
	}

	// the kill: the claim of gen/3 never leaves a, which keeps its draft
	a.Transport.Before = func(request *http.Request) FsKeysFault {
		if request.Method == http.MethodPost && FsKeysGenerationClaim(request.URL.Path, 3) {
			return FsKeysFaultFailBefore
		}
		return FsKeysFaultNone
	}
	if _, err := a.Client.RotateRepo(world.Ctx, world.RepoId); err == nil {
		t.Fatal("a rotation whose claim never left answered")
	}
	if !a.HoldsRotateDraft() {
		t.Fatal("the killed rotation left no draft")
	}
	staged := world.WrapRecipients(3)
	// a restarts, its client on another gkm instance over the same stores
	world.RestartEngine()
	a.Transport.Before = nil
	a.Restart()
	key3, err := a.Client.RotateRepo(world.Ctx, world.RepoId)
	if err != nil {
		t.Fatalf("the restarted rotation: %v", err)
	}
	if key3.Generation() != 3 || world.GenerationCount() != 3 {
		t.Fatalf("the restarted rotation is generation %d of %d", key3.Generation(), world.GenerationCount())
	}
	if !bytes.Equal(world.Generation(3).Rotate.GetCommitment(), key3.Commitment()) {
		t.Errorf("gen/3 is not the draft's")
	}
	if a.HoldsRotateDraft() {
		t.Errorf("the claimed rotation kept its draft")
	}
	// the staged deliveries the killed run wrote are the draft's: the restart wrote them again under the same bytes
	for recipient := range staged {
		if !world.WrapRecipients(3)[recipient] {
			t.Errorf("a delivery the draft staged is gone")
		}
	}
	if err := b.Client.SyncRepo(world.Ctx, world.RepoId); err != nil {
		t.Fatal(err)
	}
	if key, err := b.Client.CurrentRepoKey(world.Ctx, world.RepoId); err != nil || !bytes.Equal(key.Commitment(), key3.Commitment()) {
		t.Errorf("b does not hold the restarted claim's generation: %v", err)
	}
}

// Claims the repo's next generation as device, past every check its client makes: of cause, at pin, its holders
// counted at the state pin names. gkm's answer.
func (self *FsKeysWorld) InjectRotation(device *FsKeysDevice, pin *bridge.AuthPin, cause sidecar.GkmCause) int {
	self.t.Helper()
	status, _ := self.InjectRotationTo(device, pin, self.HoldersAt(pin), cause)
	return status
}

// The repo's key holders at the state pin names, now.
func (self *FsKeysWorld) HoldersAt(pin *bridge.AuthPin) sidecar.GkmHolders {
	self.t.Helper()
	state, err := self.Log.Tip().At(pin)
	if err != nil {
		self.t.Fatal(err)
	}
	holders, err := sidecar.KeyHolders(state, self.RepoId, self.Clock.Now())
	if err != nil {
		self.t.Fatal(err)
	}
	return holders
}

// InjectRotation with holders as the set it claims, and a STAGED wrap to each of recipients offered to gkm before the
// claim, as a hostile holder would wrap to whom it likes: gkm's answer to the claim, and to each wrap in turn.
func (self *FsKeysWorld) InjectRotationTo(device *FsKeysDevice, pin *bridge.AuthPin, holders sidecar.GkmHolders, cause sidecar.GkmCause, recipients ...*FsKeysDevice) (int, []int) {
	self.t.Helper()
	newest := uint64(self.GenerationCount())
	key, err := device.Client.RepoKey(self.Ctx, self.RepoId, newest)
	if err != nil {
		self.t.Fatalf("%s's generation %d: %v", device.Label, newest, err)
	}
	next, rotate, err := key.NextGeneration(&sidecar.GkmGenerationArgs{
		Cause: cause, Auth: pin, Time: self.Clock.Now(), HoldersSha256: holders.Sha256(), WrapCount: uint32(len(recipients)),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	wrapStatuses := []int{}
	for _, recipient := range recipients {
		wrapStatuses = append(wrapStatuses, self.UploadDelivery(device, self.sealDeliveryOf(device, next, recipient, nil, time.Time{})))
	}
	signed, err := sidecar.SignGenRotate(rotate, device.signer.Sign)
	if err != nil {
		self.t.Fatal(err)
	}
	err = device.Api.ClaimGeneration(self.Ctx, self.RepoId, self.GroupId, newest+1, signed)
	if err == nil {
		return http.StatusOK, wrapStatuses
	}
	if gkmError, ok := sidecar.GkmErrorOf(err); ok {
		return gkmError.Status, wrapStatuses
	}
	self.t.Fatalf("the injected rotation: %v", err)
	return 0, nil
}

// Whether device raised a refusal naming signer.
func (self *FsKeysDevice) RefusedBy(signer *FsKeysDevice) bool {
	for _, alarm := range self.Alarms {
		if alarm.Kind == sidecar.GkmAlarmRefused && alarm.SidecarId == signer.SidecarId() {
			return true
		}
	}
	return false
}

// FS-15: a delivery to a non-holder makes members alarm and rotate. x is revoked and the hostile writer h claims
// generation 2 with the holders of the state before, x among them, wrapping it to a and to x. gkm takes both wraps and the
// claim: a staged wrap comes before its claim, and its recipient is the members' to judge at the claim's pin (10.6's wrap
// checks). a, judging generation 2, poisons it and alarms naming h, as FS-104's oracle, which counts the holders at the
// claim's pin from the log alone, disagrees with it too. Though a holds a wrap of generation 2, nobody writes under it: a's
// EnsureWritable rotates REMOVE past it, wrapped to h, a holder still, and not to x, and h takes that by its wrap. x opens
// generation 2, as h meant, under which nothing was written, and no key of what is written from there.
func FsKeysScheduleDeliveryToANonHolder(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	h := world.AddMember("h", false)
	x := world.AddMember("x", false)
	world.Grant(true, a, h, x)
	world.Admin(a)
	before := world.Advance()
	world.Publish()
	world.Create(a)
	for _, device := range []*FsKeysDevice{h, x} {
		world.convergesOn(device, 1)
	}
	world.Revoke(x)
	x.Offline = true
	revoked := world.Advance()
	status, wraps := world.InjectRotationTo(h, revoked.Pin(), world.HoldersAt(before.Pin()), sidecar.GkmCauseRemove, a, x)
	if status != http.StatusOK {
		t.Fatalf("gkm refused the hostile rotation, which it cannot judge: %d", status)
	}
	if wraps[0] != http.StatusCreated {
		t.Fatalf("gkm refused the hostile rotation's wrap to a holder: %d", wraps[0])
	}
	if wraps[1] != http.StatusCreated {
		t.Fatalf("gkm judged the recipient of a staged wrap: %d, so nothing here is left to the members", wraps[1])
	}
	hostile := world.Generation(2)
	counted, ok := world.Oracle().HoldersSha256(sidecartest.DeliveryOracleId(world.RepoId), hostile.Rotate.GetAuth(), world.GenerationTime(hostile))
	if !ok || bytes.Equal(counted, hostile.Rotate.GetHoldersSha256()) {
		t.Errorf("the oracle counts the hostile rotation's holders as it does: %v", ok)
	}
	// the sync takes the poisoned generation as refused, whatever it answers
	a.Client.SyncRepo(world.Ctx, world.RepoId)
	if !a.RefusedBy(h) {
		t.Errorf("a raised no refusal naming the hostile writer: %+v", a.Alarms)
	}
	if held, err := a.Client.CurrentRepoKey(world.Ctx, world.RepoId); err == nil && held.Generation() == 2 {
		t.Errorf("a holds the poisoned generation as the repo's key")
	}
	key, err := a.Client.EnsureWritable(world.Ctx, world.RepoId)
	if err != nil {
		t.Fatalf("a's EnsureWritable past the poisoned generation: %v", err)
	}
	if key.Generation() != 3 || key.Cause() != sidecar.GkmCauseRemove {
		t.Fatalf("a seals to generation %d, cause %d", key.Generation(), key.Cause())
	}
	if signerId := world.Generation(3).SignerId; signerId != a.SidecarId() {
		t.Errorf("generation 3 is signed by %s, not a", signerId)
	}
	recipients := world.WrapRecipients(3)
	if !recipients[h.SidecarId()] || recipients[x.SidecarId()] {
		t.Errorf("generation 3's ReaderWraps: to h %v, to x %v", recipients[h.SidecarId()], recipients[x.SidecarId()])
	}
	// h writes under generation 3 too, whatever it claimed
	world.convergesOn(h, 3)
	if reached := world.RemovedReach(x); reached != 2 {
		t.Errorf("the revoked device reaches generation %d, not the hostile writer's 2 alone, and a writes under %d", reached, key.Generation())
	}
	// nothing but the hostile writer's own wrap is even addressed to x past generation 1
	paths := []string{}
	for path := range world.objects(gkmservice.GkmGroupPrefix(world.GroupId) + "wrap/") {
		paths = append(paths, path)
	}
	if addressed := sidecartest.DeliveryOracleWrapReach(paths, fsKeysRecipient(x.SidecarId())); addressed != 2 {
		t.Errorf("gkm's newest delivery to the revoked device is of generation %d, not the hostile writer's 2", addressed)
	}
}

// FS-15, 6.6's stale tip: b, its state left behind while a rotates at a newer one, refuses to claim past gen/2,
// whose pin is above its tip (ErrGkmAuthAhead); gkm refuses a claim of gen/3 pinned below gen/2's auth; and once b
// takes the newest state it takes gen/2 by its ReaderWrap and claims nothing, and its next rotation claims gen/3.
func FsKeysScheduleStaleTipClaimRefused(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	world.Grant(true, a, b)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.convergesOn(b, 1)
	stale := world.Log.Tip()
	b.Offline = true
	c := world.AddAgent("c")
	world.Grant(false, c)
	world.Advance()
	world.Publish()
	if key, err := a.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 {
		t.Fatalf("a's rotation at the newer state: %v", err)
	}
	b.Offline = false
	if _, err := b.Client.RotateRepo(world.Ctx, world.RepoId); !errors.Is(err, sidecar.ErrGkmAuthAhead) {
		t.Errorf("a rotation at a stale tip: %v", err)
	}
	if world.GenerationCount() != 2 {
		t.Fatalf("a stale rotator claimed: %d generations", world.GenerationCount())
	}
	if status := world.InjectRotation(a, stale.Pin(), sidecar.GkmCauseRequest); status != http.StatusForbidden {
		t.Errorf("a claim pinned below gen/2's auth: %d", status)
	}
	if world.GenerationCount() != 2 {
		t.Fatalf("the refused claim stands")
	}
	b.Take(world.Log.Tip())
	if key, err := b.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 || world.GenerationCount() != 2 {
		t.Errorf("b's first rotation at the newest state: %v", err)
	}
	if key, err := b.Client.RotateRepo(world.Ctx, world.RepoId); err != nil || key.Generation() != 3 {
		t.Errorf("b's rotation at the newest state: %v", err)
	}
	world.convergesOn(c, 3)
}

// FS-15's kills: for the wrap and gen/ writes of the agent w's REMOVE rotation past x's
// revocation, before the write leaves and after gkm took it with its answer lost, w killed there: from then on every
// request of its process fails, and gkm dies with it. Their restarts, gkm's on another instance over the same stores,
// resume from w's keychain draft: one REMOVE generation, its commitment the draft's, the deliveries the killed run
// staged standing under the same bytes, a and b converging and x reaching nothing of it.
func FsKeysScheduleKillsBetweenWrites(t FsKeysT, newWorld FsKeysNewWorld) {
	for _, kill := range []struct {
		segment string
		after   bool
	}{{"wraps", false}, {"wraps", true}, {"gen", false}, {"gen", true}} {
		name := kill.segment
		if kill.after {
			name += " after"
		}
		world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
		a := world.AddMember("a", false)
		b := world.AddMember("b", false)
		x := world.AddMember("x", false)
		w := world.AddAgent("w")
		world.Grant(true, a, b, x, w)
		world.Admin(a)
		world.Advance()
		world.Publish()
		world.Create(a)
		for _, device := range []*FsKeysDevice{b, x, w} {
			world.Again(name+": "+device.Label+"'s first wrap", func() error {
				_, err := device.Client.CurrentRepoKey(world.Ctx, world.RepoId)
				return err
			})
		}
		world.Revoke(x)
		x.Offline = true
		world.Advance()
		dead := false
		w.Transport.Before = func(request *http.Request) FsKeysFault {
			if dead {
				return FsKeysFaultFailBefore
			}
			parts := strings.Split(request.URL.Path, "/")
			if request.Method == http.MethodPost && 5 < len(parts) && parts[2] == "groups" && parts[4] == kill.segment {
				dead = true
				if kill.after {
					return FsKeysFaultDropAnswer
				}
				return FsKeysFaultFailBefore
			}
			return FsKeysFaultNone
		}
		if _, err := w.Client.EnsureWritable(world.Ctx, world.RepoId); err == nil {
			t.Errorf("%s: a rotation whose process died answered", name)
		}
		if !dead {
			t.Fatalf("%s: the kill never came", name)
		}
		if !w.HoldsRotateDraft() {
			t.Errorf("%s: the killed rotation left no draft", name)
		}
		staged := world.WrapRecipients(2)
		w.Transport.Before = nil
		world.RestartEngine()
		w.Restart()
		var key2 *sidecar.EvsRepoKey
		world.Again(name+": w's rotation after the kill", func() (err error) {
			key2, err = w.Client.EnsureWritable(world.Ctx, world.RepoId)
			return err
		})
		if count := world.GenerationCount(); count != 2 || sidecar.GkmCause(world.Generation(2).Rotate.GetCause()) != sidecar.GkmCauseRemove {
			t.Errorf("%s: %d generations past the kill", name, count)
			continue
		}
		if key2.Generation() != 2 || !bytes.Equal(key2.Commitment(), world.Generation(2).Rotate.GetCommitment()) {
			t.Errorf("%s: the restarted rotation holds generation %d, not gen/2", name, key2.Generation())
		}
		if w.HoldsRotateDraft() {
			t.Errorf("%s: the claimed rotation kept its draft", name)
		}
		recipients := world.WrapRecipients(2)
		for recipient := range staged {
			if !recipients[recipient] {
				t.Errorf("%s: a delivery the killed run staged is gone", name)
			}
		}
		if recipients[x.SidecarId()] {
			t.Errorf("%s: a ReaderWrap of the REMOVE generation to the revoked device", name)
		}
		for _, device := range []*FsKeysDevice{a, b} {
			world.convergesOn(device, 2)
		}
		if reached := world.RemovedReach(x); reached != 1 {
			t.Errorf("%s: the revoked device reaches generation %d", name, reached)
		}
	}
}

// QD-956 on gkmservice: in the race, the claim of a's removal run leaves a while the agent w rotates REMOVE past x's
// revocation, so gkm answers a's claim 412 with w's generation; a judges it, finds that it covers the removal, takes it
// by its ReaderWrap and claims nothing past it, alarming nothing. In the twin w's rotation lands before a's run, which
// takes it by its own read of gen/ and claims nothing. Either way one REMOVE generation, w's, b converging and x reaching
// nothing of it.
func FsKeysScheduleRemovalOutrunByARotation(t FsKeysT, newWorld FsKeysNewWorld) {
	for _, raced := range []bool{true, false} {
		name := "a rotation before the run"
		if raced {
			name = "a rotation in the race"
		}
		world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
		a := world.AddMember("a", false)
		b := world.AddMember("b", false)
		x := world.AddMember("x", false)
		w := world.AddAgent("w")
		world.Grant(true, a, b, x, w)
		world.Admin(a)
		world.Advance()
		world.Publish()
		world.Create(a)
		for _, device := range []*FsKeysDevice{b, x, w} {
			world.convergesOn(device, 1)
		}
		world.Revoke(x)
		x.Offline = true
		world.Advance()
		rotate := func() {
			if _, err := w.Client.EnsureWritable(world.Ctx, world.RepoId); err != nil {
				t.Errorf("%s: w's rotation: %v", name, err)
			}
		}
		claims := func(request *http.Request) bool {
			return request.Method == http.MethodPost && (FsKeysGenerationClaim(request.URL.Path, 2) || FsKeysGenerationClaim(request.URL.Path, 3))
		}
		// each claim of a's as gkm answers it; in the race, w rotates as the first leaves a
		statuses := []int{}
		a.Transport.Before = func(request *http.Request) FsKeysFault {
			if raced && claims(request) && len(statuses) == 0 {
				rotate()
			}
			return FsKeysFaultNone
		}
		a.Transport.Respond = func(request *http.Request) *http.Response {
			if !claims(request) {
				return nil
			}
			recorder := httptest.NewRecorder()
			world.Engine.Handler().ServeHTTP(recorder, request)
			statuses = append(statuses, recorder.Code)
			return recorder.Result()
		}
		if !raced {
			rotate()
		}
		if count := world.GenerationCount(); !raced && count != 2 {
			t.Fatalf("%s: %d generations before a's run", name, count)
		}
		err := a.Client.RunPending(world.Ctx, world.RepoId)
		a.Transport.Before, a.Transport.Respond = nil, nil
		if err != nil {
			t.Fatalf("%s: a's removal run: %v", name, err)
		}
		want := []int{}
		if raced {
			want = []int{http.StatusPreconditionFailed}
		}
		if !slices.Equal(statuses, want) {
			t.Errorf("%s: gkm answered a's claims %v", name, statuses)
		}
		for _, alarm := range a.Alarms {
			if alarm.Kind == sidecar.GkmAlarmRefused {
				t.Errorf("%s: a raised a refusal: %+v", name, alarm)
			}
		}
		if count := world.GenerationCount(); count != 2 {
			t.Fatalf("%s: %d generations past the revocation", name, count)
		}
		if generation2 := world.Generation(2); sidecar.GkmCause(generation2.Rotate.GetCause()) != sidecar.GkmCauseRemove || generation2.SignerId != w.SidecarId() {
			t.Errorf("%s: generation 2 is no REMOVE by w: cause %d", name, generation2.Rotate.GetCause())
		}
		for _, device := range []*FsKeysDevice{a, b} {
			world.convergesOn(device, 2)
		}
		if reached := world.RemovedReach(x); reached != 1 {
			t.Errorf("%s: the revoked device reaches generation %d", name, reached)
		}
	}
}
