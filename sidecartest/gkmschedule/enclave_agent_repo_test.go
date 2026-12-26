package gkmschedule

// An agents' enclave's agent repo in KeyDelivery mode (DESIGN-COMPUTE §16.6, §20.5): the enclave files the RepoCreate
// and places the repo, its sponsor's devices are the repo's admins and form its group, and generation 1 is wrapped to
// the enclave, which signs no GroupForm.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The enclave d created an agent repo of the world's member, whose devices a and b administer it; the config writer w
// is another member's.
func newGkmEnclaveAgentRepoWorld(t *testing.T) (*FsKeysWorld, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice, *FsKeysDevice) {
	world := NewFsKeysWorld(t, protocol.RepoKind_REPO_KIND_AGENT)
	world.Reconfigure(func(settings *gkmservice.GkmServiceSettings) { settings.DraftMls = false })
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	d := world.AddEnclave("d")
	w := world.AddMemberOf(world.NewMember(), "w")
	world.Grant(true, a, b, d)
	world.Consent(a, b)
	world.EnclaveCreator(d, a, b)
	world.ConfigWriters(w)
	return world, a, b, d, w
}

// Hands notice to a device's hint intake, as push does.
func relayFsKeysHint(t *testing.T, hints *sidecar.GkmHints, notice *FsKeysHint) {
	t.Helper()
	body, err := proto.Marshal(notice.Hint)
	if err != nil {
		t.Fatal(err)
	}
	hints.Receive(sidecar.PushNotice{Topic: notice.Topic, Version: notice.Version, Kind: uint32(protocol.MessageType_GKM_HINT), Hint: body})
}

// A channel that closes once gkm has answered the first ReaderWraps the device stages from now on: after it holds a
// group's key itself, and before its flow ends.
func (self *FsKeysDevice) stagesWraps() <-chan struct{} {
	staged := make(chan struct{})
	once := sync.Once{}
	self.Transport.Respond = func(request *http.Request) *http.Response {
		if request.Method == http.MethodGet || !strings.Contains(request.URL.Path, "/wraps/") {
			return nil
		}
		recorder := httptest.NewRecorder()
		self.world.Engine.Handler().ServeHTTP(recorder, request)
		once.Do(func() { close(staged) })
		return recorder.Result()
	}
	return staged
}

// Waits for the wraps of stagesWraps.
func (self *FsKeysWorld) awaitStaged(staged <-chan struct{}) {
	self.t.Helper()
	select {
	case <-staged:
	case <-self.Ctx.Done():
		self.t.Fatal("no device staged a wrap")
	}
}

// gkm's pending hint goes to the sponsor's devices, not to a config writer of another member's nor to the enclave; the
// device it wakes forms the group, and the enclave reads and activates by its wrap.
func TestGkmEnclaveAgentRepoTheSponsorsDeviceFormsItsGroup(t *testing.T) {
	world, a, b, d, w := newGkmEnclaveAgentRepoWorld(t)
	world.Advance()
	world.Publish()
	world.Place(d)
	if world.agentActivates(d) {
		t.Fatal("the enclave holds a generation no device formed")
	}
	for _, device := range []*FsKeysDevice{d, w} {
		if err := device.Client.FormAgentRepos(world.Ctx); err != nil || world.FormCount() != 0 {
			t.Fatalf("%s's step: %v, %d forms", device.Label, err, world.FormCount())
		}
	}
	reconciler := world.StartReconciler(nil)
	world.AwaitPass(reconciler, func() { world.Advance() })
	notice := world.AwaitHint(a, gkmAgentRepoHint)
	world.AwaitHint(b, gkmAgentRepoHint)
	for _, device := range []*FsKeysDevice{d, w} {
		if count := world.HintCount(device, gkmAgentRepoHint); count != 0 {
			t.Errorf("%s was hinted %d times", device.Label, count)
		}
	}
	hints, err := sidecar.NewGkmHints(world.Ctx, &sidecar.GkmHintsArgs{Clock: world.Clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hints.Close)
	a.Client.AttachHints(world.Ctx, hints)
	staged := a.stagesWraps()
	relayFsKeysHint(t, hints, notice)
	world.awaitStaged(staged)
	if !world.agentActivates(d) || world.FormCount() != 1 || world.RepoState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the enclave does not hold generation 1: %d forms, the repo %s", world.FormCount(), world.RepoState())
	}
	if !world.WrapRecipients(1)[d.SidecarId()] {
		t.Error("generation 1 holds no wrap to the enclave")
	}
	if err := b.Client.FormAgentRepos(world.Ctx); err != nil || world.FormCount() != 1 {
		t.Errorf("a second device's step: %v, %d forms", err, world.FormCount())
	}
}

// A device that follows the RepoCreate forms the group with no hint of gkm's, trying again until evs has placed the repo,
// each time after twice the wait: the placement mostly follows within moments, and an agent waits for the group.
func TestGkmEnclaveAgentRepoIsFormedAsItsRepoCreateLands(t *testing.T) {
	world, a, b, d, _ := newGkmEnclaveAgentRepoWorld(t)
	b.Offline = true
	a.Offline = true
	created := world.Advance()
	world.Publish()
	hints, err := sidecar.NewGkmHints(world.Ctx, &sidecar.GkmHintsArgs{Clock: world.Clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hints.Close)
	a.Client.AttachHints(world.Ctx, hints)
	tryAt := world.Clock.Now().Add(sidecar.DefaultGkmSettings().AgentRepoFormWait)
	a.Take(created)
	if err := world.Clock.AwaitDeadline(world.Ctx, tryAt); err != nil {
		t.Fatalf("no second try waits: %v", err)
	}
	world.Clock.AdvanceTo(tryAt)
	tryAt = tryAt.Add(2 * sidecar.DefaultGkmSettings().AgentRepoFormWait)
	if err := world.Clock.AwaitDeadline(world.Ctx, tryAt); err != nil {
		t.Fatalf("no third try waits: %v", err)
	}
	if world.FormCount() != 0 {
		t.Fatal("a repo evs has not placed was formed")
	}
	world.Place(d)
	staged := a.stagesWraps()
	world.Clock.AdvanceTo(tryAt)
	world.awaitStaged(staged)
	if !world.agentActivates(d) {
		t.Fatal("the enclave does not hold generation 1")
	}
}

// The sponsor's devices ask gkm as the RepoCreate lands, moments ahead of the placement, and gkm answers their reads by
// that 404 for 5 s. The next try forms the group all the same, with no time passed, where the enclave's agent waited 6 s
// for it (HIMP-7). The device that came second drops its draft, whether it took the first one's generation by then or not:
// gkm takes generation 1's deliveries from its former alone, so it would send its own for good.
func TestGkmEnclaveAgentRepoIsFormedPastTheNotFoundGkmCached(t *testing.T) {
	for _, synced := range []bool{false, true} {
		world, a, b, d, _ := newGkmEnclaveAgentRepoWorld(t)
		world.Reconfigure(func(settings *gkmservice.GkmServiceSettings) {
			settings.Place.NotFoundTtl = sidecar.DefaultEvsRepoPlaceSettings().NotFoundTtl
		})
		world.Advance()
		world.Publish()
		start := world.Clock.Now()
		for _, device := range []*FsKeysDevice{a, b} {
			if err := device.Client.FormAgentRepos(world.Ctx); !sidecar.IsGkmStatus(err, http.StatusNotFound) || world.FormCount() != 0 {
				t.Fatalf("%s's try before the placement: %v, %d forms", device.Label, err, world.FormCount())
			}
		}
		world.Place(d)
		if err := a.Client.FormAgentRepos(world.Ctx); err != nil || world.FormCount() != 1 {
			t.Fatalf("a try right after the placement: %v, %d forms", err, world.FormCount())
		}
		if synced {
			if err := b.Client.SyncRepo(world.Ctx, world.RepoId); err != nil {
				t.Fatalf("the second device's sync: %v", err)
			}
		}
		if err := b.Client.FormAgentRepos(world.Ctx); err != nil {
			t.Errorf("the second device's try, synced %t: %v", synced, err)
		}
		sent := 0
		b.Transport.Before = func(request *http.Request) FsKeysFault {
			if fsKeysGroupCreate(request) || fsKeysFirstWraps(request) {
				sent += 1
			}
			return FsKeysFaultNone
		}
		if err := b.Client.FormAgentRepos(world.Ctx); err != nil || sent != 0 {
			t.Errorf("the second device's next try, synced %t: %v, %d creations or deliveries sent", synced, err, sent)
		}
		if !world.agentActivates(d) || world.FormCount() != 1 || world.GenerationCount() != 1 {
			t.Errorf("the enclave does not hold generation 1 of the one group, synced %t: %d forms", synced, world.FormCount())
		}
		if !world.Clock.Now().Equal(start) {
			t.Error("the clock moved")
		}
	}
}

// A device that stopped partway through forming the group, its answers lost or its deliveries not sent, finishes it as it
// starts again: no other device holds generation 1, so the enclave would wait for its wrap for good.
func TestGkmEnclaveAgentRepoFormedPartwayIsFinishedByItsDevice(t *testing.T) {
	for _, c := range []struct {
		label string
		fault func(request *http.Request) FsKeysFault
	}{
		{label: "its answers lost", fault: func(request *http.Request) FsKeysFault {
			if fsKeysGroupCreate(request) {
				return FsKeysFaultDropAnswer
			}
			return FsKeysFaultNone
		}},
		{label: "before its deliveries", fault: func(request *http.Request) FsKeysFault {
			if fsKeysFirstWraps(request) {
				return FsKeysFaultFailBefore
			}
			return FsKeysFaultNone
		}},
	} {
		world, a, b, d, _ := newGkmEnclaveAgentRepoWorld(t)
		world.Advance()
		world.Publish()
		world.Place(d)
		a.Transport.Before = c.fault
		if err := a.Client.FormAgentRepos(world.Ctx); err == nil || world.FormCount() != 1 {
			t.Fatalf("%s: the step cut short: %v, %d forms", c.label, err, world.FormCount())
		}
		a.Transport.Before = nil
		a.Restart()
		if err := b.Client.FormAgentRepos(world.Ctx); err != nil || world.agentActivates(d) {
			t.Fatalf("%s: another device's step finished it: %v", c.label, err)
		}
		if err := a.Client.FormAgentRepos(world.Ctx); err != nil {
			t.Fatalf("%s: the step again: %v", c.label, err)
		}
		if !world.agentActivates(d) || world.FormCount() != 1 || world.GenerationCount() != 1 {
			t.Fatalf("%s: the enclave does not hold generation 1 of the one group: %d forms", c.label, world.FormCount())
		}
		if err := a.Client.FormAgentRepos(world.Ctx); err != nil || world.FormCount() != 1 {
			t.Errorf("%s: a step past the end: %v, %d forms", c.label, err, world.FormCount())
		}
	}
}

// Whose devices form it, judged from rows alone: an admin of the sponsor's, never a device with no admin row, a
// read_only one or one that is another member's; and nobody for an incarnation that ended or was revoked, with no alarm.
func TestGkmEnclaveAgentRepoFormers(t *testing.T) {
	world, a, b, d, w := newGkmEnclaveAgentRepoWorld(t)
	late := world.AddMember("late", false)
	world.Grant(true, late)
	world.Consent(late)
	view := world.Advance()
	now := world.Clock.Now()
	forms := func(view sidecar.GkmAuthView, device *FsKeysDevice, at time.Time) bool {
		t.Helper()
		agentRepo, err := sidecar.GkmFormsAgentRepo(view, world.RepoId, device.SidecarId(), at)
		if err != nil {
			t.Fatal(err)
		}
		if agentRepo.Verdict.Refused || !agentRepo.Enclave || agentRepo.CreatorId != d.SidecarId() {
			t.Fatalf("the repo reads %+v", agentRepo)
		}
		return agentRepo.Form
	}
	for _, former := range []struct {
		device *FsKeysDevice
		want   bool
	}{{device: a, want: true}, {device: b, want: true}, {device: late}, {device: d}, {device: w}} {
		if got := forms(view, former.device, now); got != former.want {
			t.Errorf("%s forms the group: %t, want %t", former.device.Label, got, former.want)
		}
	}
	if forms(view, a, now.Add(time.Hour)) {
		t.Error("a repo of an incarnation past its admission is formed")
	}
	b.row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	if forms(world.Advance(), b, now) {
		t.Error("a read_only device forms the group")
	}
	world.Revoke(d)
	view = world.Advance()
	if forms(view, a, now) {
		t.Error("a revoked incarnation's repo is formed")
	}
	if err := a.Client.FormAgentRepos(world.Ctx); err != nil || 0 < len(a.Alarms) {
		t.Errorf("a revoked incarnation's repo: %v, alarms %+v", err, a.Alarms)
	}
}
