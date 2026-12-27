package gkmschedule

// FS-106 on T2 and T3 (KEYS-M2-29; §7.9's read_only row, §10.6's scopes, D-TEAM-24, I-4, FI-2): key upkeep under r
// through the retention horizon, 35 days on the fake clock, against gkmservice's engine.
//
// A read_only fixture device w (the page Worker at M4) and a reader-only member device r read a repo of 10 member
// devices and an agent, and their tokens hold only r. Every device replaces its ReaderKey every 6 days, w and r under r
// alone, and each day takes what gkm holds and runs its pending work. A writer's own rotation and the scheduled one of
// day 34 each reach w and r by the wrap to the key they last uploaded, each opens every generation, neither signs one,
// w's and r's own run answering that they are no writers where a rotation is due, and nothing alarms.
//
// Then what read_only loses: w's wraps and its claims of a generation are refused, under r and under an rw token it
// could not hold, and no claim of it stands.
//
// FsKeysScheduleParkedReaderKeyWaits is the last row: a parked device's ReaderKey upload is refused until its lift.

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The world's repo scope of role, as a token names it.
func (self *FsKeysWorld) repoScope(role string) string {
	return "repo:" + self.RepoId.String() + ":" + role
}

// A gkm path under the world's group.
func (self *FsKeysWorld) groupPath(suffix string) string {
	return "/gkm/groups/" + sidecar.EvsKeyId(self.GroupId) + "/" + suffix
}

// FS-106: see the file header.
func FsKeysScheduleKeyUpkeepUnderR(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	writers := []*FsKeysDevice{a}
	for _, label := range []string{"b", "c", "d", "e", "f", "g", "h"} {
		writers = append(writers, world.AddMember(label, false))
	}
	w := world.AddMember("w", true)
	r := world.AddMember("r", false)
	x := world.AddAgent("x")
	world.Grant(true, writers...)
	world.Grant(false, w, r, x)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	repoId := world.RepoId
	readers := []*FsKeysDevice{w, r}
	everyone := append(append([]*FsKeysDevice{}, readers...), append(writers, x)...)

	dueCounts := map[*FsKeysDevice]int{}
	for day := 1; day <= 35; day += 1 {
		world.Clock.Advance(24 * time.Hour)
		if day%6 == 0 {
			// w's and r's under r alone: the device's own records
			for _, device := range everyone {
				device.PublishReaderKey()
			}
		}
		if day == 3 {
			if _, err := writers[1].Client.RotateRepo(world.Ctx, repoId); err != nil {
				t.Fatalf("a writer's rotation: %v", err)
			}
		}
		// the readers first, so a rotation due today is due while they run
		for _, device := range everyone {
			world.Again(device.Label+"'s sync", func() error { return device.Client.SyncRepo(world.Ctx, repoId) })
			world.Again(device.Label+"'s pending run", func() error {
				err := device.Client.RunPending(world.Ctx, repoId)
				if errors.Is(err, sidecar.ErrGkmNotWriter) && (device == w || device == r) {
					dueCounts[device] += 1
					return nil
				}
				return err
			})
		}
		newest := uint64(world.GenerationCount())
		for _, device := range readers {
			world.convergesOn(device, newest)
		}
	}
	generationCount := uint64(world.GenerationCount())
	if generationCount != 3 {
		t.Fatalf("35 days left %d generations, not the creation's, a writer's and the scheduled one", generationCount)
	}
	if cause := sidecar.GkmCause(world.Generation(3).Rotate.GetCause()); cause != sidecar.GkmCauseSchedule {
		t.Errorf("generation 3: cause %d, not the schedule's", cause)
	}
	for generation := uint64(1); generation <= generationCount; generation += 1 {
		signerId := world.Generation(generation).SignerId
		recipients := world.WrapRecipients(generation)
		for _, device := range readers {
			if signerId == device.SidecarId() {
				t.Errorf("generation %d is signed by %s", generation, device.Label)
			}
			if !recipients[device.SidecarId()] {
				t.Errorf("generation %d holds no ReaderWrap to %s", generation, device.Label)
			}
			if err := world.holdsGeneration(device, generation); err != nil {
				t.Errorf("%s does not open generation %d: %v", device.Label, generation, err)
			}
		}
	}
	for _, device := range readers {
		if dueCounts[device] != 1 {
			t.Errorf("%s's pending run met a due rotation %d times", device.Label, dueCounts[device])
		}
	}
	if count := fsKeysAlarmCount(everyone...); count != 0 {
		t.Errorf("35 days of upkeep raised %d alarms", count)
	}

	// read_only loses its wraps and claims, whatever scope its token names
	x.PublishReaderKey()
	if status := world.UploadDelivery(w, world.SealDelivery(w, generationCount, x, world.Log.Tip().Pin(), world.Clock.Now())); status != http.StatusForbidden {
		t.Errorf("the read_only device's delivery: %d", status)
	}
	c8 := hex.EncodeToString(world.Generation(generationCount).Rotate.GetCommitment()[:8])
	refusedRoutes := []struct {
		label string
		path  string
	}{
		{label: "wrap", path: world.groupPath("wraps/" + strconv.FormatUint(generationCount, 10) + "/" + c8)},
		{label: "claim of a generation", path: world.groupPath("gen/" + strconv.FormatUint(generationCount+1, 10))},
	}
	for _, route := range refusedRoutes {
		for _, role := range []string{sidecar.GkmScopeRoleRead, sidecar.GkmScopeRoleWrite} {
			if status := world.RawStatus(w, http.MethodPost, route.path, nil, world.repoScope(role)); status != http.StatusForbidden {
				t.Errorf("the read_only device's %s under %s: %d", route.label, role, status)
			}
		}
	}
	if uint64(world.GenerationCount()) != generationCount {
		t.Errorf("a read_only claim stands")
	}
}

// FS-106's last row: a parked device's ReaderKey upload is refused, and lands once the park is lifted.
func FsKeysScheduleParkedReaderKeyWaits(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.AddMember("a", false)
	p := world.AddMember("p", false)
	world.Grant(true, a)
	world.Grant(false, p)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	served := p.ReaderKey
	// a's AdmissionConfirm is still to come: p is parked
	p.row.ParkedAt = world.nextPosition()
	world.Advance()
	world.Clock.Advance(25 * time.Hour)
	now := world.Clock.Now()
	readerKey, _, err := sidecar.NewGkmReaderKey(p.SidecarId(), now, now.Add(6*24*time.Hour), p.signer.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Api.UploadReaderKey(world.Ctx, readerKey); !sidecar.IsGkmStatus(err, http.StatusForbidden) {
		t.Errorf("a parked device's ReaderKey upload: %v", err)
	}
	stored, err := a.Api.ReaderKey(world.Ctx, p.SidecarId())
	if err != nil || string(stored.GetBody()) != string(served.GetBody()) {
		t.Errorf("gkm serves another ReaderKey for the parked device than the one before its park: %v", err)
	}
	// the lift
	p.row.ParkedAt = 0
	world.Advance()
	if err := p.Api.UploadReaderKey(world.Ctx, readerKey); err != nil {
		t.Fatalf("the ReaderKey upload after the lift: %v", err)
	}
	stored, err = a.Api.ReaderKey(world.Ctx, p.SidecarId())
	if err != nil || string(stored.GetBody()) != string(readerKey.GetBody()) {
		t.Errorf("gkm does not serve the ReaderKey uploaded after the lift: %v", err)
	}
}
