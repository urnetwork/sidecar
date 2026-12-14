//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-130's write-queue schedules at T2 (fs130.go): the registered case's refusal schedule and its twin, each fixed and
// on a fresh Net, under FI-32 and the world's checks after every step. The case's own TestFs130, which calls RunRow,
// waits for the review phase's exhaustive schedules, so the gate reads the row missing until then. The schedules hold
// the queue's delivery and I's engine at barriers, so they need the sidecar_testhooks tag.

package fault

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs130QueueRefused(t *testing.T) {
	registration := Lookup("FS-130", "", TierT2)
	if registration == nil {
		t.Fatal("FS-130 has no T2 builder registered")
	}
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	schedule := registration.Build(net)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-130's refusal schedule names no twin")
	}
	if result := Run(t.Context(), schedule, net); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// The twin, as CheckRow runs it: built on a Net of its own.
func TestFs130QueueDelivered(t *testing.T) {
	if result := runBuilt(t.Context(), Fs130QueueDelivered, nil, nil); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// FI-32 fails closed: a schedule naming it that registers no witness fails.
func TestFi32FailsClosedWithNoWitness(t *testing.T) {
	result := runBuilt(t.Context(), func(net *Net) *Schedule {
		return &Schedule{
			Id:    "fi32 with no witness",
			Steps: []*Step{{Actor: "check", Action: func(ctx context.Context, net *Net) error { return nil }}},
			Check: []Invariant{FI(32)},
		}
	}, nil, nil)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "no FI-32 witness") {
		t.Fatalf("FI-32 with no witness: %v", result.Err)
	}
}

// FI-32 judges each change's end: a change the schedule says ends as the same push online would, refused REPO_DELETED,
// that commits instead fails the check.
func TestFi32CatchesAnEndOtherThanOnline(t *testing.T) {
	result := runBuilt(t.Context(), func(net *Net) *Schedule {
		world := NewFs130World(net, false)
		return &Schedule{
			Id: "fi32 with a wrong end",
			Steps: []*Step{
				{Actor: "D", Action: world.Setup},
				{Actor: "check", Action: world.Away("D")},
				{Actor: "D", Action: world.Queue("D", "a.txt", fs130Content("a"), 1, sidecar.EvsQueueRefused, "REPO_DELETED")},
				{Actor: "check", Action: world.Back("D")},
				{Actor: "D", Action: world.Deliver("D")},
			},
			Check: []Invariant{FI(32)},
		}
	}, nil, nil)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "where the same push sent online ends refused") {
		t.Fatalf("FI-32 with a wrong end: %v", result.Err)
	}
}

// FI-32 holds the holder's return to delivery: a change still waiting at the end with its holder back fails.
func TestFi32CatchesAChangeLeftWaiting(t *testing.T) {
	result := runBuilt(t.Context(), func(net *Net) *Schedule {
		world := NewFs130World(net, false)
		return &Schedule{
			Id: "fi32 with a change left waiting",
			Steps: []*Step{
				{Actor: "D", Action: world.Setup},
				{Actor: "check", Action: world.Away("D")},
				{Actor: "D", Action: world.Queue("D", "a.txt", fs130Content("a"), 1, sidecar.EvsQueueCommitted, "")},
				{Actor: "check", Action: world.Back("D")},
			},
			Check: []Invariant{FI(32)},
		}
	}, nil, nil)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "wait at the end with the holder back") {
		t.Fatalf("FI-32 with a change left waiting: %v", result.Err)
	}
}
