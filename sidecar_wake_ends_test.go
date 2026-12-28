//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

// A vault of two devices, whose files are kept with their signers.
type testWakeEndsVault struct {
	own    Id
	others []Id
	files  map[Id][]byte
	signer map[Id]Id
	writes []time.Time
	err    error
}

func newTestWakeEndsVault() *testWakeEndsVault {
	return &testWakeEndsVault{own: NewId(), others: []Id{NewId()}, files: map[Id][]byte{}, signer: map[Id]Id{}}
}

func (self *testWakeEndsVault) devices() (Id, []Id, error) { return self.own, self.others, nil }

func (self *testWakeEndsVault) read(ctx context.Context, sidecarId Id, maxByteCount int) ([]byte, Id, error) {
	return self.files[sidecarId], self.signer[sidecarId], nil
}

func (self *testWakeEndsVault) write(ctx context.Context, sidecarId Id, content []byte) error {
	if self.err != nil {
		return self.err
	}
	self.files[sidecarId], self.signer[sidecarId] = content, sidecarId
	self.writes = append(self.writes, time.Now())
	return nil
}

// The same vault as the person's other device has it.
func (self *testWakeEndsVault) other() *testWakeEndsVault {
	return &testWakeEndsVault{own: self.others[0], others: []Id{self.own}, files: self.files, signer: self.signer}
}

func (self *testWakeEndsVault) reasons(t *testing.T) []string {
	t.Helper()
	ends, err := readOthersWakeEnds(t.Context(), self.other(), DefaultWakeEndsSettings(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reasons := []string{}
	for _, end := range ends {
		if end.SidecarId != self.own {
			t.Errorf("an end of the device %s", end.SidecarId)
		}
		reasons = append(reasons, end.Reason)
	}
	return reasons
}

func newTestWakeEndsWriter(t *testing.T, vault wakeEndsVault) *wakeEndsWriter {
	t.Helper()
	store := newEvsTestStore(t)
	return newWakeEndsWriter(t.Context(), vault, func() SidecarStore { return store }, DefaultWakeEndsSettings(), RealClock{}, NewNoopLogger())
}

// The first end wakes at once, many after it are one push, and an end that is handed again is none.
func TestWakeEndsAreWrittenTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vault := newTestWakeEndsVault()
		writer := newTestWakeEndsWriter(t, vault)
		done := &ProgramFinishNotice{ProgramId: NewId(), RunId: NewId(), Reason: ProgramFinishReasonGoalDone, GoalRevision: 1}
		writer.programFinished(done)
		synctest.Wait()
		if len(vault.writes) != 1 {
			t.Fatalf("%d writes at once", len(vault.writes))
		}
		// the ends are listed by their time, and those of one millisecond by their ids
		time.Sleep(time.Second)
		for range 5 {
			writer.programFinished(&ProgramFinishNotice{ProgramId: NewId(), RunId: NewId(), Reason: ProgramFinishReasonFailed})
		}
		writer.programFinished(done)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if len(vault.writes) != 2 || vault.writes[1].Sub(vault.writes[0]) < DefaultWakeEndsSettings().WriteInterval {
			t.Fatalf("the writes: %v", vault.writes)
		}
		if reasons := vault.reasons(t); len(reasons) != 6 || slices.Index(reasons, "goal_done") != 5 {
			t.Errorf("the ends: %q", reasons)
		}
		// handed again after the file let go of it
		time.Sleep(8 * 24 * time.Hour)
		if reasons := vault.reasons(t); len(reasons) != 0 {
			t.Errorf("ends of last week: %q", reasons)
		}
		writer.programFinished(done)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if len(vault.writes) != 2 {
			t.Errorf("an end was written twice")
		}
	})
}

// A session is told of where it worked for a while and the person didn't stop it.
func TestWakeEndsOfSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vault := newTestWakeEndsVault()
		writer := newTestWakeEndsWriter(t, vault)
		settle := func(worked time.Duration, stopReason string) {
			agentId := NewId()
			writer.sessionBegan(agentId)
			time.Sleep(worked)
			// a second turn of the same work
			writer.sessionBegan(agentId)
			writer.sessionSettled(agentId, NewId(), stopReason)
			time.Sleep(time.Second)
		}
		settle(time.Minute, HarnessStopEnded)
		settle(10*time.Minute, HarnessStopAborted)
		settle(10*time.Minute, HarnessStopSessionMoved)
		writer.sessionSettled(NewId(), NewId(), HarnessStopEnded)
		synctest.Wait()
		if len(vault.writes) != 0 {
			t.Fatalf("told of %q", vault.reasons(t))
		}
		settle(3*time.Minute, HarnessStopEnded)
		settle(3*time.Minute, HarnessStopError)
		settle(3*time.Minute, HarnessStopCost)
		synctest.Wait()
		if reasons := vault.reasons(t); !slices.Equal(reasons, []string{"stopped", "failed", WakeEndReasonAnswered}) {
			t.Errorf("the ends: %q", reasons)
		}
	})
}

// Nothing is written for a person with this device alone, and a write that failed is tried again.
func TestWakeEndsWaitForAVault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vault := newTestWakeEndsVault()
		others := vault.others
		vault.others = nil
		writer := newTestWakeEndsWriter(t, vault)
		writer.programFinished(&ProgramFinishNotice{ProgramId: NewId(), RunId: NewId(), Reason: ProgramFinishReasonStopped})
		synctest.Wait()
		vault.others, vault.err = others, errors.New("offline")
		writer.programFinished(&ProgramFinishNotice{ProgramId: NewId(), RunId: NewId(), Reason: ProgramFinishReasonFailed})
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if len(vault.writes) != 0 {
			t.Fatal("written")
		}
		vault.err = nil
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if reasons := vault.reasons(t); !slices.Equal(reasons, []string{"failed"}) {
			t.Errorf("the ends: %q", reasons)
		}
	})
}

// A file counts as its own device's word alone, and a line that no release writes is left out.
func TestWakeEndsAreTheirDevices(t *testing.T) {
	vault := newTestWakeEndsVault()
	now := time.Now()
	good := &WakeEnd{Kind: WakeEndProgram, TargetId: NewId(), RunId: NewId(), Reason: "failed", TimeMs: now.UnixMilli()}
	content := `{"v":1,"ends":[{"kind":"program","target":"` + good.TargetId.String() + `","run":"` + good.RunId.String() + `","reason":"failed","time_ms":` +
		formatTestMs(now) + `},{"kind":"program","target":"` + good.TargetId.String() + `","reason":"rm -rf","time_ms":` + formatTestMs(now) +
		`},{"kind":"mail","target":"` + good.TargetId.String() + `","reason":"failed","time_ms":` + formatTestMs(now) +
		`},{"kind":"program","target":"` + good.TargetId.String() + `","reason":"stopped","time_ms":` + formatTestMs(now.Add(48*time.Hour)) + `},null]}`
	vault.files[vault.own], vault.signer[vault.own] = []byte(content), vault.own
	if reasons := vault.reasons(t); !slices.Equal(reasons, []string{"failed"}) {
		t.Errorf("the ends: %q", reasons)
	}
	vault.signer[vault.own] = NewId()
	if reasons := vault.reasons(t); len(reasons) != 0 {
		t.Errorf("another device's word: %q", reasons)
	}
	vault.signer[vault.own], vault.files[vault.own] = vault.own, []byte("{")
	if reasons := vault.reasons(t); len(reasons) != 0 {
		t.Errorf("no file: %q", reasons)
	}
}

func formatTestMs(at time.Time) string {
	return strconv.FormatInt(at.UnixMilli(), 10)
}

// The lease of what ended goes with none of the others.
func TestTheEndsLeaseIsNoneOfTheOthers(t *testing.T) {
	state := &evsSubscriptionState{paths: []string{wakeEndsDirectory}}
	if !evsLeasesEnds(state) || evsLeasesMailbox(state) || evsLeasesRequests(state) {
		t.Error("the ends' lease counts as another")
	}
	for _, paths := range [][]string{{approvalNoticeDirectory}, {mailMessageFamily}, nil, {"q"}} {
		if evsLeasesEnds(&evsSubscriptionState{paths: paths}) {
			t.Errorf("%q is the ends' lease", paths)
		}
	}
	world := newEvsRequestsWorld(t)
	test, held := world.process(t)
	subscribeEvsTest(t, test, world.evsTestWorld, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	subscribeEvsTest(t, test, world.evsTestWorld, &EvsSubscribeArgs{Paths: []string{wakeEndsDirectory}, Wakes: true})
	held.endEnds()
	test.client.subscriber.runDue(t.Context())
	if got, want := world.leases.fields(), world.fieldsOf(true); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
}
