//go:build !ios_extension && !sidecar_http

// A version of a program that a browser saves takes the person's presence key once (owner decisions 1183 and 1185),
// whichever way it is saved.

package sidecar_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

type testProgramSaves struct {
	t       *testing.T
	record  *sidecar.SidecarRecord
	store   *sidecar.ProgramStore
	list    *sidecar.ProgramList
	person  *sidecar.ProgramSaverForTest
	program *sidecar.Program
	version sidecar.Id
	// another program of the same vault
	other sidecar.Id
}

// A vault with one program, whose entry agent has a mentor, opened from here on by a browser.
func newTestProgramSaves(t *testing.T) *testProgramSaves {
	t.Helper()
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	program.Trusted = false
	spec := &program.Agents[0].Spec
	spec.Task, spec.Mentor, spec.MentorLabelAcknowledged = string(sidecar.PickerBuild), "mentor-model", true
	version := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceApprover).EntryId
	other := testVaultProgram()
	testPutVaultProgram(t, store, other, nil, sidecar.RecordSourceApprover)
	self := &testProgramSaves{t: t, record: record, store: store, program: program, version: version, other: other.Id}
	self.flush()
	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: store.List, Put: store.Put, AttemptStore: store, Tagged: func() bool { return false },
		ValidatePick: func(context.Context, *sidecar.InferModelsChange) error { return nil },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.list = list
	self.person = sidecar.NewProgramSaverForTest(t, store)
	return self
}

func (self *testProgramSaves) flush() {
	self.t.Helper()
	if err := self.record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testProgramSaves) newest() *sidecar.ProgramVersion {
	self.t.Helper()
	self.flush()
	version, err := self.store.Get(self.t.Context(), self.program.Id)
	if err != nil {
		self.t.Fatal(err)
	}
	return version
}

func (self *testProgramSaves) pick(worker, mentor string) error {
	combination := sidecar.PickerCombination{Worker: worker}
	if mentor != "" {
		combination.Role, combination.Mentor = "mentor", mentor
	}
	return self.list.SetPick(self.t.Context(), self.program.Id,
		&sidecar.ProgramPick{Version: self.version, Task: string(sidecar.PickerBuild), Id: combination.Id()}, mentor != "", true)
}

func TestProgramSaveTakesPresenceOnce(t *testing.T) {
	for name, current := range map[string]struct {
		save  func(*testProgramSaves) error
		asked bool
		still bool
	}{
		"a trusted program": {asked: true, save: func(world *testProgramSaves) error {
			_, err := world.list.Trust(t.Context(), world.program.Id, &world.version, true)
			return err
		}},
		"another model":            {asked: true, save: func(world *testProgramSaves) error { return world.pick("another-model", "mentor-model") }},
		"another mentor":           {asked: true, save: func(world *testProgramSaves) error { return world.pick("example-model", "another-mentor") }},
		"the same models":          {still: true, save: func(world *testProgramSaves) error { return world.pick("example-model", "mentor-model") }},
		"no mentor":                {save: func(world *testProgramSaves) error { return world.pick("example-model", "") }},
		"no mentor, another model": {asked: true, save: func(world *testProgramSaves) error { return world.pick("another-model", "") }},
		"one attempt at a time": {asked: true, save: func(world *testProgramSaves) error {
			_, err := world.list.SetSingleAttempt(t.Context(), world.program.Id, world.version, true, true)
			return err
		}},
		"another text for an agent": {asked: true, save: func(world *testProgramSaves) error {
			_, err := world.list.SetInstructions(t.Context(), world.program.Id, &sidecar.ProgramInstructionsChange{Version: world.version, Instructions: "Say it in two lines."}, true)
			return err
		}},
		"the same text for an agent": {still: true, save: func(world *testProgramSaves) error {
			_, err := world.list.SetInstructions(t.Context(), world.program.Id,
				&sidecar.ProgramInstructionsChange{Version: world.version, Instructions: world.program.Agents[0].Spec.Instructions}, true)
			return err
		}},
		"the star": {save: func(world *testProgramSaves) error {
			_, err := world.list.Favorite(t.Context(), world.program.Id, true, true)
			return err
		}},
	} {
		t.Log(name)
		func() {
			world := newTestProgramSaves(t)
			if err := current.save(world); err != nil {
				t.Fatal(err)
			}
			want := []sidecar.HarnessSave(nil)
			if current.asked {
				want = append(want, sidecar.HarnessSaveProgram)
			}
			if !slices.Equal(world.person.Asked(), want) || (world.newest().EntryId == world.version) != current.still {
				t.Fatalf("asked %v", world.person.Asked())
			}
			if !current.asked {
				return
			}
			world = newTestProgramSaves(t)
			world.person.Refuse()
			if err := current.save(world); !errors.Is(err, sidecar.ErrSidecarActPresence) || world.newest().EntryId != world.version || len(world.person.Asked()) != 1 {
				t.Fatalf("refused: %v, asked %v", err, world.person.Asked())
			}
		}()
	}
}

// While the person is asked the device goes on writing, and what was confirmed is then written over it with no other
// question.
func TestProgramSaveThatLostItsRaceIsAskedOnce(t *testing.T) {
	world := newTestProgramSaves(t)
	world.person.Open(func() {
		if _, err := world.list.Favorite(t.Context(), world.other, true, true); err != nil {
			t.Errorf("another program's star while the person is asked: %v", err)
		}
		world.flush()
	})
	if err := world.pick("another-model", "mentor-model"); err != nil {
		t.Fatal(err)
	}
	if spec := world.newest().Program.Agents[0].Spec; len(world.person.Asked()) != 1 || spec.Model != "another-model" {
		t.Fatalf("asked %v, saved %+v", world.person.Asked(), spec)
	}
}

// A version of the same program that is saved while the person is asked stands: what they confirm holds nothing of it.
func TestProgramSaveLeavesAVersionSavedMeanwhile(t *testing.T) {
	world := newTestProgramSaves(t)
	world.person.Open(func() {
		if _, err := world.list.Favorite(t.Context(), world.program.Id, true, true); err != nil {
			t.Errorf("the program's star while the person is asked: %v", err)
		}
		world.flush()
	})
	if err := world.pick("another-model", "mentor-model"); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("over a version saved meanwhile: %v", err)
	}
	if program := world.newest().Program; len(world.person.Asked()) != 1 || !program.Favorite || program.Agents[0].Spec.Model != "example-model" {
		t.Fatalf("asked %v, the newest %+v", world.person.Asked(), program)
	}
}

// Whoever adds a way to save a program names its save first: until then a browser refuses it.
func TestProgramSaveUndeclaredIsRefusedInABrowser(t *testing.T) {
	world := newTestProgramSaves(t)
	changed := *world.newest().Program
	changed.Name = "Renamed"
	_, err := world.store.Put(t.Context(), &sidecar.ProgramPutArgs{Program: &changed, Replaces: &world.version, Source: sidecar.RecordSourceApprover, Confirmed: true})
	if !errors.Is(err, sidecar.ErrProgramConfirmationRequired) || !errors.Is(err, sidecar.ErrHarnessConfigRefused) || world.newest().EntryId != world.version || len(world.person.Asked()) != 0 {
		t.Fatalf("%v, asked %v", err, world.person.Asked())
	}
}

// The prompt a run was given becomes a program without a question, and is a first version only: it never replaces or
// follows a program that is there.
func TestProgramOfARunsPromptIsOnlyAFirstVersion(t *testing.T) {
	world := newTestRecordWorld(t)
	store := testOpenProgramStore(t, world.device(true).open())
	first := testVaultProgram()
	entry := testPutVaultProgram(t, store, first, nil, sidecar.RecordSourceObserved).EntryId
	child := testVaultProgram()
	child.Parent = &first.Id
	for name, args := range map[string]*sidecar.ProgramPutArgs{
		"in place of a version": {Program: first, Replaces: &entry},
		"with the same id":      {Program: first},
		"after another program": {Program: child},
	} {
		args.Source = sidecar.RecordSourceObserved
		if _, err := store.Put(t.Context(), args); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) && !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Nothing starts a program by itself, one of a run's prompt included: a run of one is opened by the person's own command,
// by the enclave that got that command, and by a schedule, which takes a standing approval of the version. No tool of an
// agent opens one.
func TestProgramRunsAreOpenedByAPersonOrAnApprovedSchedule(t *testing.T) {
	opens := regexp.MustCompile(`\.ProgramRun\(\)|\bNewProgramRun\(|\.StartScheduled\(`)
	want := []string{"program_daemon.go", "program_enclave.go", "program_run.go", "program_schedule_host.go"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := []string{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if opens.Match(source) {
			found = append(found, file)
		}
	}
	if !slices.Equal(found, want) {
		t.Fatalf("runs of programs are opened in %v, not %v", found, want)
	}
	// a schedule without its approval has none
	if err := (&sidecar.ProgramRun{}).StartScheduled(t.Context(), &sidecar.ProgramScheduledStart{}); err == nil {
		t.Fatal("a schedule started a program with no approval")
	}
}
