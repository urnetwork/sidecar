//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func init() {
	registerProgramsSupportLogCanaryPart("list", testProgramListSupportLogCanary)
}

// A list over a member's signed vault: the star is a new version on the newest, following the person, and a star is
// refused while this device's journal holds a version of the program not yet published, which it would otherwise drop.
func TestProgramListFavoriteOverVault(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: store.List, Put: store.Put, Tagged: func() bool { return false },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	initial := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{initial}); err != nil {
		t.Fatal(err)
	}

	// the reader takes the landed version; then a rename stays in the journal, unpushed, which a star on it would drop
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != initial.EntryId {
		t.Fatalf("landed version: %+v, %v", version, err)
	}
	renamed := *program
	renamed.Name = "Renamed"
	pending := testPutVaultProgram(t, store, &renamed, &initial.EntryId, sidecar.RecordSourceApprover)
	if ref, err := list.Favorite(t.Context(), program.Id, true, true); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("a star over an unpublished version: %+v, %v", ref, err)
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{pending}); err != nil {
		t.Fatal(err)
	}

	ref, err := list.Favorite(t.Context(), program.Id, true, true)
	if err != nil || ref == nil {
		t.Fatalf("star: %+v, %v", ref, err)
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(t.Context(), program.Id)
	if err != nil || version.EntryId != ref.EntryId || !version.Program.Favorite || version.Program.Name != "Renamed" ||
		version.Source != sidecar.RecordSourceApprover || version.Replaces == nil || *version.Replaces != pending.EntryId {
		t.Fatalf("starred version: %+v, %v", version, err)
	}
	view, err := list.List(t.Context(), &sidecar.ProgramListArgs{Part: sidecar.ProgramListPartFavorites})
	if err != nil || len(view.Favorites) != 1 || view.Favorites[0].Id != program.Id || view.Favorites[0].Name != "Renamed" {
		t.Fatalf("favorites: %+v, %v", view, err)
	}
	if ref, err := list.Favorite(t.Context(), program.Id, true, true); ref != nil || err != nil {
		t.Fatalf("a standing star wrote again: %+v, %v", ref, err)
	}
	if _, err := list.Favorite(t.Context(), sidecar.NewId(), true, true); !errors.Is(err, sidecar.ErrProgramNotFound) {
		t.Fatalf("an unknown program's star: %v", err)
	}
}

// Stars and stops a program for each of the corpus's ids, its name, description and agents the corpus's text, over
// an agents source that fails with canary text: for each, favorite_written, then list_partial and stopped.
func testProgramListSupportLogCanary(t *testing.T, log *sidecar.SupportLog) {
	t.Helper()
	texts, ids := sidecar.SupportLogCanaryStringsForTest(), sidecar.SupportLogCanaryIdsForTest()
	versions, locals := []*sidecar.ProgramVersion{}, []*sidecar.ProgramLocalAgent{}
	for i, id := range ids {
		programId, err := sidecar.IdFromBytes(id)
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, &sidecar.ProgramVersion{EntryId: programId, Program: &sidecar.Program{
			Id: programId, Kind: sidecar.ProgramKindPrompt, Name: texts[i%len(texts)], Description: texts[(i+1)%len(texts)],
		}})
		locals = append(locals, &sidecar.ProgramLocalAgent{
			AgentId: programId, Name: texts[(i+2)%len(texts)], Program: programId, Model: texts[(i+3)%len(texts)], Running: true,
			Abort: func() {},
		})
	}
	unreadable := errors.New(texts[5])
	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: func(ctx context.Context) ([]*sidecar.ProgramVersion, error) { return versions, nil },
		Agents:      func(ctx context.Context) ([]*sidecar.ProgramListAgent, error) { return nil, unreadable },
		LocalAgents: func() ([]*sidecar.ProgramLocalAgent, error) { return locals, nil },
		Put: func(ctx context.Context, args *sidecar.ProgramPutArgs) (*sidecar.RecordEntryRef, error) {
			// the version written names the program's own id as its entry, a corpus id
			return &sidecar.RecordEntryRef{EntryId: args.Program.Id}, nil
		},
		Tagged:     func() bool { return false },
		SupportLog: log,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range versions {
		if ref, err := list.Favorite(t.Context(), version.Program.Id, true, true); err != nil || ref == nil {
			t.Fatalf("canary star: %+v, %v", ref, err)
		}
		if result, err := list.Stop(t.Context(), version.Program.Id, true); err != nil || len(result.Stopped) != 1 {
			t.Fatalf("canary stop: %+v, %v", result, err)
		}
	}
}

// The list writes the programs codes with their declared fields alone: favorite_written by entry, stopped and
// list_partial, degraded, by count.
func TestProgramListSupportLog(t *testing.T) {
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{Directory: t.TempDir(), Settings: sidecar.DefaultSupportSettings(),
		Clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	testProgramListSupportLogCanary(t, log)
	bundle, err := log.Bundle(&sidecar.SupportLogBundleArgs{})
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string][]string{"favorite_written": {"entry"}, "stopped": {"count"}, "list_partial": {"count"}}
	events := []string{}
	for _, event := range bundle.Document.Events {
		switch {
		case event.Component == "support_log" && event.Code == "field_refused":
			t.Errorf("a field its code does not declare was passed: %v", event.Fields)
		case event.Component == "programs":
			events = append(events, event.Code+" "+event.Severity)
			if got := slices.Sorted(maps.Keys(event.Fields)); !slices.Equal(got, fields[event.Code]) {
				t.Errorf("%s carries fields %v", event.Code, got)
			}
		}
	}
	want := []string{}
	for range sidecar.SupportLogCanaryIdsForTest() {
		want = append(want, "favorite_written info", "list_partial degraded", "stopped info")
	}
	if !slices.Equal(events, want) {
		t.Fatalf("programs events %q, want %q", events, want)
	}
}
