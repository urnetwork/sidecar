//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Exercise the writer's actual journal, signed predecessor, publication and fresh
// read. A missing boolean would turn a stale host's answer into a live preference.
func TestProgramPickerAttemptsInVault(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	program.Trusted = false
	program.Agents[0].Spec.Task = "files"
	program.Agents[0].Spec.Fallback = "backup"
	helper := program.Agents[0]
	helper.Spec.Name = "helper"
	program.Agents = append(program.Agents, helper)
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	tagged := false
	sources := &sidecar.ProgramListSources{
		Definitions: store.List, Put: store.Put, AttemptStore: store, Tagged: func() bool { return tagged },
		ValidatePick: func(context.Context, *sidecar.InferModelsChange) error { t.Fatal("changed a model"); return nil },
	}
	list, err := sidecar.NewProgramList(sources, nil)
	if err != nil {
		t.Fatal(err)
	}
	get := func(single bool) *sidecar.ProgramPick {
		t.Helper()
		page, err := list.Show(t.Context(), program.Id)
		if err != nil || page.Pick == nil || page.Pick.SingleAttempt == nil || *page.Pick.SingleAttempt != single ||
			page.Pick.Id != "example-model+fallback:backup" || page.Pick.Task != "files" {
			t.Fatalf("bad read: %+v, %v", page, err)
		}
		data, err := json.Marshal(page.Pick)
		if err != nil || !bytes.Contains(data, []byte(`"single_attempt":`)) {
			t.Fatalf("missing switch: %s", data)
		}
		return page.Pick
	}
	initial := get(false)
	refuse := func(version sidecar.Id, confirmed bool, target error) {
		t.Helper()
		result, err := list.SetSingleAttempt(t.Context(), program.Id, version, true, confirmed)
		if result != nil || !errors.Is(err, target) {
			t.Fatalf("accepted change: %+v, %v, expected %v", result, err, target)
		}
	}
	refuse(initial.Version, false, sidecar.ErrProgramConfirmationRequired)
	refuse(sidecar.NewId(), true, sidecar.ErrProgramVersionConflict)
	tagged = true
	refuse(initial.Version, true, sidecar.ErrProgramTaggedSidecar)
	tagged = false
	sources.AttemptStore = nil
	older, err := sidecar.NewProgramList(sources, nil)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := older.Show(t.Context(), program.Id); err != nil || page.Pick == nil || page.Pick.SingleAttempt != nil {
		t.Fatalf("older host exposed a switch: %+v, %v", page, err)
	}
	if _, err := older.SetSingleAttempt(t.Context(), program.Id, initial.Version, true, true); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Fatalf("accepted an unsupported writer: %v", err)
	}
	prior := initial.Version
	for _, single := range []bool{true, false} {
		previous, err := store.Get(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		before, err := sidecar.ProgramManifestSha256(previous.Program)
		if err != nil {
			t.Fatal(err)
		}
		result, err := list.SetSingleAttempt(t.Context(), program.Id, prior, single, true)
		if err != nil || result == nil || result.Version == prior {
			t.Fatalf("attempt setting %t: %+v, %v", single, result, err)
		}
		if shown := get(single); !reflect.DeepEqual(result, shown) {
			t.Fatalf("receipt %+v, readback %+v", result, shown)
		}
		saved, err := store.Get(t.Context(), program.Id)
		if err != nil || saved.EntryId != result.Version || saved.Replaces == nil || *saved.Replaces != prior {
			t.Fatalf("wrong lineage: %+v, %v", saved, err)
		}
		expected := *previous.Program
		expected.Agents = slices.Clone(expected.Agents)
		expected.Agents[0].Spec.SingleAttempt = single
		after, err := sidecar.ProgramManifestSha256(saved.Program)
		if err != nil || before == after || !reflect.DeepEqual(&expected, saved.Program) {
			t.Fatalf("changed more than the reviewed entry or reused its approval: %+v, %v", saved.Program, err)
		}
		refuse(prior, true, sidecar.ErrProgramVersionConflict)
		prior = result.Version
	}
	saved, err := store.Get(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	rename := *saved.Program
	rename.Name = "Pending"
	testPutVaultProgram(t, store, &rename, &prior, sidecar.RecordSourceApprover)
	refuse(prior, true, sidecar.ErrProgramVersionConflict)
}

// Another device can publish after the display read and before the local writer
// gets its lock. A valid ancestor alone must not authorize replacing that edit.
func TestProgramPickerAttemptsConcurrentVersion(t *testing.T) {
	world := newTestRecordWorld(t)
	a, b := world.device(true), world.device(true)
	record, other := a.open(), b.open()
	store, writer := testOpenProgramStore(t, record), testOpenProgramStore(t, other)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	var changed *sidecar.RecordEntryRef
	reads := 0
	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: store.List, Put: store.Put, AttemptStore: store,
		ValidatePick: func(context.Context, *sidecar.InferModelsChange) error { return nil },
		Tagged: func() bool {
			reads += 1
			if reads == 2 {
				next := *program
				next.Name = "Other device"
				world.clock.Advance(time.Second)
				changed = testPutVaultProgram(t, writer, &next, &first.EntryId, sidecar.RecordSourceApprover)
				if err := other.Land(t.Context(), []*sidecar.RecordEntryRef{changed}); err != nil {
					t.Fatal(err)
				}
			}
			return false
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := list.SetSingleAttempt(t.Context(), program.Id, first.EntryId, true, true)
	if current != nil || changed == nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("stale edit: %+v, %v", current, err)
	}
	newest, err := store.Get(t.Context(), program.Id)
	if err != nil || newest.EntryId != changed.EntryId || newest.Program.Agents[0].Spec.SingleAttempt {
		t.Fatalf("concurrent edit replaced: %+v, %v", newest, err)
	}
}
