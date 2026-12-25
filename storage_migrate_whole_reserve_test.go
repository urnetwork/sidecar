//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The places a move keeps are asked for by itself, and one that cannot be had now holds up neither the others nor the move:
// a destination that still frees an earlier copy keeps one repo waiting, and one that does not answer is asked for no more in
// this run. A repo that its source holds nothing of has none.
func TestStorageMigrateWholeKeepsThePlacesItCan(t *testing.T) {
	test := newStorageClashTest(t)
	freeing, waiting, never := NewId(), NewId(), NewId()
	source := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		evsTestRefuse(writer, &evsTestRefusal{
			status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
		})
	}), newEvsTestStore(t)).client
	repo := func(repoId Id, objectCount int64) *SidecarMigrationRepo {
		return &SidecarMigrationRepo{RepoId: repoId, Admin: true, ObjectCount: objectCount, Step: SidecarMigrationStepInventoried}
	}
	migration := &SidecarMigration{
		MigrationId: test.migrationId, Whole: true, LogHandedOver: true, State: SidecarMigrationRunning,
		Repos: []*SidecarMigrationRepo{repo(never, 0), repo(freeing, 3), repo(waiting, 5)},
	}
	asked := []Id{}
	answers := map[Id]error{freeing: errStorageWholeStillFreeing}
	engine := test.engine()
	if _, err := engine.List(); err != nil {
		t.Fatal(err)
	}
	run := &storageMigrationRun{engine: engine, migration: migration, source: source, whole: &StorageMigrationWholeAccess{
		Reserve: func(ctx context.Context, migrationId Id, repoId Id) error {
			asked = append(asked, repoId)
			return answers[repoId]
		},
	}}
	reserve := func(when string, wantAsked []Id, wantReserved []Id) {
		t.Helper()
		asked = nil
		if err := run.reserveRepos(t.Context()); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		reserved := []Id{}
		for _, repo := range migration.Repos {
			if repo.Reserved {
				reserved = append(reserved, repo.RepoId)
			}
		}
		if !slices.Equal(asked, wantAsked) || !slices.Equal(reserved, wantReserved) {
			t.Fatalf("%s: asked for %v, keeps %v, want %v and %v", when, asked, reserved, wantAsked, wantReserved)
		}
	}
	silent := &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}
	answers[freeing] = silent
	reserve("a destination that does not answer", []Id{freeing}, []Id{})
	answers[freeing] = errStorageWholeStillFreeing
	reserve("a destination that frees an earlier copy", []Id{freeing, waiting}, []Id{waiting})
	answers[freeing] = nil
	reserve("once it is freed", []Id{freeing}, []Id{freeing, waiting})
	reserve("with each place kept", nil, []Id{freeing, waiting})
	if held, err := engine.Get(test.migrationId); err != nil || !held.repo(waiting).Reserved || held.repo(never).Reserved {
		t.Fatalf("the record of the places: %+v, %v", held, err)
	}
}

// The place of a repo left behind is given back once, and again after no answer. One that the destination does not give up
// for good keeps nobody from the store that the rest moved to, and a repo that goes on moving keeps its place.
func TestStorageMigrateWholeGivesBackThePlacesOfReposLeftBehind(t *testing.T) {
	left, moving := NewId(), NewId()
	for _, refused := range []error{
		nil,
		&EvsError{Status: http.StatusTooManyRequests, Code: protocol.EvsRefusalCode_EVS_REFUSAL_BUSY},
		&EvsError{Status: http.StatusNotFound, Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
	} {
		test := newStorageClashTest(t)
		engine := test.engine()
		if _, err := engine.List(); err != nil {
			t.Fatal(err)
		}
		migration := &SidecarMigration{
			MigrationId: test.migrationId, Whole: true, LogHandedOver: true, State: SidecarMigrationRunning,
			Repos: []*SidecarMigrationRepo{
				{RepoId: left, Admin: true, Reserved: true, Step: SidecarMigrationStepSkipped},
				{RepoId: moving, Admin: true, Reserved: true, Step: SidecarMigrationStepInventoried},
			},
		}
		asked := []Id{}
		var answer error = &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}
		run := &storageMigrationRun{engine: engine, migration: migration, whole: &StorageMigrationWholeAccess{
			GiveBack: func(ctx context.Context, migrationId Id, repoId Id) error {
				asked = append(asked, repoId)
				return answer
			},
		}}
		if err := run.giveBackLeft(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || !migration.Repos[0].Reserved {
			t.Fatalf("a give-back with no answer: %v, %+v", err, migration.Repos[0])
		}
		answer = refused
		for range 2 {
			if err := run.giveBackLeft(t.Context()); err != nil {
				t.Fatalf("a give-back answered %v: %v", refused, err)
			}
		}
		if !slices.Equal(asked, []Id{left, left}) || migration.Repos[0].Reserved || !migration.Repos[1].Reserved {
			t.Fatalf("a give-back answered %v: asked for %v, %+v, %+v", refused, asked, migration.Repos[0], migration.Repos[1])
		}
	}
}
