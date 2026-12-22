//go:build !ios_extension && !sidecar_http

// Bind folder coverage to the current holder, member and vault.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A loaded monitor needs no operating system folder or persistent local store.
type threadCoverageOwner struct {
	initial threadArchivePlace
	final   threadArchivePlace
	reads   int
	denied  bool
}

func (*threadCoverageOwner) threadFoldersStore() (SidecarStore, error) {
	return nil, ErrThreadVaultUnavailable
}

func (self *threadCoverageOwner) threadFolderOwner() (threadArchivePlace, error) {
	self.reads++
	if self.reads == 1 {
		return self.initial, nil
	}
	if self.denied {
		return threadArchivePlace{}, ErrSidecarApprovalAuthority
	}
	return self.final, nil
}

// An unsupported host returns unavailable on registered folders. It never supplies an empty
// count, and an authority or device change withholds even the old path names.
func TestThreadFolderCoverageOwner(t *testing.T) {
	checkThreadFolderCoverageOwner(t, "unsupported")
}

// A denied owner lookup must disclose no folder paths.
func TestThreadFolderCoverageOwnerDenied(t *testing.T) {
	checkThreadFolderCoverageOwner(t, "denied")
}

// Discard the snapshot when ownership moves to another holder.
func TestThreadFolderCoverageOwnerChangedHolder(t *testing.T) {
	checkThreadFolderCoverageOwner(t, "holder")
}

// Do not release a prior member's folder registrations.
func TestThreadFolderCoverageOwnerChangedMember(t *testing.T) {
	checkThreadFolderCoverageOwner(t, "member")
}

// A vault change invalidates the entire snapshot.
func TestThreadFolderCoverageOwnerChangedVault(t *testing.T) {
	checkThreadFolderCoverageOwner(t, "vault")
}

// Require an identified member before exposing folder coverage.
func TestThreadFolderCoverageOwnerAnonymous(t *testing.T) {
	checkThreadFolderCoverageOwner(t, "anonymous")
}

// Recheck the same owner after reading the registered folders.
func checkThreadFolderCoverageOwner(t *testing.T, name string) {
	t.Helper()
	place := threadArchivePlace{Member: NewId(), Vault: NewId(), Holder: NewId()}
	local := &threadCoverageOwner{initial: place, final: place}
	switch name {
	case "denied":
		local.denied = true
	case "holder":
		local.final.Holder = NewId()
	case "member":
		local.final.Member = NewId()
	case "vault":
		local.final.Vault = NewId()
	case "anonymous":
		local.initial.Member = Id{}
	}
	monitor := &ThreadMonitor{ctx: t.Context(), loaded: true, local: local, requests: make(chan threadMonitorRequest),
		folders: map[string]map[string]threadFolderFinding{"/only": {}}}
	go func() { request := <-monitor.requests; request.result <- request.perform(request.ctx) }()
	rows, err := monitor.FolderCoverage(t.Context())
	if name != "unsupported" {
		if !errors.Is(err, ErrThreadVaultUnavailable) || rows != nil {
			t.Fatal("leaked registration after authority change")
		}
		return
	}
	raw, encodeErr := json.Marshal(rows)
	if err != nil || encodeErr != nil || len(rows) != 1 || rows[0].State != "unavailable" || rows[0].Path != "/only" ||
		strings.Contains(string(raw), "files") || strings.Contains(string(raw), "repositories") {
		t.Fatal("unsupported host inferred empty index", string(raw), err)
	}
}

// Controlled index state for the transport-independent projection.
type threadCoverageFixture struct{ current bool }

func (self *threadCoverageFixture) threadFolderStatus(_ context.Context, path string, _ Id) (ThreadFolderCoverage, func() bool) {
	files, repos := 0, 0
	row := ThreadFolderCoverage{Path: path, State: "ready", Files: &files, Repositories: &repos}
	switch path {
	case "/working":
		row.State = "indexing"
	case "/lost":
		row.State = "unavailable"
	case "/changed":
		row.Path = "/different"
	case "/missing":
		row.Files = nil
	case "/bad":
		files = -1
	case "/abandoned":
		return row, nil
	case "/unknown":
		row.Warning = "old folder name"
	}
	return row, func() bool { return self.current }
}

// Completed zero differs from absent, scanning and invalid data.
func TestThreadFolderCoverageStates(t *testing.T) {
	paths := []string{"/empty", "/working", "/lost", "/changed", "/missing", "/bad", "/abandoned", "/unknown"}
	fixture := &threadCoverageFixture{current: true}
	rows, err := threadFolderSnapshots(t.Context(), paths, fixture, NewId())
	if err != nil || len(rows) != len(paths) {
		t.Fatal("coverage", err)
	}
	for i, row := range rows {
		if row.Path != paths[i] {
			t.Fatal("different path")
		}
		if i == 0 {
			if row.State != "ready" || row.Files == nil || row.Repositories == nil || *row.Files != 0 || *row.Repositories != 0 {
				t.Fatal("empty", row)
			}
			continue
		}
		wanted := "unavailable"
		if i == 1 {
			wanted = "indexing"
		}
		if row.State != wanted || row.Files != nil || row.Repositories != nil || row.Warning != "" {
			t.Fatal("unsound counts", row)
		}
	}
	fixture.current = false
	rows, err = threadFolderSnapshots(t.Context(), paths, fixture, NewId())
	if err != nil || rows[0].State != "unavailable" || rows[0].Files != nil {
		t.Fatal("stale counts")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, err := threadFolderSnapshots(ctx, paths, fixture, NewId()); rows != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled status escaped")
	}
}
