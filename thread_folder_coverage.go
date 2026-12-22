//go:build !ios_extension && !sidecar_http

// The person's T34 registrations and local coverage. Reading status never registers
// a path, starts a scan or asks the operating system for additional access.
package sidecar

import (
	"context"
	"maps"
	"slices"
)

// Only a completed, current scan has counts. Zero is a measured result. The original
// registration remains removable even on hosts which cannot index a folder.
type ThreadFolderCoverage struct {
	Path         string `json:"path"`
	State        string `json:"state"`
	Files        *int   `json:"files,omitempty"`
	Repositories *int   `json:"repositories,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

// The platform watcher supplies a single snapshot and a final check of its registration,
// enrollment, scan generation and original host directory. Mobile has no watcher.
type threadFolderIndex interface {
	threadFolderStatus(context.Context, string, Id) (ThreadFolderCoverage, func() bool)
}

// Only the enrolled local host can supply the current holder, owner and vault.
func (self *harnessSidecarThreads) threadFolderOwner() (threadArchivePlace, error) {
	if self == nil || self.sidecar == nil {
		return threadArchivePlace{}, ErrThreadVaultUnavailable
	}
	owner, _, err := self.archivePlace()
	return owner, err
}

// Run within the monitor queue to serialize reads with removal or re-registration.
// Omit the whole response on an enrollment change, including the old path names.
func (self *ThreadMonitor) FolderCoverage(ctx context.Context) ([]ThreadFolderCoverage, error) {
	result := []ThreadFolderCoverage{}
	err := self.request(ctx, func(ctx context.Context) error {
		host, ok := self.local.(interface {
			threadFolderOwner() (threadArchivePlace, error)
		})
		if !ok {
			return ErrThreadVaultUnavailable
		}
		owner, err := host.threadFolderOwner()
		if err != nil || owner.Member == (Id{}) || owner.Holder == (Id{}) || owner.Vault == (Id{}) {
			return ErrThreadVaultUnavailable
		}
		if err := self.loadFolders(); err != nil {
			return err
		}
		paths := slices.Sorted(maps.Keys(self.folders))
		index, _ := self.local.(threadFolderIndex)
		rows, err := threadFolderSnapshots(ctx, paths, index, owner.Holder)
		if err != nil {
			return err
		}
		if latest, err := host.threadFolderOwner(); err != nil || latest != owner {
			return ErrThreadVaultUnavailable
		}
		result = rows
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Deny unknown states, stale registrations and partial results. Withholding counts
// for one unavailable registration does not turn its siblings into empty folders.
func threadFolderSnapshots(ctx context.Context, paths []string, index threadFolderIndex, holder Id) ([]ThreadFolderCoverage, error) {
	rows := make([]ThreadFolderCoverage, 0, len(paths))
	checks := make([]func() bool, 0, len(paths))
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var read ThreadFolderCoverage
		var current func() bool
		if index != nil && holder != (Id{}) {
			read, current = index.threadFolderStatus(ctx, path, holder)
		}
		row := ThreadFolderCoverage{Path: path, State: "unavailable"}
		if read.Path == path && current != nil {
			switch read.State {
			case "indexing":
				row.State = "indexing"
			case "ready":
				if read.Files != nil && read.Repositories != nil && *read.Files >= 0 && *read.Repositories >= 0 &&
					(read.Warning == "" || read.Warning == "periodic" || read.Warning == "cache") {
					files, repos := *read.Files, *read.Repositories
					row.State, row.Files, row.Repositories, row.Warning = "ready", &files, &repos, read.Warning
				}
			}
		}
		rows = append(rows, row)
		checks = append(checks, current)
	}
	for i, current := range checks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if current != nil && !current() {
			rows[i] = ThreadFolderCoverage{Path: paths[i], State: "unavailable"}
		}
	}
	return rows, ctx.Err()
}
