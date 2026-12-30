//go:build !ios_extension && !sidecar_http

// What the evs tools answer where a call's path holds no such thing (DESIGN-COMPUTE §31.5): evs_read lists a folder, and a
// path that nothing stands at is answered with what stands near it. evs_delete removes a file and never a folder.
package sidecar

import (
	"context"
	"errors"
	"strings"
)

var (
	errHarnessEvsFile   = errors.New("a file stands at that path: evs_read reads it")
	errHarnessEvsFolder = errors.New("a folder stands at that path, which has no versions to read: evs_list lists it")
	// The path or its version isn't there, which evs doesn't tell apart.
	errHarnessEvsNoVersion = errors.New("nothing stands at that path in that version: evs_history lists its versions")
)

// A deletion of a folder, which would take every file in it, those that a person's approval guards among them.
var ErrEvsDeleteFolder = errors.New("a folder stands at that path, and a deletion takes one file: name each file, which evs_list shows")

// Refuses the removal of a folder. A store that can't be asked now tells nothing, and the removal then fails or waits as any
// other does.
func EvsRemovesFile(ctx context.Context, repo interface {
	List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error)
}, path string) error {
	_, err := repo.List(ctx, &EvsReadArgs{Path: path})
	isFile, _ := EvsOtherKind(err)
	switch {
	case err == nil:
		return ErrEvsDeleteFolder
	case isFile, errors.Is(err, ErrEvsPathAbsent), errors.Is(err, ErrEvsHolderOffline):
		return nil
	}
	return err
}

// What evs_read says over the list of a folder that it was asked to read.
const harnessEvsFolderNote = "a folder, whose files evs_read reads by their paths"

// evs_read on a folder or on nothing at all: its list, as evs_list gives it.
func (self *harnessEvsReadIn) folder(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork) (*HarnessToolResult, error) {
	if self.Version != 0 {
		return nil, errHarnessEvsFolder
	}
	return (&harnessEvsListIn{Repo: self.Repo, Path: self.Path, note: harnessEvsFolderNote}).list(ctx, tool, call, network)
}

// Whether the call names a folder by what it says alone: /evs, or a repository with no path in it.
func (self *harnessEvsReadIn) namesFolder(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork) bool {
	if self.Hit != "" {
		return false
	}
	_, place, err := harnessEvsPlaceOf(ctx, tool, network, self.Repo, self.Path, true)
	return err == nil && place.Path == ""
}

// err of a read of place, as harnessEvsError answers it, with what stands near where nothing does there. Only names that
// evs_list would show are named.
func harnessEvsAbsentError(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork, repo harnessEvsRepo, place EvsPlace, err error) error {
	if !errors.Is(err, ErrEvsPathAbsent) {
		return harnessEvsError(err)
	}
	near := tool.places(ctx, network).Near(place, func(folder EvsPlace) ([]string, error) {
		if err := harnessGuard([]harnessGuardTarget{harnessEvsPlaceTarget(ctx, network, &folder, harnessRepoList)}); err != nil {
			return nil, err
		}
		args := folder.readArgs()
		args.NoWait = true
		listing, err := repo.List(ctx, args)
		if err != nil {
			return nil, err
		}
		names := []string{}
		for _, entry := range listing.Entries {
			child := folder
			child.Path = harnessEvsJoin(folder.Path, string(entry.Name))
			if child.Path == harnessEvsIndexName || strings.HasPrefix(child.Path, harnessEvsIndexName+"/") ||
				harnessGuard([]harnessGuardTarget{harnessEvsPlaceTarget(ctx, network, &child, harnessRepoList)}) != nil {
				continue
			}
			names = append(names, string(entry.Name))
		}
		return names, nil
	})
	return refusalSaying(errHarnessEvsAbsent, errHarnessEvsAbsent.Error()+near)
}
