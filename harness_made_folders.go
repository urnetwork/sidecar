//go:build !ios_extension && !sidecar_http

// The folders that a run's scripts made (DESIGN-COMPUTE §61.3). EVS has one only once a file is in it, so until then they
// are the run's own, and each of its file tools finds them: evs_list and ls name them, evs_read lists one, rg and grep find
// nothing in one, and evs_write and evs_delete take none for a file. They go with the run.

package sidecar

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The memory of the call's run, nil for a call of no agent.
func (self *HarnessCall) memory() *harnessRunMemory {
	if self == nil || self.agent == nil || self.run == nil {
		return nil
	}
	return self.agent.runMemory(self.run.runId)
}

// The folders as the shell keeps them, and those that it keeps from now on where that is given.
func (self *harnessRunMemory) madeFolders(next HarnessScriptFolders) HarnessScriptFolders {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if next != nil {
		self.folders = next
	}
	return self.folders
}

// The made folders at a place or below it, by what follows the place in their paths.
func (self *harnessRunMemory) madeFoldersAt(place EvsPlace) []string {
	folders := self.madeFolders(nil)
	if folders == nil || place.Ref != "" && place.Ref != harnessEvsMainRef {
		return nil
	}
	rests := []string{}
	for _, folder := range folders.Paths(place.RepoId.String()) {
		if rest, ok := strings.CutPrefix("/"+folder, strings.TrimSuffix("/"+place.Path, "/")); ok && (rest == "" || rest[0] == '/') {
			rests = append(rests, strings.TrimPrefix(rest, "/"))
		}
	}
	return rests
}

func (self *harnessRunMemory) isMadeFolder(place EvsPlace) bool {
	return place.Path != "" && len(self.madeFoldersAt(place)) != 0
}

// What stands in a folder, or that it isn't there, with the made ones.
func (self *harnessRunMemory) withMadeFolders(place EvsPlace, listing *EvsListing, err error) (*EvsListing, error) {
	rests := self.madeFoldersAt(place)
	if len(rests) == 0 || err != nil && !errors.Is(err, ErrEvsPathAbsent) {
		return listing, err
	}
	with := &EvsListing{Path: place.Path}
	if err == nil {
		*with = *listing
		with.Entries = slices.Clone(listing.Entries)
	}
	for _, rest := range rests {
		name, _, _ := strings.Cut(rest, "/")
		if name != "" && !slices.ContainsFunc(with.Entries, func(entry *EvsListEntry) bool { return string(entry.Name) == name }) {
			with.Entries = append(with.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY})
		}
	}
	slices.SortStableFunc(with.Entries, func(a *EvsListEntry, b *EvsListEntry) int { return strings.Compare(string(a.Name), string(b.Name)) })
	return with, nil
}

// Whether a name that a search was given is a folder that the call's run made.
func harnessNamesMadeFolder(ctx context.Context, name string) bool {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.memory().madeFolders(nil) == nil || call.agent.harness == nil || call.agent.harness.network == nil {
		return false
	}
	if !path.IsAbs(name) {
		name = path.Join(HarnessScriptFolder(ctx), name)
	}
	place, err := harnessPlacesOf(ctx, call.agent.harness.network, call.agent.harness.clock.Now()).Place("", name)
	return err == nil && call.memory().isMadeFolder(*place)
}
