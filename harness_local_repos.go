//go:build !ios_extension && !sidecar_http

// What is in each of the person's repositories, one level of names of it, for the line of the note that opens an agent's
// prompts (DESIGN-COMPUTE §33.8): small models began most runs with three listings to learn it.
//
//	read    from the names of each repository's index, all at once, under the agent's own rights, and no longer than
//	        HarnessSituationSettings.RepoFilesTimeout: one that doesn't answer in time stands by its name alone
//	shown   the folders with the most files first, then the files changed last, and of the rest how many there are. A name
//	        is shown only where it is a plain one that no push of untrusted text gave (harness_plain_name.go)

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Below this many files an ls shows a whole repository, so its folders stand without their counts.
const harnessRepoSmallFileCount = 20

// What one repository holds, by the names that the agent may read.
type harnessRepoFiles struct {
	// A folder that is a row of its own is none of them.
	fileCount int
	// Names are missing, since the index is still being made, so there is nothing to count.
	isPart  bool
	entries []*harnessRepoEntry
}

// One name of a repository's first level.
type harnessRepoEntry struct {
	name           string
	isFolder       bool
	fileCount      int
	changedSeconds int64
	// Whether the name may be shown.
	isShown bool
}

// The first level of names, of which allow says what may be read and plain what may be shown.
func newHarnessRepoFiles(names *FileNames, allow func(string) bool, plain func(string) bool) *harnessRepoFiles {
	files := &harnessRepoFiles{isPart: names.Coverage != ""}
	entries := map[string]*harnessRepoEntry{}
	for _, file := range names.Files {
		if file == nil || !allow(file.Path) {
			continue
		}
		count := 1
		if file.Kind == "folder" {
			count = 0
		}
		files.fileCount += count
		name, _, isFolder := strings.Cut(file.Path, "/")
		entry := entries[name]
		if entry == nil {
			entry = &harnessRepoEntry{name: name}
			entries[name] = entry
		}
		entry.isFolder = entry.isFolder || isFolder || count == 0
		entry.fileCount += count
		entry.changedSeconds = max(entry.changedSeconds, file.ChangedSeconds)
		if !file.Tainted && !file.Outside && !strings.HasPrefix(name, ".") && plain(name) {
			entry.isShown = true
		}
	}
	files.entries = slices.SortedFunc(maps.Values(entries), func(a, b *harnessRepoEntry) int {
		if a.isFolder != b.isFolder {
			if a.isFolder {
				return -1
			}
			return 1
		}
		if a.isFolder && a.fileCount != b.fileCount {
			return cmp.Compare(b.fileCount, a.fileCount)
		}
		return cmp.Or(cmp.Compare(b.changedSeconds, a.changedSeconds), cmp.Compare(a.name, b.name))
	})
	return files
}

// The files in words, with nameCount names at most, "" where nothing can be said.
func (self *harnessRepoFiles) words(nameCount int) string {
	if self == nil {
		return ""
	}
	shown := []string{}
	for _, entry := range self.entries {
		if !entry.isShown || nameCount <= len(shown) {
			continue
		}
		word := entry.name
		if entry.isFolder {
			word += "/"
			if harnessRepoSmallFileCount <= self.fileCount && !self.isPart {
				word += fmt.Sprintf(" %d", entry.fileCount)
			}
		}
		shown = append(shown, word)
	}
	switch {
	case self.isPart && len(shown) == 0:
		return ""
	case self.isPart:
		return "among others " + strings.Join(shown, ", ")
	case len(self.entries) == 0:
		return "empty"
	}
	count := harnessCounted(self.fileCount, "file", "files")
	if len(shown) == 0 {
		return count
	}
	if more := len(self.entries) - len(shown); more != 0 {
		shown = append(shown, fmt.Sprintf("%d more", more))
	}
	return count + ": " + strings.Join(shown, ", ")
}

// What the first RepoFilesCount of repoIds hold. One whose names this device doesn't have, or that doesn't answer in time,
// is left out: the prompt doesn't wait for it.
func (self *harnessAgent) repoFiles(ctx context.Context, repoIds []Id, settings *HarnessSituationSettings) map[Id]*harnessRepoFiles {
	read := map[Id]*harnessRepoFiles{}
	repoIds = repoIds[:min(len(repoIds), max(0, settings.RepoFilesCount))]
	if len(repoIds) == 0 || settings.RepoFilesTimeout <= 0 {
		return read
	}
	limit, cancel := context.WithTimeout(ctx, settings.RepoFilesTimeout)
	defer cancel()
	type answer struct {
		repoId Id
		files  *harnessRepoFiles
	}
	repos := harnessFindRepos(limit, self.harness.network, self.harness.clock)
	repos = slices.DeleteFunc(repos, func(repo *FileFindRepo) bool {
		return !slices.Contains(repoIds, repo.RepoId) || repo.Remote.Url == "" || !repo.Allow("") || repo.Away != nil && repo.Away(limit, nil) != ""
	})
	answers := make(chan *answer, len(repos))
	for _, repo := range repos {
		go func() {
			got := &answer{repoId: repo.RepoId}
			// the right is asked again once the names are read, as a find does
			if names, err := repo.Names(limit, nil, repo.Remote.RefMode == "git"); err == nil && names != nil && names.RepoId == repo.RepoId && repo.Allow("") {
				got.files = newHarnessRepoFiles(names, repo.Allow, self.run.plainName)
			}
			answers <- got
		}()
	}
	for range repos {
		select {
		case <-limit.Done():
			return read
		case got := <-answers:
			if got.files != nil {
				read[got.repoId] = got.files
			}
		}
	}
	return read
}
