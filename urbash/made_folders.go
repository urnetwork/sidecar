package urbash

import (
	"maps"
	"slices"
	"sync"
)

// The folders that scripts made. EVS has one only once a file is in it, so whoever runs one script after another gives each
// the same MadeFolders, and the next script finds what the last one made. The zero value holds none. Safe for concurrent
// use.
type MadeFolders struct {
	stateLock sync.Mutex
	// The paths in each repository's default branch, by its id.
	repoPaths map[string]map[string]bool
}

func (self *MadeFolders) add(repoId string, path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.repoPaths == nil {
		self.repoPaths = map[string]map[string]bool{}
	}
	if self.repoPaths[repoId] == nil {
		self.repoPaths[repoId] = map[string]bool{}
	}
	self.repoPaths[repoId][path] = true
}

func (self *MadeFolders) remove(repoId string, path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.repoPaths[repoId], path)
}

// The folders of one repository, in their order.
func (self *MadeFolders) Paths(repoId string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Sorted(maps.Keys(self.repoPaths[repoId]))
}
