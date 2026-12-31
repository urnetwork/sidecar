package urbash

import (
	"cmp"
	"slices"
	"strings"
)

// What was changed and isn't saved: a command's changes until it ends, or a script's between buffer and sync. Guarded
// by the lock of the EvsFiles that hold it.
type pending struct {
	repoChanges map[*Repo]map[string]*Change
	byteCount   int64
	count       int
	// The files these changes were written to. The rest of the script finds them as they are until this is saved.
	openFiles []*openFile
	// These are a script's between buffer and sync.
	isBuffer bool
	// The moves and removals among these changes, in their order, for where they are refused.
	nameChanges []*nameChange
	// Files that a closed command left to a move or a removal which was refused then.
	owedFiles []*openFile
}

// A move or a removal that isn't saved yet, and how the script's open files and made folders stood before it.
type nameChange struct {
	repo            *Repo
	filesBefore     []*fileBefore
	wereFoldersMade map[placeKey]bool
}

// An open file as it was before a move or a removal took it off its name.
type fileBefore struct {
	opened    *openFile
	place     *Place
	base      *Version
	saveCount int
	// The open file whose name it took, nil for none.
	over *openFile
}

func newPending() *pending { return &pending{repoChanges: map[*Repo]map[string]*Change{}} }

func (self *pending) of(repo *Repo, path string) *Change { return self.repoChanges[repo][path] }

// Takes a change in, over one of the same path. The version the path was first read at stays its base.
func (self *pending) add(repo *Repo, change *Change) {
	pathChanges := self.repoChanges[repo]
	if pathChanges == nil {
		pathChanges = map[string]*Change{}
		self.repoChanges[repo] = pathChanges
	}
	added := *change
	before := pathChanges[change.Path]
	if before != nil {
		added.Base, added.saveCount, added.isMoved = before.Base, before.saveCount, added.isMoved || before.isMoved
		self.byteCount -= int64(len(before.Content))
		self.count -= 1
		delete(pathChanges, change.Path)
	}
	if before != nil && added.Remove && added.Base == nil && !added.Folder {
		// made and taken away again, which nobody has to hear of
		return
	}
	pathChanges[change.Path] = &added
	self.byteCount += int64(len(added.Content))
	self.count += 1
}

func (self *pending) drop(repo *Repo, change *Change) {
	delete(self.repoChanges[repo], change.Path)
	self.byteCount -= int64(len(change.Content))
	self.count -= 1
}

// What there is to save: not the removal of a file that EVS never had, which only hides one that a buffer has.
func (self *pending) saved(repo *Repo) []*Change {
	return slices.DeleteFunc(self.changes(repo), func(change *Change) bool { return change.Remove && change.Base == nil && !change.Folder })
}

// Takes back that a folder goes, since the script made it again.
func (self *pending) keepFolder(repo *Repo, path string) {
	if change := self.of(repo, path); change != nil && change.Folder {
		delete(self.repoChanges[repo], path)
		self.count -= 1
	}
}

// The changes of a repository by path, so that a push is the same whatever order they were made in.
func (self *pending) changes(repo *Repo) []*Change {
	changes := []*Change{}
	for _, change := range self.repoChanges[repo] {
		changes = append(changes, change)
	}
	slices.SortFunc(changes, func(a *Change, b *Change) int { return strings.Compare(a.Path, b.Path) })
	return changes
}

func (self *pending) repos() []*Repo {
	repos := []*Repo{}
	for repo, changes := range self.repoChanges {
		if 0 < len(changes) {
			repos = append(repos, repo)
		}
	}
	slices.SortFunc(repos, func(a *Repo, b *Repo) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Id, b.Id))
	})
	return repos
}

// Whether a file below a folder is written here.
func (self *pending) fills(repo *Repo, folder string) bool {
	for path, change := range self.repoChanges[repo] {
		if !change.Remove && strings.HasPrefix(path, folder+"/") {
			return true
		}
	}
	return false
}
