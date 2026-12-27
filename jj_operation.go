//go:build !ios_extension && !sidecar_http

// ur jj's own state (DESIGN-THIRD-PASS.md 52.4), under the repository's .git/ur/jj/, which its linked worktrees share.
// It is our own form and never a .jj directory, whose form changes between stock jj's releases:
//
//	operations/<id>           what one command left, a JSON object: the visible heads, each workspace's change, the local
//	                          bookmarks, and which older version each new commit came from. Its id is its bytes' SHA-256,
//	                          and it names the operation before it
//	head                      the newest operation's id. Moving it is what makes a command's work count
//	lock                      held while a command reads the state and writes the next, taken over once it is as old as
//	                          no command holds it (JjSettings.LockStaleAge)
//	workspaces/<name>/state   the commit a workspace's files were last made from, and the git HEAD they were left with
//	workspaces/<name>/index   those files, as git's index has them, so one untouched is not read again
//
//	refs/ur/jj/<oid>          a ref for each head an operation names that nothing else may hold, so that neither git's
//	                          upkeep nor the device's store drops what undo can bring back. One goes with the last
//	                          operation that names it
//
// An operation holds nothing of the remote: what origin has is what its remote-tracking refs say, before and after an
// undo. Nor does it hold a run's taint or the worktree's mark (.git/ur/untrusted), so undoing clears neither.
//
// A jjStore is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	jjDirectory           = gitUrDirectory + "/jj"
	jjOperationsDirectory = jjDirectory + "/operations"
	jjOperationHeadName   = jjDirectory + "/head"
	jjLockName            = jjDirectory + "/lock"
	jjWorkspacesDirectory = jjDirectory + "/workspaces"
	jjKeepPrefix          = "refs/ur/jj/"

	// The name of the main worktree's workspace, stock jj's.
	jjDefaultWorkspace = "default"
)

var (
	// Another command holds the state's lock.
	errJjLocked = errors.New("another ur jj is running in this repository; if none is, remove .git/ur/jj/lock")
	// A linked worktree by the main one's name, whose change the two would share.
	errJjDefaultTaken = errors.New("ur jj calls the main folder's workspace default: give this worktree another folder name")
	// An operation that does not read.
	errJjOperationInvalid = errors.New("ur jj's own state in .git/ur/jj does not read")
	// An operation that is unknown, or named by too few digits.
	errJjOperationUnknown = errors.New("no such operation")
)

// What a repository's changes look like after an operation.
type jjView struct {
	// The visible commits no visible one descends from, apart from those only remote-tracking refs hold.
	heads      map[EvsGitOid]bool
	workspaces map[string]EvsGitOid
	bookmarks  map[string]EvsGitOid
	// Where each tracked bookmark stood on origin when the local one last took it over.
	tracked map[string]EvsGitOid
}

// A copy.
func (self *jjView) clone() *jjView {
	return &jjView{heads: maps.Clone(self.heads), workspaces: maps.Clone(self.workspaces), bookmarks: maps.Clone(self.bookmarks), tracked: maps.Clone(self.tracked)}
}

// Whether both hold the same.
func (self *jjView) same(other *jjView) bool {
	return maps.Equal(self.heads, other.heads) && maps.Equal(self.workspaces, other.workspaces) &&
		maps.Equal(self.bookmarks, other.bookmarks) && maps.Equal(self.tracked, other.tracked)
}

// One operation as its file holds it.
type jjOperation struct {
	id string

	Parent string `json:"parent,omitempty"`
	// How many came before it.
	Number      int    `json:"number"`
	TimeMs      int64  `json:"time_ms"`
	Agent       string `json:"agent,omitempty"`
	Workspace   string `json:"workspace"`
	Description string `json:"description"`
	// The operation an undo went back to, whose own parent the next undo goes back to.
	Undone     string              `json:"undone_to,omitempty"`
	Heads      []string            `json:"heads"`
	Workspaces map[string]string   `json:"workspaces"`
	Bookmarks  map[string]string   `json:"bookmarks,omitempty"`
	Tracked    map[string]string   `json:"tracked,omitempty"`
	Former     map[string][]string `json:"former,omitempty"`
}

// Sets what the operation leaves.
func (self *jjOperation) setView(view *jjView) {
	texts := func(nameOids map[string]EvsGitOid) map[string]string {
		held := map[string]string{}
		for name, oid := range nameOids {
			held[name] = oid.String()
		}
		return held
	}
	self.Heads = []string{}
	for oid := range view.heads {
		self.Heads = append(self.Heads, oid.String())
	}
	slices.Sort(self.Heads)
	self.Workspaces, self.Bookmarks, self.Tracked = texts(view.workspaces), texts(view.bookmarks), texts(view.tracked)
}

// What the operation left.
func (self *jjOperation) view() (*jjView, error) {
	invalid := error(nil)
	oidOf := func(text string) EvsGitOid {
		oid, err := evsGitOidDecodeHex([]byte(text))
		if err != nil {
			invalid = errJjOperationInvalid
		}
		return oid
	}
	oids := func(nameTexts map[string]string) map[string]EvsGitOid {
		held := map[string]EvsGitOid{}
		for name, text := range nameTexts {
			held[name] = oidOf(text)
		}
		return held
	}
	view := &jjView{heads: map[EvsGitOid]bool{}, workspaces: oids(self.Workspaces), bookmarks: oids(self.Bookmarks), tracked: oids(self.Tracked)}
	for _, text := range self.Heads {
		view.heads[oidOf(text)] = true
	}
	return view, invalid
}

// What a workspace's files were last made from.
type jjWorkspaceState struct {
	Commit string `json:"commit"`
	// The commit git's HEAD named then, "" for none.
	Head string `json:"head,omitempty"`
}

// The state's files.
type jjStore struct {
	fileSystem GitFileSystem
	refs       *GitRefs
	settings   *GitSettings
	locked     bool
}

// Takes the lock, waiting for another command's.
func (self *jjStore) lock(ctx context.Context) error {
	clock := clockOrReal(self.settings.Clock)
	if err := self.fileSystem.MkdirAll(jjOperationsDirectory, 0o755); err != nil {
		return err
	}
	deadline := clock.Now().Add(self.settings.Jj.LockTimeout)
	for {
		file, err := self.fileSystem.Create(jjLockName, 0o644, true)
		if err == nil {
			self.locked = true
			return file.Close()
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		if info, err := self.fileSystem.Lstat(jjLockName); err == nil && self.settings.Jj.LockStaleAge < clock.Now().Sub(info.ModTime()) {
			self.fileSystem.Remove(jjLockName)
			continue
		}
		if !clock.Now().Before(deadline) {
			return errJjLocked
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-clock.After(self.settings.Jj.LockPollInterval):
		}
	}
}

// Gives the lock back.
func (self *jjStore) unlock() {
	if self.locked {
		self.locked = false
		self.fileSystem.Remove(jjLockName)
	}
}

// The newest operation, nil in a repository ur jj has not run in.
func (self *jjStore) newest() (*jjOperation, error) {
	content, err := gitReadFile(self.fileSystem, jjOperationHeadName, self.settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return self.read(strings.TrimSpace(string(content)))
}

// The operation id names whole.
func (self *jjStore) read(id string) (*jjOperation, error) {
	if len(id) != 2*sha256.Size || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, errJjOperationInvalid
	}
	content, err := gitReadFile(self.fileSystem, jjOperationsDirectory+"/"+id, self.settings.Jj.OperationByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errJjOperationUnknown
	}
	if err != nil {
		return nil, err
	}
	operation := &jjOperation{id: id}
	if digest := sha256.Sum256(content); hex.EncodeToString(digest[:]) != id || json.Unmarshal(content, operation) != nil {
		return nil, errJjOperationInvalid
	}
	return operation, nil
}

// The operation before one, nil for the first that is kept.
func (self *jjStore) before(operation *jjOperation) (*jjOperation, error) {
	if operation.Parent == "" {
		return nil, nil
	}
	held, err := self.read(operation.Parent)
	if errors.Is(err, errJjOperationUnknown) {
		return nil, nil
	}
	return held, err
}

// The operations from newest back that visit takes, until it answers false.
func (self *jjStore) walk(ctx context.Context, newest *jjOperation, visit func(operation *jjOperation) bool) error {
	for operation := newest; operation != nil && visit(operation); {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		if operation, err = self.before(operation); err != nil {
			return err
		}
	}
	return nil
}

// The operation text names: @, @- and so on, or the first digits of an id.
func (self *jjStore) find(ctx context.Context, newest *jjOperation, text string) (*jjOperation, error) {
	if steps, ok := strings.CutPrefix(text, "@"); ok && strings.Trim(steps, "-") == "" {
		operation := newest
		for range steps {
			var err error
			if operation, err = self.before(operation); err != nil {
				return nil, err
			}
			if operation == nil {
				return nil, fmt.Errorf("%w: %s", errJjOperationUnknown, text)
			}
		}
		return operation, nil
	}
	found := []*jjOperation{}
	if len(text) < self.settings.Diff.ShortOidLength {
		return nil, fmt.Errorf("%w: %s", errJjOperationUnknown, text)
	}
	if err := self.walk(ctx, newest, func(operation *jjOperation) bool {
		if strings.HasPrefix(operation.id, text) {
			found = append(found, operation)
		}
		return len(found) < 2
	}); err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("%w: %s", errJjOperationUnknown, text)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("the operation id %s is ambiguous", text)
}

// Writes operation after newest and makes it the newest one. The heads it names are held by refs first, so none is
// named that upkeep could have dropped.
func (self *jjStore) commit(ctx context.Context, newest *jjOperation, operation *jjOperation) error {
	if newest != nil {
		operation.Parent, operation.Number = newest.id, newest.Number+1
	}
	for _, head := range operation.Heads {
		oid, err := evsGitOidDecodeHex([]byte(head))
		if err != nil {
			return err
		}
		if held, err := self.refs.Read(jjKeepPrefix + head); err != nil {
			return err
		} else if held == nil {
			if err := self.refs.Set(jjKeepPrefix+head, oid); err != nil {
				return err
			}
		}
	}
	content, err := json.Marshal(operation)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(content)
	operation.id = hex.EncodeToString(digest[:])
	if err := gitWriteFileAtomic(self.fileSystem, jjDirectory, jjOperationsDirectory+"/"+operation.id, content, 0o644, true); err != nil {
		return err
	}
	now, err := self.newest()
	if err != nil {
		return err
	}
	if (now == nil) != (newest == nil) || now != nil && now.id != newest.id {
		// a command that held the lock too long lost it to another
		return errJjLocked
	}
	if err := gitWriteFileAtomic(self.fileSystem, jjDirectory, jjOperationHeadName, []byte(operation.id+"\n"), 0o644, true); err != nil {
		return err
	}
	if kept := self.settings.Jj.OperationCount; 0 < kept && kept < operation.Number && operation.Number%max(1, self.settings.Jj.OperationSlackCount) == 0 {
		return self.prune(ctx, operation)
	}
	return nil
}

// Drops the operations past JjSettings.OperationCount, and the refs of heads that no kept one names.
func (self *jjStore) prune(ctx context.Context, newest *jjOperation) error {
	kept, heads := map[string]bool{}, map[string]bool{}
	if err := self.walk(ctx, newest, func(operation *jjOperation) bool {
		kept[operation.id] = true
		for _, head := range operation.Heads {
			heads[jjKeepPrefix+head] = true
		}
		return len(kept) < self.settings.Jj.OperationCount
	}); err != nil {
		return err
	}
	entries, err := self.fileSystem.ReadDir(jjOperationsDirectory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !kept[entry.Name()] {
			if err := self.fileSystem.Remove(jjOperationsDirectory + "/" + entry.Name()); err != nil {
				return err
			}
		}
	}
	refs, err := self.refs.List(jjKeepPrefix)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if !heads[ref.Name] {
			if err := self.refs.Delete(ref.Name, &ref.Oid); err != nil {
				return err
			}
		}
	}
	return nil
}

// What workspace name's files were last made from, nil where ur jj has not made them.
func (self *jjStore) workspace(name string) (*jjWorkspaceState, error) {
	content, err := gitReadFile(self.fileSystem, jjWorkspacesDirectory+"/"+name+"/state", self.settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state := &jjWorkspaceState{}
	if json.Unmarshal(content, state) != nil {
		return nil, errJjOperationInvalid
	}
	return state, nil
}

// Keeps what workspace name's files are made from.
func (self *jjStore) setWorkspace(name string, state *jjWorkspaceState) error {
	content, err := json.Marshal(state)
	if err != nil {
		return err
	}
	directory := jjWorkspacesDirectory + "/" + name
	if err := self.fileSystem.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	return gitWriteFileAtomic(self.fileSystem, jjDirectory, directory+"/state", content, 0o644, false)
}

// Drops what is kept of workspace name's files.
func (self *jjStore) forgetWorkspace(name string) {
	gitRemoveAll(self.fileSystem, jjWorkspacesDirectory+"/"+name)
}

// An operation's time as an answer shows it.
func (self *jjOperation) when() string {
	return time.UnixMilli(self.TimeMs).UTC().Format(time.DateTime)
}
