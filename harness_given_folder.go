//go:build !ios_extension && !sidecar_http

// Folders of a phone that the person gives to their agents (DESIGN-COMPUTE.md §16.3). A phone's app lives in a box: what it
// may open outside of it is what the person picked in the OS's own folder picker, of the phone itself or of another app
// that offers its files. The OS answers such a pick with a bookmark, which opens that one folder again later and nothing
// beside it.
//
//	list    the folders, sealed on this device alone: a bookmark is worth nothing elsewhere, and a folder's name is
//	        private. Only the person's own act changes the list, and no tool, command or other device reaches it
//	access  what the OS opens by a bookmark, by the app (GivenFolderAccess). A device without one has no folders
//	tools   folder_list, folder_read, folder_write and folder_delete (harness_tool_folder.go)
//
// What an agent may do there: read, where the person gave the folder; make a file and change one that its own run made,
// where the person lets agents write too. To replace or delete any other file it asks each time, whatever the run has read
// (approval_given_folder.go), since nobody keeps a copy of what was there.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
)

var (
	// The device has no folder of the name, or none at all.
	ErrGivenFolderUnknown = errors.New("the person gave no folder of that name")
	// The OS no longer lets the app into the folder: the person can choose it again.
	ErrGivenFolderRight = errors.New("the phone doesn't let Sidecar into this folder any more. The person can choose it again under Settings, Agents")
	ErrGivenFolderGone  = errors.New("the folder isn't there any more")
	// The folder is another app's or in a cloud, which doesn't answer now.
	ErrGivenFolderAway       = errors.New("the folder can't be reached now")
	ErrGivenFolderFileNone   = errors.New("there is no such file in the folder")
	ErrGivenFolderFileExists = errors.New("there is a file of that name already")
	ErrGivenFolderFailed     = errors.New("the phone couldn't do that in the folder")
	ErrGivenFolderReadOnly   = errors.New("agents may only read this folder. The person can let them write there under Settings, Agents")
	ErrGivenFolderPath       = errors.New("a path in a folder is relative to it, without .., and without characters that don't show")
	ErrGivenFolderChanged    = errors.New("the file changed since the person was asked, so nothing was done. Read it again first")
	ErrGivenFolderScheduled  = errors.New("a scheduled program can't use the folders of a phone")
	ErrGivenFolderMany       = errors.New("there are as many folders as this device keeps")
)

const givenFoldersName = "folders"

// Lets the app open the folders for this device's agents, until the answer is called. The approved changes of an earlier
// start are settled by it too.
func (self *Sidecar) SetGivenFolderAccess(access GivenFolderAccess) (remove func()) {
	func() {
		self.givenFolders.stateLock.Lock()
		defer self.givenFolders.stateLock.Unlock()
		self.givenFolders.access = access
		if self.givenFolders.settings == nil {
			self.givenFolders.settings = DefaultGivenFolderSettings()
		}
	}()
	unregister := self.registerEffectLookup(SidecarActionGivenFolderChange, self.givenFolderChangeLookup, true)
	return func() {
		if unregister != nil {
			unregister()
		}
		self.givenFolders.stateLock.Lock()
		defer self.givenFolders.stateLock.Unlock()
		if self.givenFolders.access == access {
			self.givenFolders.access = nil
		}
	}
}

// What reaches the folders the person gave, and the limits on it, as the app set them.
func (self *Sidecar) givenFolderAccess() (GivenFolderAccess, *GivenFolderSettings) {
	self.givenFolders.stateLock.Lock()
	defer self.givenFolders.stateLock.Unlock()
	return self.givenFolders.access, self.givenFolders.settings
}

// The folders the person gave on this device, by name.
func (self *Sidecar) GivenFolders() ([]*GivenFolder, error) {
	store, err := self.LocalStore().Directory("given-folders", "record")
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(givenFoldersName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	// whole, so that every byte of it is authenticated
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	folders := []*GivenFolder{}
	if err := json.Unmarshal(data, &folders); err != nil {
		return nil, err
	}
	return folders, nil
}

// Changes the list as change says and keeps it.
func (self *Sidecar) changeGivenFolders(change func(folders []*GivenFolder) ([]*GivenFolder, error)) error {
	self.givenFolders.changeLock.Lock()
	defer self.givenFolders.changeLock.Unlock()
	folders, err := self.GivenFolders()
	if err != nil {
		return err
	}
	if folders, err = change(folders); err != nil {
		return err
	}
	slices.SortFunc(folders, func(a *GivenFolder, b *GivenFolder) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name))
	})
	data, err := json.Marshal(folders)
	if err != nil {
		return err
	}
	store, err := self.LocalStore().Directory("given-folders", "record")
	if err != nil {
		return err
	}
	writer, err := store.Create(givenFoldersName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// text as a folder's name or place: what doesn't show is left out, and a long one is cut.
func givenFolderNameOf(text string) string {
	shown := strings.Map(func(r rune) rune {
		if !givenFolderText(string(r), givenFolderNameByteCount) && r != ' ' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	for shown = strings.TrimSpace(shown); givenFolderNameByteCount-8 < len(shown); shown = strings.TrimSpace(shown) {
		cut := []rune(shown)
		shown = string(cut[:len(cut)-1])
	}
	return shown
}

// Adds a folder that the person picked, by their own act in the app, or gives a kept one its new bookmark where replaces
// names it: a folder that was moved, or whose right the phone took back. The answer is the folder as it is kept.
func (self *Sidecar) GiveFolder(replaces Id, name string, place string, bookmark []byte) (*GivenFolder, error) {
	if len(bookmark) == 0 {
		return nil, ErrGivenFolderRight
	}
	_, settings := self.givenFolderAccess()
	if settings == nil {
		return nil, ErrGivenFolderUnknown
	}
	var replaced []byte
	given := &GivenFolder{Id: replaces, Name: cmp.Or(givenFolderNameOf(name), "Folder"), Place: givenFolderNameOf(place), Bookmark: slices.Clone(bookmark),
		GivenMs: clockOrReal(self.clock).Now().UnixMilli()}
	err := self.changeGivenFolders(func(folders []*GivenFolder) ([]*GivenFolder, error) {
		kept := []*GivenFolder{}
		for _, folder := range folders {
			if replaces == (Id{}) && bytes.Equal(folder.Bookmark, bookmark) {
				// chosen once more
				given = folder
				return folders, nil
			}
			if folder.Id != replaces || replaces == (Id{}) {
				kept = append(kept, folder)
				continue
			}
			given.CanWrite, replaced = folder.CanWrite, folder.Bookmark
		}
		if len(kept) == len(folders) {
			// a new one: agents read there until the person says more
			given.Id = NewId()
		}
		if settings.FolderCount <= len(kept) {
			return nil, ErrGivenFolderMany
		}
		given.Name = givenFolderFreeName(kept, given.Id, given.Name)
		return append(kept, given), nil
	})
	if err != nil {
		return nil, err
	}
	self.dropGivenFolder(replaced)
	return given, nil
}

// Gives the OS its right to a folder back, unless a folder of the list is opened by it.
func (self *Sidecar) dropGivenFolder(bookmark []byte) {
	access, _ := self.givenFolderAccess()
	if access == nil || len(bookmark) == 0 {
		return
	}
	folders, err := self.GivenFolders()
	if err != nil || slices.ContainsFunc(folders, func(folder *GivenFolder) bool { return bytes.Equal(folder.Bookmark, bookmark) }) {
		return
	}
	access.Drop(bookmark)
}

// Whether agents may write in the folder too, by the person's own act.
func (self *Sidecar) SetGivenFolderCanWrite(folderId Id, canWrite bool) error {
	return self.changeGivenFolders(func(folders []*GivenFolder) ([]*GivenFolder, error) {
		for _, folder := range folders {
			if folder.Id == folderId {
				folder.CanWrite = canWrite
				return folders, nil
			}
		}
		return nil, ErrGivenFolderUnknown
	})
}

// Takes the folder from the agents. Its files stay as they are.
func (self *Sidecar) TakeGivenFolder(folderId Id) error {
	var taken []byte
	err := self.changeGivenFolders(func(folders []*GivenFolder) ([]*GivenFolder, error) {
		return slices.DeleteFunc(folders, func(folder *GivenFolder) bool {
			if folder.Id != folderId {
				return false
			}
			taken = folder.Bookmark
			return true
		}), nil
	})
	if err == nil {
		self.dropGivenFolder(taken)
	}
	return err
}

// Whether the folder can be used now, nil where it can. One that was moved or renamed is kept as it is found now.
func (self *Sidecar) CheckGivenFolder(ctx context.Context, folder *GivenFolder) error {
	access, settings := self.givenFolderAccess()
	if access == nil {
		return ErrGivenFolderAway
	}
	ctx, cancel := context.WithTimeout(ctx, settings.Timeout)
	defer cancel()
	check, err := access.Check(ctx, folder.Bookmark)
	if err != nil {
		return err
	}
	name := givenFolderNameOf(check.Name)
	if name == "" || strings.EqualFold(folder.Name, name) || strings.HasPrefix(strings.ToLower(folder.Name), strings.ToLower(name)+" ") {
		// the same, or with the number that tells it from another of its name
		name = ""
	}
	if len(check.Bookmark) == 0 && name == "" {
		return nil
	}
	return self.changeGivenFolders(func(folders []*GivenFolder) ([]*GivenFolder, error) {
		for _, kept := range folders {
			if kept.Id != folder.Id || !bytes.Equal(kept.Bookmark, folder.Bookmark) {
				continue
			}
			if len(check.Bookmark) != 0 {
				kept.Bookmark = check.Bookmark
			}
			if name != "" {
				kept.Name = givenFolderFreeName(folders, kept.Id, name)
			}
		}
		return folders, nil
	})
}

// name, with a number where another folder than folderId has it.
func givenFolderFreeName(folders []*GivenFolder, folderId Id, name string) string {
	free := name
	for i := 2; slices.ContainsFunc(folders, func(folder *GivenFolder) bool { return folder.Id != folderId && strings.EqualFold(folder.Name, free) }); i += 1 {
		free = name + " " + strconv.Itoa(i)
	}
	return free
}

// name as the one form of a path in a folder. "" is the folder itself.
func givenFolderPath(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.Trim(trimmed, "./") == "" && !strings.Contains(trimmed, "..") {
		return "", nil
	}
	if cleaned := path.Clean(trimmed); givenFolderPathHolds(cleaned) && !slices.Contains(strings.Split(trimmed, "/"), "..") {
		return cleaned, nil
	}
	return "", ErrGivenFolderPath
}

// A folder as one act of an agent uses it: the folder is read from the list anew for each act.
type givenFolderUse struct {
	sidecar  *Sidecar
	folder   *GivenFolder
	access   GivenFolderAccess
	settings *GivenFolderSettings
}

// The folder of that name, or of that id where name is "".
func (self *Sidecar) givenFolderUse(name string, folderId Id) (*givenFolderUse, error) {
	access, settings := self.givenFolderAccess()
	if access == nil {
		return nil, ErrGivenFolderAway
	}
	folders, err := self.GivenFolders()
	if err != nil {
		return nil, err
	}
	for _, folder := range folders {
		if name != "" && strings.EqualFold(folder.Name, name) || name == "" && folder.Id == folderId {
			return &givenFolderUse{sidecar: self, folder: folder, access: access, settings: settings}, nil
		}
	}
	return nil, ErrGivenFolderUnknown
}

// The size and the SHA-256 of the file at name.
func (self *givenFolderUse) hash(ctx context.Context, name string) (int64, string, error) {
	file, err := self.access.Open(ctx, self.folder.Bookmark, name)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	hash := sha256.New()
	byteCount, err := io.Copy(hash, file)
	if err != nil {
		return 0, "", fmt.Errorf("%w: %w", ErrGivenFolderAway, err)
	}
	return byteCount, hex.EncodeToString(hash.Sum(nil)), nil
}

// The contents of the file at name, at most limit bytes of them, and whether there are more.
func (self *givenFolderUse) read(ctx context.Context, name string, limit int64) ([]byte, bool, error) {
	file, err := self.access.Open(ctx, self.folder.Bookmark, name)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrGivenFolderAway, err)
	}
	if limit < int64(len(data)) {
		return data[:limit], true, nil
	}
	return data, false, nil
}

// Whether the run made the file at name, and nobody changed it since: hash is what it has now.
func (self *givenFolderUse) madeBy(runId Id, name string, hash string) bool {
	folders := &self.sidecar.givenFolders
	folders.stateLock.Lock()
	defer folders.stateLock.Unlock()
	return hash != "" && folders.made[givenFolderMade{runId: runId, folderId: self.folder.Id, path: name}] == hash
}

// Keeps in mind that the run made the file at name with the contents of hash, "" for none any more.
func (self *givenFolderUse) keepMade(runId Id, name string, hash string) {
	folders := &self.sidecar.givenFolders
	folders.stateLock.Lock()
	defer folders.stateLock.Unlock()
	key := givenFolderMade{runId: runId, folderId: self.folder.Id, path: name}
	if hash == "" {
		delete(folders.made, key)
		return
	}
	if folders.made == nil || self.settings.MadeCount <= len(folders.made) {
		folders.made = map[givenFolderMade]string{}
	}
	folders.made[key] = hash
}

// Where a change stands: the file is as it would leave it, it is as the person was asked about it, or neither.
type givenFolderStand int

const (
	givenFolderStandElse givenFolderStand = iota
	givenFolderStandOld
	givenFolderStandNew
)

// Whether a file in a given folder is still as it was when the person was asked, is already as asked, or has changed otherwise.
func (self *givenFolderUse) stand(ctx context.Context, change *GivenFolderChange) (givenFolderStand, error) {
	_, hash, err := self.hash(ctx, change.Path)
	switch {
	case errors.Is(err, ErrGivenFolderFileNone) && change.Deletes:
		return givenFolderStandNew, nil
	case errors.Is(err, ErrGivenFolderFileNone):
		return givenFolderStandElse, nil
	case err != nil:
		return givenFolderStandElse, err
	case hash == change.OldSha256:
		return givenFolderStandOld, nil
	case !change.Deletes && hash == change.NewSha256:
		return givenFolderStandNew, nil
	}
	return givenFolderStandElse, nil
}

// The one change that an approval releases.
type givenFolderChangeEffect struct {
	sidecar *Sidecar
	change  *GivenFolderChange
	data    []byte
	// Whether the call ran it, rather than hearing how an earlier one ended.
	ran bool
}

// What a done change leaves with its approval.
func (self *GivenFolderChange) effectRef() []byte {
	return []byte(cmp.Or(self.NewSha256, "deleted"))
}

// Does the approved change where the file is still the one the person was asked about. Asked again, it finds the file as an
// earlier run left it, and so does nothing twice.
func (self *givenFolderChangeEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.ran = true
	if _, settings := self.sidecar.givenFolderAccess(); settings != nil {
		timed, cancel := context.WithTimeout(ctx, settings.Timeout)
		defer cancel()
		ctx = timed
	}
	notDone := func(err error) error { return fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err) }
	self.sidecar.givenFolders.changeLock.Lock()
	defer self.sidecar.givenFolders.changeLock.Unlock()
	use, err := self.sidecar.givenFolderUse("", self.change.FolderId)
	if err != nil {
		return nil, notDone(err)
	}
	if !use.folder.CanWrite {
		return nil, notDone(ErrGivenFolderReadOnly)
	}
	stand, err := use.stand(ctx, self.change)
	switch {
	case err != nil:
		return nil, notDone(err)
	case stand == givenFolderStandNew:
		return self.change.effectRef(), nil
	case stand != givenFolderStandOld:
		return nil, notDone(ErrGivenFolderChanged)
	}
	if self.change.Deletes {
		err = use.access.Remove(ctx, use.folder.Bookmark, self.change.Path)
	} else {
		err = use.access.Write(ctx, use.folder.Bookmark, self.change.Path, self.data, true)
	}
	if err == nil {
		return self.change.effectRef(), nil
	}
	// the phone says that it failed: the file says what became of it
	switch stand, standErr := use.stand(ctx, self.change); {
	case standErr == nil && stand == givenFolderStandNew:
		return self.change.effectRef(), nil
	case standErr == nil && stand == givenFolderStandOld:
		return nil, notDone(err)
	}
	return nil, err
}

// Where a reserved change stands after a restart, by the stored action and the file alone: no write outlives the app that
// made it.
func (self *Sidecar) givenFolderChangeLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	change, err := parseGivenFolderChange(stored.Action.GetDeviceAction())
	if err != nil {
		return nil, err
	}
	use, err := self.givenFolderUse("", change.FolderId)
	if errors.Is(err, ErrGivenFolderUnknown) {
		// the person took the folder back, and nothing more is done there
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, use.settings.Timeout)
	defer cancel()
	self.givenFolders.changeLock.Lock()
	defer self.givenFolders.changeLock.Unlock()
	switch stand, err := use.stand(ctx, change); {
	case err != nil:
		return nil, err
	case stand == givenFolderStandNew:
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: change.effectRef()}, nil
	case stand == givenFolderStandOld:
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
}
