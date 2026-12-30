package fill

// Where the copy and what was saved are, in the folder that the app and its helper share:
//
//	copy          the sealed copy, replaced whole
//	saved/<id>    one sealed item each
//	owner         whose they are, by a hash of what the app calls them
//	left/<owner>/ the items of somebody who isn't signed in now, which only the app's key opens. A site knows each of these
//	              passwords already, so signing out loses none: they go into the vault once their person is back
//
// Each side may write while the other reads: a file is replaced by a rename, and what is read was opened before.

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	storeCopyName  = "copy"
	storeSavedName = "saved"
	storeOwnerName = "owner"
	storeLeftName  = "left"
	// what a write has until it takes the place of the file it replaces
	storeNewPattern = "new-*"
)

// There is no copy: filling was never set up here, or it was erased.
var ErrCopyAbsent = errors.New("no copy of the logins")

// So many saved items wait for the app that another one is refused.
var ErrSavedFull = errors.New("too much waits for the app")

// The shared folder. Safe for concurrent use by both processes.
type Store struct {
	// Absolute. It is made with the first write.
	Dir string
	// The key of the stamps, StampKeyByteCount bytes.
	StampKey []byte
	Copy     *CopySettings
	Saved    *SavedSettings
}

// The store in dir with the default settings.
func NewStore(dir string, stampKey []byte) *Store {
	return &Store{Dir: dir, StampKey: stampKey, Copy: DefaultCopySettings(), Saved: DefaultSavedSettings()}
}

// Replaces the copy by one that SealCopy made, stamping it.
func (self *Store) WriteCopy(file []byte) error {
	if err := StampCopy(file, self.StampKey); err != nil {
		return err
	}
	return self.write(filepath.Join(self.Dir, storeCopyName), file)
}

// The public keys of the copy that is there, read without an unlock. ErrCopyAbsent for none.
func (self *Store) Keys() (*Keys, error) {
	file, err := self.open()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	head, err := ReadCopyHead(file, self.StampKey)
	if err != nil {
		return nil, err
	}
	return &head.Keys, nil
}

func (self *Store) open() (*os.File, error) {
	file, err := os.Open(filepath.Join(self.Dir, storeCopyName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrCopyAbsent
	}
	if err != nil {
		return nil, ErrCopyInvalid
	}
	return file, nil
}

// Opens the copy, with what was saved since on top, by one unlock of the person. close ends it, and the copy with it.
func (self *Store) Open(key ecdh.KeyExchanger) (opened *OpenedCopy, close func(), err error) {
	file, err := self.open()
	if err != nil {
		return nil, nil, err
	}
	opened, err = OpenCopy(file, self.StampKey, key, self.Copy)
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	items := []*Saved{}
	for _, id := range self.SavedIds() {
		content, err := self.readSaved(id)
		if err != nil {
			continue
		}
		// one that doesn't open is for another key, from before the app made this one: the app still has it
		if saved, err := OpenSavedForFill(content, self.StampKey, key, self.Saved); err == nil {
			items = append(items, saved)
		}
	}
	opened.Apply(items)
	opened.LeaveOutUnchecked(time.Now())
	return opened, func() {
		opened.Close()
		file.Close()
	}, nil
}

// Keeps saved for the app. One with an id that is there already replaces it.
func (self *Store) Save(saved *Saved) error {
	keys, err := self.Keys()
	if err != nil {
		return err
	}
	if ids := self.SavedIds(); self.Saved.MaxCount <= len(ids) && !slices.Contains(ids, saved.Id) {
		return ErrSavedFull
	}
	file, err := SealSaved(saved, keys, self.StampKey, self.Saved)
	if err != nil {
		return err
	}
	return self.write(filepath.Join(self.Dir, storeSavedName, saved.Id.String()), file)
}

// The items that wait for the app, in no order.
func (self *Store) SavedIds() []Id {
	ids := []Id{}
	entries, err := os.ReadDir(filepath.Join(self.Dir, storeSavedName))
	if err != nil {
		return ids
	}
	for _, entry := range entries {
		if id, err := ParseId(entry.Name()); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

func (self *Store) readSaved(id Id) ([]byte, error) {
	path := filepath.Join(self.Dir, storeSavedName, id.String())
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// two seals of at most MaxByteCount and what is around them
	if int64(2*self.Saved.MaxByteCount+1024) < info.Size() {
		return nil, ErrSavedInvalid
	}
	return os.ReadFile(path)
}

// Reads one item with the app's own key. ErrSavedInvalid for one that no key of this app opens.
func (self *Store) ReadSaved(id Id, key ecdh.KeyExchanger) (*Saved, error) {
	content, err := self.readSaved(id)
	if err != nil {
		return nil, err
	}
	return OpenSavedForApp(content, self.StampKey, key, self.Saved)
}

// Drops an item that the vault has now.
func (self *Store) DropSaved(id Id) error {
	err := os.Remove(filepath.Join(self.Dir, storeSavedName, id.String()))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Whether there is a copy, whoever made it.
func (self *Store) HasCopy() bool {
	_, err := os.Lstat(filepath.Join(self.Dir, storeCopyName))
	return !errors.Is(err, fs.ErrNotExist)
}

// Whether anything waits for the app, of the owner or of anybody else. What can't be read may hold something.
func (self *Store) HasSaved() bool {
	_, err := os.ReadDir(filepath.Join(self.Dir, storeSavedName))
	if 0 < len(self.SavedIds()) || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	left, err := os.ReadDir(filepath.Join(self.Dir, storeLeftName))
	return 0 < len(left) || err != nil && !errors.Is(err, fs.ErrNotExist)
}

// The name of an owner's things: it says nothing of who that is.
func storeOwnerOf(owner string) string {
	if owner == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("urnetwork burner fill owner v1\x00" + owner))
	return hex.EncodeToString(sum[:len(Id{})])
}

func (self *Store) owner() (string, error) {
	content, err := os.ReadFile(filepath.Join(self.Dir, storeOwnerName))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(content), err
}

// Whether what is here is owner's, "" for nobody's. An error says nothing of either.
func (self *Store) IsOwner(owner string) (bool, error) {
	now, err := self.owner()
	return err == nil && now == storeOwnerOf(owner), err
}

// Makes the folder owner's, "" for nobody's. Another one's copy is erased, what they saved is put aside for them, and what
// was put aside for owner waits for the app again.
func (self *Store) SetOwner(owner string) error {
	next := storeOwnerOf(owner)
	last, err := self.owner()
	if err != nil || last == next {
		return err
	}
	if err := self.EraseCopy(); err != nil {
		return err
	}
	saved := filepath.Join(self.Dir, storeSavedName)
	if last != "" {
		if err := self.moveSaved(saved, filepath.Join(self.Dir, storeLeftName, last)); err != nil {
			return err
		}
	} else if err := os.RemoveAll(saved); err != nil {
		// nobody saves without a copy, and a copy has an owner
		return err
	}
	if next != "" {
		if err := self.write(filepath.Join(self.Dir, storeOwnerName), []byte(next)); err != nil {
			return err
		}
		return self.moveSaved(filepath.Join(self.Dir, storeLeftName, next), saved)
	}
	return removeAbsent(filepath.Join(self.Dir, storeOwnerName))
}

// Moves each item, and then the folder goes. An earlier move that was cut off goes on.
func (self *Store) moveSaved(from string, to string) error {
	entries, err := os.ReadDir(from)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := ParseId(entry.Name()); err != nil {
			continue
		}
		// a folder that nothing goes into would stand for something that waits (HasSaved)
		if err := os.MkdirAll(to, 0o700); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(from, entry.Name()), filepath.Join(to, entry.Name())); err != nil {
			return err
		}
	}
	return os.RemoveAll(from)
}

// Erases what waits of owner, who has nothing any more that it could go into. The copy goes with it where it is theirs.
func (self *Store) EraseOwner(owner string) error {
	if owner == "" {
		return nil
	}
	errs := []error{os.RemoveAll(filepath.Join(self.Dir, storeLeftName, storeOwnerOf(owner)))}
	mine, err := self.IsOwner(owner)
	errs = append(errs, err)
	if mine {
		errs = append(errs, self.EraseCopy(), os.RemoveAll(filepath.Join(self.Dir, storeSavedName)), removeAbsent(filepath.Join(self.Dir, storeOwnerName)))
	}
	// empty folders alone go
	os.Remove(filepath.Join(self.Dir, storeLeftName))
	return errors.Join(errs...)
}

// Erases the copy, and what a write that was cut off left. What was saved stays, for the app alone.
func (self *Store) EraseCopy() error {
	left, _ := filepath.Glob(filepath.Join(self.Dir, storeNewPattern))
	errs := []error{}
	for _, path := range append(left, filepath.Join(self.Dir, storeCopyName)) {
		errs = append(errs, removeAbsent(path))
	}
	return errors.Join(errs...)
}

func removeAbsent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (self *Store) write(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), storeNewPattern)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		os.Remove(file.Name())
	}
	return err
}
