package skillpack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// Where a pack comes from: our api, and this device's downloads from it. Each question is the same from everyone, and
// says neither what is here nor what is searched.
type Source interface {
	// The newest statement with its signatures (Publish).
	Statement(ctx context.Context) ([]byte, error)
	// Brings the file, or what is missing of it.
	Fetch(ctx context.Context, file *StatementFile) error
	// Where the file is once it is here.
	Path(file *StatementFile) string
	// Takes away every file but these.
	Keep(ctx context.Context, files []*StatementFile) error
}

type LibraryArgs struct {
	// This device's own folder for the statement.
	Directory string
	// KindFull or KindText.
	Kind   string
	Keys   releasesig.Keys
	Source Source
	Now    func() time.Time
	// Nil for the defaults.
	Settings *Settings
}

// The library on this device: at most the pack in use and the one before it, which a run may still have open.
//
//	library.json   the statement of the pack in use, with its signatures, written last
//
// Nothing is taken that isn't signed and newer, and a file on the disk is read whole against the statement before it is
// opened. Safe for concurrent use.
type Library struct {
	args     *LibraryArgs
	settings *Settings

	// Held over an update, so that there is one at a time.
	updateLock sync.Mutex

	stateLock sync.Mutex
	statement *Statement
	pack      *Pack
	loaded    bool
}

const statementName = "library.json"

var ErrNoLibrary = errors.New("the skill library isn't on this device yet")

func NewLibrary(args *LibraryArgs) *Library {
	settings := args.Settings
	if settings == nil {
		settings = DefaultSettings()
	}
	return &Library{args: args, settings: settings}
}

func (self *Library) path(name string) string { return filepath.Join(self.args.Directory, name) }

// The pack in use. ErrNoLibrary where there is none, or where what is here isn't what was signed: then it is taken away,
// and the next update brings it again.
func (self *Library) Pack() (*Pack, *Statement, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.loaded {
		self.loaded = true
		statement, pack, err := self.load()
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				_ = os.Remove(self.path(statementName))
			}
			return nil, nil, fmt.Errorf("%w: %w", ErrNoLibrary, err)
		}
		self.statement, self.pack = statement, pack
	}
	if self.pack == nil {
		return nil, nil, ErrNoLibrary
	}
	return self.pack, self.statement, nil
}

func (self *Library) load() (*Statement, *Pack, error) {
	document, err := os.ReadFile(self.path(statementName))
	if err != nil {
		return nil, nil, err
	}
	// a clock set back is no reason to lose it
	statement, err := Verify(document, self.args.Keys, 0, time.Unix(1<<40, 0), self.settings)
	if err != nil {
		return nil, nil, err
	}
	described, err := self.described(statement)
	if err != nil {
		return nil, nil, err
	}
	pack, err := self.open(described)
	return statement, pack, err
}

func (self *Library) described(statement *Statement) (*StatementFile, error) {
	if file := statement.File(self.args.Kind); file != nil {
		return file, nil
	}
	return nil, fmt.Errorf("the library has no %s pack", self.args.Kind)
}

// Opens a file, read whole against its digest first.
func (self *Library) open(described *StatementFile) (*Pack, error) {
	file, err := os.Open(self.args.Source.Path(described))
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	byteCount, err := io.Copy(sum, file)
	if err == nil && (byteCount != described.ByteCount || hex.EncodeToString(sum.Sum(nil)) != described.Sha256) {
		err = ErrAltered
	}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	// it stays open for as long as somebody reads the pack
	pack, err := Open(file, byteCount, self.settings)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return pack, nil
}

// Looks for a newer pack and takes it. taken is false where this one is the newest. A run goes on with the pack it has.
func (self *Library) Update(ctx context.Context) (taken bool, err error) {
	self.updateLock.Lock()
	defer self.updateLock.Unlock()
	counter, kept := uint64(0), []*StatementFile{}
	if _, statement, err := self.Pack(); err == nil {
		counter = statement.Counter
		if file, err := self.described(statement); err == nil {
			kept = append(kept, file)
		}
	}
	document, err := self.args.Source.Statement(ctx)
	if err != nil {
		return false, err
	}
	statement, err := Verify(document, self.args.Keys, counter, self.args.Now(), self.settings)
	if errors.Is(err, ErrNotNewer) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	described, err := self.described(statement)
	if err != nil {
		return false, err
	}
	kept = append(kept, described)
	// what an older pack or a download that nothing goes on with left makes room first
	if err := self.args.Source.Keep(ctx, kept); err != nil {
		return false, err
	}
	if err := self.args.Source.Fetch(ctx, described); err != nil {
		return false, err
	}
	pack, err := self.open(described)
	if err != nil {
		return false, err
	}
	// the statement last: until then the pack before is in use
	if err := errors.Join(os.MkdirAll(self.args.Directory, 0o700), writeWhole(self.path(statementName), document)); err != nil {
		return false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.statement, self.pack, self.loaded = statement, pack, true
	return true, nil
}

// Takes the library off this device. The next update would bring it again, so the caller asks for none while the person
// has it off.
func (self *Library) Delete(ctx context.Context) error {
	self.updateLock.Lock()
	defer self.updateLock.Unlock()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.statement, self.pack, self.loaded = nil, nil, true
	}()
	return errors.Join(removeIfThere(self.path(statementName)), self.args.Source.Keep(ctx, nil))
}

func removeIfThere(name string) error {
	if err := os.Remove(name); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Writes a file whole or not at all.
func writeWhole(name string, content []byte) error {
	if err := os.WriteFile(name+".new", content, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}
