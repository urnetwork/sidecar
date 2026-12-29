package skillpack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// Where a pack comes from: our api. Each question is the same from everyone, and says neither what is here nor what is
// searched.
type Source interface {
	// The newest statement and its signatures.
	Statement(ctx context.Context) (statement []byte, signatures []byte, err error)
	// A file's chunk index, and one of its parts.
	Index(ctx context.Context, sha256 string) ([]byte, error)
	Chunk(ctx context.Context, sha256 string, number int) ([]byte, error)
}

type LibraryArgs struct {
	// This device's own folder for it. Nothing else may be there.
	Directory string
	// KindFull or KindText.
	Kind string
	Keys releasesig.Keys
	Now  func() time.Time
	// Nil for the defaults.
	Settings *Settings
}

// The library on this device: at most the pack in use and the one before it, which a run may still have open.
//
//	statement, statement.sigs   the pack in use, written last
//	<sha256>.pack               its file
//	<sha256>.part               one that is on its way, whose parts are checked as they come and again once it is whole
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

const (
	statementName  = "statement"
	signaturesName = "statement.sigs"
	packEnding     = ".pack"
	partEnding     = ".part"
)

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
	encoded, err := os.ReadFile(self.path(statementName))
	if err != nil {
		return nil, nil, err
	}
	signatures, err := os.ReadFile(self.path(signaturesName))
	if err != nil {
		return nil, nil, err
	}
	// a clock set back is no reason to lose it
	statement, err := Verify(encoded, signatures, self.args.Keys, 0, time.Unix(1<<40, 0), self.settings)
	if err != nil {
		return nil, nil, err
	}
	pack, err := self.open(statement)
	return statement, pack, err
}

// Opens a statement's file, read whole against its digest first.
func (self *Library) open(statement *Statement) (*Pack, error) {
	described := statement.File(self.args.Kind)
	if described == nil {
		return nil, fmt.Errorf("the library has no %s pack", self.args.Kind)
	}
	file, err := os.Open(self.path(described.Sha256 + packEnding))
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	byteCount, err := io.Copy(sum, file)
	if err == nil && (byteCount != described.ByteCount || hex.EncodeToString(sum.Sum(nil)) != described.Sha256) {
		err = ErrAltered
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	// it stays open for as long as somebody reads the pack
	pack, err := Open(file, byteCount, self.settings)
	if err != nil {
		file.Close()
		return nil, err
	}
	return pack, nil
}

// Looks for a newer pack and takes it. taken is false where this one is the newest. A run goes on with the pack it has.
func (self *Library) Update(ctx context.Context, source Source) (taken bool, err error) {
	self.updateLock.Lock()
	defer self.updateLock.Unlock()
	counter := uint64(0)
	if _, statement, err := self.Pack(); err == nil {
		counter = statement.Counter
	}
	encoded, signatures, err := source.Statement(ctx)
	if err != nil {
		return false, err
	}
	statement, err := Verify(encoded, signatures, self.args.Keys, counter, self.args.Now(), self.settings)
	if errors.Is(err, ErrNotNewer) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	described := statement.File(self.args.Kind)
	if described == nil {
		return false, fmt.Errorf("the library has no %s pack", self.args.Kind)
	}
	if err := os.MkdirAll(self.args.Directory, 0o700); err != nil {
		return false, err
	}
	if err := self.download(ctx, source, described); err != nil {
		return false, err
	}
	pack, err := self.open(statement)
	if err != nil {
		_ = os.Remove(self.path(described.Sha256 + packEnding))
		return false, err
	}
	// the statement last: until then the pack before is in use
	if err := errors.Join(writeWhole(self.path(signaturesName), signatures), writeWhole(self.path(statementName), encoded)); err != nil {
		return false, err
	}
	self.stateLock.Lock()
	before := self.statement
	self.statement, self.pack, self.loaded = statement, pack, true
	self.stateLock.Unlock()
	keep := []string{described.Sha256 + packEnding}
	if before != nil {
		if file := before.File(self.args.Kind); file != nil {
			keep = append(keep, file.Sha256+packEnding)
		}
	}
	self.sweep(keep)
	return true, nil
}

// Takes away the files of older packs and of downloads that nothing goes on with.
func (self *Library) sweep(keep []string) {
	entries, err := os.ReadDir(self.args.Directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if (strings.HasSuffix(name, packEnding) || strings.HasSuffix(name, partEnding)) && !slices.Contains(keep, name) {
			_ = os.Remove(self.path(name))
		}
	}
}

// A model file's chunk index (§6.5), which a pack's file has too.
type chunkIndex struct {
	ByteCount      int64    `json:"byte_count"`
	ChunkByteCount int64    `json:"chunk_byte_count"`
	Chunks         []string `json:"chunks"`
	Sha256         string   `json:"sha256"`
	Version        int      `json:"version"`
}

var errDownload = errors.New("the skill library's download isn't what was signed")

// Brings a file, going on where an earlier download stopped.
func (self *Library) download(ctx context.Context, source Source, described *StatementFile) error {
	whole := self.path(described.Sha256 + packEnding)
	if info, err := os.Stat(whole); err == nil && info.Size() == described.ByteCount {
		return nil
	}
	encoded, err := source.Index(ctx, described.Sha256)
	if err != nil {
		return err
	}
	index := &chunkIndex{}
	if hexDigest(encoded) != described.IndexSha256 || json.Unmarshal(encoded, index) != nil {
		return errDownload
	}
	if index.Sha256 != described.Sha256 || index.ByteCount != described.ByteCount || index.ChunkByteCount <= 0 ||
		int64(len(index.Chunks)) != (index.ByteCount+index.ChunkByteCount-1)/index.ChunkByteCount {
		return errDownload
	}
	file, err := os.OpenFile(self.path(described.Sha256+partEnding), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	for number, digest := range index.Chunks {
		offset := int64(number) * index.ChunkByteCount
		length := min(index.ChunkByteCount, index.ByteCount-offset)
		standing := make([]byte, length)
		if count, _ := file.ReadAt(standing, offset); int64(count) == length && hexDigest(standing) == digest {
			continue
		}
		part, err := source.Chunk(ctx, described.Sha256, number)
		if err != nil {
			return err
		}
		if int64(len(part)) != length || hexDigest(part) != digest {
			return errDownload
		}
		if _, err := file.WriteAt(part, offset); err != nil {
			return err
		}
	}
	if err := errors.Join(file.Truncate(described.ByteCount), file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(self.path(described.Sha256+partEnding), whole)
}

// Takes the library off this device. The next update would bring it again, so the caller asks for none while the person
// has it off.
func (self *Library) Delete() error {
	self.updateLock.Lock()
	defer self.updateLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.statement, self.pack, self.loaded = nil, nil, true
	return os.RemoveAll(self.args.Directory)
}

// Writes a file whole or not at all.
func writeWhole(name string, content []byte) error {
	if err := os.WriteFile(name+".new", content, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}
