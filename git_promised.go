//go:build !ios_extension && !sidecar_http

// The table of promised blobs (DESIGN-COMPUTE §13.4's clone row, §52.2's packing row; D-GIT-2, D-JJ-1): where evs keeps
// each blob a lazy fetch left unread, one sorted file a fetch, where one small file a blob took a 4 KiB block each.
//
//	where    ur/promised/ of the device's store, once for every worktree that borrows it, else .git/ur/promised/ of a
//	         worktree that keeps its objects itself. A promise there is no more a worktree's than an object there is:
//	         git_admission.go admits it before it is fetched
//	file     <number>-<id>.promised: magic, the counts of pushes and of blobs, a fanout by the oid's first byte as a pack
//	         index has, the pushes (ref id, version, the chains before and at it), then a row a blob in its oid's order:
//	         oid, size, push, and whether the push carries it in its history. Fixed widths, big-endian, so a lookup is a
//	         binary search that reads a few rows
//	write    a fetch's promises are kept in memory and written whole, durable, under a temporary name first, before the
//	         fetch's replay states and refs name what they stand for
//	join     past PromisedFileCount files a fetch joins them, the newest promise of a blob kept and one whose blob stands
//	         here dropped
//	before   a worktree of an earlier build keeps one JSON file a blob under xx/; those are read as they are, and joined
//	         into one file, in the store, when the worktree settles there (git_borrow.go)
//
// Not safe for concurrent use: one command's. Files another command writes are found by listing again.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

const (
	gitPromisedDirectory = ".git/ur/promised"
	gitPromisedExtension = ".promised"
)

// A table file's first bytes, its format's version last.
var gitPromisedMagic = []byte("urprom\x00\x01")

const (
	// magic, the two counts, and the fanout
	gitPromisedHeaderByteCount = 8 + 2*4 + 256*4
	// ref id, version, and the two chains
	gitPromisedPushByteCount = 16 + 8 + 2*sha256.Size
	// oid, size, push, and whether it is history
	gitPromisedRowByteCount = 20 + 8 + 4 + 1
)

// A push whose blobs a table promises.
type gitPromisedPush struct {
	refId       Id
	version     uint64
	chainBefore [sha256.Size]byte
	chain       [sha256.Size]byte
}

// One table file, open.
type gitPromisedFile struct {
	name      string
	reader    io.ReaderAt
	close     func() error
	pushCount uint32
	fanout    [256]uint32
}

// The table on one .git's file system.
type gitPromisedFiles struct {
	fileSystem GitFileSystem
	settings   *GitSettings
	listed     bool
	files      []*gitPromisedFile
}

// The promises a repository reads, its own and the store's, and those this command records.
type gitPromisorTable struct {
	own *gitPromisedFiles
	// The store's, nil for a worktree that borrows none.
	lent *gitPromisedFiles
	// recorded and not yet written
	recorded map[EvsGitOid]*EvsGitBlobLocator
}

// The table of the .git on fileSystem.
func newGitPromisorTable(fileSystem GitFileSystem, settings *GitSettings) *gitPromisorTable {
	return &gitPromisorTable{own: &gitPromisedFiles{fileSystem: fileSystem, settings: settings}, recorded: map[EvsGitOid]*EvsGitBlobLocator{}}
}

// Keeps a blob's locator until finish writes it.
func (self *gitPromisorTable) record(locator *EvsGitBlobLocator) error {
	self.recorded[locator.Oid] = locator
	return nil
}

// Writes what was recorded as one file, into the store where the worktree borrows one, and joins the files where they
// are many; here answers whether a blob stands, whose promise is spent.
func (self *gitPromisorTable) finish(here func(oid EvsGitOid) bool) error {
	if len(self.recorded) == 0 {
		return nil
	}
	files := self.own
	if self.lent != nil {
		files = self.lent
	}
	locators := make([]*EvsGitBlobLocator, 0, len(self.recorded))
	for _, locator := range self.recorded {
		locators = append(locators, locator)
	}
	if err := files.write(locators); err != nil {
		return err
	}
	self.recorded = map[EvsGitOid]*EvsGitBlobLocator{}
	return files.join(here)
}

// Whether a blob is promised.
func (self *gitPromisorTable) promised(oid EvsGitOid) bool {
	locator, err := self.read(oid)
	return err == nil && locator != nil
}

// A blob's locator, nil where none is kept.
func (self *gitPromisorTable) read(oid EvsGitOid) (*EvsGitBlobLocator, error) {
	if locator := self.recorded[oid]; locator != nil {
		return locator, nil
	}
	for _, files := range []*gitPromisedFiles{self.own, self.lent} {
		if files == nil {
			continue
		}
		if locator, err := files.read(oid); err != nil || locator != nil {
			return locator, err
		}
	}
	return nil, nil
}

// Closes the files it opened.
func (self *gitPromisorTable) Close() error {
	errs := []error{}
	for _, files := range []*gitPromisedFiles{self.own, self.lent} {
		if files != nil {
			errs = append(errs, files.Close())
		}
	}
	return errors.Join(errs...)
}

// Closes the files; the next lookup lists again.
func (self *gitPromisedFiles) Close() error {
	errs := []error{}
	for _, file := range self.files {
		errs = append(errs, file.close())
	}
	self.files, self.listed = nil, false
	return errors.Join(errs...)
}

// Opens the files that stand, newest first: whether any was not open before.
func (self *gitPromisedFiles) list() (bool, error) {
	entries, err := self.fileSystem.ReadDir(gitPromisedDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		entries = nil
	} else if err != nil {
		return false, err
	}
	self.listed = true
	open := map[string]*gitPromisedFile{}
	for _, file := range self.files {
		open[file.name] = file
	}
	files := []*gitPromisedFile{}
	changed := false
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), gitPromisedExtension) {
			continue
		}
		file := open[entry.Name()]
		if file == nil {
			if file, err = self.open(entry.Name()); errors.Is(err, fs.ErrNotExist) {
				// joined into another since the listing
				continue
			} else if err != nil {
				return false, err
			}
			changed = true
		}
		delete(open, entry.Name())
		files = append(files, file)
	}
	for _, file := range open {
		file.close()
	}
	slices.SortFunc(files, func(a *gitPromisedFile, b *gitPromisedFile) int { return strings.Compare(b.name, a.name) })
	self.files = files
	return changed, nil
}

// Opens one file, its counts held to its size.
func (self *gitPromisedFiles) open(name string) (*gitPromisedFile, error) {
	opened, err := self.fileSystem.Open(gitPromisedDirectory + "/" + name)
	if err != nil {
		return nil, err
	}
	refused := func() (*gitPromisedFile, error) {
		opened.Close()
		return nil, fmt.Errorf("%w: a table of promised blobs that does not read", ErrGitObjectCorrupt)
	}
	file := &gitPromisedFile{name: name, close: opened.Close}
	byteCount := int64(0)
	if held, ok := opened.(gitPackFile); ok {
		info, err := held.Stat()
		if err != nil {
			return refused()
		}
		file.reader, byteCount = held, info.Size()
	} else {
		// a file system with no place to read from: the file whole
		content, err := io.ReadAll(io.LimitReader(opened, self.settings.PromisedFileByteCount+1))
		if err != nil || self.settings.PromisedFileByteCount < int64(len(content)) {
			return refused()
		}
		file.reader, byteCount = bytes.NewReader(content), int64(len(content))
	}
	header := make([]byte, gitPromisedHeaderByteCount)
	if _, err := file.reader.ReadAt(header, 0); err != nil || !bytes.Equal(header[:len(gitPromisedMagic)], gitPromisedMagic) {
		return refused()
	}
	file.pushCount = binary.BigEndian.Uint32(header[8:])
	count := binary.BigEndian.Uint32(header[12:])
	previous := uint32(0)
	for at := range file.fanout {
		file.fanout[at] = binary.BigEndian.Uint32(header[16+4*at:])
		if file.fanout[at] < previous {
			return refused()
		}
		previous = file.fanout[at]
	}
	if previous != count || byteCount != file.rowOffset(count) {
		return refused()
	}
	return file, nil
}

// Where a row starts.
func (self *gitPromisedFile) rowOffset(at uint32) int64 {
	return gitPromisedHeaderByteCount + int64(self.pushCount)*gitPromisedPushByteCount + int64(at)*gitPromisedRowByteCount
}

// A row as the locator it is.
func (self *gitPromisedFile) locator(row []byte) (*EvsGitBlobLocator, error) {
	refused := fmt.Errorf("%w: a table of promised blobs that does not read", ErrGitObjectCorrupt)
	pushAt := binary.BigEndian.Uint32(row[28:])
	if self.pushCount <= pushAt {
		return nil, refused
	}
	push := make([]byte, gitPromisedPushByteCount)
	if _, err := self.reader.ReadAt(push, gitPromisedHeaderByteCount+int64(pushAt)*gitPromisedPushByteCount); err != nil && !errors.Is(err, io.EOF) {
		return nil, refused
	}
	locator := &EvsGitBlobLocator{
		Oid: EvsGitOid(row[:20]), Size: binary.BigEndian.Uint64(row[20:]), RefId: Id(push[:16]), Version: binary.BigEndian.Uint64(push[16:]),
		ChainBefore: [sha256.Size]byte(push[24:56]), Chain: [sha256.Size]byte(push[56:88]), History: row[32] == 1,
	}
	if locator.Version == 0 || 1 < row[32] {
		return nil, refused
	}
	return locator, nil
}

// The file's locator for oid, nil for none.
func (self *gitPromisedFile) read(oid EvsGitOid) (*EvsGitBlobLocator, error) {
	low, high := uint32(0), self.fanout[oid[0]]
	if 0 < oid[0] {
		low = self.fanout[oid[0]-1]
	}
	row := make([]byte, gitPromisedRowByteCount)
	for low < high {
		at := low + (high-low)/2
		if _, err := self.reader.ReadAt(row, self.rowOffset(at)); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		switch order := bytes.Compare(row[:20], oid[:]); {
		case order == 0:
			return self.locator(row)
		case order < 0:
			low = at + 1
		default:
			high = at
		}
	}
	return nil, nil
}

// The newest locator for oid, nil for none: the files that stand now where those known have none.
func (self *gitPromisedFiles) read(oid EvsGitOid) (*EvsGitBlobLocator, error) {
	find := func() (*EvsGitBlobLocator, error) {
		for _, file := range self.files {
			if locator, err := file.read(oid); err != nil || locator != nil {
				return locator, err
			}
		}
		return nil, nil
	}
	if self.listed {
		if locator, err := find(); err != nil || locator != nil {
			return locator, err
		}
	}
	changed, err := self.list()
	if err != nil {
		return nil, err
	}
	if changed {
		if locator, err := find(); err != nil || locator != nil {
			return locator, err
		}
	}
	return self.readSingle(oid)
}

// Writes locators, no oid twice, as one file; nothing for none.
func (self *gitPromisedFiles) write(locators []*EvsGitBlobLocator) error {
	if len(locators) == 0 {
		return nil
	}
	slices.SortFunc(locators, func(a *EvsGitBlobLocator, b *EvsGitBlobLocator) int { return bytes.Compare(a.Oid[:], b.Oid[:]) })
	pushes := []gitPromisedPush{}
	pushIndexes := map[gitPromisedPush]uint32{}
	fanout := [256]uint32{}
	for _, locator := range locators {
		push := gitPromisedPush{refId: locator.RefId, version: locator.Version, chainBefore: locator.ChainBefore, chain: locator.Chain}
		if _, held := pushIndexes[push]; !held {
			pushIndexes[push] = uint32(len(pushes))
			pushes = append(pushes, push)
		}
		fanout[locator.Oid[0]] += 1
	}
	content := make([]byte, 0, gitPromisedHeaderByteCount+len(pushes)*gitPromisedPushByteCount+len(locators)*gitPromisedRowByteCount)
	content = append(content, gitPromisedMagic...)
	content = binary.BigEndian.AppendUint32(content, uint32(len(pushes)))
	content = binary.BigEndian.AppendUint32(content, uint32(len(locators)))
	total := uint32(0)
	for _, count := range fanout {
		total += count
		content = binary.BigEndian.AppendUint32(content, total)
	}
	for _, push := range pushes {
		content = append(content, push.refId[:]...)
		content = binary.BigEndian.AppendUint64(content, push.version)
		content = append(append(content, push.chainBefore[:]...), push.chain[:]...)
	}
	for _, locator := range locators {
		push := gitPromisedPush{refId: locator.RefId, version: locator.Version, chainBefore: locator.ChainBefore, chain: locator.Chain}
		content = append(content, locator.Oid[:]...)
		content = binary.BigEndian.AppendUint64(content, locator.Size)
		content = binary.BigEndian.AppendUint32(content, pushIndexes[push])
		history := byte(0)
		if locator.History {
			history = 1
		}
		content = append(content, history)
	}
	if _, err := self.list(); err != nil {
		return err
	}
	number := uint64(1)
	if 0 < len(self.files) {
		newest, _, _ := strings.Cut(self.files[0].name, "-")
		held := uint64(0)
		if _, err := fmt.Sscanf(newest, "%016x", &held); err == nil {
			number = held + 1
		}
	}
	name := fmt.Sprintf("%016x-%s%s", number, NewId(), gitPromisedExtension)
	if err := self.fileSystem.MkdirAll(gitPromisedDirectory, 0o755); err != nil {
		return err
	}
	return gitWriteFileAtomic(self.fileSystem, gitUrDirectory, gitPromisedDirectory+"/"+name, content, 0o644, true)
}

// Joins the files into one past PromisedFileCount of them: see the file header.
func (self *gitPromisedFiles) join(here func(oid EvsGitOid) bool) error {
	if _, err := self.list(); err != nil {
		return err
	}
	if self.settings.PromisedFileCount <= 0 || len(self.files) <= self.settings.PromisedFileCount {
		return nil
	}
	joined := slices.Clone(self.files)
	oidLocators := map[EvsGitOid]*EvsGitBlobLocator{}
	for _, file := range joined {
		// newest first, so the first kept is the newest
		for at := range file.fanout[255] {
			row := make([]byte, gitPromisedRowByteCount)
			if _, err := file.reader.ReadAt(row, file.rowOffset(at)); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			oid := EvsGitOid(row[:20])
			if oidLocators[oid] != nil || here(oid) {
				continue
			}
			locator, err := file.locator(row)
			if err != nil {
				return err
			}
			oidLocators[oid] = locator
		}
	}
	locators := make([]*EvsGitBlobLocator, 0, len(oidLocators))
	for _, locator := range oidLocators {
		locators = append(locators, locator)
	}
	if err := self.write(locators); err != nil {
		return err
	}
	for _, file := range joined {
		if err := self.fileSystem.Remove(gitPromisedDirectory + "/" + file.name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	_, err := self.list()
	return err
}

// A locator as an earlier build kept it, one file a blob, hex for ids and chains.
type gitLocatorFile struct {
	Size        uint64 `json:"size"`
	RefId       string `json:"ref_id"`
	Version     uint64 `json:"version"`
	ChainBefore string `json:"chain_before"`
	Chain       string `json:"chain"`
	History     bool   `json:"history,omitempty"`
}

// An earlier build's file for oid.
func gitLocatorName(oid EvsGitOid) string {
	hexOid := hex.EncodeToString(oid[:])
	return gitPromisedDirectory + "/" + hexOid[:2] + "/" + hexOid[2:]
}

// The locator an earlier build kept of oid, nil for none.
func (self *gitPromisedFiles) readSingle(oid EvsGitOid) (*EvsGitBlobLocator, error) {
	content, err := gitReadFile(self.fileSystem, gitLocatorName(oid), self.settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	refused := fmt.Errorf("%w: a promisor locator that does not read", ErrGitObjectCorrupt)
	file := &gitLocatorFile{}
	if err := json.Unmarshal(content, file); err != nil {
		return nil, refused
	}
	refId, err := ParseId(file.RefId)
	if err != nil {
		return nil, refused
	}
	chainBefore, err := hex.DecodeString(file.ChainBefore)
	if err != nil || len(chainBefore) != sha256.Size {
		return nil, refused
	}
	chain, err := hex.DecodeString(file.Chain)
	if err != nil || len(chain) != sha256.Size || file.Version == 0 {
		return nil, refused
	}
	return &EvsGitBlobLocator{
		Oid: oid, Size: file.Size, RefId: refId, Version: file.Version, ChainBefore: [sha256.Size]byte(chainBefore),
		Chain: [sha256.Size]byte(chain), History: file.History,
	}, nil
}

// Moves everything the worktree's own table promises into the store's, one file, then drops its own.
func (self *gitPromisorTable) settle(here func(oid EvsGitOid) bool) error {
	entries, err := self.own.fileSystem.ReadDir(gitPromisedDirectory)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(entries) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := self.own.list(); err != nil {
		return err
	}
	locators := []*EvsGitBlobLocator{}
	kept := map[EvsGitOid]bool{}
	keep := func(locator *EvsGitBlobLocator) {
		if !kept[locator.Oid] && !here(locator.Oid) {
			kept[locator.Oid] = true
			locators = append(locators, locator)
		}
	}
	for _, file := range self.own.files {
		row := make([]byte, gitPromisedRowByteCount)
		for at := range file.fanout[255] {
			if _, err := file.reader.ReadAt(row, file.rowOffset(at)); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			locator, err := file.locator(row)
			if err != nil {
				return err
			}
			keep(locator)
		}
	}
	for _, entry := range entries {
		if !entry.IsDir() || len(entry.Name()) != 2 {
			continue
		}
		singles, err := self.own.fileSystem.ReadDir(path.Join(gitPromisedDirectory, entry.Name()))
		if err != nil {
			return err
		}
		for _, single := range singles {
			oid, err := evsGitOidDecodeHex([]byte(entry.Name() + single.Name()))
			if err != nil {
				continue
			}
			locator, err := self.own.readSingle(oid)
			if err != nil {
				return err
			}
			if locator != nil {
				keep(locator)
			}
		}
	}
	if err := self.lent.write(locators); err != nil {
		return err
	}
	if err := self.own.Close(); err != nil {
		return err
	}
	gitRemoveAll(self.own.fileSystem, gitPromisedDirectory)
	return nil
}
