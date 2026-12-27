// The config heads a device keeps over a restart (D-MCP-36, R-HARN-13; owner decision 816). A network's policy is in the
// head its newest base names, and EvsConfigHeadReader reads a head by replaying the config repo's log, which on
// Community is in the store of a holder that may be off. authlog/ lets a device that starts again then stand on the log
// it kept (§7.9's retain row); this keeps the other half, the head, without which nothing on the device can be judged by
// the network's policy, an agent's read of the device's own copy included.
//
//	kept     each head asked for by a base's name, once the reader has verified it, in the device's sealed store: the
//	         newest KeptHeadCount, streamed from the files' blobs, so none is held whole in memory (owner decision 815).
//	         A tip read to be shown or edited is not kept, since no base may ever name it
//	answers  only where the store's holder is away (ErrEvsHolderOffline), and only the exact version and chain value
//	         asked for in the same config repo: C_v fixes every push below it, so the answer is the one a replay would
//	         give. A reader that starts at an anchor holds nothing it verified, and is not answered from here
//	refused  a copy that does not read whole, as one never kept: the read then says what the store's absence says
//
// A copy that could not be written costs the next restart alone, so the read it follows still answers.

package sidecar

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
)

const (
	// The directory of the evs client's store the copies are in, and the first bytes of each.
	evsConfigKeptHeadDirectory = "config-heads"
	evsConfigKeptHeadFormat    = "UR config head 1\n"
)

// What a kept head starts with, after its format: what it is the head of, and how many files follow.
type evsConfigKeptHeadHeader struct {
	RepoId              [16]byte
	Version             uint64
	Chain               [sha256.Size]byte
	AnonymousEuSignerId [16]byte
	FileCount           uint32
}

// What each file starts with, before its path and its bytes.
type evsConfigKeptFileHeader struct {
	PathByteCount uint16
	ByteCount     int64
}

// The copy's name, which sorts by version.
func evsConfigKeptHeadName(version uint64, chain [sha256.Size]byte) string {
	return fmt.Sprintf("%020d-%x", version, chain[:8])
}

// The store the copies are in.
func (self *EvsConfigHeadReader) keptHeadStore() (SidecarStore, error) {
	return self.repo.client.args.Store.Directory(evsConfigKeptHeadDirectory, "")
}

// Keeps head, which this reader verified at version with chain, for a restart with the store away. A version below the
// newest kept since this reader began is a look back, and is not.
func (self *EvsConfigHeadReader) keepHead(version uint64, chain [sha256.Size]byte, head *ConfigHead) {
	if !self.keepHeads || self.settings.KeptHeadCount <= 0 {
		return
	}
	self.keptLock.Lock()
	defer self.keptLock.Unlock()
	if version < self.keptVersion || version == self.keptVersion && chain == self.keptChain {
		return
	}
	if err := self.writeKeptHead(version, chain, head); err != nil {
		self.repo.client.log.Warningf("[evs]the config head at version %d is not kept for a restart: %v", version, err)
		return
	}
	self.keptVersion, self.keptChain = version, chain
}

// Writes the copy, unless a start before this one did, and removes the oldest past KeptHeadCount.
func (self *EvsConfigHeadReader) writeKeptHead(version uint64, chain [sha256.Size]byte, head *ConfigHead) error {
	store, err := self.keptHeadStore()
	if err != nil {
		return err
	}
	entries, err := store.List("")
	if err != nil {
		return err
	}
	name := evsConfigKeptHeadName(version, chain)
	others, newerCount := []string{}, 0
	for _, entry := range entries {
		if entry.Name != name {
			others = append(others, entry.Name)
		}
		if name < entry.Name {
			newerCount++
		}
	}
	if self.settings.KeptHeadCount <= newerCount {
		// a look back, by a reader that began after those were kept
		return nil
	}
	if len(others) == len(entries) {
		if err := self.writeKeptHeadFile(store, name, version, chain, head); err != nil {
			return err
		}
	}
	for len(others) != 0 && self.settings.KeptHeadCount <= len(others) {
		if err := store.Remove(others[0]); err != nil {
			return err
		}
		others = others[1:]
	}
	return nil
}

// One copy, whole or not at all.
func (self *EvsConfigHeadReader) writeKeptHeadFile(store SidecarStore, name string, version uint64, chain [sha256.Size]byte, head *ConfigHead) error {
	file, err := store.Create(name)
	if err != nil {
		return err
	}
	defer file.Close()
	out := bufio.NewWriter(file)
	if _, err := out.WriteString(evsConfigKeptHeadFormat); err != nil {
		return err
	}
	if err := binary.Write(out, binary.BigEndian, &evsConfigKeptHeadHeader{
		RepoId: self.repo.repoId, Version: version, Chain: chain,
		AnonymousEuSignerId: head.anonymousEuSignerId, FileCount: uint32(len(head.files)),
	}); err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(head.files)) {
		if err := writeEvsConfigKeptFile(out, path, head.files[path]); err != nil {
			return err
		}
	}
	if err := out.Flush(); err != nil {
		return err
	}
	return file.Commit()
}

// One file of a copy.
func writeEvsConfigKeptFile(out io.Writer, path string, file *configHeadFile) error {
	if math.MaxUint16 < len(path) {
		return fmt.Errorf("%w: a path of %d bytes", ErrConfigHeadMalformed, len(path))
	}
	if err := binary.Write(out, binary.BigEndian, &evsConfigKeptFileHeader{PathByteCount: uint16(len(path)), ByteCount: file.size}); err != nil {
		return err
	}
	if _, err := io.WriteString(out, path); err != nil {
		return err
	}
	content, err := file.open()
	if err != nil {
		return err
	}
	defer content.Close()
	count, err := io.Copy(out, content)
	if err == nil && count != file.size {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// The head kept at version with chain. ErrSidecarStoreAbsent for none.
func (self *EvsConfigHeadReader) readKeptHead(version uint64, chain [sha256.Size]byte) (*ConfigHead, error) {
	if !self.keepHeads {
		return nil, ErrSidecarStoreAbsent
	}
	store, err := self.keptHeadStore()
	if err != nil {
		return nil, err
	}
	kept, err := store.Open(evsConfigKeptHeadName(version, chain))
	if err != nil {
		return nil, err
	}
	defer kept.Close()
	in := bufio.NewReader(kept)
	format := make([]byte, len(evsConfigKeptHeadFormat))
	if _, err := io.ReadFull(in, format); err != nil {
		return nil, err
	}
	header := &evsConfigKeptHeadHeader{}
	if err := binary.Read(in, binary.BigEndian, header); err != nil {
		return nil, err
	}
	if string(format) != evsConfigKeptHeadFormat || Id(header.RepoId) != self.repo.repoId || header.Version != version || header.Chain != chain {
		return nil, fmt.Errorf("%w: a kept config head of another name", ErrSidecarStoreFailed)
	}
	if self.settings.HeadMaxFileCount < int(header.FileCount) {
		return nil, fmt.Errorf("%w: a kept config head of %d files", ErrSidecarStoreFailed, header.FileCount)
	}
	files, room := map[string]*configHeadFile{}, self.settings.HeadMaxByteCount
	for range header.FileCount {
		path, file, err := self.readKeptFile(in, room)
		if err != nil {
			return nil, err
		}
		files[path] = file
		room -= file.size
	}
	// the store vouches for the last chunk only once its end is read
	if _, err := in.ReadByte(); err == nil {
		return nil, fmt.Errorf("%w: bytes after a kept config head", ErrSidecarStoreFailed)
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	head, err := newConfigHead(files, nil)
	if err != nil {
		return nil, err
	}
	head.anonymousEuSignerId = header.AnonymousEuSignerId
	return head, nil
}

// The next file of a copy, into a blob of its own as a file read from evs is, and its path.
func (self *EvsConfigHeadReader) readKeptFile(in io.Reader, room int64) (string, *configHeadFile, error) {
	header := &evsConfigKeptFileHeader{}
	if err := binary.Read(in, binary.BigEndian, header); err != nil {
		return "", nil, err
	}
	if header.ByteCount < 0 || room < header.ByteCount {
		return "", nil, fmt.Errorf("%w: a kept config head's file of %d bytes", ErrSidecarStoreFailed, header.ByteCount)
	}
	path := make([]byte, header.PathByteCount)
	if _, err := io.ReadFull(in, path); err != nil {
		return "", nil, err
	}
	digest := sha256.New()
	blob, err := CopyToBlob(self.repo.client.args.Store, NewBlobBudget(0), io.TeeReader(io.LimitReader(in, header.ByteCount), digest), -1)
	if err != nil {
		return "", nil, err
	}
	file := newConfigHeadBlobFile(blob, [sha256.Size]byte(digest.Sum(nil)))
	if file.size != header.ByteCount {
		return "", nil, io.ErrUnexpectedEOF
	}
	return string(path), file, nil
}
