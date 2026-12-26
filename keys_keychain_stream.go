// The streaming codec for the existing sorted URKR file. A keychain keeps generation records in the
// same file as before and authenticates the whole file at unlock. An open instance needs just the
// offset and digest of each such record for later reads, including when rotation re-seals the file.
package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// A value's location in the authenticated plaintext, or in one private import Blob.
type keychainRecordPosition struct {
	offset int64
	size   int64
	digest [sha256.Size]byte
}

// A single Put or Delete, a namespace removal, or a set of ordered values staged together.
// Zero-length values have non-nil slices. No staged bytes become readable before the swap.
type keychainEdit struct {
	name         string
	value        []byte
	removePrefix string
	staged       map[string]keychainRecordPosition
	source       BlobSource
}

// Only GKM generation records have a signature and key for every entry of a potentially long ladder.
func indexedKeychainRecord(name string) bool {
	return strings.HasPrefix(name, "gkm/") && strings.Contains(name, "/gen/")
}

// Reads keychain.ur through its final authenticated chunk before publishing any record.
func (self *keychain) loadRecords() error {
	in, err := self.openSealed(keychainRecordsClass, keychainRecordsName)
	if err != nil {
		return err
	}
	defer in.Close()
	reader := &io.LimitedReader{R: in, N: keychainMaxByteCount + 1}
	read := func(b []byte) error {
		if _, err := io.ReadFull(reader, b); err != nil {
			return errors.Join(errKeychainRecordsFormat, err)
		}
		return nil
	}
	var header [len(keychainRecordsMagic) + 1 + 4]byte
	if err := read(header[:]); err != nil {
		return err
	}
	if string(header[:4]) != keychainRecordsMagic || header[4] != keychainRecordsVersion {
		return errKeychainRecordsFormat
	}
	records := map[string][]byte{}
	positions := map[string]keychainRecordPosition{}
	previous := ""
	for range binary.BigEndian.Uint32(header[5:]) {
		if err := read(header[:2]); err != nil {
			return err
		}
		size := int(binary.BigEndian.Uint16(header[:2]))
		if size == 0 || size > keychainNameMaxByteCount {
			return errKeychainRecordsFormat
		}
		raw := make([]byte, size)
		if err := read(raw); err != nil {
			return err
		}
		name := string(raw)
		if name <= previous {
			return errKeychainRecordsFormat
		}
		previous = name
		if err := read(header[:4]); err != nil {
			return err
		}
		length := int64(binary.BigEndian.Uint32(header[:4]))
		if length >= reader.N {
			return errKeychainRecordsFormat
		}
		if indexedKeychainRecord(name) {
			hash := sha256.New()
			offset := keychainMaxByteCount + 1 - reader.N
			if _, err := io.CopyN(hash, reader, length); err != nil {
				return errors.Join(errKeychainRecordsFormat, err)
			}
			positions[name] = keychainRecordPosition{offset: offset, size: length, digest: [sha256.Size]byte(hash.Sum(nil))}
			records[name] = nil
		} else {
			value := make([]byte, length)
			if err := read(value); err != nil {
				clear(value)
				return err
			}
			records[name] = value
		}
	}
	if n, err := reader.Read(header[:1]); n != 0 || err != io.EOF || reader.N == 0 {
		return errors.Join(errKeychainRecordsFormat, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return ErrSidecarStoreLocked
	}
	self.records, self.positions = records, positions
	return nil
}

// Positions a fresh reader on a record. A seekable backend can open the requested chunk directly.
// The seal still authenticates its index, path and header. Nonseekable media stream the prefix.
func seekKeychainValue(in io.ReadCloser, offset int64) error {
	if sealed, ok := in.(*sealedFileReader); ok {
		if seek, ok := sealed.in.(io.Seeker); ok && offset >= sealChunkByteCount {
			chunk := offset / sealChunkByteCount
			start := int64(len(sealed.reader.encodedHeader)) + chunk*(sealChunkByteCount+sealTagByteCount)
			if _, err := seek.Seek(start, io.SeekStart); err != nil {
				return err
			}
			sealed.reader.chunkIndex = uint64(chunk)
			offset %= sealChunkByteCount
		}
	}
	if _, err := io.CopyN(io.Discard, in, offset); err != nil {
		return errors.Join(errKeychainRecordsFormat, err)
	}
	return nil
}

// A copy of a record. The position and the file opened for it must belong to the same commit, which
// recordReadLock sees to: reads pass each other, and wait for a write just while it swaps the file.
// Nothing read stays here, so a later read sees the last write. A resident value never has to wait for disk.
func (self *keychain) getRecord(name string) ([]byte, error) {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return nil, ErrSidecarStoreLocked
	}
	value, ok := self.records[name]
	if !ok {
		self.stateLock.Unlock()
		return nil, ErrSidecarStoreAbsent
	}
	if value != nil {
		result := slices.Clone(value)
		self.stateLock.Unlock()
		return result, nil
	}
	self.stateLock.Unlock()
	self.recordReadLock.RLock()
	defer self.recordReadLock.RUnlock()
	self.stateLock.Lock()
	point, ok := self.positions[name]
	closed := self.closed
	self.stateLock.Unlock()
	if closed {
		return nil, ErrSidecarStoreLocked
	}
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	in, err := self.openSealed(keychainRecordsClass, keychainRecordsName)
	if err != nil {
		return nil, keychainReadFailure(err)
	}
	defer in.Close()
	// Read the authenticated record header as well. In particular, a zero-byte value
	// at a chunk boundary would otherwise succeed without authenticating any chunk.
	header := make([]byte, 2+len(name)+4)
	start := point.offset - int64(len(header))
	if start < 0 {
		return nil, errKeychainRecordsFormat
	}
	if err := seekKeychainValue(in, start); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(in, header); err != nil || int(binary.BigEndian.Uint16(header)) != len(name) ||
		string(header[2:2+len(name)]) != name || int64(binary.BigEndian.Uint32(header[2+len(name):])) != point.size {
		return nil, errors.Join(errKeychainRecordsFormat, err)
	}
	result := make([]byte, point.size)
	if _, err := io.ReadFull(in, result); err != nil || sha256.Sum256(result) != point.digest {
		clear(result)
		return nil, errors.Join(errKeychainRecordsFormat, err)
	}
	return result, nil
}

// A missing file after the index was authenticated is a failure, never a cache miss.
func keychainReadFailure(err error) error {
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return errKeychainRecordsFormat
	}
	return err
}

// keychain.ur's next file. Its Rename takes the keychain's recordReadLock, once the reads in flight have closed the
// file it replaces, and leaves it held until release, so no read pairs this file with the positions of the one before.
type keychainRecordsFile struct {
	SidecarStoreBackendFile
	recordReadLock *sync.RWMutex
	swapping       bool
}

// Swaps the file in with every read held off.
func (self *keychainRecordsFile) Rename(path string) error {
	self.recordReadLock.Lock()
	self.swapping = true
	return self.SidecarStoreBackendFile.Rename(path)
}

// Lets the reads go on, if Rename held them off.
func (self *keychainRecordsFile) release() {
	if self.swapping {
		self.swapping = false
		self.recordReadLock.Unlock()
	}
}

// Applies one logical edit to the existing file. persistLock orders it with other updates, while
// commitLock inside commitFile orders the swap with lock and re-seal. The index always follows the visible file,
// and no read of a record sees the one without the other (keychainRecordsFile).
func (self *keychain) commitRecords(edit keychainEdit) error {
	self.persistLock.Lock()
	defer self.persistLock.Unlock()
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return ErrSidecarStoreLocked
	}
	records, positions := self.records, self.positions
	self.stateLock.Unlock()

	// Only this writer can change the map. A close may still zero its values, so copy their
	// bytes under stateLock a chunk at a time. Never hold stateLock across a write.
	names := make([]string, 0, len(records)+len(edit.staged)+1)
	for name := range records {
		if name == edit.name || edit.removePrefix != "" && strings.HasPrefix(name, edit.removePrefix) {
			continue
		}
		if _, changed := edit.staged[name]; !changed {
			names = append(names, name)
		}
	}
	if edit.value != nil {
		names = append(names, edit.name)
	}
	for name := range edit.staged {
		names = append(names, name)
	}
	slices.Sort(names)
	writer, err := self.createSealed(keychainRecordsClass, keychainRecordsName)
	if err != nil {
		return err
	}
	defer writer.Close()
	file := &keychainRecordsFile{SidecarStoreBackendFile: writer.file, recordReadLock: &self.recordReadLock}
	writer.file = file
	defer file.release()
	next := make(map[string]keychainRecordPosition, len(positions)+len(edit.staged))
	header := append([]byte(keychainRecordsMagic), keychainRecordsVersion)
	header = binary.BigEndian.AppendUint32(header, uint32(len(names)))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	offset := int64(len(header))
	var previous io.ReadCloser
	var cursor int64
	scratch := blobTakeChunk()
	defer blobGiveChunk(scratch)
	for _, name := range names {
		point, staged := edit.staged[name]
		value := records[name]
		if name == edit.name {
			value = edit.value
		} else if !staged {
			point = positions[name]
		}
		if value != nil && !staged {
			point.size = int64(len(value))
		}
		offset += int64(2 + len(name) + 4)
		if len(name) == 0 || len(name) > keychainNameMaxByteCount || point.size < 0 || point.size > keychainMaxByteCount-offset {
			return fmt.Errorf("%w: keychain over its bound", ErrSidecarStoreFailed)
		}
		header = binary.BigEndian.AppendUint16(header[:0], uint16(len(name)))
		header = append(header, name...)
		header = binary.BigEndian.AppendUint32(header, uint32(point.size))
		if _, err := writer.Write(header); err != nil {
			return err
		}
		if staged || value == nil {
			var input io.Reader
			if staged {
				input = io.NewSectionReader(edit.source, point.offset, point.size)
			} else {
				if previous == nil {
					previous, err = self.openSealed(keychainRecordsClass, keychainRecordsName)
					if err != nil {
						return keychainReadFailure(err)
					}
					defer previous.Close()
				}
				if cursor > point.offset {
					return errKeychainRecordsFormat
				}
				if _, err := io.CopyN(io.Discard, previous, point.offset-cursor); err != nil {
					return errors.Join(errKeychainRecordsFormat, err)
				}
				input = previous
				cursor = point.offset + point.size
			}
			hash := sha256.New()
			if n, err := io.CopyBuffer(io.MultiWriter(writer, hash), io.LimitReader(input, point.size), scratch[:]); err != nil || n != point.size || [sha256.Size]byte(hash.Sum(nil)) != point.digest {
				return errors.Join(errKeychainRecordsFormat, err)
			}
			point.offset = offset
			next[name] = point
		} else {
			for remaining := value; len(remaining) > 0; {
				self.stateLock.Lock()
				n := copy(scratch[:], remaining)
				self.stateLock.Unlock()
				if _, err := writer.Write(scratch[:n]); err != nil {
					return err
				}
				remaining = remaining[n:]
			}
			if indexedKeychainRecord(name) {
				next[name] = keychainRecordPosition{offset: offset, size: point.size, digest: sha256.Sum256(value)}
			}
		}
		offset += point.size
	}
	if previous != nil {
		// every record it gave is copied: closed before the swap, since Windows replaces no file that is open
		previous.Close()
	}
	commitErr := writer.commitFile()
	if !writer.renamed {
		return commitErr
	}
	// A directory sync can fail after rename. Continue to report that failure, while
	// keeping lookups and retries aligned with the file now visible on this instance.
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.closed {
		if edit.removePrefix != "" {
			for name, value := range records {
				if strings.HasPrefix(name, edit.removePrefix) {
					clear(value)
					delete(records, name)
				}
			}
		}
		if edit.name != "" {
			clear(records[edit.name])
			if edit.value == nil {
				delete(records, edit.name)
			} else if indexedKeychainRecord(edit.name) {
				records[edit.name] = nil
				clear(edit.value)
			} else {
				records[edit.name] = edit.value
			}
		}
		for name := range edit.staged {
			clear(records[name])
			records[name] = nil
		}
		self.positions = next
	}
	return commitErr
}
