//go:build !sidecar_http && !sidecar_page && !ios_extension

// A local store's layout on disk, store format 1 (§11.13.1's backend and layout rows, D-EVS-72; owner decision 816). It
// freezes with evs's format 1 at M2 (D-PHASE-7): a Community network's store is its only copy, so no later release may
// leave it unreadable. testdata/store/format1 holds a store in this format, which every release must open (§22.10).
//
// A store's directory holds:
//
//	format      "ur store format 1\n", written before any object
//	lock        an empty file; the process that has the store open holds its lock
//	.tmp/       files being written, and the notes of writes in progress; emptied at each open
//	sequence    a control file: the push sequence's ceiling (§11.10)
//	migrate/    control files: the records of a running migration (§5.9)
//	<key>       one file for each object, at its key
//
// How a key is spelled in file names, part by part:
//
//   - a to z, 0 to 9, '.', '_' and '-' stand for themselves. Every disk can spell those.
//   - Any other byte is '%' and two lowercase hex digits.
//   - So is a dot that starts or ends a part, and the first letter of a name that Windows keeps for a device.
//
// Every key that evs and gkm write is spelled as itself, but for one kind. A gkm wrap's "s:<sidecar_id>" becomes
// "s%3a<sidecar_id>", because a Windows name can hold no colon (question storage-backend-key-file-names). A name spelled
// any other way, such as .DS_Store or NFS's .nfs0001, is no object's, and a walk skips it.
//
// An object's file is a header and then the object's bytes as evs stored them. Numbers are big-endian:
//
//	magic       4 bytes, "URSO"
//	version     2 bytes, 1
//	metadata    2 bytes, how many bytes of metadata follow the fixed part
//	modified    8 bytes, LastModified in Unix ms
//	body size   8 bytes
//	body hash   32 bytes, SHA-256 of the body; its lowercase hex is the object's ETag
//	metadata    for each key, ascending: 2 bytes of length and the key, then 2 bytes of length and the value
//	check       32 bytes, SHA-256 over "UR store 1 object", the key's length in 4 bytes, the key and the header so far
//
// The check ties a header to its key. So a file that ends up under another name, by a failing disk or a copy made by hand,
// reads as damaged and never as that other key's object. Control files have the same form, under their own names.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

var (
	// The store's format file names a format this release does not know, or none. Nothing in the store was changed.
	ErrStorageFormat = errors.New("storage: not a store this release can open")
	// A file in the store is not the object its name says: its header, its size or its bytes are wrong.
	ErrStorageDamaged = errors.New("storage: a damaged file")
	// A key no store holds: no family, an empty part, "." or "..", a part or a key too long, or one of the store's own
	// names.
	ErrStorageKey = errors.New("storage: not an object key")
)

// The store format this release reads and writes.
const storageFormatVersion = 1

// What the format file says before its version, and after.
const (
	storageFormatPrefix = "ur store format "
	storageFormatSuffix = "\n"
)

// The store's own names.
const (
	storageFormatName    = "format"
	storageLockName      = "lock"
	storageTempName      = ".tmp"
	storageSequenceName  = "sequence"
	storageMigrateName   = "migrate"
	storageMigratePrefix = storageMigrateName + "/"
)

// The names no key may start with.
var storageOwnNames = []string{storageFormatName, storageLockName, storageTempName, storageSequenceName, storageMigrateName}

// An object file's magic, version and check domain.
const (
	storageObjectMagic       = "URSO"
	storageObjectVersion     = 1
	storageObjectCheckDomain = "UR store 1 object"
)

// The header's fixed part and its check, as the file header lays them out.
const (
	storageHeaderFixedByteCount = 4 + 2 + 2 + 8 + 8 + sha256.Size
	storageHeaderCheckByteCount = sha256.Size
)

// The limits of the format: a deployment never changes one on one side alone.
type StorageFormatSettings struct {
	// The longest key, 1,024 bytes: S3's, and the hosted store's (§11.3). The deepest real key is 956.
	KeyMaxByteCount int
	// The longest part of a key as its file name spells it, 255 bytes: what ext4, xfs, btrfs, APFS and NTFS take.
	NameMaxByteCount int
	// The most metadata bytes a header holds: operator-core's BlobPutSettings.MetadataMaxByteCount, 2 KiB. That limit
	// counts each key with a prefix longer than a header's two lengths, so metadata it allows always fits.
	MetadataMaxByteCount int
	// The longest key a barrier takes, 128 bytes: sidecartest's barrier driver refuses a longer one.
	BarrierKeyMaxByteCount int
}

// Format 1's limits, a fresh value each call.
func DefaultStorageFormatSettings() *StorageFormatSettings {
	return &StorageFormatSettings{
		KeyMaxByteCount:        1024,
		NameMaxByteCount:       255,
		MetadataMaxByteCount:   operator.DefaultBlobPutSettings().MetadataMaxByteCount,
		BarrierKeyMaxByteCount: 128,
	}
}

// The longest header.
func (self *StorageFormatSettings) headerMaxByteCount() int {
	return storageHeaderFixedByteCount + self.MetadataMaxByteCount + storageHeaderCheckByteCount
}

// The format file's content for a version.
func storageFormatContent(version int) string {
	return storageFormatPrefix + strconv.Itoa(version) + storageFormatSuffix
}

// The version a format file names, or ErrStorageFormat for one that names none.
func parseStorageFormat(content []byte) (int, error) {
	text, prefixed := strings.CutPrefix(string(content), storageFormatPrefix)
	text, suffixed := strings.CutSuffix(text, storageFormatSuffix)
	version, err := strconv.Atoi(text)
	if !prefixed || !suffixed || err != nil || storageFormatContent(version) != string(content) {
		return 0, fmt.Errorf("%w: its format file says none", ErrStorageFormat)
	}
	return version, nil
}

// Whether a byte stands for itself in a file name anywhere in a part, dots aside.
func storageNameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_' || c == '-' || c == '.'
}

// Whether Windows keeps a part for a device: con, prn, aux, nul, com0 to com9 and lpt0 to lpt9, with any extension.
// Capitals never stand for themselves, so only the lowercase spellings matter.
func storageDeviceName(part string) bool {
	base, _, _ := strings.Cut(part, ".")
	switch base {
	case "con", "prn", "aux", "nul":
		return true
	}
	return len(base) == 4 && (base[:3] == "com" || base[:3] == "lpt") && '0' <= base[3] && base[3] <= '9'
}

// The file name of one part of a key: see the file header.
func storagePartName(part string) string {
	device := storageDeviceName(part)
	plain := !device
	for i := 0; i < len(part) && plain; i += 1 {
		edgeDot := part[i] == '.' && (i == 0 || i == len(part)-1)
		plain = storageNameByte(part[i]) && !edgeDot
	}
	if plain {
		return part
	}
	var name strings.Builder
	for i := 0; i < len(part); i += 1 {
		c := part[i]
		edgeDot := c == '.' && (i == 0 || i == len(part)-1)
		if storageNameByte(c) && !edgeDot && !(device && i == 0) {
			name.WriteByte(c)
			continue
		}
		name.WriteByte('%')
		name.WriteString(hex.EncodeToString([]byte{c}))
	}
	return name.String()
}

// The part of a key a file name spells, false for a name no key has: a file the store never wrote.
func parseStoragePartName(name string) (string, bool) {
	part := name
	if strings.IndexByte(name, '%') != -1 {
		decoded := make([]byte, 0, len(name))
		for i := 0; i < len(name); i += 1 {
			if name[i] != '%' {
				decoded = append(decoded, name[i])
				continue
			}
			if len(name) < i+3 {
				return "", false
			}
			c, err := hex.DecodeString(name[i+1 : i+3])
			if err != nil {
				return "", false
			}
			decoded = append(decoded, c[0])
			i += 2
		}
		part = string(decoded)
	}
	// one spelling a part: anything else is not the store's
	if part == "" || strings.IndexByte(part, '/') != -1 || storagePartName(part) != name {
		return "", false
	}
	return part, true
}

// The file a key's object is in, relative to the store, or ErrStorageKey.
func storageKeyPath(key string, settings *StorageFormatSettings) (string, error) {
	if settings.KeyMaxByteCount < len(key) {
		return "", fmt.Errorf("%w: %d bytes", ErrStorageKey, len(key))
	}
	parts := strings.Split(key, "/")
	if len(parts) < 2 {
		return "", fmt.Errorf("%w: no family", ErrStorageKey)
	}
	if slices.Contains(storageOwnNames, parts[0]) {
		return "", fmt.Errorf("%w: the store's own name", ErrStorageKey)
	}
	path, ok := storagePartsPath(parts, settings)
	if !ok {
		return "", fmt.Errorf("%w: a part no file name spells", ErrStorageKey)
	}
	return path, nil
}

// The path that spells parts, false where one is empty, "." or "..", or too long.
func storagePartsPath(parts []string, settings *StorageFormatSettings) (string, bool) {
	var path strings.Builder
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		name := storagePartName(part)
		if settings.NameMaxByteCount < len(name) {
			return "", false
		}
		if 0 < i {
			path.WriteByte('/')
		}
		path.WriteString(name)
	}
	return path.String(), true
}

// A control file's path: "sequence", or migrate/ and one part, anything else ErrStorageKey.
func storageControlPath(name string, settings *StorageFormatSettings) (string, error) {
	if name == storageSequenceName {
		return name, nil
	}
	record, ok := strings.CutPrefix(name, storageMigratePrefix)
	if !ok || strings.IndexByte(record, '/') != -1 {
		return "", fmt.Errorf("%w: not a control file", ErrStorageKey)
	}
	path, ok := storagePartsPath([]string{record}, settings)
	if !ok {
		return "", fmt.Errorf("%w: not a control file", ErrStorageKey)
	}
	return storageMigratePrefix + path, nil
}

// The directory a path's file is in, "." for the store's own.
func storagePathDirectory(path string) string {
	slash := strings.LastIndexByte(path, '/')
	if slash < 0 {
		return "."
	}
	return path[:slash]
}

// What a header says of its object.
type storageObjectHeader struct {
	// in whole ms
	lastModified  time.Time
	bodyByteCount int64
	bodySha256    [sha256.Size]byte
	metadata      map[string]string
}

// The object's ETag.
func (self *storageObjectHeader) etag() string {
	return hex.EncodeToString(self.bodySha256[:])
}

// What Head and Get say of the object.
func (self *storageObjectHeader) info(key string) BlobInfo {
	return BlobInfo{
		Key:          key,
		ByteCount:    self.bodyByteCount,
		Etag:         self.etag(),
		LastModified: self.lastModified,
		Metadata:     maps.Clone(self.metadata),
	}
}

// The header's bytes, which carry key's check.
func (self *storageObjectHeader) encode(key string, settings *StorageFormatSettings) ([]byte, error) {
	header := make([]byte, storageHeaderFixedByteCount, storageHeaderFixedByteCount+storageHeaderCheckByteCount)
	copy(header, storageObjectMagic)
	binary.BigEndian.PutUint16(header[4:], storageObjectVersion)
	binary.BigEndian.PutUint64(header[8:], uint64(max(0, self.lastModified.UnixMilli())))
	binary.BigEndian.PutUint64(header[16:], uint64(self.bodyByteCount))
	copy(header[24:], self.bodySha256[:])
	for _, name := range slices.Sorted(maps.Keys(self.metadata)) {
		header = storageAppendText(header, name)
		header = storageAppendText(header, self.metadata[name])
	}
	metadataByteCount := len(header) - storageHeaderFixedByteCount
	if settings.MetadataMaxByteCount < metadataByteCount {
		return nil, fmt.Errorf("%w: %d bytes of metadata", ErrBlobPutOptions, metadataByteCount)
	}
	binary.BigEndian.PutUint16(header[6:], uint16(metadataByteCount))
	check := storageHeaderCheck(key, header)
	return append(header, check[:]...), nil
}

// How many bytes the header takes, whatever it says: what a stream leaves for it before it is known.
func storageHeaderByteCount(metadata map[string]string) int {
	byteCount := storageHeaderFixedByteCount + storageHeaderCheckByteCount
	for name, value := range metadata {
		byteCount += 2 + len(name) + 2 + len(value)
	}
	return byteCount
}

// Appends a length and the text.
func storageAppendText(header []byte, text string) []byte {
	header = binary.BigEndian.AppendUint16(header, uint16(len(text)))
	return append(header, text...)
}

// What binds a header's bytes to its key.
func storageHeaderCheck(key string, header []byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(storageObjectCheckDomain))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(key))))
	hash.Write([]byte(key))
	hash.Write(header)
	return [sha256.Size]byte(hash.Sum(nil))
}

// The header a file begins with, and its length, from the file's first bytes and its whole size. ErrStorageDamaged for
// anything but key's own object in this format.
func parseStorageHeader(key string, start []byte, fileByteCount int64, settings *StorageFormatSettings) (*storageObjectHeader, int, error) {
	damaged := func(what string) (*storageObjectHeader, int, error) {
		return nil, 0, fmt.Errorf("%w: %s", ErrStorageDamaged, what)
	}
	if len(start) < storageHeaderFixedByteCount+storageHeaderCheckByteCount || string(start[:4]) != storageObjectMagic {
		return damaged("no object header")
	}
	if version := binary.BigEndian.Uint16(start[4:]); version != storageObjectVersion {
		return damaged(fmt.Sprintf("header version %d", version))
	}
	metadataByteCount := int(binary.BigEndian.Uint16(start[6:]))
	if settings.MetadataMaxByteCount < metadataByteCount {
		return damaged("too much metadata")
	}
	checkedByteCount := storageHeaderFixedByteCount + metadataByteCount
	headerByteCount := checkedByteCount + storageHeaderCheckByteCount
	if len(start) < headerByteCount {
		return damaged("a short header")
	}
	if storageHeaderCheck(key, start[:checkedByteCount]) != [sha256.Size]byte(start[checkedByteCount:headerByteCount]) {
		return damaged("a header of another object")
	}
	modifiedMs := binary.BigEndian.Uint64(start[8:])
	bodyByteCount := binary.BigEndian.Uint64(start[16:])
	if modifiedMs>>63 != 0 || bodyByteCount>>63 != 0 {
		return damaged("a time or a size out of range")
	}
	header := &storageObjectHeader{
		lastModified:  time.UnixMilli(int64(modifiedMs)).UTC(),
		bodyByteCount: int64(bodyByteCount),
		bodySha256:    [sha256.Size]byte(start[24:]),
	}
	if int64(headerByteCount)+header.bodyByteCount != fileByteCount {
		return damaged("a body of another size")
	}
	metadata := start[storageHeaderFixedByteCount:checkedByteCount]
	lastName := ""
	for 0 < len(metadata) {
		var name, value string
		var ok bool
		if name, metadata, ok = storageCutText(metadata); !ok {
			return damaged("cut metadata")
		}
		if value, metadata, ok = storageCutText(metadata); !ok {
			return damaged("cut metadata")
		}
		if name <= lastName {
			return damaged("metadata out of order")
		}
		lastName = name
		if header.metadata == nil {
			header.metadata = map[string]string{}
		}
		header.metadata[name] = value
	}
	return header, headerByteCount, nil
}

// A length and its text off the front, false where the bytes run out.
func storageCutText(rest []byte) (string, []byte, bool) {
	if len(rest) < 2 {
		return "", nil, false
	}
	byteCount := int(binary.BigEndian.Uint16(rest))
	if len(rest) < 2+byteCount {
		return "", nil, false
	}
	return string(rest[2 : 2+byteCount]), rest[2+byteCount:], true
}

// The key a barrier takes for an object (§22.8): the object's key with '/' as ':', which is opaque as every key is, or,
// where that is longer than a barrier's key may be or holds a byte one may not, the family and the first 32 hex digits
// of the key's SHA-256. A schedule names an object's barrier by it. settings may be nil for the defaults.
func StorageBarrierKey(key string, settings *StorageFormatSettings) string {
	if settings == nil {
		settings = DefaultStorageFormatSettings()
	}
	barrierKey := strings.ReplaceAll(key, "/", ":")
	if len(barrierKey) <= settings.BarrierKeyMaxByteCount && storageBarrierText(barrierKey) {
		return barrierKey
	}
	family, _, _ := strings.Cut(key, "/")
	if settings.BarrierKeyMaxByteCount/2 < len(family) || !storageBarrierText(family) {
		family = "key"
	}
	sum := sha256.Sum256([]byte(key))
	return family + ":" + hex.EncodeToString(sum[:16])
}

// Whether a barrier's key may hold every byte of text.
func storageBarrierText(text string) bool {
	for i := 0; i < len(text); i += 1 {
		c := text[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("_:=+.-", c) != -1) {
			return false
		}
	}
	return text != ""
}
