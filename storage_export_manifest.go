//go:build !sidecar_http && !ios_extension

// A store export's layout and manifest (D-EVS-79; §11.13.1's export and import; protocol/EVS-FORMAT.md's local stores
// chapter; question storage-plan-manifest-shape, QD-1553), format 1, which freezes with evs's format 1 at M2
// (D-PHASE-7):
//
//	<dir>/ur-store-<network_id>-<export_id>/
//	  <key>      each object's own bytes as the store holds them, sealed by its writer, at its key: each part of the
//	             key spelled as the store spells it (storage_format.go's storageKeyPath), so every key has one name on
//	             any file system and every name one key. Both ids are in their 36-character form
//	  objects    the object list: one line an object, "<key> <size> <sha256>\n", the key as stored, the size in decimal
//	             with no leading zero, the SHA-256 in lowercase hex, single spaces, sorted by the key's bytes, each key
//	             once. An index entry with a state (EvsEntryStateMetadataKey) has it after the hash, " <state>": the
//	             one metadata an export carries. A line is read from its end, so a key may hold a space; one holding a
//	             line feed is refused
//	  manifest   the Signed EvsStoreManifest (SIGNED_EVS_STORE_MANIFEST, purpose store-export) by the exporting device,
//	             written last: format 1, network_id, the Genesis's SHA-256, the export id, the time, the log's tip,
//	             every repo by repo_id with each ref's (version, C_v) by ref_id, and the list's SHA-256 and line count
//
// Every object key holds a '/' and starts with a family, so the top-level objects and manifest collide with no object.
//
// Both directions stream: the writer hashes each line as it writes it and the reader as it reads it, holding one line
// at a time (LineMaxByteCount). An object's stamp and other metadata are the holder's, and no part of an export: the
// list is what the store routes list, and a restore writes each object as the list names it (storage_import.go).

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The manifest's format this build writes and reads.
const StorageExportManifestFormat = 1

// The purpose an export's manifest is signed under.
const StorageExportManifestPurpose = "store-export"

// The names of an export: its directory's prefix, and the two files beside its objects.
const (
	StorageExportDirectoryPrefix = "ur-store-"
	StorageExportListName        = "objects"
	StorageExportManifestName    = "manifest"
)

// An export that is not whole, not this network's, not signed by a device its own log admits, or not of a format this
// build reads: refused before any write (code STORAGE_EXPORT_INVALID).
var ErrStorageExportInvalid = errors.New("storage: the export is not whole or not this network's")

// An export's limits.
type StorageExportSettings struct {
	// The store's keys a page of the snapshot reads: 256.
	PageCount int
	// What a copy holds of an object at a time: 64 KiB.
	CopyByteCount int
	// The longest manifest: 1 MiB, every repo and ref of a store. A store with more refs than that holds has no
	// format-1 export.
	ManifestMaxByteCount int
	// The longest line of the object list: 2 KiB, past the longest key with its size and SHA-256.
	LineMaxByteCount int
	// The longest repo/ or head/ object the manifest's repos are read from: 64 KiB.
	HeadMaxByteCount int
	// The longest index entry with a state, which a restore holds whole to write both at once: 512 KiB, §11.8's bound
	// on an entry.
	EntryMaxByteCount int
	// The names a resumed export removes in one pass over its folder: 256.
	StaleCount int
	// The pages of another device's store kept while its export reads them (storage_export_remote.go): 8, each of at
	// most a holder's page of 1,000 keys with their sizes and hashes.
	RemotePageCount int
	// How long one object may take to come from the device that holds the store, over whatever link reaches it: 10 min.
	RemoteObjectTimeout time.Duration
}

// The defaults, a fresh value each call.
func DefaultStorageExportSettings() *StorageExportSettings {
	return &StorageExportSettings{
		PageCount:            256,
		CopyByteCount:        64 * 1024,
		ManifestMaxByteCount: 1024 * 1024,
		LineMaxByteCount:     2 * 1024,
		HeadMaxByteCount:     64 * 1024,
		EntryMaxByteCount:    512 * 1024,
		StaleCount:           256,
		RemotePageCount:      8,
		RemoteObjectTimeout:  10 * time.Minute,
	}
}

// settings, or the defaults for nil and for each value out of range.
func storageExportSettingsOrDefault(settings *StorageExportSettings) *StorageExportSettings {
	defaults := DefaultStorageExportSettings()
	if settings == nil {
		return defaults
	}
	copied := *settings
	if copied.PageCount <= 0 {
		copied.PageCount = defaults.PageCount
	}
	if copied.CopyByteCount <= 0 {
		copied.CopyByteCount = defaults.CopyByteCount
	}
	if copied.ManifestMaxByteCount <= 0 {
		copied.ManifestMaxByteCount = defaults.ManifestMaxByteCount
	}
	if copied.LineMaxByteCount <= 0 {
		copied.LineMaxByteCount = defaults.LineMaxByteCount
	}
	if copied.HeadMaxByteCount <= 0 {
		copied.HeadMaxByteCount = defaults.HeadMaxByteCount
	}
	if copied.EntryMaxByteCount <= 0 {
		copied.EntryMaxByteCount = defaults.EntryMaxByteCount
	}
	if copied.StaleCount <= 0 {
		copied.StaleCount = defaults.StaleCount
	}
	if copied.RemotePageCount <= 0 {
		copied.RemotePageCount = defaults.RemotePageCount
	}
	if copied.RemoteObjectTimeout <= 0 {
		copied.RemoteObjectTimeout = defaults.RemoteObjectTimeout
	}
	return &copied
}

// ur-store-<network_id>-<export_id>.
func StorageExportDirectoryName(networkId Id, exportId Id) string {
	return StorageExportDirectoryPrefix + networkId.String() + "-" + exportId.String()
}

// The network and export a directory's name spells, false for any other name.
func ParseStorageExportDirectoryName(name string) (networkId Id, exportId Id, ok bool) {
	ids, found := strings.CutPrefix(name, StorageExportDirectoryPrefix)
	// two ids of 36 characters with a '-' between
	if !found || len(ids) != 73 || ids[36] != '-' {
		return Id{}, Id{}, false
	}
	networkId, networkErr := ParseId(ids[:36])
	exportId, exportErr := ParseId(ids[37:])
	if networkErr != nil || exportErr != nil || StorageExportDirectoryName(networkId, exportId) != name {
		return Id{}, Id{}, false
	}
	return networkId, exportId, true
}

// The name of key's object in an export's directory, or ErrStorageKey: for a key no store holds, and for one whose
// family would take the list's or the manifest's name, which no family of evs's, gkm's or the log's does.
func storageExportObjectName(directory string, key string) (string, error) {
	if !EvsStoreObjectExportable(key) {
		return "", fmt.Errorf("%w: private migration object", ErrStorageKey)
	}
	path, err := storageKeyPath(key, DefaultStorageFormatSettings())
	if err != nil {
		return "", err
	}
	if family, _, _ := strings.Cut(path, "/"); family == StorageExportListName || family == StorageExportManifestName {
		return "", fmt.Errorf("%w: the family %s is an export's own name", ErrStorageKey, family)
	}
	return directory + "/" + path, nil
}

// The key an object's name in an export's directory spells, false for a name no key has.
func storageExportObjectKey(directory string, name string) (string, bool) {
	path, found := strings.CutPrefix(name, directory+"/")
	if !found {
		return "", false
	}
	names := strings.Split(path, "/")
	parts := make([]string, len(names))
	for i, part := range names {
		var ok bool
		if parts[i], ok = parseStoragePartName(part); !ok {
			return "", false
		}
	}
	key := strings.Join(parts, "/")
	if spelled, err := storageKeyPath(key, DefaultStorageFormatSettings()); err != nil || spelled != path {
		return "", false
	}
	return key, true
}

// An object's line of the list, its line feed included.
func StorageExportListLine(object *StorageObject) (string, error) {
	if !EvsStoreObjectExportable(object.Key) {
		return "", fmt.Errorf("%w: private migration object", ErrStorageExportInvalid)
	}
	if _, err := storageKeyPath(object.Key, DefaultStorageFormatSettings()); err != nil {
		return "", err
	}
	if strings.IndexByte(object.Key, '\n') != -1 {
		return "", fmt.Errorf("%w: a line feed, which no list line holds", ErrStorageKey)
	}
	if object.ByteCount < 0 || len(object.Sha256) != sha256.Size {
		return "", fmt.Errorf("%w: %s has no size or no SHA-256", ErrStorageExportInvalid, object.Key)
	}
	line := object.Key + " " + strconv.FormatInt(object.ByteCount, 10) + " " + hex.EncodeToString(object.Sha256)
	if object.EntryState != "" {
		if _, ok := ParseEvsEntryStateValue(object.EntryState); !ok || !strings.HasPrefix(object.Key, storageExportEntryKeyPrefix) {
			return "", fmt.Errorf("%w: %s has the state %q", ErrStorageExportInvalid, object.Key, object.EntryState)
		}
		line += " " + object.EntryState
	}
	return line + "\n", nil
}

// The object a line of the list names, the line without its line feed. One spelling a line: anything else is refused.
func ParseStorageExportListLine(line string) (*StorageObject, error) {
	invalid := func(what string) (*StorageObject, error) {
		return nil, fmt.Errorf("%w: a list line with %s", ErrStorageExportInvalid, what)
	}
	entryState := ""
	if stateAt := strings.LastIndexByte(line, ' '); 0 <= stateAt {
		// no SHA-256 spells a state, so a line's last field says which it is
		if _, ok := ParseEvsEntryStateValue(line[stateAt+1:]); ok {
			line, entryState = line[:stateAt], line[stateAt+1:]
		}
	}
	shaAt := strings.LastIndexByte(line, ' ')
	if shaAt < 0 {
		return invalid("no fields")
	}
	sizeAt := strings.LastIndexByte(line[:shaAt], ' ')
	if sizeAt < 0 {
		return invalid("no size")
	}
	key, size, sha := line[:sizeAt], line[sizeAt+1:shaAt], line[shaAt+1:]
	objectSha256, err := hex.DecodeString(sha)
	if err != nil || len(objectSha256) != sha256.Size || hex.EncodeToString(objectSha256) != sha {
		return invalid("no SHA-256")
	}
	byteCount, err := strconv.ParseInt(size, 10, 64)
	if err != nil || byteCount < 0 || strconv.FormatInt(byteCount, 10) != size {
		return invalid("no size")
	}
	if _, err := storageKeyPath(key, DefaultStorageFormatSettings()); err != nil || strings.IndexByte(key, '\n') != -1 || !EvsStoreObjectExportable(key) {
		return invalid("no object key")
	}
	if entryState != "" && !strings.HasPrefix(key, storageExportEntryKeyPrefix) {
		return invalid("a state for an object that is no index entry")
	}
	return &StorageObject{Key: key, ByteCount: byteCount, Sha256: objectSha256, EntryState: entryState}, nil
}

// Writes an export's object list, hashing it as it goes.
type StorageExportListWriter struct {
	writer io.Writer
	hash   hash.Hash
	count  uint64
	last   string
}

// A list written to writer.
func NewStorageExportListWriter(writer io.Writer) *StorageExportListWriter {
	return &StorageExportListWriter{writer: writer, hash: sha256.New()}
}

// Adds object's line. Keys come in ascending order, each once.
func (self *StorageExportListWriter) Add(object *StorageObject) error {
	line, err := StorageExportListLine(object)
	if err != nil {
		return err
	}
	if 0 < self.count && object.Key <= self.last {
		return fmt.Errorf("%w: %s after %s", ErrStorageExportInvalid, object.Key, self.last)
	}
	if _, err := io.WriteString(self.writer, line); err != nil {
		return err
	}
	self.hash.Write([]byte(line))
	self.count += 1
	self.last = object.Key
	return nil
}

// The SHA-256 of the list's bytes so far and its lines.
func (self *StorageExportListWriter) Sum() ([]byte, uint64) {
	return self.hash.Sum(nil), self.count
}

// Reads an export's object list a line at a time, hashing it as it goes.
type StorageExportListReader struct {
	reader *bufio.Reader
	hash   hash.Hash
	count  uint64
	last   string
}

// A list read from reader, whose longest line is settings' (nil for the defaults).
func NewStorageExportListReader(reader io.Reader, settings *StorageExportSettings) *StorageExportListReader {
	settings = storageExportSettingsOrDefault(settings)
	return &StorageExportListReader{reader: bufio.NewReaderSize(reader, settings.LineMaxByteCount), hash: sha256.New()}
}

// The next object, io.EOF after the last. A line too long, cut short, out of order or not one spelling of an object is
// ErrStorageExportInvalid.
func (self *StorageExportListReader) Next() (*StorageObject, error) {
	line, err := self.reader.ReadSlice('\n')
	switch {
	case err == nil:
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, fmt.Errorf("%w: a list line too long", ErrStorageExportInvalid)
	case err == io.EOF && len(line) == 0:
		return nil, io.EOF
	case err == io.EOF:
		return nil, fmt.Errorf("%w: a list cut short", ErrStorageExportInvalid)
	default:
		return nil, err
	}
	object, err := ParseStorageExportListLine(string(line[:len(line)-1]))
	if err != nil {
		return nil, err
	}
	if 0 < self.count && object.Key <= self.last {
		return nil, fmt.Errorf("%w: a list out of order", ErrStorageExportInvalid)
	}
	self.hash.Write(line)
	self.count += 1
	self.last = object.Key
	return object, nil
}

// Whether the list read whole is the one the manifest names.
func (self *StorageExportListReader) Check(manifest *protocol.EvsStoreManifest) error {
	if self.count != manifest.GetObjectCount() || !bytes.Equal(self.hash.Sum(nil), manifest.GetObjectsSha256()) {
		return fmt.Errorf("%w: the object list is not the one the manifest signs", ErrStorageExportInvalid)
	}
	return nil
}

// The manifest's body, deterministic.
func MarshalStorageExportManifest(manifest *protocol.EvsStoreManifest) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(manifest)
}

// The Signed manifest and its body from the manifest file's bytes: its type, format and fields checked, its signature
// not (VerifyStorageExportManifest).
func ParseStorageExportManifest(signedBytes []byte) (*bridge.Signed, *protocol.EvsStoreManifest, error) {
	invalid := func(what string) (*bridge.Signed, *protocol.EvsStoreManifest, error) {
		return nil, nil, fmt.Errorf("%w: a manifest %s", ErrStorageExportInvalid, what)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return invalid("that is no Signed")
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_EVS_STORE_MANIFEST {
		return invalid("of another type")
	}
	if _, err := IdFromBytes(signed.GetSignerId()); err != nil {
		return invalid("with no signer")
	}
	manifest := &protocol.EvsStoreManifest{}
	if err := proto.Unmarshal(signed.GetBody(), manifest); err != nil {
		return invalid("whose body does not parse")
	}
	if manifest.GetFormat() != StorageExportManifestFormat {
		return invalid(fmt.Sprintf("of format %d", manifest.GetFormat()))
	}
	if _, err := IdFromBytes(manifest.GetNetworkId()); err != nil {
		return invalid("with no network")
	}
	if _, err := IdFromBytes(manifest.GetExportId()); err != nil {
		return invalid("with no export id")
	}
	if len(manifest.GetGenesisSha256()) != sha256.Size || len(manifest.GetObjectsSha256()) != sha256.Size {
		return invalid("whose digests are no SHA-256")
	}
	if tip := manifest.GetTip(); tip.GetVersion() == 0 || len(tip.GetChain()) != sha256.Size {
		return invalid("with no log tip")
	}
	repos := manifest.GetRepos()
	for i, repo := range repos {
		if _, err := IdFromBytes(repo.GetRepoId()); err != nil {
			return invalid("naming no repo")
		}
		if i != 0 && 0 <= bytes.Compare(repos[i-1].GetRepoId(), repo.GetRepoId()) {
			return invalid("whose repos are out of order")
		}
		refs := repo.GetRefs()
		for j, ref := range refs {
			if _, err := IdFromBytes(ref.GetRefId()); err != nil {
				return invalid("naming no ref")
			}
			if j != 0 && 0 <= bytes.Compare(refs[j-1].GetRefId(), ref.GetRefId()) {
				return invalid("whose refs are out of order")
			}
		}
	}
	return signed, manifest, nil
}

// Checks the manifest's signature under the signer's identity key.
func VerifyStorageExportManifest(signed *bridge.Signed, identityPublicKey []byte) error {
	if len(identityPublicKey) == 0 {
		return fmt.Errorf("%w: no key for the manifest's signer", ErrStorageExportInvalid)
	}
	if err := bridge.VerifySigned(signed, StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, bridge.SignedKeyAlgSigning, identityPublicKey); err != nil {
		return fmt.Errorf("%w: the manifest's signature: %w", ErrStorageExportInvalid, err)
	}
	return nil
}
