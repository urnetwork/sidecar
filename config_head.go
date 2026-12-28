// The config head (§7.9's Repo paragraph): the files of the config repo's file-mode main ref at one config_version,
// in the layout plan-TEAM-config-head-format #1 settles.
//
//	genesis                          the Signed Genesis, verbatim, which the first head writes and every head keeps
//	fold/<d>/<i>                     the i-th fold, i from 1 and d = i / 1024, each zero-padded to 8 digits: one
//	                                 ConfigFold per head that advanced folded_through, its records in (after,
//	                                 folded_through] in n order, BASE entries included as kind 1 with the Signed
//	                                 ProjectionHeader as body (DESIGN-DETAILS 5.2.3; question
//	                                 details-5-base-records-in-folds, built on its recommendation)
//	service_settings                 one Signed ServiceSettings, verbatim
//	versioning_rules                 one Signed VersioningRules, verbatim
//	bridge/block                     one Signed BridgeBlock, verbatim
//	bridge/share/<share_id hex>      a BridgeShareSigner (§17.9)
//	bridge/share-grant/<share_id hex>
//	                                 a BridgeShareGrant (§17.9, QD-077)
//	bridge/ledger/manifest           the bridge ledger's fold (bridge_ledger.go, DESIGN-DETAILS 12.2.2): its manifest,
//	bridge/ledger/addresses          and its files of rows by kind, the rules in shards by the rule id's first byte,
//	bridge/ledger/egress             or first two bytes at 16 bits, each two lowercase hex digits
//	bridge/ledger/aliases
//	bridge/ledger/rules/<xx>[/<yy>]
//	socket/key                       K_sock's SocketKeyFile (plan-SOCK-ksock-rotation)
//	policy.hujson                    the policy's source bytes (§8)
//	compute.hujson                   a network with no document's compute block alone (DESIGN-COMPUTE §16.4), which
//	                                 sets no reach; never beside policy.hujson, which holds its own
//	tls.hujson                       a network with no document's tls block alone, its endpoints' route tables and
//	                                 invite lists (§13.7; tls-signin-plan-route-table-store), which sets no reach and
//	                                 enters no row; never beside policy.hujson, which holds its own
//	tags groups rules names labels resolve
//	                                 one deterministically encoded protobuf each
//
// Only ServiceSettings, VersioningRules and BridgeBlock ride heads alone (plan-TEAM-config-head-format #2): every record
// with a StatementHeader enters the log at once, so a head holds those only as the fold's records. A config head takes
// effect at the base that names it (§7.9's state row).
//
// What a head check asks of a base (§7.9's BASE row): the head's genesis is the log's, it holds as records exactly the
// entries in (the previous base's folded_through, folded_through], each by id with its carrying position and none past
// it, and its compile is the base's rows. A reader that starts at the base instead checks the anchor
// (DESIGN-DETAILS 5.2.4's StartAtBase): the genesis, the records it holds, and the chain recomputed from the genesis
// through the head's records reaching its first held entry. CheckConfigBase runs those; that the head is the config
// repo's main ref at config_version, on its chain from C_0, is the evs ref's, which ConfigClient's head reader checks.
//
// A ServiceSettings or VersioningRules is judged at the base whose head first holds it: its signer standing, untagged
// and of a role that signs it at S(n-1). Every head carries both forward unchanged, so a reader keeps a record the
// previous base's head held, byte for byte, its signer not judged again: §7.9's Writes judges a record at its parent
// head, and D-TEAM-26 has what a since-revoked device signed stand until an Owner or Admin files another (QD-1207). A
// record a head removes and a later head puts back is new again and judged again, so none returns under a signer who
// no longer stands. A reader that starts at a base cannot tell a carried record from a new one, so it asks whether the
// signer could sign the record at any base so far (config_records_replay.go). Warm, new and cold readers hold the same
// records at every base of an honest log. The state keeps each record's
// Signed bytes' hash beside it (ConfigState), as ConfigClient's verified heads do.
//
// A head knows every path it may hold, and refuses one it does not, so a writer and a reader of one version agree on
// what a head compiles from. Immutable once built; every accessor returns a copy. On every leg, with no connect import.
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.
//
// Where the bytes are (owner decision 815): a head made from bytes (NewConfigHead, a writer's edits) holds them in
// memory; a head the evs reader answers keeps each file on disk, in a blob that holds none of it in memory (blob.go),
// and reads it when asked (evs_config_head.go), holding each path's size and SHA-256, the genesis and each fold's
// range, never another file's bytes. ReadFile and OpenFile read one file at a time, which a parser holds while it
// parses and no longer, and a read that fails is ErrConfigHeadUnavailable, never a file the head does not hold, and
// marks the file so the reader reads it again; a head derived from another (WithFile, WithFold) shares the files it
// does not change, reading none, and the fold records a history walk asks for are read one fold at a time
// (eachRecord).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The paths of a config head (plan-TEAM-config-head-format #1).
const (
	ConfigHeadGenesisPath         = "genesis"
	ConfigHeadServiceSettingsPath = "service_settings"
	ConfigHeadVersioningRulesPath = "versioning_rules"
	ConfigHeadBridgeBlockPath     = "bridge/block"
	ConfigHeadBridgeSharePrefix   = "bridge/share/"
	ConfigHeadSocketKeyPath       = SocketKeyFilePath
	ConfigHeadPolicyPath          = "policy.hujson"
	ConfigHeadTagsPath            = "tags"
	ConfigHeadGroupsPath          = "groups"
	ConfigHeadRulesPath           = "rules"
	ConfigHeadNamesPath           = "names"
	ConfigHeadLabelsPath          = "labels"
	ConfigHeadResolvePath         = "resolve"

	configHeadFoldPrefix = "fold/"
	// folds per fold/<d>/ directory
	configHeadFoldsPerDir = 1024
	// fold/<d>/<i>'s digits each
	configHeadFoldDigits = 8
)

// The bridge ledger's files (bridge_ledger.go, DESIGN-DETAILS 12.2.2) and the share grants (QD-077).
const (
	ConfigHeadBridgeLedgerManifestPath  = "bridge/ledger/manifest"
	ConfigHeadBridgeLedgerAddressesPath = "bridge/ledger/addresses"
	ConfigHeadBridgeLedgerEgressPath    = "bridge/ledger/egress"
	ConfigHeadBridgeLedgerAliasesPath   = "bridge/ledger/aliases"
	// rules/<xx>, or rules/<xx>/<yy> at 16 bits
	ConfigHeadBridgeLedgerRulesPrefix = "bridge/ledger/rules/"
	// bridge/share-grant/<share_id hex>: a BridgeShareGrant
	ConfigHeadBridgeShareGrantPrefix = "bridge/share-grant/"
)

// A bridge/share file's name: a share_id, 16 B, in lowercase hex.
const configHeadShareIdHexLength = 2 * 16

// The single-file paths a head may hold.
var configHeadFilePaths = map[string]bool{
	ConfigHeadGenesisPath:         true,
	ConfigHeadServiceSettingsPath: true,
	ConfigHeadVersioningRulesPath: true,
	ConfigHeadBridgeBlockPath:     true,
	ConfigHeadSocketKeyPath:       true,
	ConfigHeadPolicyPath:          true,
	ConfigHeadComputePath:         true,
	ConfigHeadTlsPath:             true,
	ConfigHeadTagsPath:            true,
	ConfigHeadGroupsPath:          true,
	ConfigHeadRulesPath:           true,
	ConfigHeadNamesPath:           true,
	ConfigHeadLabelsPath:          true,
	ConfigHeadResolvePath:         true,

	ConfigHeadBridgeLedgerManifestPath:  true,
	ConfigHeadBridgeLedgerAddressesPath: true,
	ConfigHeadBridgeLedgerEgressPath:    true,
	ConfigHeadBridgeLedgerAliasesPath:   true,
}

var (
	// The head's files are not a head: an unknown path, a fold out of place, a malformed record or a genesis that
	// does not verify.
	ErrConfigHeadMalformed = errors.New("config head malformed")
	// The head is not the one the base needs: another genesis, records missing or extra, or another compile.
	ErrConfigHeadMismatch = errors.New("config head mismatch")
)

// fold/<d>/<i>, the path of the i-th fold, i from 1.
func ConfigFoldPath(i uint64) string {
	return fmt.Sprintf("%s%0*d/%0*d", configHeadFoldPrefix, configHeadFoldDigits, i/configHeadFoldsPerDir, configHeadFoldDigits, i)
}

// The fold index a path names, false for a path that is no fold's.
func configFoldIndex(path string) (uint64, bool) {
	rest, ok := strings.CutPrefix(path, configHeadFoldPrefix)
	if !ok {
		return 0, false
	}
	dirPart, indexPart, ok := strings.Cut(rest, "/")
	if !ok || len(dirPart) != configHeadFoldDigits || len(indexPart) != configHeadFoldDigits {
		return 0, false
	}
	index, err := strconv.ParseUint(indexPart, 10, 64)
	if err != nil || index == 0 {
		return 0, false
	}
	if ConfigFoldPath(index) != path {
		return 0, false
	}
	return index, true
}

// Whether path is one a head may hold.
func configHeadPathKnown(path string) bool {
	if configHeadFilePaths[path] {
		return true
	}
	if _, ok := configFoldIndex(path); ok {
		return true
	}
	// keys/<hex hash>, a signing key by its hash (§6.9's keys row; signing_keys.go)
	if configHeadSigningKeyPathKnown(path) {
		return true
	}
	shareIdHexKnown := func(shareIdHex string) bool {
		decoded, err := hex.DecodeString(shareIdHex)
		return err == nil && len(shareIdHex) == configHeadShareIdHexLength && hex.EncodeToString(decoded) == shareIdHex
	}
	if shareIdHex, ok := strings.CutPrefix(path, ConfigHeadBridgeSharePrefix); ok {
		return shareIdHexKnown(shareIdHex)
	}
	if shareIdHex, ok := strings.CutPrefix(path, ConfigHeadBridgeShareGrantPrefix); ok {
		return shareIdHexKnown(shareIdHex)
	}
	if shard, ok := strings.CutPrefix(path, ConfigHeadBridgeLedgerRulesPrefix); ok {
		// <xx> at 8 bits, <xx>/<yy> at 16: each one byte in two lowercase hex digits
		shardByteKnown := func(text string) bool {
			decoded, err := hex.DecodeString(text)
			return err == nil && len(decoded) == 1 && hex.EncodeToString(decoded) == text
		}
		first, second, deep := strings.Cut(shard, "/")
		return shardByteKnown(first) && (!deep || shardByteKnown(second))
	}
	return false
}

// One config head: see the file header for where its files' bytes are.
type ConfigHead struct {
	files         map[string]*configHeadFile
	signedGenesis []byte
	genesis       *bridge.Genesis
	// folds[i-1] is fold i's shape; its records are read from its file when asked for
	folds []*configHeadFoldShape
	// The sidecar whose verified push turned the compute block's anonymous_eu on (evs_config_head.go), zero while it is
	// off and for a head no push gave: one made from bytes, or one with a block a writer has yet to push.
	anonymousEuSignerId Id
}

// One file of a head: its bytes in memory, or a blob that keeps them all on disk (owner decision 815), and its size and
// SHA-256 either way. Never changed once made, so every head holding the same version of a path shares it.
type configHeadFile struct {
	data []byte
	// the bytes on disk, nil for a file held in memory: closed once no head holds the file (newConfigHeadBlobFile)
	blob   *Blob
	size   int64
	digest [sha256.Size]byte
	// a read of the blob failed, so the evs reader reads this version again rather than answer it
	failed atomic.Bool

	// a fold's own shape, kept once read (foldShape)
	shapeLock sync.Mutex
	shape     *configHeadFoldShape
	shapeErr  error
}

// What a head keeps of a fold: its range, and its newest record's time, 0 for none (aclHeadTimeMs).
type configHeadFoldShape struct {
	after         uint64
	foldedThrough uint64
	recordCount   int
	lastTimeMs    int64
}

// A file held in memory: a copy of data.
func newConfigHeadFile(data []byte) *configHeadFile {
	return &configHeadFile{data: bytes.Clone(data), size: int64(len(data)), digest: sha256.Sum256(data)}
}

// A file whose bytes blob holds on disk and hash to digest (evs_config_head.go): the file takes blob, which is closed,
// its chunks removed, once no head and no reader holds the file.
func newConfigHeadBlobFile(blob *Blob, digest [sha256.Size]byte) *configHeadFile {
	file := &configHeadFile{blob: blob, size: blob.Size(), digest: digest}
	runtime.AddCleanup(file, func(blob *Blob) { blob.Close() }, blob)
	return file
}

// Whether the file holds anything a head answers: a nil one held in memory reads as none, as it always did.
func (self *configHeadFile) present() bool {
	return self != nil && (self.blob != nil || self.data != nil)
}

// The file's bytes whole: its own for one held in memory, which the caller leaves unchanged, else read from its blob.
// ErrConfigHeadUnavailable when the blob does not read.
func (self *configHeadFile) read() ([]byte, error) {
	if self.blob == nil {
		return self.data, nil
	}
	// the file holds its blob open until the read is done
	defer runtime.KeepAlive(self)
	data := make([]byte, self.size)
	n, err := self.blob.ReadAt(data, 0)
	if n == len(data) {
		// every byte, which ReadAt may answer with io.EOF
		return data, nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	self.failed.Store(true)
	return nil, fmt.Errorf("%w: a file kept on disk: %w", ErrConfigHeadUnavailable, err)
}

// A reader of the file's bytes from the start: over its own bytes for one held in memory, else its blob's, a read that
// fails being ErrConfigHeadUnavailable.
func (self *configHeadFile) open() (io.ReadCloser, error) {
	if self.blob == nil {
		return io.NopCloser(bytes.NewReader(self.data)), nil
	}
	return &configHeadFileReader{file: self, reader: self.blob.Reader()}, nil
}

// A file's bytes as they are read from its blob, which the reader holds open through the file.
type configHeadFileReader struct {
	file   *configHeadFile
	reader *BlobReader
}

// The next bytes of the blob; a read that fails marks the file and is ErrConfigHeadUnavailable.
func (self *configHeadFileReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		self.file.failed.Store(true)
		err = fmt.Errorf("%w: a file kept on disk: %w", ErrConfigHeadUnavailable, err)
	}
	runtime.KeepAlive(self.file)
	return n, err
}

// Gives the reader's buffer back.
func (self *configHeadFileReader) Close() error {
	return self.reader.Close()
}

// The fold the file holds, parsed from its bytes, which are let go once parsed.
func (self *configHeadFile) fold() (*protocol.ConfigFold, error) {
	data, err := self.read()
	if err != nil {
		return nil, err
	}
	fold := &protocol.ConfigFold{}
	if err := proto.Unmarshal(data, fold); err != nil {
		return nil, err
	}
	return fold, nil
}

// The fold's own shape (configCheckFoldShape), read once and kept; a read that fails is kept for no later one.
func (self *configHeadFile) foldShape() (*configHeadFoldShape, error) {
	self.shapeLock.Lock()
	defer self.shapeLock.Unlock()
	if self.shape != nil || self.shapeErr != nil {
		return self.shape, self.shapeErr
	}
	fold, err := self.fold()
	if errors.Is(err, ErrConfigHeadUnavailable) {
		return nil, err
	}
	if err == nil {
		err = configCheckFoldShape(fold)
	}
	if err != nil {
		self.shapeErr = err
		return nil, err
	}
	shape := &configHeadFoldShape{after: fold.GetAfter(), foldedThrough: fold.GetFoldedThrough(), recordCount: len(fold.GetRecords())}
	if records := fold.GetRecords(); 0 < len(records) {
		shape.lastTimeMs = records[len(records)-1].GetTimeMs()
	}
	self.shape = shape
	return shape, nil
}

// The head the files make, checked: every path known, a genesis that verifies under the key it names, and folds 1..k
// with none missing, each starting where the one before ended, its records strictly inside its range in n order,
// statements by a 32-byte id and ticks by none. It holds a copy of each file in memory.
func NewConfigHead(files map[string][]byte) (*ConfigHead, error) {
	held := make(map[string]*configHeadFile, len(files))
	for path, data := range files {
		held[path] = newConfigHeadFile(data)
	}
	return newConfigHead(held, nil)
}

// NewConfigHead over files as they are held, in memory or on disk, shared rather than copied; previous, nil for none,
// is a head whose genesis is kept again where files hold its genesis file, read from nothing, and whose
// anonymousEuSignerId is kept where they hold the files its compute block may be in. A fold or genesis kept on disk
// that does not read is ErrConfigHeadUnavailable, never a malformed head.
func newConfigHead(files map[string]*configHeadFile, previous *ConfigHead) (*ConfigHead, error) {
	self := &ConfigHead{files: files}
	foldIndexes := []uint64{}
	for path := range files {
		if !configHeadPathKnown(path) {
			return nil, fmt.Errorf("%w: a path %q no head holds", ErrConfigHeadMalformed, path)
		}
		if index, ok := configFoldIndex(path); ok {
			foldIndexes = append(foldIndexes, index)
		}
	}

	genesisFile := files[ConfigHeadGenesisPath]
	if !genesisFile.present() || genesisFile.size == 0 {
		return nil, fmt.Errorf("%w: no genesis", ErrConfigHeadMalformed)
	}
	if previous != nil && previous.files[ConfigHeadGenesisPath] == genesisFile {
		self.signedGenesis, self.genesis = previous.signedGenesis, previous.genesis
	} else {
		signedGenesis, err := genesisFile.read()
		if err != nil {
			return nil, err
		}
		genesis, err := configParseGenesis(signedGenesis)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrConfigHeadMalformed, err)
		}
		self.signedGenesis, self.genesis = bytes.Clone(signedGenesis), genesis
	}

	if previous != nil && previous.files[ConfigHeadPolicyPath] == files[ConfigHeadPolicyPath] &&
		previous.files[ConfigHeadComputePath] == files[ConfigHeadComputePath] {
		self.anonymousEuSignerId = previous.anonymousEuSignerId
	}

	slices.Sort(foldIndexes)
	after := uint64(0)
	for position, index := range foldIndexes {
		if index != uint64(position)+1 {
			return nil, fmt.Errorf("%w: fold %d is missing", ErrConfigHeadMalformed, position+1)
		}
		shape, err := files[ConfigFoldPath(index)].foldShape()
		if errors.Is(err, ErrConfigHeadUnavailable) {
			return nil, err
		}
		if err == nil && shape.after != after {
			err = fmt.Errorf("starts after %d, not after %d", shape.after, after)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: fold %d: %w", ErrConfigHeadMalformed, index, err)
		}
		self.folds = append(self.folds, shape)
		after = shape.foldedThrough
	}
	return self, nil
}

// A fold's own shape, wherever it starts: past its start, its records strictly inside its range in n order.
func configCheckFoldShape(fold *protocol.ConfigFold) error {
	if fold.GetFoldedThrough() <= fold.GetAfter() {
		return fmt.Errorf("folds through %d, not past %d", fold.GetFoldedThrough(), fold.GetAfter())
	}
	previousN := fold.GetAfter()
	for i, record := range fold.GetRecords() {
		if record.GetN() <= previousN || fold.GetFoldedThrough() < record.GetN() {
			return fmt.Errorf("record %d at %d is out of order or range", i, record.GetN())
		}
		previousN = record.GetN()
		switch record.GetKind() {
		case bridge.AuthEntryKindStatement, bridge.AuthEntryKindBase:
			if len(record.GetId()) != sha256.Size {
				return fmt.Errorf("record %d of kind %d has an id of %d bytes", i, record.GetKind(), len(record.GetId()))
			}
		case bridge.AuthEntryKindTick:
			if len(record.GetId()) != 0 {
				return fmt.Errorf("tick %d has an id", i)
			}
		default:
			return fmt.Errorf("record %d of kind %d", i, record.GetKind())
		}
	}
	return nil
}

// The head's files, path to bytes: a copy, every file read whole and held at once. Nil when one kept on disk does not
// read, which ReadFiles tells apart.
func (self *ConfigHead) Files() map[string][]byte {
	files, err := self.ReadFiles()
	if err != nil {
		return nil
	}
	return files
}

// Every file's bytes, path to bytes, each read whole and all held at once: for a caller that keeps a head as one
// record, as the Forwarder's store does. ErrConfigHeadUnavailable when a file kept on disk does not read.
func (self *ConfigHead) ReadFiles() (map[string][]byte, error) {
	files := make(map[string][]byte, len(self.files))
	for path := range self.files {
		data, err := self.ReadFile(path)
		if err != nil {
			return nil, err
		}
		files[path] = data
	}
	return files, nil
}

// The head's paths, sorted.
func (self *ConfigHead) Paths() []string {
	return slices.Sorted(maps.Keys(self.files))
}

// Whether the head holds a file at path, from what it keeps of it, reading nothing.
func (self *ConfigHead) HasFile(path string) bool {
	return self.files[path].present()
}

// One file's size, false when the head holds none, reading nothing.
func (self *ConfigHead) fileSize(path string) (int64, bool) {
	file := self.files[path]
	if !file.present() {
		return 0, false
	}
	return file.size, true
}

// Whether a read of a file the head keeps on disk has failed, so the evs reader answers the head no more.
func (self *ConfigHead) unreadable() bool {
	for _, file := range self.files {
		if file.failed.Load() {
			return true
		}
	}
	return false
}

// The bytes the head's files hold together, reading nothing.
func (self *ConfigHead) ByteCount() int64 {
	byteCount := int64(0)
	for _, file := range self.files {
		byteCount += file.size
	}
	return byteCount
}

// One file's bytes, nil when the head holds none: a copy, read whole. Nil too when a file kept on disk does not read,
// so code that acts on a head reads its files with ReadFile, which tells the two apart.
func (self *ConfigHead) File(path string) []byte {
	data, _ := self.ReadFile(path)
	return data
}

// One file's bytes, nil and no error when the head holds none: a copy, read whole when asked, from disk where the
// head keeps the file there (owner decision 815), for the caller to hold while it parses them and no longer.
// ErrConfigHeadUnavailable when a file kept on disk does not read as the head holds it.
func (self *ConfigHead) ReadFile(path string) ([]byte, error) {
	file := self.files[path]
	if !file.present() {
		return nil, nil
	}
	data, err := file.read()
	if err != nil {
		return nil, err
	}
	if file.blob == nil {
		return bytes.Clone(data), nil
	}
	return data, nil
}

// A stream of one file's bytes, nil and no error when the head holds none, for a caller that reads them through rather
// than holds them (owner decision 815). One kept on disk ends in ErrConfigHeadUnavailable rather than io.EOF where its
// bytes are not the file's.
func (self *ConfigHead) OpenFile(path string) (io.ReadCloser, error) {
	file := self.files[path]
	if !file.present() {
		return nil, nil
	}
	return file.open()
}

// A file's bytes to parse, not a copy: the caller changes none of them and keeps none past its parse. Nil and no
// error for none.
func (self *ConfigHead) fileBytes(path string) ([]byte, error) {
	file := self.files[path]
	if !file.present() {
		return nil, nil
	}
	return file.read()
}

// Whether the head holds data at path, read as bytes.Equal reads the file against it, by size and SHA-256 rather
// than its bytes: none holds only what is empty.
func (self *ConfigHead) fileIs(path string, data []byte) bool {
	file := self.files[path]
	if !file.present() || file.size == 0 {
		return len(data) == 0
	}
	return file.size == int64(len(data)) && file.digest == sha256.Sum256(data)
}

// Whether two heads hold the same bytes at path, as bytes.Equal reads the two files, by size and SHA-256.
func (self *ConfigHead) sameFile(other *ConfigHead, path string) bool {
	file, otherFile := self.files[path], other.files[path]
	if !file.present() || file.size == 0 || !otherFile.present() || otherFile.size == 0 {
		return (!file.present() || file.size == 0) && (!otherFile.present() || otherFile.size == 0)
	}
	return file.size == otherFile.size && file.digest == otherFile.digest
}

// Whether two heads hold the same paths with the same bytes at each, by size and SHA-256.
func (self *ConfigHead) sameFiles(other *ConfigHead) bool {
	if len(self.files) != len(other.files) {
		return false
	}
	for path := range self.files {
		if _, held := other.files[path]; !held || !self.sameFile(other, path) {
			return false
		}
	}
	return true
}

// The head's Genesis and its Signed bytes verbatim, whose SHA-256 is A_0 (plan-TEAM-genesis-custody #4), as CORE-M2-06's
// anchor reads them. The Genesis has verified under the key it names; which genesis to trust is the caller's.
func (self *ConfigHead) Genesis() (*bridge.Genesis, []byte) {
	return proto.Clone(self.genesis).(*bridge.Genesis), bytes.Clone(self.signedGenesis)
}

// How many folds the head holds.
func (self *ConfigHead) FoldCount() uint64 {
	return uint64(len(self.folds))
}

// The position the head's newest fold holds records through, 0 for a head with no fold.
func (self *ConfigHead) FoldedThrough() uint64 {
	if len(self.folds) == 0 {
		return 0
	}
	return self.folds[len(self.folds)-1].foldedThrough
}

// Fold index's records, read from its file.
func (self *ConfigHead) foldAt(index uint64) (*protocol.ConfigFold, error) {
	fold, err := self.files[ConfigFoldPath(index)].fold()
	if err != nil && !errors.Is(err, ErrConfigHeadUnavailable) {
		return nil, fmt.Errorf("%w: fold %d: %w", ErrConfigHeadMalformed, index, err)
	}
	return fold, err
}

// The records in (after, through]: the folds that tile that range exactly, end to end, each read from its file as it
// is reached. A range no folds tile, one starting or ending inside a fold, is an error; an empty range holds none.
func (self *ConfigHead) RecordsIn(after uint64, through uint64) ([]*protocol.ConfigRecord, error) {
	records := []*protocol.ConfigRecord{}
	err := self.eachFoldIn(after, through, func(fold *protocol.ConfigFold) {
		records = append(records, fold.GetRecords()...)
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}

// Visits exactly the folds that tile (after, through]. A verifier can
// release each decoded fold before opening the next file.
func (self *ConfigHead) eachFoldIn(after, through uint64, visit func(*protocol.ConfigFold)) error {
	if through < after {
		return fmt.Errorf("%w: the range (%d, %d]", ErrConfigHeadMismatch, after, through)
	}
	if after == through {
		return nil
	}
	start := slices.IndexFunc(self.folds, func(fold *configHeadFoldShape) bool { return fold.after == after })
	if start < 0 {
		return fmt.Errorf("%w: no fold starts after %d", ErrConfigHeadMismatch, after)
	}
	for i, shape := range self.folds[start:] {
		if through < shape.foldedThrough {
			break
		}
		fold, err := self.foldAt(uint64(start+i) + 1)
		if err != nil {
			return err
		}
		visit(fold)
		if shape.foldedThrough == through {
			return nil
		}
	}
	return fmt.Errorf("%w: no folds end at %d", ErrConfigHeadMismatch, through)
}

// Calls each with every record the head's folds hold, in n order, until it answers false: one fold read from its
// file at a time and let go before the next. ErrConfigHeadUnavailable when a fold kept on disk does not read.
func (self *ConfigHead) eachRecord(each func(record *protocol.ConfigRecord) bool) error {
	for i := range self.folds {
		fold, err := self.foldAt(uint64(i) + 1)
		if err != nil {
			return err
		}
		for _, record := range fold.GetRecords() {
			if !each(record) {
				return nil
			}
		}
	}
	return nil
}

// The head a writer saves next: this head's files with one more fold, the given records in (FoldedThrough(),
// foldedThrough]. folded_through stays where it was when there is nothing new to fold, and then the head is this one.
func (self *ConfigHead) WithFold(records []ConfigFoldRecord, foldedThrough uint64) (*ConfigHead, error) {
	if foldedThrough == self.FoldedThrough() && len(records) == 0 {
		return self, nil
	}
	fold := &protocol.ConfigFold{After: self.FoldedThrough(), FoldedThrough: foldedThrough}
	for _, record := range records {
		fold.Records = append(fold.Records, &protocol.ConfigRecord{
			Id:     bytes.Clone(record.Id),
			N:      record.N,
			TimeMs: record.TimeMs,
			Kind:   record.Kind,
			Body:   bytes.Clone(record.Body),
		})
	}
	foldBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(fold)
	if err != nil {
		return nil, err
	}
	return self.withChanges(map[string][]byte{ConfigFoldPath(self.FoldCount() + 1): foldBytes})
}

// The head with one file set, or removed for nil data: a policy edit, a ServiceSettings, a K_sock rotation.
func (self *ConfigHead) WithFile(path string, data []byte) (*ConfigHead, error) {
	if err := configHeadFileChangeable(path); err != nil {
		return nil, err
	}
	return self.withChanges(map[string][]byte{path: data})
}

// Whether WithFile may set or remove path: neither the genesis nor a fold.
func configHeadFileChangeable(path string) error {
	if path == ConfigHeadGenesisPath {
		return fmt.Errorf("%w: the genesis never changes", ErrConfigHeadMalformed)
	}
	if _, ok := configFoldIndex(path); ok {
		return fmt.Errorf("%w: folds change only with WithFold", ErrConfigHeadMalformed)
	}
	return nil
}

// This head with each path in changes set to its bytes, or removed for nil, every other file shared with this head
// and read from nothing (owner decision 815), checked as NewConfigHead checks a head.
func (self *ConfigHead) withChanges(changes map[string][]byte) (*ConfigHead, error) {
	files := maps.Clone(self.files)
	for path, data := range changes {
		if data == nil {
			delete(files, path)
		} else {
			files[path] = newConfigHeadFile(data)
		}
	}
	return newConfigHead(files, self)
}

// WithFile with other's file at path, removed where other holds none: shared, not read.
func (self *ConfigHead) withFileOf(path string, other *ConfigHead) (*ConfigHead, error) {
	if err := configHeadFileChangeable(path); err != nil {
		return nil, err
	}
	files := maps.Clone(self.files)
	if file := other.files[path]; file.present() {
		files[path] = file
	} else {
		delete(files, path)
	}
	return newConfigHead(files, self)
}

// The head with other's folds and bridge ledger in place of its own.
func (self *ConfigHead) withFoldOf(other *ConfigHead) (*ConfigHead, error) {
	folded := func(path string) bool { return strings.HasPrefix(path, configHeadFoldPrefix) || bridgeLedgerPath(path) }
	files := maps.Clone(self.files)
	maps.DeleteFunc(files, func(path string, _ *configHeadFile) bool { return folded(path) })
	for path, file := range other.files {
		if folded(path) {
			files[path] = file
		}
	}
	return newConfigHead(files, other)
}

// A record that rides a head alone, a Signed ServiceSettings, VersioningRules or BridgeBlock: its Signed and body,
// parsed as the one type its path holds. Nil and no error for a path the head does not hold.
func (self *ConfigHead) signedRecord(path string, signedType bridge.SignedType) (*bridge.Signed, proto.Message, error) {
	data, err := self.fileBytes(path)
	if err != nil || data == nil {
		return nil, nil, err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(data, signed); err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrConfigHeadMalformed, path, err)
	}
	if bridge.SignedType(signed.GetType()) != signedType {
		return nil, nil, fmt.Errorf("%w: %s holds a %s", ErrConfigHeadMalformed, path, bridge.SignedType(signed.GetType()))
	}
	purpose, _ := ConfigStatementPurpose(signedType)
	message, err := ParseConfigStatement(purpose, signedType, signed.GetBody())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrConfigHeadMalformed, path, err)
	}
	return signed, message, nil
}

// The SHA-256 of the record a head holds alone at path, its Signed verbatim, as a state keeps it beside the parsed
// record (QD-1207); nil for a path the head does not hold. Kept with the file, so nothing is read.
func (self *ConfigHead) recordSha256(path string) []byte {
	file := self.files[path]
	if !file.present() {
		return nil
	}
	return bytes.Clone(file.digest[:])
}

// Whether a record whose Signed bytes hash to recordSha256 is the one the previous base's head held, whose hash a state
// keeps as held (nil for none): the same bytes, so readers took it at a base before, judging its signer where a head
// first held it, and keep it.
func configHeadRecordCarried(held []byte, recordSha256 []byte) bool {
	return len(held) == sha256.Size && bytes.Equal(held, recordSha256)
}

// The ServiceSettings the head holds and its Signed, nil for none, so §7.9's defaults hold.
func (self *ConfigHead) ServiceSettings() (*protocol.ServiceSettings, *bridge.Signed, error) {
	signed, message, err := self.signedRecord(ConfigHeadServiceSettingsPath, bridge.SignedType_SIGNED_SERVICE_SETTINGS)
	if err != nil || signed == nil {
		return nil, nil, err
	}
	return message.(*protocol.ServiceSettings), signed, nil
}

// The VersioningRules the head holds and its Signed, nil for none. A format-1 reader applies nothing from it but still
// applies the head holding it (owner decision 164).
func (self *ConfigHead) VersioningRules() (*protocol.VersioningRules, *bridge.Signed, error) {
	signed, message, err := self.signedRecord(ConfigHeadVersioningRulesPath, bridge.SignedType_SIGNED_VERSIONING_RULES)
	if err != nil || signed == nil {
		return nil, nil, err
	}
	return message.(*protocol.VersioningRules), signed, nil
}

// The names file, empty when the head holds none.
func (self *ConfigHead) Names() (*protocol.ConfigNameTable, error) {
	table := &protocol.ConfigNameTable{}
	data, err := self.fileBytes(ConfigHeadNamesPath)
	if err != nil {
		return nil, err
	}
	if data != nil {
		if err := proto.Unmarshal(data, table); err != nil {
			return nil, fmt.Errorf("%w: names: %w", ErrConfigHeadMalformed, err)
		}
	}
	return table, nil
}

// Whether a record that rides a head alone was signed by one who may sign it at state: its signature under the
// sidecar's identity key, the sidecar standing and of an Owner's or Admin's member, as ServiceSettings' signer row
// asks (§7.9). A head is judged at the state its base lands on, and a record once, at the base whose head first holds
// it: CheckConfigBase judges no record the previous base's head held byte for byte (QD-1207).
func configHeadRecordSignedByAdmin(state *ConfigState, signed *bridge.Signed, signedType bridge.SignedType) error {
	return configHeadRecordSignedBy(state, signed, signedType, configAdminSigns)
}

// Whether a member may sign one kind of a head's records at state.
type configRecordSigns func(state *ConfigState, memberId Id) bool

// ServiceSettings' and BridgeBlock's signers: an Owner or an Admin.
func configAdminSigns(state *ConfigState, memberId Id) bool {
	return configAdminSignerRole(state.Member(memberId).GetRole())
}

// VersioningRules' signers: an Owner, an Admin, a Network admin, or one whom an own role gives policy.
func configPolicySigns(state *ConfigState, memberId Id) bool {
	return state.Rights(memberId).Has(MemberRightPolicy)
}

// Whether a member of role signs a head's ServiceSettings or BridgeBlock (§7.9's records table, §17.8): an Owner or an
// Admin.
func configAdminSignerRole(role bridge.MemberRole) bool {
	return role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_ADMIN
}

// Whether a built-in role signs a head's VersioningRules (§7.9's records table): an Owner, an Admin or a Network admin.
// What asks about a person takes configPolicySigns.
func configVersioningRulesSignerRole(role bridge.MemberRole) bool {
	return bridge.BuiltInRights(role).Has(MemberRightPolicy)
}

// configHeadRecordSignedByAdmin with whom a record's signer row allows (configRecordSigns).
func configHeadRecordSignedBy(state *ConfigState, signed *bridge.Signed, signedType bridge.SignedType, allow configRecordSigns) error {
	signerId, err := configBaseSigner(signed)
	if err != nil {
		return err
	}
	purpose, _ := ConfigStatementPurpose(signedType)
	if state.base == nil {
		// base 1's head, judged at S(0), where the genesis owner's device alone stands, the Owner's by the Genesis and
		// the one writer of the first head (§7.9's bootstrap; IsConfigWriter): its first ServiceSettings, which turns on
		// the creating release's authorization features (DESIGN-COMPUTE §16.6), is that device's
		if !state.IsConfigWriter(signerId) {
			return fmt.Errorf("its signer %s is not the genesis owner's device", signerId)
		}
		return state.verifyHeadRecord(signed, purpose, signedType, signerId)
	}
	row, standing := state.standingSidecar(signerId, state.TimeMs())
	if !standing {
		return fmt.Errorf("its signer %s is not standing", signerId)
	}
	memberId, untagged := configRowMember(row)
	if !untagged {
		return fmt.Errorf("its signer %s is a tagged sidecar", signerId)
	}
	if !allow(state, memberId) {
		return fmt.Errorf("its signer %s's member holds no role that signs it", signerId)
	}
	return state.verifyHeadRecord(signed, purpose, signedType, signerId)
}

// A head's record under the identity key of its signer, which the caller judged by its row. A source of the key that did
// not answer is ErrConfigHeadUnavailable, which withholds the base the head belongs to.
func (self *ConfigState) verifyHeadRecord(signed *bridge.Signed, purpose string, signedType bridge.SignedType, signerId Id) error {
	identityKey, err := self.findIdentityKey(signerId)
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrConfigHeadUnavailable, ErrConfigSignerKeyWaits, err)
	}
	return bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgDouble, identityKey)
}

// Whether the sidecar may write config heads at state: a config writer (§7.9's Repo paragraph), never an ephemeral
// sidecar, whose head is refused whatever else it is.
func CheckConfigHeadWriter(state *ConfigState, sidecarId Id) error {
	if row := state.SidecarRow(sidecarId); row != nil && row.GetEphemeral() {
		return fmt.Errorf("%w: an ephemeral sidecar's head", ErrConfigHeadMismatch)
	}
	if !state.IsConfigWriter(sidecarId) {
		return fmt.Errorf("%w: %s writes no config head at %d", ErrConfigHeadMismatch, sidecarId, state.Pin().GetVersion())
	}
	return nil
}

// Whether the device, or the person it belongs to, is suspended at state. Whoever keeps the log takes no base from it
// (ConfigLog.CheckBase). A reader doesn't ask, since a base it refuses is a fork.
func (self *ConfigState) suspendsWriter(sidecarId Id) bool {
	return self.suspendedSidecar(sidecarId, self.sidecars[sidecarId])
}

// CheckConfigHeadWriter of a device that would sign a base, which it doesn't while it is suspended.
func configCheckBaseWriter(state *ConfigState, sidecarId Id) error {
	if err := CheckConfigHeadWriter(state, sidecarId); err != nil {
		return err
	}
	if state.suspendsWriter(sidecarId) {
		return fmt.Errorf("%w: %s is suspended at %d", ErrConfigHeadMismatch, sidecarId, state.n)
	}
	return nil
}

// ErrAclPolicyRole's kind, its text the person's own: also an ErrConfigWriterNotWriter, which every caller of a policy
// save already answers as a device that sets no rule.
type aclPolicyRoleError struct{}

// See error.
func (aclPolicyRoleError) Error() string {
	return "your role can't change the access policy; ask an Owner, an Admin or a Network admin"
}

// Whether target is what the kind also is.
func (aclPolicyRoleError) Is(target error) bool {
	return target == ErrConfigWriterNotWriter
}

// This device's member holds a role that does not change the access policy: an IT admin's, whose devices write config
// heads, and every role whose devices write none.
var ErrAclPolicyRole error = aclPolicyRoleError{}

// Whether the sidecar may save the network's access policy at state, or a record that stands for one of its blocks: one
// whose member holds policy (§7.5's roles table: an Owner, an Admin or a Network admin; or by an own role,
// config_rights.go), else ErrAclPolicyRole for a standing device of a member, and a config writer
// (CheckConfigHeadWriter), else ErrConfigWriterNotWriter. An IT admin's row holds admissions, untagged keys and reading,
// and its devices write config heads for the log's folds alone. This device's own refusal, before it plans or signs. A
// reader refuses such a base too, once the team_roles feature is on (config_base_changes.go).
func CheckAclPolicyWriter(state *ConfigState, sidecarId Id) error {
	// before base 1 the genesis owner's device alone writes heads (IsConfigWriter)
	if row, standing := state.standingSidecar(sidecarId, state.TimeMs()); standing && state.Base() != nil {
		if memberId, untagged := configRowMember(row); untagged && !state.Rights(memberId).Has(MemberRightPolicy) {
			return ErrAclPolicyRole
		}
	}
	if err := CheckConfigHeadWriter(state, sidecarId); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigWriterNotWriter, err)
	}
	return nil
}

// The public check carries its own records. A standing client's private
// check can instead borrow entries and the already decoded anchor policy
// until the check returns, before committing the base or pruning history.
type configHeadVerification struct {
	*ConfigHeadCheck
	kept       []*configKeptEntry
	anchorRows *bridge.ProjectionRows
}

// Number of entries covered by this check.
func (self configHeadVerification) recordCount() int {
	if self.kept != nil {
		return len(self.kept)
	}
	return len(self.Folded)
}

// The entry at the given offset, borrowed for one comparison.
func (self configHeadVerification) record(i int) ConfigFoldRecord {
	if self.kept != nil {
		return self.kept[i].foldRecord()
	}
	return self.Folded[i]
}

// Whether head holds as records in (after, through] exactly the count entries of the log that record answers.
func configCheckFold(head *ConfigHead, after, through uint64, count int, record func(i int) ConfigFoldRecord) error {
	// A later file error still takes precedence over the record count,
	// and the count over a difference in any one record.
	held := 0
	var mismatch error
	err := head.eachFoldIn(after, through, func(fold *protocol.ConfigFold) {
		for _, got := range fold.GetRecords() {
			if mismatch == nil && held < count {
				want := record(held)
				if !bytes.Equal(got.GetId(), want.Id) || got.GetN() != want.N || got.GetTimeMs() != want.TimeMs ||
					got.GetKind() != want.Kind || !bytes.Equal(got.GetBody(), want.Body) {
					mismatch = fmt.Errorf("%w: the head's record at %d is not the log's entry %d", ErrConfigHeadMismatch, got.GetN(), want.N)
				}
			}
			held++
		}
	})
	if err != nil {
		return err
	}
	if held != count {
		return fmt.Errorf("%w: the head holds %d records in (%d, %d], the log %d", ErrConfigHeadMismatch, held, after, through, count)
	}
	return mismatch
}

// Checks head against one base (§7.9's BASE row), for a full reader's ConfigRowsSource.CheckHead: the head's genesis is
// the log's; it holds as records exactly check.Folded, each by id with its carrying position, and none past the base's
// folded_through; its ServiceSettings, if any, was signed by an Owner's or Admin's standing device, and its
// VersioningRules by an Owner's, Admin's or Network admin's, each judged at check.Previous unless it is the record
// check.Previous's own base's head held, byte for byte, which stands as readers took it there (QD-1207); nothing in it
// differs from that head that check.SignerId's member may not change (config_base_changes.go); and its compile
// (CompileProjectionRows over rows, L(folded_through), with this head) is check.Rows, byte for byte. rows is the
// reader's, check.CompileRows: nil refuses, since no base compiles from nothing. Without check.Previous, a reader
// starting at the base, it checks the anchor instead (checkConfigAnchor). Any error makes the base a fork.
func CheckConfigBase(head *ConfigHead, check *ConfigHeadCheck, rows *ConfigCompileRows) (*ConfigHeadFacts, error) {
	return checkConfigBase(head, configHeadVerification{ConfigHeadCheck: check}, rows)
}

// Compares the same signed header and policy for both sources of records.
func checkConfigBase(head *ConfigHead, check configHeadVerification, rows *ConfigCompileRows) (*ConfigHeadFacts, error) {
	if head == nil || check.ConfigHeadCheck == nil || check.Header == nil {
		return nil, fmt.Errorf("%w: nothing to check", ErrConfigHeadMismatch)
	}
	if check.Previous == nil {
		return checkConfigAnchorRecords(head, check)
	}
	if bridge.GenesisChain(head.signedGenesis) != check.Previous.genesisChain {
		return nil, fmt.Errorf("%w: another network's genesis", ErrConfigHeadMismatch)
	}

	foldedThrough := check.Header.GetFoldedThrough()
	if head.FoldedThrough() != foldedThrough {
		return nil, fmt.Errorf("%w: the head folds through %d, the base through %d", ErrConfigHeadMismatch, head.FoldedThrough(), foldedThrough)
	}
	if check.FoldedKnown {
		previousFoldedThrough := uint64(0)
		if check.Previous.base != nil {
			previousFoldedThrough = check.Previous.base.header.GetFoldedThrough()
		}
		if err := configCheckFold(head, previousFoldedThrough, foldedThrough, check.recordCount(), check.record); err != nil {
			return nil, err
		}
	}

	// the bridge ledger's fold, which a reader standing here computes for itself (DESIGN-DETAILS 12.2.3)
	if check.BridgeFoldCheck != nil {
		if err := check.BridgeFoldCheck(head); err != nil {
			if errors.Is(err, ErrConfigHeadUnavailable) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: bridge ledger: %w", ErrConfigHeadMismatch, err)
		}
	}

	// each record the head holds alone is judged where a head first holds it: one the previous base's head held byte
	// for byte stands under its signer, who need not stand now (§7.9's Writes, at its parent head; D-TEAM-26; QD-1207),
	// and any other, a new record or one put back after a head removed it, is judged at S(n-1)
	facts := &ConfigHeadFacts{}
	settings, settingsSigned, err := head.ServiceSettings()
	if err != nil {
		return nil, err
	}
	if settingsSigned != nil {
		facts.settingsRecordSha256 = head.recordSha256(ConfigHeadServiceSettingsPath)
		if !configHeadRecordCarried(check.Previous.headSettingsRecordSha256, facts.settingsRecordSha256) {
			if err := configHeadRecordSignedByAdmin(check.Previous, settingsSigned, bridge.SignedType_SIGNED_SERVICE_SETTINGS); err != nil {
				return nil, fmt.Errorf("%w: service_settings: %w", ErrConfigHeadMismatch, err)
			}
		}
		if err := CheckServiceSettings(settings); err != nil {
			return nil, fmt.Errorf("%w: service_settings: %w", ErrConfigHeadMismatch, err)
		}
		facts.Settings = settings
	}
	versioningRules, versioningSigned, err := head.VersioningRules()
	if err != nil {
		return nil, err
	}
	if versioningSigned != nil {
		facts.versioningRulesRecordSha256 = head.recordSha256(ConfigHeadVersioningRulesPath)
		if !configHeadRecordCarried(check.Previous.headVersioningRulesRecordSha256, facts.versioningRulesRecordSha256) {
			err := configHeadRecordSignedBy(check.Previous, versioningSigned, bridge.SignedType_SIGNED_VERSIONING_RULES, configPolicySigns)
			if err != nil {
				return nil, fmt.Errorf("%w: versioning_rules: %w", ErrConfigHeadMismatch, err)
			}
		}
		if err := CheckVersioningRules(versioningRules); err != nil {
			return nil, fmt.Errorf("%w: versioning_rules: %w", ErrConfigHeadMismatch, err)
		}
		facts.VersioningRules = versioningRules
	}
	// the BridgeBlock readers hold from here, which no block forks (D-BRIDGE-16): the head's where they take it, its
	// signer judged at S(n-1) only where the previous base's readers held another (QD-1205)
	blockRecordSha256, err := configBridgeBlockRecordHeld(head, check.Previous, check.Previous.bridgeBlockRecordSha256)
	if err != nil {
		return nil, err
	}
	facts.bridgeBlockRecordSha256 = blockRecordSha256
	facts.policySha256, facts.bridgeAdminSha256 = head.policySha256(), head.bridgeAdminSha256()

	// and nothing differs from the head before that the base's signer may not change (config_base_changes.go)
	if err := configCheckHeadChanges(check.Previous, check.SignerId, head); err != nil {
		if errors.Is(err, ErrConfigHeadUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadMismatch, err)
	}
	// and one that says it renews a share's signer changes that file alone (config_share_renewal.go)
	if err := configCheckShareRenewal(check.Previous, check.SignerId, check.Header.GetShareRenewal(), head, check.PreviousHead); err != nil {
		if errors.Is(err, ErrConfigHeadUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadMismatch, err)
	}

	if rows == nil {
		return nil, fmt.Errorf("%w: no rows to compile the head with", ErrConfigHeadMismatch)
	}
	facts.recoveryBodies = rows.recoveryBodies
	compiled, err := CompileProjectionRows(head, rows)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(compiled, check.Rows) {
		return nil, fmt.Errorf("%w: the head compiles to other rows", ErrConfigHeadMismatch)
	}
	facts.recompiledProjection = check.FoldedKnown
	return facts, nil
}

// A reader's first base, which it starts at with no state before it (DESIGN-DETAILS 5.2.4's StartAtBase anchor): the
// head's genesis is the one the reader trusts (check.GenesisChain); its folds hold a record at every position 1 to the
// base's folded_through, bases included; the records at the positions the reader holds, from check.FoldedFrom, equal
// check.Folded; the chain recomputed from the genesis through the records before check.FoldedFrom reaches the first
// held entry's prev_chain, and passes through check.Floor when the reader held a pin there (DESIGN-DETAILS 5.5); its
// ServiceSettings keeps its bounds; and the base's rows hold its ServiceSettings' Team scopes exactly (QD-1163). No
// compile is checked: the reader holds no rows at folded_through but the base's. Which base's head first held a record
// this reader cannot tell, so check.records asks for its signer at each and refuses one that none takes, and a check
// without them takes it as given. Either way its Signed bytes' hash stays beside it, and the next base keeps whichever
// its head carries (QD-1207). A refused BridgeBlock forks no reader, so its readers may hold another, and this one holds
// the head's only as one a head first holds, judged at check.AnchorState, none without (QD-1205).
func checkConfigAnchor(head *ConfigHead, check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	return checkConfigAnchorRecords(head, configHeadVerification{ConfigHeadCheck: check})
}

// Walks the historical chain through the floor and the retained suffix.
func checkConfigAnchorRecords(head *ConfigHead, check configHeadVerification) (*ConfigHeadFacts, error) {
	if bridge.GenesisChain(head.signedGenesis) != check.GenesisChain {
		return nil, fmt.Errorf("%w: another genesis", ErrConfigHeadMismatch)
	}
	foldedThrough := check.Header.GetFoldedThrough()
	if head.FoldedThrough() != foldedThrough {
		return nil, fmt.Errorf("%w: the head folds through %d, the base through %d", ErrConfigHeadMismatch, head.FoldedThrough(), foldedThrough)
	}
	from := max(check.FoldedFrom, 1)
	floor := check.Floor
	if floor != nil && floor.GetVersion() == 0 && !bytes.Equal(floor.GetChain(), check.GenesisChain[:]) {
		return nil, fmt.Errorf("%w: the reader's own pin at 0 is another genesis", ErrConfigHeadMismatch)
	}
	// the base's rows, whose members' recovery bodies are read from the records as they pass; a rows error answers
	// where it always did, after the records' and the settings' checks
	var rows *bridge.ProjectionRows
	var rowsErr error
	var recovery *configRecoveryWalk
	if len(check.Rows) > 0 {
		rows = check.anchorRows
		if rows == nil {
			rows = &bridge.ProjectionRows{}
			rowsErr = proto.Unmarshal(check.Rows, rows)
		}
		if rowsErr == nil {
			recovery = newConfigRecoveryWalk(rows.GetMembers())
		}
	}
	if check.records != nil {
		if err := check.records.holdHead(head); err != nil {
			return nil, err
		}
	}
	// the head's records walked a fold at a time, each fold let go before the next (owner decision 815)
	chain := check.GenesisChain
	recordCount := uint64(0)
	var recordErr error
	err := head.eachRecord(func(record *protocol.ConfigRecord) bool {
		recordCount += 1
		n := recordCount
		if recovery != nil {
			recovery.add(record)
		}
		if record.GetN() != n {
			recordErr = fmt.Errorf("%w: the head holds no record at %d, so no chain through it", ErrConfigHeadMismatch, n)
			return false
		}
		if check.records != nil {
			if recordErr = check.records.apply(record); recordErr != nil {
				return false
			}
		}
		if n < from {
			next, err := bridge.AuthChainDigest(n, chain[:], record.GetKind(), record.GetTimeMs(), record.GetBody())
			if err != nil {
				recordErr = fmt.Errorf("%w: the record at %d: %w", ErrConfigHeadMismatch, n, err)
				return false
			}
			chain = next
			if floor != nil && floor.GetVersion() == n && !bytes.Equal(floor.GetChain(), chain[:]) {
				recordErr = fmt.Errorf("%w: the reader's own pin at %d is off the chain the head gives", ErrConfigHeadMismatch, n)
				return false
			}
			return true
		}
		if !check.FoldedKnown {
			return true
		}
		index := n - from
		if uint64(check.recordCount()) <= index {
			recordErr = fmt.Errorf("%w: the reader holds no entry at %d", ErrConfigHeadMismatch, n)
			return false
		}
		want := check.record(int(index))
		if !bytes.Equal(record.GetId(), want.Id) || record.GetN() != want.N || record.GetTimeMs() != want.TimeMs ||
			record.GetKind() != want.Kind || !bytes.Equal(record.GetBody(), want.Body) {
			recordErr = fmt.Errorf("%w: the head's record at %d is not the log's entry %d", ErrConfigHeadMismatch, n, want.N)
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if recordErr != nil {
		return nil, recordErr
	}
	if recordCount != foldedThrough {
		return nil, fmt.Errorf("%w: the head holds %d records through %d", ErrConfigHeadMismatch, recordCount, foldedThrough)
	}
	if 1 < from && from-1 <= foldedThrough && chain != check.FirstPrevChain {
		return nil, fmt.Errorf("%w: the chain the head gives does not reach the first held entry at %d", ErrConfigHeadMismatch, from)
	}

	facts := &ConfigHeadFacts{}
	if check.records != nil {
		if err := check.records.finish(); err != nil {
			return nil, err
		}
		facts.decided = check.records.decided
	}
	settings, _, err := head.ServiceSettings()
	if err != nil {
		return nil, err
	}
	if err := CheckServiceSettings(settings); err != nil {
		return nil, fmt.Errorf("%w: service_settings: %w", ErrConfigHeadMismatch, err)
	}
	if len(check.Rows) > 0 {
		if rowsErr != nil {
			return nil, fmt.Errorf("%w: binding rows: %w", ErrConfigHeadMismatch, rowsErr)
		}
		facts.recoveryBodies = recovery.bodies()
		// the base's Team scopes are its head's, the one source a reader takes them from (QD-1163), which the
		// compile a reader past its first base runs holds every later base to
		if !slices.EqualFunc(rows.GetTeamScopes(), settings.GetTeamScopes(), func(a *bridge.TeamScopeRow, b *bridge.TeamScopeRow) bool {
			return proto.Equal(a, b)
		}) {
			return nil, fmt.Errorf("%w: the rows' team scopes are not the head's", ErrConfigHeadMismatch)
		}
	}
	facts.Settings = settings
	facts.settingsRecordSha256 = head.recordSha256(ConfigHeadServiceSettingsPath)
	facts.policySha256, facts.bridgeAdminSha256 = head.policySha256(), head.bridgeAdminSha256()
	versioningRules, _, err := head.VersioningRules()
	if err != nil {
		return nil, err
	}
	if versioningRules != nil {
		if err := CheckVersioningRules(versioningRules); err != nil {
			return nil, fmt.Errorf("%w: versioning_rules: %w", ErrConfigHeadMismatch, err)
		}
		facts.VersioningRules = versioningRules
		facts.versioningRulesRecordSha256 = head.recordSha256(ConfigHeadVersioningRulesPath)
	}
	if check.AnchorState != nil {
		if facts.bridgeBlockRecordSha256, err = configBridgeBlockRecordHeld(head, check.AnchorState, nil); err != nil {
			return nil, err
		}
	}
	// a start compiles nothing, so it asks alone for what holds a compile
	if err := aclHeadUnknownWord(head); err != nil {
		return nil, err
	}
	return facts, nil
}
