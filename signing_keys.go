// Signing keys by hash, the sidecar's side (§6.9's keys row; owner decision 821; D-TEAM-44). Rows, pins and links
// hold a signing key's 32-byte hash, bridge.SigningKeyHash, and the whole key, 1,984 B once its kind switches to the
// double key, is kept once: in the admission that named it, and at keys/<hex hash> in the config repo, which the
// admitting device writes with its statement (ConfigSigningKeyFile). A SigningKeyStore is a reader's copy: the keys
// it has used, in memory up to SidecarSigningKeySettings.MemoryKeyCount and sealed on disk under the network's
// signing-keys directory, so a reader keeps the keys it has used.
//
// A verifier holding a hash takes the key from Signed.public_key, checks its hash and keeps it
// (bridge.VerifySignedByHash); one with no key carried asks this store, which reads memory, then disk, then the config
// head's keys/<hex hash>, then GET /sidecar/signing-key/<hex hash> of api, or of the device that holds a Community
// network's log (storage_log_routes.go), and refuses bytes whose hash differs
// wherever they came from, so neither the repo nor api is trusted for them. Nothing here holds rows yet:
// sig-rows-config, sig-rows-bridge and sig-links move rows to hashes.
//
// Checks go through protocol/bridge's functions alone, never crypto/ed25519. Nothing here creates, derives or
// unwraps a key, so nothing calls testHookSecret. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// keys/<hex hash> in the config repo: the whole key some admission names (§6.9's keys row).
	ConfigHeadSigningKeyPrefix = "keys/"
	// The network's sealed directory, and its files' class, of the keys this device has used.
	signingKeysStoreDirectory = "signing-keys"
	signingKeysStoreClass     = "signing-keys"
)

var (
	// No key with that hash was found in memory, on disk, in the config head or at api.
	ErrSigningKeyUnknown = errors.New("signing key unknown")
	// Bytes offered as a key are no signing key's, or do not hash to the hash they were found under.
	ErrSigningKeyMismatch = errors.New("signing key refused")
)

// The config head as this store reads it: one file's bytes, nil and no error when the head holds none.
// *ConfigHead is one.
type SigningKeyConfigReader interface {
	ReadFile(path string) ([]byte, error)
}

// api's GET /sidecar/signing-key/<hex hash>. *SidecarApi is one; an unknown hash is ErrSigningKeyUnknown.
type SigningKeyFetcher interface {
	GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error)
}

// What a SigningKeyStore reads.
type SigningKeyStoreArgs struct {
	// Nil for DefaultSidecarSigningKeySettings.
	Settings *SidecarSigningKeySettings
	// The network's store, which the store narrows to its own directory; nil keeps keys in memory alone.
	Disk SidecarStore
	// The config head to read keys/ from at each miss, the newest the caller holds; nil, or a nil answer, for none.
	Config func() SigningKeyConfigReader
	// api's lookup; nil for none.
	Api SigningKeyFetcher
}

// The records a SigningKeyStore keeps its keys in, one a key, named by its hash in hex: a network's store narrowed to
// signingKeysStoreDirectory, or a component's own records under a prefix of their own, as the Forwarder's are, whose
// store is no SidecarStore.
type signingKeyRecords interface {
	Open(name string) (io.ReadCloser, error)
	Create(name string) (SidecarStoreWriter, error)
	Remove(name string) error
}

// Records that also write a key durable only at their store's next sync (ForwarderBatchStore's CreateBatched), as the
// Forwarder's do, so a head's keys take one flush (keepBatched).
type signingKeyBatchRecords interface {
	signingKeyRecords
	CreateBatched(name string) (SidecarStoreWriter, error)
}

// One network's signing keys by hash. Safe for concurrent use.
type SigningKeyStore struct {
	settings *SidecarSigningKeySettings
	disk     signingKeyRecords
	config   func() SigningKeyConfigReader
	api      SigningKeyFetcher

	stateLock sync.Mutex
	memory    map[[bridge.SigningKeyHashSize]byte][]byte
	// memory's hashes, oldest kept first, so the oldest goes past MemoryKeyCount
	order [][bridge.SigningKeyHashSize]byte
}

// A store over args. Refuses a disk it cannot narrow to its directory.
func NewSigningKeyStore(args *SigningKeyStoreArgs) (*SigningKeyStore, error) {
	var records signingKeyRecords
	if args.Disk != nil {
		disk, err := args.Disk.Directory(signingKeysStoreDirectory, signingKeysStoreClass)
		if err != nil {
			return nil, err
		}
		records = disk
	}
	return newSigningKeyStore(args.Settings, records, args.Config, args.Api)
}

// A store keeping its keys in records, nil for memory alone, with settings nil for DefaultSidecarSigningKeySettings.
func newSigningKeyStore(
	settings *SidecarSigningKeySettings, records signingKeyRecords, config func() SigningKeyConfigReader, api SigningKeyFetcher,
) (*SigningKeyStore, error) {
	if settings == nil {
		settings = DefaultSidecarSigningKeySettings()
	}
	if settings.MemoryKeyCount <= 0 || settings.FetchTimeout <= 0 {
		return nil, fmt.Errorf("%w: SigningKeys", errInvalidSettings)
	}
	return &SigningKeyStore{
		settings: settings,
		disk:     records,
		config:   config,
		api:      api,
		memory:   map[[bridge.SigningKeyHashSize]byte][]byte{},
	}, nil
}

// Whether publicKey has a signing key's length: the double key's 1,984 bytes, every kind of decision 821's keys being
// a double key since identity keys switched.
func isSigningKeyLength(publicKey []byte) bool {
	return len(publicKey) == bridge.SigningPublicKeySize
}

// keys/<hex hash>, the config repo's file of a key with that hash.
func ConfigSigningKeyPath(keyHash [bridge.SigningKeyHashSize]byte) string {
	return ConfigHeadSigningKeyPrefix + hex.EncodeToString(keyHash[:])
}

// The file the admitting device writes beside its statement (§6.9's keys row): its path, keys/<hex hash>, and its
// bytes, the key itself.
func ConfigSigningKeyFile(publicKey []byte) (string, []byte, error) {
	if !isSigningKeyLength(publicKey) {
		return "", nil, fmt.Errorf("%w: a key of %d bytes", ErrSigningKeyMismatch, len(publicKey))
	}
	return ConfigSigningKeyPath(bridge.SigningKeyHash(publicKey)), bytes.Clone(publicKey), nil
}

// Whether path is keys/<hex hash>, 32 bytes in lowercase hex, which a config head may hold.
func configHeadSigningKeyPathKnown(path string) bool {
	_, ok := configHeadSigningKeyHash(path)
	return ok
}

// The hash a keys/<hex hash> path names, false for a path that is none (configHeadSigningKeyPathKnown).
func configHeadSigningKeyHash(path string) ([bridge.SigningKeyHashSize]byte, bool) {
	hashHex, ok := strings.CutPrefix(path, ConfigHeadSigningKeyPrefix)
	if !ok || len(hashHex) != 2*bridge.SigningKeyHashSize {
		return [bridge.SigningKeyHashSize]byte{}, false
	}
	decoded, err := hex.DecodeString(hashHex)
	if err != nil || hex.EncodeToString(decoded) != hashHex {
		return [bridge.SigningKeyHashSize]byte{}, false
	}
	return [bridge.SigningKeyHashSize]byte(decoded), true
}

// Keeps publicKey, in memory and on disk, and answers its hash. Refuses bytes of no signing key's length. A key memory
// had let go of that the disk holds, read back and held to its hash, is not written again: memory keeps few keys where
// it is a tunnel's (ForwarderSettings.SigningKeys), and each compile keeps again the keys its entries carry, which would
// otherwise cost a durable write, two flushes, a key a compile.
func (self *SigningKeyStore) Keep(publicKey []byte) ([bridge.SigningKeyHashSize]byte, error) {
	if !isSigningKeyLength(publicKey) {
		return [bridge.SigningKeyHashSize]byte{}, fmt.Errorf("%w: a key of %d bytes", ErrSigningKeyMismatch, len(publicKey))
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	if self.remember(keyHash, publicKey) && self.disk != nil {
		if held, err := self.readDisk(keyHash); err == nil && held != nil {
			return keyHash, nil
		}
		if err := self.writeDisk(keyHash, publicKey, false); err != nil {
			// memory holds no key the disk failed to keep, so the next Keep or keepBatched writes it again
			self.forget(keyHash)
			return keyHash, err
		}
	}
	return keyHash, nil
}

// Keeps a key a caller has checked against keyHash on disk, whether or not memory holds it, through the records'
// CreateBatched where they batch (signingKeyBatchRecords): the record is then durable only at the caller's sync of the
// store, which the Forwarder makes once for all of a head's keys before it records the head (keepHeadKeys; QD-1837).
// Also how a record that does not read is replaced. Unlike Keep it puts no key in memory, which holds the keys
// look-ups used: a head's 1,667 keys pass through on their way to disk, where a look-up finds each. A store with no
// disk keeps the key in memory, its only place.
func (self *SigningKeyStore) keepBatched(keyHash [bridge.SigningKeyHashSize]byte, publicKey []byte) error {
	if self.disk == nil {
		self.remember(keyHash, publicKey)
		return nil
	}
	if err := self.writeDisk(keyHash, publicKey, true); err != nil {
		// memory holds no key the disk failed to keep, so the next look-up does not take it for kept
		self.forget(keyHash)
		return err
	}
	return nil
}

// Takes keyHash's key out of memory, if memory holds it.
func (self *SigningKeyStore) forget(keyHash [bridge.SigningKeyHashSize]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.memory[keyHash]; !ok {
		return
	}
	delete(self.memory, keyHash)
	self.order = slices.DeleteFunc(self.order, func(held [bridge.SigningKeyHashSize]byte) bool { return held == keyHash })
}

// Takes every key out of memory that keep does not hold: for a store of a replay's own, whose keys no disk keeps.
func (self *SigningKeyStore) retain(keep map[[bridge.SigningKeyHashSize]byte]bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.order = slices.DeleteFunc(self.order, func(held [bridge.SigningKeyHashSize]byte) bool {
		if keep[held] {
			return false
		}
		delete(self.memory, held)
		return true
	})
}

// The keys in memory, which the caller must not change, oldest kept first.
func (self *SigningKeyStore) held() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := make([][]byte, 0, len(self.order))
	for _, keyHash := range self.order {
		held = append(held, self.memory[keyHash])
	}
	return held
}

// Puts publicKey in memory, the oldest going past MemoryKeyCount. False when memory held it already.
func (self *SigningKeyStore) remember(keyHash [bridge.SigningKeyHashSize]byte, publicKey []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.memory[keyHash]; ok {
		return false
	}
	for self.settings.MemoryKeyCount <= len(self.order) {
		delete(self.memory, self.order[0])
		self.order = self.order[1:]
	}
	self.memory[keyHash] = bytes.Clone(publicKey)
	self.order = append(self.order, keyHash)
	return true
}

// The key with keyHash: from memory, disk, the config head or api, in that order, each answer held to the hash, and
// kept once found. ErrSigningKeyUnknown when none has it; any other error but ErrSigningKeyMismatch is a source that
// could not answer, so the key may still be found.
func (self *SigningKeyStore) Lookup(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	self.stateLock.Lock()
	held, ok := self.memory[keyHash]
	self.stateLock.Unlock()
	if ok {
		return bytes.Clone(held), nil
	}

	if self.disk != nil {
		publicKey, err := self.readDisk(keyHash)
		if err != nil {
			return nil, err
		}
		if publicKey != nil {
			self.remember(keyHash, publicKey)
			return publicKey, nil
		}
	}

	if self.config != nil {
		if head := self.config(); head != nil {
			data, err := head.ReadFile(ConfigSigningKeyPath(keyHash))
			if err != nil {
				return nil, err
			}
			if data != nil {
				if !signingKeyHashes(data, keyHash) {
					return nil, fmt.Errorf("%w: the config's keys/ file does not hash to its name", ErrSigningKeyMismatch)
				}
				return self.keepFound(keyHash, data)
			}
		}
	}

	if self.api != nil {
		fetchCtx, cancel := context.WithTimeout(ctx, self.settings.FetchTimeout)
		defer cancel()
		data, err := self.api.GetSigningKey(fetchCtx, keyHash)
		if err != nil {
			return nil, err
		}
		if !signingKeyHashes(data, keyHash) {
			return nil, fmt.Errorf("%w: api's key does not hash to the one asked for", ErrSigningKeyMismatch)
		}
		return self.keepFound(keyHash, data)
	}
	return nil, ErrSigningKeyUnknown
}

// A copy of the key with keyHash where memory holds it, else nil: the disk and the sources past it are not read.
func (self *SigningKeyStore) inMemory(keyHash [bridge.SigningKeyHashSize]byte) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.memory[keyHash])
}

// Whether the store holds the key with keyHash, in memory or on disk, asking neither the config head nor api: a key
// it holds on disk stays there, read and checked but not put in memory.
func (self *SigningKeyStore) holds(keyHash [bridge.SigningKeyHashSize]byte) (bool, error) {
	self.stateLock.Lock()
	_, ok := self.memory[keyHash]
	self.stateLock.Unlock()
	if ok || self.disk == nil {
		return ok, nil
	}
	publicKey, err := self.readDisk(keyHash)
	return publicKey != nil, err
}

// Whether data is a signing key whose hash is keyHash.
func signingKeyHashes(data []byte, keyHash [bridge.SigningKeyHashSize]byte) bool {
	return isSigningKeyLength(data) && bridge.SigningKeyHash(data) == keyHash
}

// Keeps a key found outside this store and answers a copy.
func (self *SigningKeyStore) keepFound(keyHash [bridge.SigningKeyHashSize]byte, publicKey []byte) ([]byte, error) {
	if _, err := self.Keep(publicKey); err != nil {
		return nil, err
	}
	return bytes.Clone(publicKey), nil
}

// The key on disk under keyHash, nil when none is. A file that does not hash to its name is removed and read as none.
func (self *SigningKeyStore) readDisk(keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	name := hex.EncodeToString(keyHash[:])
	file, err := self.disk.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, bridge.SigningPublicKeySize+1))
	if err != nil {
		return nil, err
	}
	if !signingKeyHashes(data, keyHash) {
		// Windows removes no file that is open
		file.Close()
		if err := self.disk.Remove(name); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return data, nil
}

// Seals publicKey at its hash's name, durable at its Commit, or where batched and the records batch, at their store's
// next sync (keepBatched).
func (self *SigningKeyStore) writeDisk(keyHash [bridge.SigningKeyHashSize]byte, publicKey []byte, batched bool) error {
	name := hex.EncodeToString(keyHash[:])
	var writer SidecarStoreWriter
	var err error
	if batchRecords, ok := self.disk.(signingKeyBatchRecords); ok && batched {
		writer, err = batchRecords.CreateBatched(name)
	} else {
		writer, err = self.disk.Create(name)
	}
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(publicKey); err != nil {
		return err
	}
	return writer.Commit()
}

// Checks signed as bridge.VerifySigned does under keyAlg, for a verifier that holds only the signer's key hash. A
// key the statement carries is held to the hash and kept (bridge.VerifySignedByHash); with none carried, Lookup finds
// it. Answers the key the statement verified under.
func (self *SigningKeyStore) VerifySigned(
	ctx context.Context,
	signed *bridge.Signed,
	purpose string,
	expectedType bridge.SignedType,
	keyAlg bridge.SignedKeyAlg,
	keyHash [bridge.SigningKeyHashSize]byte,
) ([]byte, error) {
	if signed == nil {
		return nil, bridge.ErrSignedMissing
	}
	if len(signed.GetPublicKey()) != 0 {
		publicKey, err := bridge.VerifySignedByHash(signed, purpose, expectedType, keyAlg, keyHash[:])
		if err != nil {
			return nil, err
		}
		if _, err := self.Keep(publicKey); err != nil {
			return nil, err
		}
		return publicKey, nil
	}
	publicKey, err := self.Lookup(ctx, keyHash)
	if err != nil {
		return nil, err
	}
	if err := bridge.VerifySigned(signed, purpose, expectedType, keyAlg, publicKey); err != nil {
		return nil, err
	}
	return publicKey, nil
}

// An api answer of 404 for a key: no key of the caller's networks has that hash.
func signingKeyApiUnknown(err error) bool {
	var apiErr *SidecarApiError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}
