// Signing keys by hash, the sidecar's side (§6.9's keys row; owner decision 821; D-TEAM-44). Rows, pins and links
// hold a signing key's 32-byte hash, bridge.SigningKeyHash, and the whole key, 1,984 B once its kind switches to the
// double key, is kept once: in the admission that named it, and at keys/<hex hash> in the config repo, which the
// admitting device writes with its statement (ConfigSigningKeyFile). A SigningKeyStore is a reader's copy: the keys
// it has used, in memory up to SidecarSigningKeySettings.MemoryKeyCount and sealed on disk under the network's
// signing-keys directory, so a reader keeps the keys it has used.
//
// A verifier holding a hash takes the key from Signed.public_key, checks its hash and keeps it
// (bridge.VerifySignedByHash); one with no key carried asks this store, which reads memory, then disk, then the config
// head's keys/<hex hash>, then api's GET /sidecar/signing-key/<hex hash>, and refuses bytes whose hash differs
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

// One network's signing keys by hash. Safe for concurrent use.
type SigningKeyStore struct {
	settings *SidecarSigningKeySettings
	disk     SidecarStore
	config   func() SigningKeyConfigReader
	api      SigningKeyFetcher

	stateLock sync.Mutex
	memory    map[[bridge.SigningKeyHashSize]byte][]byte
	// memory's hashes, oldest kept first, so the oldest goes past MemoryKeyCount
	order [][bridge.SigningKeyHashSize]byte
}

// A store over args. Refuses a disk it cannot narrow to its directory.
func NewSigningKeyStore(args *SigningKeyStoreArgs) (*SigningKeyStore, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarSigningKeySettings()
	}
	if settings.MemoryKeyCount <= 0 || settings.FetchTimeout <= 0 {
		return nil, fmt.Errorf("%w: SigningKeys", errInvalidSettings)
	}
	self := &SigningKeyStore{
		settings: settings,
		config:   args.Config,
		api:      args.Api,
		memory:   map[[bridge.SigningKeyHashSize]byte][]byte{},
	}
	if args.Disk != nil {
		disk, err := args.Disk.Directory(signingKeysStoreDirectory, signingKeysStoreClass)
		if err != nil {
			return nil, err
		}
		self.disk = disk
	}
	return self, nil
}

// Whether publicKey has a signing key's length: the seam's Ed25519 key today, the double key once its kind switches.
func isSigningKeyLength(publicKey []byte) bool {
	return len(publicKey) == bridge.SigningPublicKeyByteCount || len(publicKey) == bridge.SigningPublicKeySize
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
	hashHex, ok := strings.CutPrefix(path, ConfigHeadSigningKeyPrefix)
	if !ok || len(hashHex) != 2*bridge.SigningKeyHashSize {
		return false
	}
	decoded, err := hex.DecodeString(hashHex)
	return err == nil && hex.EncodeToString(decoded) == hashHex
}

// Keeps publicKey, in memory and on disk, and answers its hash. Refuses bytes of no signing key's length.
func (self *SigningKeyStore) Keep(publicKey []byte) ([bridge.SigningKeyHashSize]byte, error) {
	if !isSigningKeyLength(publicKey) {
		return [bridge.SigningKeyHashSize]byte{}, fmt.Errorf("%w: a key of %d bytes", ErrSigningKeyMismatch, len(publicKey))
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	if self.remember(keyHash, publicKey) && self.disk != nil {
		if err := self.writeDisk(keyHash, publicKey); err != nil {
			return keyHash, err
		}
	}
	return keyHash, nil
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
// kept once found. ErrSigningKeyUnknown when none has it.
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
		if err := self.disk.Remove(name); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return data, nil
}

// Seals publicKey at its hash's name.
func (self *SigningKeyStore) writeDisk(keyHash [bridge.SigningKeyHashSize]byte, publicKey []byte) error {
	writer, err := self.disk.Create(hex.EncodeToString(keyHash[:]))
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
