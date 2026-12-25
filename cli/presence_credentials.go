package cli

// The WebAuthn credentials that a provider of this host made, by key_id: an authenticator is asked for a credential by
// its own id, which can be longer than a key_id may be. One JSON file under <state>/presence, both ids in hex. Neither is
// a secret: the private key stays in the authenticator.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/urnetwork/sidecar"
)

// Safe for concurrent use.
type urPresenceCredentials struct {
	path           string
	keyIdByteCount int
	log            sidecar.Logger
	// one read or rewrite of the file at a time: never stateLock, since it is held across the file
	fileLock sync.Mutex
}

func (self *urPresenceCredentials) readWithLock() (map[string]string, error) {
	encoded, err := os.ReadFile(self.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	keyIdCredentials := map[string]string{}
	if err := json.Unmarshal(encoded, &keyIdCredentials); err != nil {
		return nil, fmt.Errorf("the presence keys' file does not decode: %w", err)
	}
	return keyIdCredentials, nil
}

// Replaces the file whole, by a temporary file and a rename.
func (self *urPresenceCredentials) writeWithLock(keyIdCredentials map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(self.path), 0o700); err != nil {
		return err
	}
	encoded, err := json.Marshal(keyIdCredentials)
	if err != nil {
		return err
	}
	temporary := self.path + ".new"
	if err := os.WriteFile(temporary, encoded, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, self.path)
}

// The credential id of keyId, false for one this provider did not make.
func (self *urPresenceCredentials) credentialId(keyId []byte) ([]byte, bool) {
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	keyIdCredentials, err := self.readWithLock()
	if err != nil {
		self.log.Warningf("[presence]%s", err)
		return nil, false
	}
	credentialHex, ok := keyIdCredentials[hex.EncodeToString(keyId)]
	if !ok {
		return nil, false
	}
	credentialId, err := hex.DecodeString(credentialHex)
	return credentialId, err == nil
}

// Keeps a new credential and gives its key_id, the start of the credential id's hash.
func (self *urPresenceCredentials) keep(credentialId []byte) ([]byte, error) {
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	keyIdCredentials, err := self.readWithLock()
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(credentialId)
	keyId := hash[:self.keyIdByteCount]
	keyIdCredentials[hex.EncodeToString(keyId)] = hex.EncodeToString(credentialId)
	if err := self.writeWithLock(keyIdCredentials); err != nil {
		return nil, err
	}
	return keyId, nil
}

// A key_id that isn't kept is no error.
func (self *urPresenceCredentials) forget(keyId []byte) error {
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	keyIdCredentials, err := self.readWithLock()
	if err != nil {
		return err
	}
	name := hex.EncodeToString(keyId)
	if _, ok := keyIdCredentials[name]; !ok {
		return nil
	}
	delete(keyIdCredentials, name)
	return self.writeWithLock(keyIdCredentials)
}
