// Which of Linux's two stores wraps U (§5.9), chosen once and kept. The desktop's Secret Service answers in a session
// that has a bus and does not in one that has none, as a daemon started over ssh, by cron or before anyone signs in, so
// a choice made anew at each start would ask the key file for what the Secret Service holds, read Absent, and take a
// device for lost that is not (D-CORE-15):
//
//	first     nothing is wrapped yet: the Secret Service where one answers and has a default collection to keep an item in,
//	          else the key file, and the choice goes to <state>/keystore/kind before anything is wrapped
//	after     the recorded store and no other. A Secret Service that does not answer now is Failed, never Absent and
//	          never the key file, and it is asked again, over a new connection where the old one ended
//	older     a state of before the record: the key file where it holds U's wrap, else the Secret Service
//
// The choice names no secret. One that does not read is Failed too, so nothing is created or deleted on a guess.

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The recorded choice's file in the key store's directory, beside the key files, whose names are digests.
const osKeyStoreChoiceName = "kind"

// The key store that wraps U cannot be told or does not open: nothing is read, created or deleted until it does.
const osKeyStoreUnavailable osKeyStoreKind = "unavailable"

// A key store that refuses every call, for one that is there and cannot be used: Failed, so nobody takes it for empty.
type failedKeyStore struct{}

func (self failedKeyStore) PutSecret(name string, value []byte) sidecar.SidecarKeyStoreStatus {
	return sidecar.SidecarKeyStoreFailed
}

func (self failedKeyStore) GetSecret(name string) ([]byte, sidecar.SidecarKeyStoreStatus) {
	return nil, sidecar.SidecarKeyStoreFailed
}

func (self failedKeyStore) DeleteSecret(name string) sidecar.SidecarKeyStoreStatus {
	return sidecar.SidecarKeyStoreFailed
}

// Secret Service calls over one connection.
type secretServiceConnection interface {
	secretServiceCalls
	// An error where the service has no default collection, locked or not, or does not say: it can keep no item.
	usable() error
	// Whether the connection still stands. One that ended answers nothing again.
	connected() bool
	close()
}

// The Secret Service over a connection made when a call needs one: a session bus that comes up after the daemon, or one
// that ended and came back, is reached with no restart.
type reconnectingSecretService struct {
	connect func() (secretServiceConnection, error)

	stateLock sync.Mutex
	// nil until a call needs one
	current secretServiceConnection
}

// The connection that stands, or a new one.
func (self *reconnectingSecretService) connection() (secretServiceConnection, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current != nil && self.current.connected() {
		return self.current, nil
	}
	if self.current != nil {
		self.current.close()
		self.current = nil
	}
	connection, err := self.connect()
	if err != nil {
		return nil, err
	}
	self.current = connection
	return connection, nil
}

// Gives up the connection a call failed over, which may have ended or may answer nothing again, so the next call makes
// its own.
func (self *reconnectingSecretService) drop(connection secretServiceConnection) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == connection {
		self.current = nil
	}
	connection.close()
}

// See secretServiceConnection.
func (self *reconnectingSecretService) usable() error {
	connection, err := self.connection()
	if err != nil {
		return err
	}
	if err := connection.usable(); err != nil {
		self.drop(connection)
		return err
	}
	return nil
}

// See secretServiceCalls.
func (self *reconnectingSecretService) get(name string) ([]byte, bool, bool, error) {
	connection, err := self.connection()
	if err != nil {
		return nil, false, false, err
	}
	value, found, locked, err := connection.get(name)
	if err != nil {
		self.drop(connection)
	}
	return value, found, locked, err
}

// See secretServiceCalls.
func (self *reconnectingSecretService) put(name string, value []byte) (bool, error) {
	connection, err := self.connection()
	if err != nil {
		return false, err
	}
	locked, err := connection.put(name, value)
	if err != nil {
		self.drop(connection)
	}
	return locked, err
}

// See secretServiceCalls.
func (self *reconnectingSecretService) remove(name string) (bool, error) {
	connection, err := self.connection()
	if err != nil {
		return false, err
	}
	locked, err := connection.remove(name)
	if err != nil {
		self.drop(connection)
	}
	return locked, err
}

// Linux's two stores, from which open takes the one that wraps U.
type osKeyStoreChoice struct {
	// <state>/keystore: the key files, and the choice's record.
	Directory string
	// Whether the key file may hold U where no Secret Service answers.
	KeyFileFallback bool
	// The instance's state, which says whether a key store wraps U already. Nil for a caller with items of its own, the
	// agent's wallet or a purge: only the Secret Service serves it, and only while it answers.
	Backend sidecar.SidecarStoreBackend
	// Connects to a session bus whose Secret Service answers.
	Connect func() (secretServiceConnection, error)
	Log     sidecar.Logger
}

// The choice's files.
func (self *osKeyStoreChoice) files() *osKeyStoreDirectory {
	return &osKeyStoreDirectory{directory: self.Directory}
}

// The store recorded, or empty where none is. It creates nothing.
func (self *osKeyStoreChoice) recorded() (osKeyStoreKind, error) {
	if _, err := os.Lstat(filepath.Join(self.Directory, osKeyStoreChoiceName)); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	content, err := self.files().read(osKeyStoreChoiceName)
	if err != nil {
		return "", err
	}
	switch kind := osKeyStoreKind(strings.TrimSpace(string(content))); kind {
	case osKeyStoreSecretService, osKeyStoreKeyFile:
		return kind, nil
	}
	return "", errors.New("the record of the key store does not decode")
}

// The store that wraps U already, or empty where none does and the choice is free. held says whether the record names it,
// or the key file is there, rather than that nothing else can hold it.
func (self *osKeyStoreChoice) kept() (kind osKeyStoreKind, held bool, err error) {
	if self.Backend == nil {
		return "", false, nil
	}
	// an unlock.wrap that does not read is refused by the instance before it asks any store
	if wrapped, err := sidecar.SidecarKeyStoreWrapsUnlockKey(self.Backend); err == nil && !wrapped {
		return "", false, nil
	}
	if recorded, err := self.recorded(); err != nil || recorded != "" {
		return recorded, true, err
	}
	for _, name := range self.itemNames() {
		if _, err := os.Lstat(filepath.Join(self.Directory, osKeyStoreItemFile(name))); err == nil {
			return osKeyStoreKeyFile, false, nil
		}
	}
	return osKeyStoreSecretService, false, nil
}

// The items that may hold U's wrap.
func (self *osKeyStoreChoice) itemNames() []string {
	names, err := sidecar.SidecarUnlockItemNames(self.Backend, sidecar.DefaultSidecarSettings().KeychainSettings)
	if err != nil {
		return nil
	}
	return names
}

// Whether the Secret Service holds one of U's items, which ends the doubt of a state with no record.
func (self *osKeyStoreChoice) holdsItem(calls secretServiceCalls) bool {
	for _, name := range self.itemNames() {
		value, found, locked, err := calls.get(name)
		clear(value)
		if err == nil && (found || locked) {
			return true
		}
	}
	return false
}

// The store and what it is. A nil store is a host with none that may hold U: the pass alone.
func (self *osKeyStoreChoice) open() (sidecar.SidecarKeyStore, osKeyStoreKind, error) {
	log := self.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	kind, held, err := self.kept()
	if err != nil {
		log.Errorf("[keychain]which key store holds the unlock key cannot be read, and nothing opens, is created or is deleted until it can: %s", err)
		return failedKeyStore{}, osKeyStoreUnavailable, nil
	}
	service := &reconnectingSecretService{connect: self.Connect}
	free := kind == ""
	var connectErr error
	if free {
		// a host reached over ssh may offer a service that has no collection there, or does not start: it would take the
		// choice and never the wrap
		connectErr = service.usable()
	} else if kind != osKeyStoreKeyFile {
		_, connectErr = service.connection()
	}
	if free {
		switch {
		case connectErr == nil:
			kind = osKeyStoreSecretService
		case self.KeyFileFallback && self.Directory != "":
			kind = osKeyStoreKeyFile
		default:
			return nil, osKeyStorePass, nil
		}
	}
	// a state with no record is recorded once what holds U is sure
	sure := free || kind == osKeyStoreKeyFile || connectErr == nil && self.holdsItem(service)
	if self.Backend != nil && !held && sure {
		if err := self.files().write(osKeyStoreChoiceName, []byte(kind)); err != nil {
			if free {
				// nothing is wrapped yet, so refusing loses nothing, and a later start could not tell
				log.Errorf("[keychain]the choice of a key store cannot be recorded, and nothing is created until it can: %s", err)
				return failedKeyStore{}, osKeyStoreUnavailable, nil
			}
			log.Warningf("[keychain]the choice of a key store cannot be recorded: %s", err)
		}
	}
	if kind == osKeyStoreKeyFile {
		log.Warningf("[keychain]no secret service: the unlock key's wrap is in a 0600 key file")
		return &keyFileStore{files: self.files()}, osKeyStoreKeyFile, nil
	}
	if connectErr != nil {
		log.Warningf("[keychain]the desktop's Secret Service holds the unlock key and does not answer, so nothing opens until it does: %s", connectErr)
	}
	return &secretServiceStore{calls: service}, osKeyStoreSecretService, nil
}

// The key store of a daemon whose state is in backend, as open answers it: a platform store that does not open, where one
// wraps U already, is one that fails, since with none the wrap would read as lost.
func daemonKeyStore(backend sidecar.SidecarStoreBackend, log sidecar.Logger, open func() (sidecar.SidecarKeyStore, osKeyStoreKind, error)) (sidecar.SidecarKeyStore, osKeyStoreKind) {
	store, kind, err := open()
	if err == nil && store != nil {
		return store, kind
	}
	if err == nil {
		err = errors.New("this system has none")
	}
	if wrapped, wrapErr := sidecar.SidecarKeyStoreWrapsUnlockKey(backend); wrapErr != nil || wrapped {
		log.Errorf("[ur]the key store that holds the unlock key does not open, and nothing opens, is created or is deleted until it does: %s", err)
		return failedKeyStore{}, osKeyStoreUnavailable
	}
	log.Warningf("[ur]no OS key store: the pass alone wraps the unlock key: %s", err)
	return nil, osKeyStorePass
}

// The session bus of a user whose session names none, as a shell over ssh has it: systemd's, in the user's runtime
// directory, where it stands; empty where none does.
func sessionBusAddress(getenv func(name string) string, runtimeDirectory string) string {
	if address := getenv("DBUS_SESSION_BUS_ADDRESS"); address != "" {
		return address
	}
	if directory := getenv("XDG_RUNTIME_DIR"); directory != "" {
		runtimeDirectory = directory
	}
	path := filepath.Join(runtimeDirectory, "bus")
	if info, err := os.Stat(path); err != nil || info.Mode()&fs.ModeSocket == 0 {
		return ""
	}
	return fmt.Sprintf("unix:path=%s", path)
}

// How the key store that holds the unlock key refuses, as ur status's reply says it.
const (
	urKeyStoreLocked = "locked"
	urKeyStoreFailed = "failed"
)

// What a person reads of such a refusal, after what it is: what to do, and that nothing is to be done to ur itself.
func urKeyStoreRefusalText(refusal string) string {
	if refusal == urKeyStoreLocked {
		return "it is locked: unlock it, and ur goes on by itself"
	}
	return "it does not answer: nothing was deleted, and ur goes on by itself once it does"
}
