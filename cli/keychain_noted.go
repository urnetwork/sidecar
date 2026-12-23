// Linux's two stores as one (§5.9, owner decision 1133): the desktop's keyring, and a 0600 key file on a host that has
// none. Which of them holds U's wrap is noted beside the key file once the wrap is there. A start that doesn't reach
// that store, from cron or under another account, then reads as Locked and says which store it is. Absent, and with it
// a loss, comes only from the store that held the wrap, reached and open.
//
//	note     found                                     answer
//	keyring  in the keyring                            Present
//	keyring  not reached, closed, or it failed         Locked
//	keyring  not in the open keyring, in the key file  Present, and the note is put right
//	keyring  in neither                                Absent
//	key file the same, the other way round             a host without a keyring has none to ask
//	none     in either                                 Present, and noted
//	none     in neither                                Unsure: a first run creates, a recorded identity is Locked

package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The note's file in the key store's directory. It holds the store's kind and nothing else.
const osKeyStoreNoteFile = "store"

// The longest a call on the keyring waits, connecting included. None of them asks the person anything.
const secretServiceTimeout = 10 * time.Second

// This host has no keyring of this user's: no session bus, or no Secret Service on it.
var errNoSecretService = errors.New("no secret service on a session bus of this user's")

// What keeps ur from its key, for `ur status`, the apps and the sentence of a refusal. Empty: nothing does.
type osKeyStoreWait string

const (
	// The keyring holds the key and can't be reached from here.
	osKeyStoreWaitUnreached osKeyStoreWait = "unreached"
	// The keyring is there, closed.
	osKeyStoreWaitClosed osKeyStoreWait = "closed"
	// The store answered with an error, or not in time.
	osKeyStoreWaitFailed osKeyStoreWait = "failed"
	// Nothing says which store holds the key, and neither has it.
	osKeyStoreWaitUnknown osKeyStoreWait = "unknown"
)

// A key store that says where its key is and what keeps ur from it, as its last call found it.
type osKeyStoreStander interface {
	standing() (osKeyStoreKind, osKeyStoreWait)
}

// The Secret Service over one connection, which the caller closes.
type secretServiceConnection interface {
	secretServiceCalls
	close()
}

// See the file header. Safe for concurrent use.
type notedKeyStore struct {
	log sidecar.Logger
	// The note's directory, the key file's.
	files   osKeyStoreFiles
	keyFile sidecar.SidecarKeyStore
	// errNoSecretService where this host has none. Any other error is a keyring that failed. The connection ends with ctx.
	connect func(ctx context.Context) (secretServiceConnection, error)

	stateLock sync.Mutex
	kind      osKeyStoreKind
	wait      osKeyStoreWait
}

// What one store answered.
type notedKeyStoreAnswer struct {
	value  []byte
	status sidecar.SidecarKeyStoreStatus
	wait   osKeyStoreWait
}

func newNotedKeyStore(log sidecar.Logger, files osKeyStoreFiles, connect func(ctx context.Context) (secretServiceConnection, error)) *notedKeyStore {
	store := &notedKeyStore{log: log, files: files, keyFile: &keyFileStore{files: files}, connect: connect}
	store.kind = store.noted()
	return store
}

// See osKeyStoreStander.
func (self *notedKeyStore) standing() (osKeyStoreKind, osKeyStoreWait) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kind, self.wait
}

func (self *notedKeyStore) setStanding(kind osKeyStoreKind, wait osKeyStoreWait) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kind, self.wait = kind, wait
}

// The store the note names, empty for no note and for one that doesn't read.
func (self *notedKeyStore) noted() osKeyStoreKind {
	content, err := self.files.read(osKeyStoreNoteFile)
	if err != nil {
		return ""
	}
	switch kind := osKeyStoreKind(content); kind {
	case osKeyStoreSecretService, osKeyStoreKeyFile:
		return kind
	}
	return ""
}

// Notes the store that has the wrap. One that can't be noted is found again by looking in both.
func (self *notedKeyStore) note(kind osKeyStoreKind) {
	if self.noted() == kind {
		return
	}
	if err := self.files.write(osKeyStoreNoteFile, []byte(kind)); err != nil && self.log != nil {
		self.log.Warningf("[keychain]which store holds the unlock key's wrap was not noted")
	}
}

// Runs call on the keyring, over a connection of its own: a session's bus goes with the session.
func (self *notedKeyStore) onKeyring(call func(store sidecar.SidecarKeyStore) ([]byte, sidecar.SidecarKeyStoreStatus)) notedKeyStoreAnswer {
	failed := notedKeyStoreAnswer{status: sidecar.SidecarKeyStoreLocked, wait: osKeyStoreWaitFailed}
	return osKeyStoreGuard(failed, func() notedKeyStoreAnswer {
		ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
		defer cancel()
		connection, err := self.connect(ctx)
		if errors.Is(err, errNoSecretService) {
			return notedKeyStoreAnswer{status: sidecar.SidecarKeyStoreLocked, wait: osKeyStoreWaitUnreached}
		}
		if err != nil {
			return failed
		}
		defer connection.close()
		value, status := call(&secretServiceStore{calls: connection})
		switch status {
		case sidecar.SidecarKeyStoreLocked:
			return notedKeyStoreAnswer{status: status, wait: osKeyStoreWaitClosed}
		case sidecar.SidecarKeyStoreFailed:
			return failed
		}
		return notedKeyStoreAnswer{value: value, status: status}
	})
}

// Runs call on the store named. A key file that refuses keeps the key where it is, so it is Locked too.
func (self *notedKeyStore) on(kind osKeyStoreKind, call func(store sidecar.SidecarKeyStore) ([]byte, sidecar.SidecarKeyStoreStatus)) notedKeyStoreAnswer {
	if kind == osKeyStoreSecretService {
		return self.onKeyring(call)
	}
	value, status := call(self.keyFile)
	if status == sidecar.SidecarKeyStoreFailed {
		return notedKeyStoreAnswer{status: sidecar.SidecarKeyStoreLocked, wait: osKeyStoreWaitFailed}
	}
	return notedKeyStoreAnswer{value: value, status: status}
}

// The value, or the status the file header's table says. See sidecar.SidecarKeyStore.
func (self *notedKeyStore) GetSecret(name string) ([]byte, sidecar.SidecarKeyStoreStatus) {
	noted := self.noted()
	kinds := []osKeyStoreKind{osKeyStoreKeyFile, osKeyStoreSecretService}
	if noted == osKeyStoreSecretService {
		kinds = []osKeyStoreKind{osKeyStoreSecretService, osKeyStoreKeyFile}
	}
	for _, kind := range kinds {
		answer := self.on(kind, func(store sidecar.SidecarKeyStore) ([]byte, sidecar.SidecarKeyStoreStatus) {
			return store.GetSecret(name)
		})
		switch {
		case answer.status == sidecar.SidecarKeyStorePresent:
			self.note(kind)
			self.setStanding(kind, "")
			return answer.value, sidecar.SidecarKeyStorePresent
		case answer.status == sidecar.SidecarKeyStoreLocked && (kind == noted || answer.wait != osKeyStoreWaitUnreached):
			self.setStanding(kind, answer.wait)
			return nil, sidecar.SidecarKeyStoreLocked
		}
	}
	if noted == "" {
		self.setStanding(self.available(), osKeyStoreWaitUnknown)
		return nil, sidecar.SidecarKeyStoreUnsure
	}
	self.setStanding(noted, "")
	return nil, sidecar.SidecarKeyStoreAbsent
}

// The store a first wrap goes into: the keyring, or the key file on a host without one.
func (self *notedKeyStore) available() osKeyStoreKind {
	return osKeyStoreGuard(osKeyStoreSecretService, func() osKeyStoreKind {
		ctx, cancel := context.WithTimeout(context.Background(), secretServiceTimeout)
		defer cancel()
		connection, err := self.connect(ctx)
		if errors.Is(err, errNoSecretService) {
			return osKeyStoreKeyFile
		}
		if err == nil {
			connection.close()
		}
		return osKeyStoreSecretService
	})
}

// Runs a write on the noted store, or on the one a first wrap goes into.
func (self *notedKeyStore) write(call func(store sidecar.SidecarKeyStore) sidecar.SidecarKeyStoreStatus) (osKeyStoreKind, sidecar.SidecarKeyStoreStatus) {
	kind := self.noted()
	if kind == "" {
		kind = self.available()
	}
	answer := self.on(kind, func(store sidecar.SidecarKeyStore) ([]byte, sidecar.SidecarKeyStoreStatus) {
		return nil, call(store)
	})
	self.setStanding(kind, answer.wait)
	return kind, answer.status
}

// Keeps the value in the noted store, and notes a first one's. See sidecar.SidecarKeyStore.
func (self *notedKeyStore) PutSecret(name string, value []byte) sidecar.SidecarKeyStoreStatus {
	kind, status := self.write(func(store sidecar.SidecarKeyStore) sidecar.SidecarKeyStoreStatus {
		return store.PutSecret(name, value)
	})
	if status == sidecar.SidecarKeyStoreOk {
		self.note(kind)
	}
	return status
}

// Deletes the item from the noted store. See sidecar.SidecarKeyStore.
func (self *notedKeyStore) DeleteSecret(name string) sidecar.SidecarKeyStoreStatus {
	_, status := self.write(func(store sidecar.SidecarKeyStore) sidecar.SidecarKeyStoreStatus {
		return store.DeleteSecret(name)
	})
	return status
}

// What a person can do where the keychain didn't open: which store holds the key, and the way to it. passOpens: a pass
// is set. Empty where nothing keeps ur from its store.
func osKeyStoreWaitLine(kind osKeyStoreKind, wait osKeyStoreWait, passOpens bool) string {
	line := ""
	switch {
	case wait == "":
		return ""
	case wait == osKeyStoreWaitUnknown:
		line = "Neither your desktop's keyring nor ur's key file has ur's key. If you set ur up in your desktop session, run ur unlock there."
	case kind == osKeyStoreKeyFile:
		line = "ur can't read its key file. The file and its folder must be yours and closed to other users (modes 0600 and 0700)."
	case wait == osKeyStoreWaitUnreached:
		line = "ur's key is in your desktop's keyring, which can't be reached from here. Run ur unlock in your desktop session, or start ur there."
	case wait == osKeyStoreWaitClosed:
		line = "ur's key is in your desktop's keyring, which is closed. Open the keyring, then run ur unlock."
	default:
		line = "ur's key is in your desktop's keyring, which didn't answer. Run ur unlock to try again."
	}
	if passOpens {
		line += " Your pass opens it too."
	}
	return line
}
