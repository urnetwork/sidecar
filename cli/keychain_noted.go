// Linux's two stores as one (§5.9, owner decision 1133): the desktop's keyring, and a 0600 key file on a host that has
// none. Which of them holds U's wrap is noted beside the key file once the wrap is there. A start that doesn't reach
// that store, from cron or under another account, then reads as Locked and says which store it is. Absent, and with it
// a loss, comes only from the store that held the wrap, reached and open.
//
//	note     found                                     answer
//	keyring  in the keyring                            Present
//	keyring  not reached, closed, or it failed         Locked
//	keyring  there is no collection                    Locked: one that isn't open now may be missing from the list
//	keyring  not in the open keyring, in the key file  Present, and the note is put right
//	keyring  in neither                                Absent
//	key file the same, the other way round             a host without a keyring has none to ask
//	none     in either                                 Present, and noted
//	none     in neither                                Unsure: a first run creates, a recorded identity is Locked

package cli

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The note's file in the key store's directory. It holds the store's kind and nothing else.
const osKeyStoreNoteFile = "store"

// How long the keyring's own dialog waits for the person.
const osKeyStoreDialogTimeout = 2 * time.Minute

// This host has no keyring of this user's: no session bus, or no Secret Service on it.
var errNoSecretService = errors.New("no secret service on a session bus of this user's")

// The keyring has no collection: none was made yet, or none stands open for ur, as in KeePassXC before its database opens.
// It proves no item lost.
var errNoCollection = errors.New("the secret service has no collection")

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

// A key store that has a key file for a host without one of its own.
type osKeyStoreFiler interface {
	// Whether an item of name written now goes into that file.
	keepsInFile(name string) bool
}

// A key store that the person can open in a dialog of its own (owner decision 1134).
type osKeyStoreOpener interface {
	// Has the store ask the person, and answers whether it is open then. False at once where nothing is closed. Only for
	// a person's own act: a press in the app, or ur unlock in a terminal. ur sees nothing of what they type.
	openByPerson(ctx context.Context) bool
}

// The Secret Service over one connection, which the caller closes.
type secretServiceConnection interface {
	secretServiceCalls
	// Has the service show its own dialog and waits for the person's answer. Nil once the keyring is open. ctx's end
	// takes the dialog away. With mayMake a desktop that has no keyring yet makes one.
	open(ctx context.Context, mayMake bool) error
	// Whether the service has no collection, so that it keeps nothing until the person's dialog made one.
	bare() (bool, error)
	close()
}

// One showing of the keyring's dialog. Every press while it stands waits for the same answer.
type keyringDialog struct {
	// Ends the dialog: its time is up, or nobody waits for it any more.
	cancel context.CancelFunc
	// How many wait, under the store's stateLock.
	waitCount int
	// Closed once the dialog has gone, after opened.
	done   chan struct{}
	opened bool
}

// See the file header. Safe for concurrent use.
type notedKeyStore struct {
	log sidecar.Logger
	// The note's directory, the key file's.
	files   osKeyStoreFiles
	keyFile sidecar.SidecarKeyStore
	// errNoSecretService where this host has none. Any other error is a keyring that failed. The connection ends with ctx.
	connect func(ctx context.Context) (secretServiceConnection, error)
	// The longest a call on the keyring waits, connecting included (urSettings' KeyStoreOperationTimeout). None of them
	// asks the person anything.
	timeout time.Duration
	// Whether this desktop can show the person the keyring's dialog. One reached over ssh can't.
	showsDialogs func() bool

	// Held while a dialog stands, so a second one waits until the first has gone.
	dialogLock sync.Mutex

	stateLock sync.Mutex
	kind      osKeyStoreKind
	wait      osKeyStoreWait
	// The dialog a press joins, nil for none.
	dialog *keyringDialog
}

// What one store answered.
type notedKeyStoreAnswer struct {
	value  []byte
	status sidecar.SidecarKeyStoreStatus
	wait   osKeyStoreWait
}

func newNotedKeyStore(log sidecar.Logger, files osKeyStoreFiles, timeout time.Duration, connect func(ctx context.Context) (secretServiceConnection, error)) *notedKeyStore {
	store := &notedKeyStore{
		log: log, files: files, keyFile: &keyFileStore{files: files}, connect: connect, timeout: timeout,
		showsDialogs: func() bool { return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" },
	}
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

// Notes the store that has the wrap, name's. One that can't be noted is found again by looking in both. An agent's wallet
// key is no wrap: where it is says nothing about U.
func (self *notedKeyStore) note(name string, kind osKeyStoreKind) {
	if isUrAgentWalletItem(name) || self.noted() == kind {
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
		ctx, cancel := context.WithTimeout(context.Background(), self.timeout)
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
			if isBare, err := connection.bare(); err == nil && isBare {
				return notedKeyStoreAnswer{status: sidecar.SidecarKeyStoreLocked, wait: osKeyStoreWaitUnreached}
			}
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
			self.note(name, kind)
			self.setStanding(kind, "")
			return answer.value, sidecar.SidecarKeyStorePresent
		case answer.status == sidecar.SidecarKeyStoreLocked && (kind == noted || answer.wait != osKeyStoreWaitUnreached):
			self.setStanding(kind, answer.wait)
			return nil, sidecar.SidecarKeyStoreLocked
		}
	}
	if noted == "" {
		self.setStanding(self.available(name), osKeyStoreWaitUnknown)
		return nil, sidecar.SidecarKeyStoreUnsure
	}
	self.setStanding(noted, "")
	return nil, sidecar.SidecarKeyStoreAbsent
}

// The store a first wrap goes into: the keyring, or the key file on a host without one. A keyring with no collection waits
// for the person's dialog to make one, and where none can be shown, as over ssh, it is none. A wallet key waits for nobody.
func (self *notedKeyStore) available(name string) osKeyStoreKind {
	return osKeyStoreGuard(osKeyStoreSecretService, func() osKeyStoreKind {
		ctx, cancel := context.WithTimeout(context.Background(), self.timeout)
		defer cancel()
		connection, err := self.connect(ctx)
		if errors.Is(err, errNoSecretService) {
			return osKeyStoreKeyFile
		}
		if err != nil {
			return osKeyStoreSecretService
		}
		defer connection.close()
		if isBare, err := connection.bare(); err == nil && isBare && (isUrAgentWalletItem(name) || !self.showsDialogs()) {
			return osKeyStoreKeyFile
		}
		return osKeyStoreSecretService
	})
}

// The store a write of name's item goes to: the noted one, or the one a first wrap goes into.
func (self *notedKeyStore) writes(name string) osKeyStoreKind {
	if kind := self.noted(); kind != "" {
		return kind
	}
	return self.available(name)
}

// See osKeyStoreFiler.
func (self *notedKeyStore) keepsInFile(name string) bool {
	return self.writes(name) == osKeyStoreKeyFile
}

// Runs a write of name's item on the store it goes to.
func (self *notedKeyStore) write(name string, call func(store sidecar.SidecarKeyStore) sidecar.SidecarKeyStoreStatus) (osKeyStoreKind, sidecar.SidecarKeyStoreStatus) {
	kind := self.writes(name)
	answer := self.on(kind, func(store sidecar.SidecarKeyStore) ([]byte, sidecar.SidecarKeyStoreStatus) {
		return nil, call(store)
	})
	self.setStanding(kind, answer.wait)
	return kind, answer.status
}

// Keeps the value in the noted store, and notes a first one's. See sidecar.SidecarKeyStore.
func (self *notedKeyStore) PutSecret(name string, value []byte) sidecar.SidecarKeyStoreStatus {
	kind, status := self.write(name, func(store sidecar.SidecarKeyStore) sidecar.SidecarKeyStoreStatus {
		return store.PutSecret(name, value)
	})
	if status == sidecar.SidecarKeyStoreOk {
		self.note(name, kind)
	}
	return status
}

// Deletes the item from the noted store. See sidecar.SidecarKeyStore.
func (self *notedKeyStore) DeleteSecret(name string) sidecar.SidecarKeyStoreStatus {
	_, status := self.write(name, func(store sidecar.SidecarKeyStore) sidecar.SidecarKeyStoreStatus {
		return store.DeleteSecret(name)
	})
	return status
}

// See osKeyStoreOpener.
func (self *notedKeyStore) openByPerson(ctx context.Context) bool {
	dialog := self.joinDialog()
	if dialog == nil {
		return false
	}
	defer self.leaveDialog(dialog)
	select {
	case <-dialog.done:
		return dialog.opened
	case <-ctx.Done():
		return false
	}
}

// The dialog that stands, else a new one where the last call found the keyring closed, else nil.
func (self *notedKeyStore) joinDialog() *keyringDialog {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.dialog == nil {
		if self.wait != osKeyStoreWaitClosed {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), osKeyStoreDialogTimeout)
		self.dialog = &keyringDialog{cancel: cancel, done: make(chan struct{})}
		go self.runDialog(ctx, self.dialog)
	}
	self.dialog.waitCount += 1
	return self.dialog
}

// The last one to leave takes the dialog away.
func (self *notedKeyStore) leaveDialog(dialog *keyringDialog) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dialog.waitCount -= 1
	if dialog.waitCount == 0 {
		dialog.cancel()
		if self.dialog == dialog {
			self.dialog = nil
		}
	}
}

// Shows dialog until the person answered or ctx ends. The connection outlives ctx, so that the dialog can be told to go.
func (self *notedKeyStore) runDialog(ctx context.Context, dialog *keyringDialog) {
	defer close(dialog.done)
	self.dialogLock.Lock()
	defer self.dialogLock.Unlock()
	opened := osKeyStoreGuard(false, func() bool {
		if ctx.Err() != nil {
			return false
		}
		connectionCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), osKeyStoreDialogTimeout+self.timeout)
		defer cancel()
		connection, err := self.connect(connectionCtx)
		if err != nil {
			return false
		}
		defer connection.close()
		// where a key was noted, a keyring that is gone took it along: a new one would only hide that
		return connection.open(ctx, self.noted() == "") == nil
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dialog.opened = opened
	if self.dialog == dialog {
		self.dialog = nil
	}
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
	case kind == osKeyStoreDpapi:
		line = "Windows didn't open ur's key, which its data protection keeps for your account. Run ur unlock to try again."
	case kind == osKeyStoreKeychain && wait == osKeyStoreWaitClosed:
		line = "ur's key is in your keychain, which is closed. Run ur unlock at this Mac to open it."
	case kind == osKeyStoreKeychain:
		line = "ur's key is in your keychain, which didn't answer. Run ur unlock to try again."
	case wait == osKeyStoreWaitUnreached:
		line = "ur's key is in your desktop's keyring, which can't be reached from here. Run ur unlock in your desktop session, or start ur there."
	case wait == osKeyStoreWaitClosed:
		line = "ur's key is in your desktop's keyring, which is closed. Run ur unlock in your desktop session to open it."
	default:
		line = "ur's key is in your desktop's keyring, which didn't answer. Run ur unlock to try again."
	}
	if passOpens {
		line += " Your pass opens it too."
	}
	return line
}
