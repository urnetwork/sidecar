//go:build linux && !android

package cli

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/urnetwork/sidecar"
)

// The user's own bus is taken only from their own runtime directory, with nothing linked in (owner decision 1133).
func TestTheUsersOwnBusIsFoundInItsPlace(t *testing.T) {
	uid := os.Geteuid()
	// a short path, which a unix socket's name needs
	root := shortTestDirectory(t)
	directory := filepath.Join(root, strconv.Itoa(uid))
	bus := filepath.Join(directory, "bus")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if paths := secretServiceBusPaths("", root, uid); len(paths) != 0 {
		t.Errorf("without a socket: %v", paths)
	}
	listener, err := net.Listen("unix", bus)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if paths := secretServiceBusPaths("", root, uid); !reflect.DeepEqual(paths, []string{bus}) {
		t.Errorf("the user's bus: %v", paths)
	}

	// the same socket is no bus of another uid's, as under sudo or su
	other := filepath.Join(root, strconv.Itoa(uid+1))
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(bus, filepath.Join(other, "bus")); err != nil {
		t.Fatal(err)
	}
	if paths := secretServiceBusPaths("", root, uid+1); len(paths) != 0 {
		t.Errorf("another uid's: %v", paths)
	}

	for _, linked := range []string{"directory", "socket"} {
		linkedRoot := shortTestDirectory(t)
		linkedDirectory := filepath.Join(linkedRoot, strconv.Itoa(uid))
		if linked == "directory" {
			err = os.Symlink(directory, linkedDirectory)
		} else if err = os.Mkdir(linkedDirectory, 0o700); err == nil {
			err = os.Symlink(bus, filepath.Join(linkedDirectory, "bus"))
		}
		if err != nil {
			t.Fatal(err)
		}
		if paths := secretServiceBusPaths("", linkedRoot, uid); len(paths) != 0 {
			t.Errorf("a linked %s: %v", linked, paths)
		}
	}
	file := filepath.Join(shortTestDirectory(t), strconv.Itoa(uid))
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if paths := secretServiceBusPaths("", filepath.Dir(file), uid); len(paths) != 0 {
		t.Errorf("a file for the directory: %v", paths)
	}
}

// A shell that names no session bus finds the user's own where systemd has one, in the session's runtime directory or at
// its usual place, and nothing where none stands or where it is another's.
func TestSessionBusAddress(t *testing.T) {
	uid := os.Geteuid()
	root := shortTestDirectory(t)
	withBus, without := filepath.Join(root, "1"), filepath.Join(root, "2")
	usual := filepath.Join(root, strconv.Itoa(uid))
	for _, made := range []string{withBus, without, usual} {
		if err := os.Mkdir(made, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, directory := range []string{withBus, usual} {
		listener, err := net.Listen("unix", filepath.Join(directory, "bus"))
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
	}
	if err := os.WriteFile(filepath.Join(without, "bus"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		environment map[string]string
		runtime     string
		uid         int
		want        []string
	}{
		{environment: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/synthetic", "XDG_RUNTIME_DIR": withBus}, runtime: root, uid: uid, want: []string{"/synthetic"}},
		{runtime: root, uid: uid, want: []string{filepath.Join(usual, "bus")}},
		{environment: map[string]string{"XDG_RUNTIME_DIR": withBus}, runtime: root, uid: uid, want: []string{filepath.Join(withBus, "bus")}},
		// a file is no bus, so the usual place is looked at
		{environment: map[string]string{"XDG_RUNTIME_DIR": without}, runtime: root, uid: uid, want: []string{filepath.Join(usual, "bus")}},
		{environment: map[string]string{"XDG_RUNTIME_DIR": without}, runtime: filepath.Join(root, "3"), uid: uid},
		// the calling person's, as under sudo -E
		{environment: map[string]string{"XDG_RUNTIME_DIR": withBus}, runtime: root, uid: uid + 1},
	} {
		if paths := sessionBusPaths(func(name string) string { return c.environment[name] }, c.runtime, c.uid); !slices.Equal(paths, c.want) {
			t.Errorf("%v in %s: %q, not %q", c.environment, c.runtime, paths, c.want)
		}
	}
}

// An address in the environment is the session's word, so only its sockets are tried.
func TestASessionsAddressNamesItsSockets(t *testing.T) {
	for _, c := range []struct {
		address string
		want    []string
	}{
		{address: "unix:path=/run/user/1000/bus", want: []string{"/run/user/1000/bus"}},
		{address: "unix:path=/tmp/a%20b,guid=00", want: []string{"/tmp/a b"}},
		{address: "unix:abstract=/tmp/dbus-x,guid=00;unix:path=/b", want: []string{"@/tmp/dbus-x", "/b"}},
		{address: "tcp:host=localhost,port=1;autolaunch:", want: []string{}},
		{address: "unix:path=", want: []string{}},
	} {
		if paths := unixBusPaths(c.address); !reflect.DeepEqual(paths, c.want) {
			t.Errorf("%s: %v", c.address, paths)
		}
	}
}

// A bus that another user runs is never asked, however ur came by its address, as under sudo -E. The user's own one is,
// and one that says nothing is given up at the time limit.
func TestAnotherUsersBusIsRefused(t *testing.T) {
	path := filepath.Join(shortTestDirectory(t), "bus")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// stands in for the time limit, once the bus was asked
	limited, limit := context.WithCancel(context.Background())
	defer limit()
	toldByteCounts := make(chan int, 2)
	go func() {
		for {
			socket, err := listener.Accept()
			if err != nil {
				return
			}
			defer socket.Close()
			byteCount, _ := socket.Read(make([]byte, 64))
			toldByteCounts <- byteCount
			if 0 < byteCount {
				limit()
			}
		}
	}()
	if _, err := connectSecretServiceAt(limited, []string{path}, os.Geteuid()+1); err != errNoSecretService {
		t.Errorf("another user's bus: %v", err)
	}
	if byteCount := <-toldByteCounts; byteCount != 0 {
		t.Errorf("it was told %d bytes", byteCount)
	}
	if _, err := connectSecretServiceAt(limited, []string{path}, os.Geteuid()); err == nil || err == errNoSecretService {
		t.Errorf("a bus that hangs: %v", err)
	}
	if byteCount := <-toldByteCounts; byteCount == 0 {
		t.Error("the user's own bus was not asked")
	}
	if _, err := connectSecretServiceAt(context.Background(), nil, os.Geteuid()); err != errNoSecretService {
		t.Errorf("no bus: %v", err)
	}
}

// The Secret Service calls over a real bus of this test's own, with a service that keeps its items in memory: what is
// put comes back, a missing item is Absent only from an open collection, and a closed one is Locked.
func TestTheSecretServiceOverARealBus(t *testing.T) {
	bus := startTestBus(t)
	service := startTestSecretService(t, bus)
	store := newNotedKeyStore(nil, &fakeKeyStoreFiles{files: map[string][]byte{}}, 10*time.Second, func(ctx context.Context) (secretServiceConnection, error) {
		return connectSecretServiceAt(ctx, []string{bus}, os.Geteuid())
	})
	requireRead := func(name string, value string, want sidecar.SidecarKeyStoreStatus, wantWait osKeyStoreWait) {
		t.Helper()
		got, status := store.GetSecret("synthetic-item")
		_, wait := store.standing()
		if string(got) != value || status != want || wait != wantWait {
			t.Errorf("%s: %q %d %q", name, got, status, wait)
		}
	}
	requireRead("nothing yet", "", sidecar.SidecarKeyStoreUnsure, osKeyStoreWaitUnknown)
	if status := store.PutSecret("synthetic-item", []byte("synthetic")); status != sidecar.SidecarKeyStoreOk {
		t.Fatalf("put: %d", status)
	}
	requireRead("put", "synthetic", sidecar.SidecarKeyStorePresent, "")
	service.setClosed(true, false)
	requireRead("closed, naming the item", "", sidecar.SidecarKeyStoreLocked, osKeyStoreWaitClosed)
	service.setClosed(true, true)
	requireRead("closed, naming nothing", "", sidecar.SidecarKeyStoreLocked, osKeyStoreWaitClosed)
	if status := store.PutSecret("synthetic-item", []byte("other")); status != sidecar.SidecarKeyStoreLocked {
		t.Errorf("a put into a closed collection: %d", status)
	}
	service.setClosed(false, false)
	requireRead("open again", "synthetic", sidecar.SidecarKeyStorePresent, "")
	set := func(isUnnamed bool, isMissing bool) {
		service.stateLock.Lock()
		defer service.stateLock.Unlock()
		service.isUnnamed, service.isMissing = isUnnamed, isMissing
		if isMissing {
			clear(service.items)
		}
	}
	service.setClosed(true, true)
	set(true, false)
	requireRead("closed, and not the default one", "", sidecar.SidecarKeyStoreLocked, osKeyStoreWaitClosed)
	service.setClosed(false, false)
	if status := store.PutSecret("synthetic-item", []byte("another")); status != sidecar.SidecarKeyStoreOk {
		t.Errorf("a put with no default collection: %d", status)
	}
	requireRead("put with no default collection", "another", sidecar.SidecarKeyStorePresent, "")
	set(false, false)
	if status := store.DeleteSecret("synthetic-item"); status != sidecar.SidecarKeyStoreOk {
		t.Errorf("delete: %d", status)
	}
	requireRead("deleted", "", sidecar.SidecarKeyStoreAbsent, "")
	// the note says the keyring, and none stands now, as before one opens in some desktops: that proves no loss, a delete
	// doesn't take the item for gone, and a write makes no keyring
	set(false, true)
	requireRead("no keyring at all", "", sidecar.SidecarKeyStoreLocked, osKeyStoreWaitUnreached)
	if status := store.DeleteSecret("synthetic-item"); status != sidecar.SidecarKeyStoreLocked {
		t.Errorf("a delete with no keyring at all: %d", status)
	}
	if status := store.PutSecret("synthetic-item", []byte("synthetic")); status == sidecar.SidecarKeyStoreOk {
		t.Error("a put with no keyring at all")
	}
}

// With no default collection an item goes into the first open one, and stays in the one that has it once another is the
// default.
func TestTheSecretServiceWithNoDefaultCollection(t *testing.T) {
	bus := startTestBus(t)
	service := startTestSecretService(t, bus)
	connection, err := connectSecretServiceAt(t.Context(), []string{bus}, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.close()
	set := func(isUnnamed bool, extraClosed bool) {
		service.stateLock.Lock()
		defer service.stateLock.Unlock()
		service.isUnnamed, service.hasClosedOther = isUnnamed, extraClosed
	}
	set(true, true)
	if isLocked, err := connection.put("synthetic-item", []byte("first")); err != nil || isLocked {
		t.Fatalf("a put beside a closed collection: locked %t, %v", isLocked, err)
	}
	service.setDefault(testOtherCollectionPath)
	if isLocked, err := connection.put("synthetic-item", []byte("second")); err != nil || isLocked {
		t.Fatalf("a put once another is the default: locked %t, %v", isLocked, err)
	}
	if value, ok, isLocked, err := connection.get("synthetic-item"); string(value) != "second" || !ok || isLocked || err != nil {
		t.Errorf("read %q %t %t %v", value, ok, isLocked, err)
	}
	service.setClosed(true, true)
	if isLocked, err := connection.put("other-item", []byte("synthetic")); err != nil || !isLocked {
		t.Errorf("a put with every collection closed: locked %t, %v", isLocked, err)
	}
}

// The service's own dialog over a real bus: refused, given up and answered, and a first collection made by it.
func TestTheSecretServicesDialogOverARealBus(t *testing.T) {
	bus := startTestBus(t)
	service := startTestSecretService(t, bus)
	service.setClosed(true, false)
	connection, err := connectSecretServiceAt(t.Context(), []string{bus}, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.close()
	set := func(isRefusing bool, isWaiting bool, isMissing bool) {
		service.stateLock.Lock()
		defer service.stateLock.Unlock()
		service.isRefusing, service.isWaiting, service.isMissing = isRefusing, isWaiting, isMissing
	}
	requireClosed := func(name string, want bool) {
		t.Helper()
		if isClosed, err := connection.closed(); err != nil || isClosed != want {
			t.Errorf("%s: closed %t, %v", name, isClosed, err)
		}
	}

	set(true, false, false)
	if err := connection.open(t.Context(), false); !errors.Is(err, errKeyringRefused) {
		t.Errorf("a refused dialog: %v", err)
	}
	requireClosed("refused", true)

	set(false, true, false)
	ctx, leave := context.WithCancel(t.Context())
	<-service.shown
	go func() {
		<-service.shown
		leave()
	}()
	if err := connection.open(ctx, false); !errors.Is(err, context.Canceled) {
		t.Errorf("a dialog given up: %v", err)
	}
	<-service.dismissed

	// a desktop with no keyring yet: only a write finds it closed, and one is made only where the caller says it may
	set(false, false, true)
	if _, err := connection.closed(); !errors.Is(err, errNoCollection) {
		t.Errorf("no collection yet: %v", err)
	}
	if isBare, err := connection.bare(); err != nil || !isBare {
		t.Errorf("no collection yet: bare %t, %v", isBare, err)
	}
	if isLocked, err := connection.put("synthetic-item", []byte("synthetic")); err != nil || !isLocked {
		t.Errorf("a put with no collection yet: locked %t, %v", isLocked, err)
	}
	noneCount := len(service.shown)
	if err := connection.open(t.Context(), false); err == nil || len(service.shown) != noneCount {
		t.Errorf("a keyring that was noted and is gone: %v", err)
	}
	if err := connection.open(t.Context(), true); err != nil {
		t.Error(err)
	}
	requireClosed("made", false)
	if isLocked, err := connection.put("synthetic-item", []byte("synthetic")); err != nil || isLocked {
		t.Errorf("a put into the new one: locked %t, %v", isLocked, err)
	}

	service.setClosed(true, false)
	if err := connection.open(t.Context(), false); err != nil {
		t.Error(err)
	}
	requireClosed("opened", false)
	// open already: nothing is shown
	shownCount := len(service.shown)
	if err := connection.open(t.Context(), false); err != nil || len(service.shown) != shownCount {
		t.Errorf("open already: %v, %d dialogs", err, len(service.shown)-shownCount)
	}
}

// A session bus of the test's own, its socket's path. The test is skipped on a host with no dbus-daemon.
func startTestBus(t *testing.T) string {
	t.Helper()
	program, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon")
	}
	path := filepath.Join(shortTestDirectory(t), "bus")
	command := exec.Command(program, "--session", "--nofork", "--nopidfile", "--address=unix:path="+path, "--print-address=1")
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		command.Process.Kill()
		command.Wait()
	})
	// it prints its address once it listens
	if _, err := bufio.NewReader(output).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	return path
}

// The parts of the Secret Service API that ur uses, over one collection in memory.
type testSecretService struct {
	conn *dbus.Conn

	stateLock sync.Mutex
	items     map[string][]byte
	isClosed  bool
	// closed, it finds nothing where it could say that an item is locked
	isSilent bool
	// no collection has the name default
	isUnnamed bool
	// a second collection, before the first and always closed
	hasClosedOther bool
	// the default collection, empty for the first
	defaultPath dbus.ObjectPath
	// a desktop that never kept a secret has no collection but the session's
	isMissing bool
	// the prompts shown and those dismissed, and what the person does with the next one
	shown, dismissed chan struct{}
	isRefusing       bool
	isWaiting        bool
}

const testPromptPath = dbus.ObjectPath("/org/freedesktop/secrets/prompt/p1")

// Unlock and CreateCollection leave the asking to a prompt.
func (self *testSecretService) unlock(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.isClosed {
		return paths, secretServiceNoObject, nil
	}
	return []dbus.ObjectPath{}, testPromptPath, nil
}

func (self *testSecretService) createCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return secretServiceNoObject, testPromptPath, nil
}

func (self *testSecretService) prompt(window string) *dbus.Error {
	self.shown <- struct{}{}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.isWaiting {
		return nil
	}
	if !self.isRefusing {
		self.isClosed, self.isMissing = false, false
	}
	self.conn.Emit(testPromptPath, secretPromptInterface+".Completed", self.isRefusing, dbus.MakeVariant(""))
	return nil
}

func (self *testSecretService) dismiss() *dbus.Error {
	self.dismissed <- struct{}{}
	return nil
}

func (self *testSecretService) readAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.defaultPath != "" {
		return self.defaultPath, nil
	}
	if self.isMissing || self.isUnnamed {
		return secretServiceNoObject, nil
	}
	return testCollectionPath, nil
}

func (self *testSecretService) collections(iface string, property string) (dbus.Variant, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := []dbus.ObjectPath{secretServiceSessionCollection}
	if self.hasClosedOther {
		paths = append(paths, testOtherCollectionPath)
	}
	if !self.isMissing {
		paths = append(paths, testCollectionPath)
	}
	return dbus.MakeVariant(paths), nil
}

func (self *testSecretService) setDefault(path dbus.ObjectPath) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.defaultPath = path
}

const (
	testCollectionPath      = dbus.ObjectPath("/org/freedesktop/secrets/collection/synthetic")
	testOtherCollectionPath = dbus.ObjectPath("/org/freedesktop/secrets/collection/other")
)

func startTestSecretService(t *testing.T, bus string) *testSecretService {
	t.Helper()
	conn, err := dbus.Connect("unix:path=" + bus)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	service := &testSecretService{conn: conn, items: map[string][]byte{}, shown: make(chan struct{}, 4), dismissed: make(chan struct{}, 4)}
	if err := conn.ExportMethodTable(map[string]any{
		"OpenSession": func(algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
			return dbus.MakeVariant(""), "/org/freedesktop/secrets/session/s", nil
		},
		"SearchItems":      service.searchItems,
		"GetSecrets":       service.getSecrets,
		"ReadAlias":        service.readAlias,
		"Unlock":           service.unlock,
		"CreateCollection": service.createCollection,
	}, secretServicePath, secretServiceInterface); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportMethodTable(map[string]any{"Get": service.collections}, secretServicePath, "org.freedesktop.DBus.Properties"); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportMethodTable(map[string]any{"Prompt": service.prompt, "Dismiss": service.dismiss}, testPromptPath, secretPromptInterface); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportMethodTable(map[string]any{"CreateItem": service.createItem}, testCollectionPath, secretCollectionInterface); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportMethodTable(map[string]any{
		"Get": func(iface string, property string) (dbus.Variant, *dbus.Error) {
			service.stateLock.Lock()
			defer service.stateLock.Unlock()
			return dbus.MakeVariant(service.isClosed), nil
		},
	}, testCollectionPath, "org.freedesktop.DBus.Properties"); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportMethodTable(map[string]any{
		"Get": func(iface string, property string) (dbus.Variant, *dbus.Error) { return dbus.MakeVariant(true), nil },
	}, testOtherCollectionPath, "org.freedesktop.DBus.Properties"); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportSubtreeMethodTable(map[string]any{"Delete": service.deleteItem}, testCollectionPath, secretItemInterface); err != nil {
		t.Fatal(err)
	}
	if err := conn.ExportMethodTable(map[string]any{"Close": func() *dbus.Error { return nil }}, "/org/freedesktop/secrets/session/s", secretSessionInterface); err != nil {
		t.Fatal(err)
	}
	if reply, err := conn.RequestName(secretServiceName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("the service's name: %d %v", reply, err)
	}
	return service
}

func (self *testSecretService) setClosed(isClosed bool, isSilent bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isClosed, self.isSilent = isClosed, isSilent
}

// An item's path, by its name.
func testItemPath(name string) dbus.ObjectPath {
	return testCollectionPath + dbus.ObjectPath("/i"+osKeyStoreItemFile(name))
}

func (self *testSecretService) searchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := []dbus.ObjectPath{}
	if _, ok := self.items[string(testItemPath(attributes["name"]))]; ok && attributes["application"] == secretServiceApplication {
		paths = append(paths, testItemPath(attributes["name"]))
	}
	switch {
	case !self.isClosed:
		return paths, []dbus.ObjectPath{}, nil
	case self.isSilent:
		return []dbus.ObjectPath{}, []dbus.ObjectPath{}, nil
	}
	return []dbus.ObjectPath{}, paths, nil
}

func (self *testSecretService) getSecrets(paths []dbus.ObjectPath, session dbus.ObjectPath) (map[dbus.ObjectPath]secretServiceSecret, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	secrets := map[dbus.ObjectPath]secretServiceSecret{}
	for _, path := range paths {
		if value, ok := self.items[string(path)]; ok && !self.isClosed {
			secrets[path] = secretServiceSecret{Session: session, Parameters: []byte{}, Value: value, ContentType: "application/octet-stream"}
		}
	}
	return secrets, nil
}

func (self *testSecretService) createItem(properties map[string]dbus.Variant, secret secretServiceSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	attributes, _ := properties[secretItemInterface+".Attributes"].Value().(map[string]string)
	path := testItemPath(attributes["name"])
	self.items[string(path)] = secret.Value
	return path, secretServiceNoObject, nil
}

func (self *testSecretService) deleteItem(message dbus.Message) (dbus.ObjectPath, *dbus.Error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path, _ := message.Headers[dbus.FieldPath].Value().(dbus.ObjectPath)
	delete(self.items, string(path))
	return secretServiceNoObject, nil
}
