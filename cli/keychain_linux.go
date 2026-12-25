//go:build linux && !android

// The Linux stores (§5.9): on a desktop, U's wrap in the Secret Service over the session D-Bus, one item a name in the
// default collection, labelled for ur and found by its attributes; on a headless host, the pass, else a 0600 key file
// with a warning in `ur status`. A host with no session bus or no Secret Service is headless. keychain_noted.go keeps
// the two apart: once one holds the wrap, a start that doesn't reach it, a service that stops answering and a closed
// collection are Locked, never Absent (D-CORE-15).
//
// The bus is this user's or none (owner decision 1133). It is the one the process was started with, else the one at its
// usual place, /run/user/<uid>/bus, whose directory and socket must belong to the effective uid and be no links. Either
// way the process at the other end must run as that uid, so under sudo or su ur never reads the calling person's keyring.
//
// Secrets cross the bus in the "plain" session algorithm, which the specification allows between a client and the
// service on one host; the dh-ietf1024-sha256-aes128-cbc-pkcs7 session is not built yet.

package cli

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
)

// The Secret Service's names (freedesktop.org Secret Service API 0.2).
const (
	secretServiceName         = "org.freedesktop.secrets"
	secretServicePath         = "/org/freedesktop/secrets"
	secretServiceInterface    = "org.freedesktop.Secret.Service"
	secretCollectionInterface = "org.freedesktop.Secret.Collection"
	secretItemInterface       = "org.freedesktop.Secret.Item"
	secretSessionInterface    = "org.freedesktop.Secret.Session"
	secretPromptInterface     = "org.freedesktop.Secret.Prompt"
	// The attribute that marks this tool's items, and the one naming each.
	secretServiceApplication = "network.ur.cli"
	// "/" is the specification's no object, as a prompt or a missing alias answers.
	secretServiceNoObject = dbus.ObjectPath("/")
	// The collection in memory that a service may offer beside the kept ones.
	secretServiceSessionCollection = dbus.ObjectPath("/org/freedesktop/secrets/collection/session")
)

// A Secret Service Secret struct, (oayays).
type secretServiceSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// The Secret Service over one session bus connection.
type dbusSecretService struct {
	conn *dbus.Conn
}

// See secretServiceConnection.
func (self *dbusSecretService) close() {
	self.conn.Close()
}

// The service's object.
func (self *dbusSecretService) service() dbus.BusObject {
	return self.conn.Object(secretServiceName, secretServicePath)
}

// The attributes that find one item.
func secretServiceAttributes(name string) map[string]string {
	return map[string]string{"application": secretServiceApplication, "name": name}
}

// A plain session, which the caller closes.
func (self *dbusSecretService) openSession() (dbus.ObjectPath, error) {
	var output dbus.Variant
	var session dbus.ObjectPath
	if err := self.service().Call(secretServiceInterface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &session); err != nil {
		return "", err
	}
	return session, nil
}

// Closes a session.
func (self *dbusSecretService) closeSession(session dbus.ObjectPath) {
	self.conn.Object(secretServiceName, session).Call(secretSessionInterface+".Close", 0)
}

// The unlocked and locked items holding name.
func (self *dbusSecretService) search(name string) ([]dbus.ObjectPath, []dbus.ObjectPath, error) {
	var unlocked, locked []dbus.ObjectPath
	if err := self.service().Call(secretServiceInterface+".SearchItems", 0, secretServiceAttributes(name)).Store(&unlocked, &locked); err != nil {
		return nil, nil, err
	}
	return unlocked, locked, nil
}

// The item's secret. See secretServiceCalls.
func (self *dbusSecretService) get(name string) ([]byte, bool, bool, error) {
	unlocked, locked, err := self.search(name)
	if err != nil {
		return nil, false, false, err
	}
	if len(unlocked) == 0 {
		return nil, false, 0 < len(locked), nil
	}
	session, err := self.openSession()
	if err != nil {
		return nil, false, false, err
	}
	defer self.closeSession(session)
	secrets := map[dbus.ObjectPath]secretServiceSecret{}
	if err := self.service().Call(secretServiceInterface+".GetSecrets", 0, unlocked[:1], session).Store(&secrets); err != nil {
		return nil, false, false, err
	}
	secret, ok := secrets[unlocked[0]]
	if !ok {
		return nil, false, false, errors.New("the secret service answered no secret for its item")
	}
	return secret.Value, true, false, nil
}

// The default collection's path, empty on a desktop that has none.
func (self *dbusSecretService) defaultCollectionPath() (dbus.ObjectPath, error) {
	var path dbus.ObjectPath
	if err := self.service().Call(secretServiceInterface+".ReadAlias", 0, "default").Store(&path); err != nil {
		return "", err
	}
	if path == secretServiceNoObject {
		return "", nil
	}
	return path, nil
}

// The collections an item may be in: the default one, else every one. None on a desktop that never kept a secret.
func (self *dbusSecretService) collectionPaths() ([]dbus.ObjectPath, error) {
	path, err := self.defaultCollectionPath()
	if err != nil {
		return nil, err
	}
	if path != "" {
		return []dbus.ObjectPath{path}, nil
	}
	collectionsVariant, err := self.service().GetProperty(secretServiceInterface + ".Collections")
	if err != nil {
		return nil, err
	}
	paths, ok := collectionsVariant.Value().([]dbus.ObjectPath)
	if !ok {
		return nil, errors.New("the secret service's Collections is no list of paths")
	}
	// the session collection ends with the session, so ur keeps nothing in it
	return slices.DeleteFunc(paths, func(path dbus.ObjectPath) bool { return path == secretServiceSessionCollection }), nil
}

// Whether the collection at path is locked.
func (self *dbusSecretService) collectionLocked(path dbus.ObjectPath) (bool, error) {
	lockedVariant, err := self.conn.Object(secretServiceName, path).GetProperty(secretCollectionInterface + ".Locked")
	if err != nil {
		return false, err
	}
	locked, ok := lockedVariant.Value().(bool)
	if !ok {
		return false, errors.New("the collection's Locked is not a bool")
	}
	return locked, nil
}

// Whether a collection an item may be in is locked. Without any there is nothing to open, and no item. See
// secretServiceCalls.
func (self *dbusSecretService) closed() (bool, error) {
	paths, err := self.collectionPaths()
	if err != nil {
		return false, err
	}
	for _, path := range paths {
		if locked, err := self.collectionLocked(path); err != nil || locked {
			return locked, err
		}
	}
	return false, nil
}

// The collection that name's item is written to: the one that has it, since a second item elsewhere could be read in its
// place, else the default one, else the first open one. True where the person has to open or make one first: without any
// it is closed as far as a daemon can tell, and the person's dialog makes the first.
func (self *dbusSecretService) collectionFor(name string) (dbus.ObjectPath, bool, error) {
	unlocked, locked, err := self.search(name)
	if err != nil {
		return "", false, err
	}
	if 0 < len(unlocked) {
		item := string(unlocked[0])
		return dbus.ObjectPath(item[:strings.LastIndexByte(item, '/')]), false, nil
	}
	if 0 < len(locked) {
		return "", true, nil
	}
	paths, err := self.collectionPaths()
	if err != nil {
		return "", false, err
	}
	for _, path := range paths {
		if isLocked, err := self.collectionLocked(path); err != nil || !isLocked {
			return path, false, err
		}
	}
	return "", true, nil
}

// Creates or replaces the item. See secretServiceCalls.
func (self *dbusSecretService) put(name string, value []byte) (bool, error) {
	path, isLocked, err := self.collectionFor(name)
	if err != nil || isLocked {
		return isLocked, err
	}
	session, err := self.openSession()
	if err != nil {
		return false, err
	}
	defer self.closeSession(session)
	properties := map[string]dbus.Variant{
		secretItemInterface + ".Label":      dbus.MakeVariant("ur unlock key"),
		secretItemInterface + ".Attributes": dbus.MakeVariant(secretServiceAttributes(name)),
	}
	secret := secretServiceSecret{Session: session, Parameters: []byte{}, Value: value, ContentType: "application/octet-stream"}
	var item, prompt dbus.ObjectPath
	if err := self.conn.Object(secretServiceName, path).Call(secretCollectionInterface+".CreateItem", 0, properties, secret, true).Store(&item, &prompt); err != nil {
		return false, err
	}
	// a prompt is a person's to answer, which a daemon cannot: the collection reads as locked
	return prompt != secretServiceNoObject, nil
}

// Deletes the item. See secretServiceCalls.
func (self *dbusSecretService) remove(name string) (bool, error) {
	unlocked, locked, err := self.search(name)
	if err != nil {
		return false, err
	}
	if 0 < len(locked) {
		return true, nil
	}
	for _, item := range unlocked {
		var prompt dbus.ObjectPath
		if err := self.conn.Object(secretServiceName, item).Call(secretItemInterface+".Delete", 0).Store(&prompt); err != nil {
			return false, err
		}
		if prompt != secretServiceNoObject {
			return true, nil
		}
	}
	return false, nil
}

// The person closed the keyring's dialog, or the desktop couldn't show one.
var errKeyringRefused = errors.New("the keyring's dialog was closed")

// The service's own dialog for the collections an item may be in, or with mayMake for a first one where there is none.
// See secretServiceConnection.
func (self *dbusSecretService) open(ctx context.Context, mayMake bool) error {
	paths, err := self.collectionPaths()
	if err != nil {
		return err
	}
	var prompt dbus.ObjectPath
	switch {
	case 0 < len(paths):
		var unlocked []dbus.ObjectPath
		err = self.service().Call(secretServiceInterface+".Unlock", 0, paths).Store(&unlocked, &prompt)
	case mayMake:
		var made dbus.ObjectPath
		properties := map[string]dbus.Variant{secretCollectionInterface + ".Label": dbus.MakeVariant("Default keyring")}
		err = self.service().Call(secretServiceInterface+".CreateCollection", 0, properties, "default").Store(&made, &prompt)
	default:
		return errors.New("the secret service has no collection")
	}
	if err != nil || prompt == secretServiceNoObject {
		return err
	}
	return self.answer(ctx, prompt)
}

// Shows prompt and waits until the person answered it. ctx's end dismisses it.
func (self *dbusSecretService) answer(ctx context.Context, prompt dbus.ObjectPath) error {
	signals := make(chan *dbus.Signal, 4)
	self.conn.Signal(signals)
	defer self.conn.RemoveSignal(signals)
	err := self.conn.AddMatchSignal(dbus.WithMatchObjectPath(prompt), dbus.WithMatchInterface(secretPromptInterface), dbus.WithMatchMember("Completed"))
	if err != nil {
		return err
	}
	object := self.conn.Object(secretServiceName, prompt)
	if err := object.Call(secretPromptInterface+".Prompt", 0, "").Err; err != nil {
		return err
	}
	for {
		select {
		case signal, ok := <-signals:
			if !ok {
				return errors.New("the session bus ended")
			}
			if signal.Path != prompt || signal.Name != secretPromptInterface+".Completed" || len(signal.Body) == 0 {
				continue
			}
			if dismissed, ok := signal.Body[0].(bool); !ok || dismissed {
				return errKeyringRefused
			}
			return nil
		case <-ctx.Done():
			object.Call(secretPromptInterface+".Dismiss", 0)
			return ctx.Err()
		}
	}
}

// The user's Secret Service, or errNoSecretService on a host without one. The connection ends with ctx.
func connectSecretService(ctx context.Context) (secretServiceConnection, error) {
	uid := os.Geteuid()
	return connectSecretServiceAt(ctx, secretServiceBusPaths(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), "/run/user", uid), uid)
}

// The sockets a session bus of uid's may be at, abstract ones with an "@": those address names, else the user's own bus.
func secretServiceBusPaths(address string, runtimeDirectory string, uid int) []string {
	if address != "" {
		return unixBusPaths(address)
	}
	directory := filepath.Join(runtimeDirectory, strconv.Itoa(uid))
	path := filepath.Join(directory, "bus")
	if !ownedBy(directory, uid, fs.ModeDir) || !ownedBy(path, uid, fs.ModeSocket) {
		return nil
	}
	return []string{path}
}

// Whether path is uid's and of this type, a link being neither a directory nor a socket.
func ownedBy(path string, uid int, fileType fs.FileMode) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Type() != fileType {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == uid
}

// The unix sockets of a D-Bus address (D-Bus specification, "Server Addresses"). No other transport names its peer.
func unixBusPaths(address string) []string {
	paths := []string{}
	for _, server := range strings.Split(address, ";") {
		keys, ok := strings.CutPrefix(server, "unix:")
		if !ok {
			continue
		}
		for _, pair := range strings.Split(keys, ",") {
			key, escaped, _ := strings.Cut(pair, "=")
			value, err := url.PathUnescape(escaped)
			if err != nil || value == "" {
				continue
			}
			switch key {
			case "path":
				paths = append(paths, value)
			case "abstract":
				paths = append(paths, "@"+value)
			}
		}
	}
	return paths
}

// connectSecretService over the first of paths that uid's own bus answers at.
func connectSecretServiceAt(ctx context.Context, paths []string, uid int) (secretServiceConnection, error) {
	socket := dialBus(ctx, paths, uid)
	if socket == nil {
		return nil, errNoSecretService
	}
	conn, err := dbus.ConnectUnix(socket, dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	service := &dbusSecretService{conn: conn}
	offered, err := service.offered()
	if err == nil && !offered {
		err = errNoSecretService
	}
	if err != nil {
		service.close()
		return nil, err
	}
	return service, nil
}

// The first of paths with a process of uid's at the other end, nil for none.
func dialBus(ctx context.Context, paths []string, uid int) *net.UnixConn {
	dialer := &net.Dialer{}
	for _, path := range paths {
		socket, err := dialer.DialContext(ctx, "unix", path)
		if err != nil {
			continue
		}
		if unixSocket, ok := socket.(*net.UnixConn); ok && checkBusPeer(unixSocket, uid) == nil {
			return unixSocket
		}
		socket.Close()
	}
	return nil
}

// Refuses a bus that another user runs, or whose user can't be read.
func checkBusPeer(socket *net.UnixConn, uid int) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if peerErr != nil {
		return peerErr
	}
	if int(peer.Uid) != uid {
		return errors.New("the session bus is another user's")
	}
	return nil
}

// Whether the bus has a Secret Service, running or started by the first call.
func (self *dbusSecretService) offered() (bool, error) {
	var owned bool
	if err := self.conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, secretServiceName).Store(&owned); err != nil {
		return false, err
	}
	if owned {
		return true, nil
	}
	var activatable []string
	if err := self.conn.BusObject().Call("org.freedesktop.DBus.ListActivatableNames", 0).Store(&activatable); err != nil {
		return false, err
	}
	return slices.Contains(activatable, secretServiceName), nil
}

// The Secret Service on a desktop, and a key file on a headless host (keychain_noted.go).
func newOsKeyStore(args *osKeyStoreArgs) (sidecar.SidecarKeyStore, osKeyStoreKind, error) {
	store := newNotedKeyStore(args.Log, &osKeyStoreDirectory{directory: args.Directory}, connectSecretService)
	kind, _ := store.standing()
	return store, kind, nil
}
