//go:build !windows

// The Secret Service of a Linux desktop (freedesktop.org Secret Service API 0.2) over one session bus connection: one
// item a name in the default collection, labelled for ur and found by its attributes, and the service's own dialog for a
// collection that is closed. It builds beside keychain_linux.go, which finds the bus, so a test drives it against a bus of
// its own on any Unix. Every call ends with the connection's context (keychain_noted.go), since D-Bus bounds none itself.
//
// Secrets cross the bus in the "plain" session algorithm, which the specification allows between a client and the
// service on one host; the dh-ietf1024-sha256-aes128-cbc-pkcs7 session is not built yet.

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"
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

// The service on conn's bus, or errNoSecretService where the bus has none and starts none. conn is closed with an error.
func newDbusSecretService(conn *dbus.Conn) (*dbusSecretService, error) {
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

// See secretServiceConnection.
func (self *dbusSecretService) bare() (bool, error) {
	paths, err := self.collectionPaths()
	return len(paths) == 0, err
}

// Whether a collection an item may be in is locked, errNoCollection where there is none. See secretServiceCalls.
func (self *dbusSecretService) closed() (bool, error) {
	paths, err := self.collectionPaths()
	if err != nil {
		return false, err
	}
	if len(paths) == 0 {
		return false, errNoCollection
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
		secretItemInterface + ".Label":      dbus.MakeVariant(osKeyStoreItemLabel(name)),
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
	if len(unlocked) == 0 {
		// only an open collection's word says that there is nothing to delete
		return self.closed()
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
		return errNoCollection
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
