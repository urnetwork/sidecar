//go:build !windows

// The Secret Service of a Linux desktop (freedesktop.org Secret Service API 0.2) over the session D-Bus: one item a name
// in the default collection, labelled for ur and found by its attributes. It builds beside keychain_linux.go, which uses
// it, so a test drives it against a bus of its own on any Unix.
//
// Secrets cross the bus in the "plain" session algorithm, which the specification allows between a client and the
// service on one host; the dh-ietf1024-sha256-aes128-cbc-pkcs7 session is not built yet.

package main

import (
	"context"
	"errors"
	"slices"
	"time"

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
	// The attribute that marks this tool's items, and the one naming each.
	secretServiceApplication = "network.ur.cli"
	// "/" is the specification's no object, as a prompt or a missing alias answers.
	secretServiceNoObject = dbus.ObjectPath("/")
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
	// ends the connection's own context, and with it whatever still waits on it
	cancel context.CancelFunc
	// The most one get, put or remove takes, all its calls together. D-Bus bounds no call by itself, and a service that
	// hangs would hold the daemon's start and every request that opens the keychain.
	operationTimeout time.Duration
}

// Whether the connection still stands.
func (self *dbusSecretService) connected() bool {
	return self.conn.Connected()
}

// Ends the connection.
func (self *dbusSecretService) close() {
	self.cancel()
	self.conn.Close()
}

// The context of one operation.
func (self *dbusSecretService) operation() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), self.operationTimeout)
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
func (self *dbusSecretService) openSession(ctx context.Context) (dbus.ObjectPath, error) {
	var output dbus.Variant
	var session dbus.ObjectPath
	if err := self.service().CallWithContext(ctx, secretServiceInterface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &session); err != nil {
		return "", err
	}
	return session, nil
}

// Closes a session.
func (self *dbusSecretService) closeSession(ctx context.Context, session dbus.ObjectPath) {
	self.conn.Object(secretServiceName, session).CallWithContext(ctx, secretSessionInterface+".Close", 0)
}

// The unlocked and locked items holding name.
func (self *dbusSecretService) search(ctx context.Context, name string) ([]dbus.ObjectPath, []dbus.ObjectPath, error) {
	var unlocked, locked []dbus.ObjectPath
	if err := self.service().CallWithContext(ctx, secretServiceInterface+".SearchItems", 0, secretServiceAttributes(name)).Store(&unlocked, &locked); err != nil {
		return nil, nil, err
	}
	return unlocked, locked, nil
}

// Whether a search that found nothing may have missed the item, or why that cannot be told. A locked collection's items
// may stand in no search, as KeePassXC's do, and so do those of a service that has no collection now; an open default
// collection, where put keeps every item, answers for all of them.
func (self *dbusSecretService) hides(ctx context.Context) (bool, error) {
	_, locked, err := self.defaultCollection(ctx)
	return locked, err
}

// See secretServiceConnection.
func (self *dbusSecretService) usable() error {
	ctx, cancel := self.operation()
	defer cancel()
	_, _, err := self.defaultCollection(ctx)
	return err
}

// The item's secret. See secretServiceCalls.
func (self *dbusSecretService) get(name string) ([]byte, bool, bool, error) {
	ctx, cancel := self.operation()
	defer cancel()
	unlocked, locked, err := self.search(ctx, name)
	if err != nil {
		return nil, false, false, err
	}
	if len(unlocked) == 0 {
		if 0 < len(locked) {
			return nil, false, true, nil
		}
		hidden, err := self.hides(ctx)
		return nil, false, hidden, err
	}
	session, err := self.openSession(ctx)
	if err != nil {
		return nil, false, false, err
	}
	defer self.closeSession(ctx, session)
	secrets := map[dbus.ObjectPath]secretServiceSecret{}
	if err := self.service().CallWithContext(ctx, secretServiceInterface+".GetSecrets", 0, unlocked[:1], session).Store(&secrets); err != nil {
		return nil, false, false, err
	}
	secret, ok := secrets[unlocked[0]]
	if !ok {
		return nil, false, false, errors.New("the secret service answered no secret for its item")
	}
	return secret.Value, true, false, nil
}

// The default collection, and whether it is locked.
func (self *dbusSecretService) defaultCollection(ctx context.Context) (dbus.BusObject, bool, error) {
	var path dbus.ObjectPath
	if err := self.service().CallWithContext(ctx, secretServiceInterface+".ReadAlias", 0, "default").Store(&path); err != nil {
		return nil, false, err
	}
	if path == secretServiceNoObject || path == "" {
		return nil, false, errors.New("the secret service has no default collection")
	}
	collection := self.conn.Object(secretServiceName, path)
	var lockedVariant dbus.Variant
	err := collection.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, secretCollectionInterface, "Locked").Store(&lockedVariant)
	if err != nil {
		return nil, false, err
	}
	locked, ok := lockedVariant.Value().(bool)
	if !ok {
		return nil, false, errors.New("the collection's Locked is not a bool")
	}
	return collection, locked, nil
}

// Creates or replaces the item. See secretServiceCalls.
func (self *dbusSecretService) put(name string, value []byte) (bool, error) {
	ctx, cancel := self.operation()
	defer cancel()
	collection, locked, err := self.defaultCollection(ctx)
	if err != nil || locked {
		return locked, err
	}
	session, err := self.openSession(ctx)
	if err != nil {
		return false, err
	}
	defer self.closeSession(ctx, session)
	properties := map[string]dbus.Variant{
		secretItemInterface + ".Label":      dbus.MakeVariant(osKeyStoreItemLabel(name)),
		secretItemInterface + ".Attributes": dbus.MakeVariant(secretServiceAttributes(name)),
	}
	secret := secretServiceSecret{Session: session, Parameters: []byte{}, Value: value, ContentType: "application/octet-stream"}
	var item, prompt dbus.ObjectPath
	if err := collection.CallWithContext(ctx, secretCollectionInterface+".CreateItem", 0, properties, secret, true).Store(&item, &prompt); err != nil {
		return false, err
	}
	// a prompt is a person's to answer, which a daemon cannot: the collection reads as locked
	return prompt != secretServiceNoObject, nil
}

// Deletes the item. See secretServiceCalls.
func (self *dbusSecretService) remove(name string) (bool, error) {
	ctx, cancel := self.operation()
	defer cancel()
	unlocked, locked, err := self.search(ctx, name)
	if err != nil {
		return false, err
	}
	if 0 < len(locked) {
		return true, nil
	}
	if len(unlocked) == 0 {
		return self.hides(ctx)
	}
	for _, item := range unlocked {
		var prompt dbus.ObjectPath
		if err := self.conn.Object(secretServiceName, item).CallWithContext(ctx, secretItemInterface+".Delete", 0).Store(&prompt); err != nil {
			return false, err
		}
		if prompt != secretServiceNoObject {
			return true, nil
		}
	}
	return false, nil
}

// A connection to the session bus at address whose Secret Service answers or can be started, or an error for a host with
// none. operationTimeout bounds the connecting as it does each operation after it.
func connectSecretService(address string, operationTimeout time.Duration) (*dbusSecretService, error) {
	if address == "" {
		return nil, errors.New("no session bus")
	}
	connCtx, cancel := context.WithCancel(context.Background())
	// the handshake reads with no bound of its own, and ends with the connection's context
	timer := time.AfterFunc(operationTimeout, cancel)
	conn, err := dbus.Connect(address, dbus.WithContext(connCtx))
	if err != nil {
		timer.Stop()
		cancel()
		return nil, err
	}
	service := &dbusSecretService{conn: conn, cancel: cancel, operationTimeout: operationTimeout}
	if !timer.Stop() {
		service.close()
		return nil, errors.New("the session bus did not answer in time")
	}
	if err := service.offered(); err != nil {
		service.close()
		return nil, err
	}
	return service, nil
}

// An error where the bus has no Secret Service and starts none.
func (self *dbusSecretService) offered() error {
	ctx, cancel := self.operation()
	defer cancel()
	var owned bool
	if err := self.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, secretServiceName).Store(&owned); err != nil || owned {
		return err
	}
	var activatable []string
	if err := self.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.ListActivatableNames", 0).Store(&activatable); err != nil {
		return err
	}
	if !slices.Contains(activatable, secretServiceName) {
		return errors.New("no secret service on the session bus")
	}
	return nil
}
