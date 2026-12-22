//go:build !windows

// The end-to-end tests' stand-in for a desktop's Secret Service (sidecartest/computer's KeyStore) with the D-Bus client
// ur uses: every call of keychain_linux.go's, with its signatures, over a socket.

package main

import (
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/urnetwork/sidecar/sidecartest/computer"
)

func TestKeyStoreStandInAnswersAsASecretService(t *testing.T) {
	// a socket's address holds about a hundred bytes, fewer than a test's own folder may take
	folder, err := os.MkdirTemp("/tmp", "ur-bus-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	path := filepath.Join(folder, "bus")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	store := computer.ServeKeyStore(listener)
	t.Cleanup(func() { store.Close() })
	other := &computer.KeyStoreItem{Label: "mail", Attributes: map[string]string{"application": "mail.example"}, Secret: []byte("synthetic other")}
	store.Put(other)

	conn, err := dbus.Connect("unix:path=" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	call := func(object dbus.BusObject, method string, arguments []any, results ...any) {
		t.Helper()
		if err := object.Call(method, 0, arguments...).Store(results...); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	for name, want := range map[string]bool{"org.freedesktop.secrets": true, "org.freedesktop.portal.Desktop": false} {
		var owned bool
		if call(conn.BusObject(), "org.freedesktop.DBus.NameHasOwner", []any{name}, &owned); owned != want {
			t.Fatalf("%s is owned: %t", name, owned)
		}
	}
	service := conn.Object("org.freedesktop.secrets", "/org/freedesktop/secrets")
	attributes := map[string]string{"application": "network.ur.cli", "name": "synthetic-item"}
	search := func() []dbus.ObjectPath {
		t.Helper()
		var unlocked, locked []dbus.ObjectPath
		if call(service, "org.freedesktop.Secret.Service.SearchItems", []any{attributes}, &unlocked, &locked); len(locked) != 0 {
			t.Fatalf("locked items: %v", locked)
		}
		return unlocked
	}
	if found := search(); len(found) != 0 {
		t.Fatalf("an empty store finds %v", found)
	}
	var output dbus.Variant
	var session, alias dbus.ObjectPath
	call(service, "org.freedesktop.Secret.Service.OpenSession", []any{"plain", dbus.MakeVariant("")}, &output, &session)
	call(service, "org.freedesktop.Secret.Service.ReadAlias", []any{"default"}, &alias)
	collection := conn.Object("org.freedesktop.secrets", alias)
	if locked, err := collection.GetProperty("org.freedesktop.Secret.Collection.Locked"); err != nil || locked.Value() != false {
		t.Fatalf("the collection's Locked: %v %v", locked, err)
	}
	type secret struct {
		Session     dbus.ObjectPath
		Parameters  []byte
		Value       []byte
		ContentType string
	}
	// the second write takes the first one's place
	for _, value := range []string{"synthetic first", "synthetic second value"} {
		var item, prompt dbus.ObjectPath
		call(collection, "org.freedesktop.Secret.Collection.CreateItem", []any{map[string]dbus.Variant{
			"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant("ur unlock key"),
			"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(attributes),
		}, secret{Session: session, Parameters: []byte{}, Value: []byte(value), ContentType: "application/octet-stream"}, true}, &item, &prompt)
		found := search()
		if prompt != "/" || len(found) != 1 || found[0] != item {
			t.Fatalf("made %s, prompt %s, found %v", item, prompt, found)
		}
		secrets := map[dbus.ObjectPath]secret{}
		call(service, "org.freedesktop.Secret.Service.GetSecrets", []any{found, session}, &secrets)
		if string(secrets[item].Value) != value {
			t.Fatalf("read %q for %q", secrets[item].Value, value)
		}
	}
	held := store.Items(map[string]string{"application": "network.ur.cli"})
	if len(held) != 1 || held[0].Label != "ur unlock key" || !maps.Equal(held[0].Attributes, attributes) || string(held[0].Secret) != "synthetic second value" {
		t.Fatalf("the test sees %+v", held)
	}
	var prompt dbus.ObjectPath
	call(conn.Object("org.freedesktop.secrets", search()[0]), "org.freedesktop.Secret.Item.Delete", nil, &prompt)
	if found := search(); prompt != "/" || len(found) != 0 {
		t.Fatalf("after the delete: prompt %s, found %v", prompt, found)
	}
	call(conn.Object("org.freedesktop.secrets", session), "org.freedesktop.Secret.Session.Close", nil)
	if err := store.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(store.Items(nil), []*computer.KeyStoreItem{other}) {
		t.Fatalf("another program's item: %+v", store.Items(nil))
	}
	// a call it does not know is refused, and the test reads it
	if err := service.Call("org.freedesktop.Secret.Service.Lock", 0, []dbus.ObjectPath{alias}).Err; err == nil || store.Err() == nil {
		t.Fatalf("an unknown call: %v, %v", err, store.Err())
	}
}
