//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The auth keys' names in the config's names file (config_auth_key_names.go).

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// QD-1763: a head keeps each auth key's name under its id beside the devices' names, which a change to one never
// touches; an empty name removes it, the newest keys stay at the bound, and a row this release cannot show is left out
// without refusing the head.
func TestConfigAuthKeyNamesLiveInTheNamesFile(t *testing.T) {
	net := newTestConfigNet(t)
	devices := testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{{SidecarId: net.owner.sidecarId.Bytes(), Name: "laptop"}}})
	head, err := testConfigHead(t, net).WithFile(ConfigHeadNamesPath, devices)
	if err != nil {
		t.Fatal(err)
	}
	keyIds := []Id{{1}, {2}, {3}}
	settings := &ConfigAuthKeyNameSettings{NameMaxRuneCount: 64, MaxCount: 2}
	requireNames := func(head *ConfigHead, want map[Id]string) {
		t.Helper()
		got, err := head.AuthKeyNames()
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("the head names %v, not %v: %v", got, want, err)
		}
		if table, err := head.Names(); err != nil || len(table.GetNames()) != 1 || table.GetNames()[0].GetName() != "laptop" {
			t.Errorf("the devices' names changed: %v, %v", table, err)
		}
	}
	name := func(head *ConfigHead, authKeyId Id, name string) *ConfigHead {
		t.Helper()
		named, err := head.withAuthKeyName(authKeyId, nil, name, settings)
		if err != nil {
			t.Fatal(err)
		}
		return named
	}
	requireNames(head, map[Id]string{})
	one := name(name(head, keyIds[1], "CI runners"), keyIds[0], "Build farm")
	requireNames(one, map[Id]string{keyIds[0]: "Build farm", keyIds[1]: "CI runners"})
	if table, _ := one.Names(); string(table.GetAuthKeys()[0].GetAuthKeyId()) != string(keyIds[0].Bytes()) {
		t.Error("the names are not in key id order")
	}
	if name(one, keyIds[1], "CI runners") != one {
		t.Error("the name a key has already changed the head")
	}
	requireNames(name(one, keyIds[2], "Lab"), map[Id]string{keyIds[1]: "CI runners", keyIds[2]: "Lab"})
	requireNames(name(one, keyIds[1], ""), map[Id]string{keyIds[0]: "Build farm"})
	unnamed := name(name(one, keyIds[1], ""), keyIds[0], "")
	if !proto.Equal(testConfigNameTable(t, unnamed), testConfigNameTable(t, head)) {
		t.Error("a head whose last key name went is not the head before the first")
	}

	odd, err := head.WithFile(ConfigHeadNamesPath, testConfigMarshal(t, &protocol.ConfigNameTable{
		Names: testConfigNameTable(t, head).GetNames(),
		AuthKeys: []*protocol.ConfigAuthKeyName{
			{AuthKeyId: []byte{9}, Name: "short id"}, {AuthKeyId: keyIds[0].Bytes(), Name: strings.Repeat("n", 65)},
			{AuthKeyId: keyIds[2].Bytes(), Name: "Lab"},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	requireNames(odd, map[Id]string{keyIds[2]: "Lab"})
}

// The names that head holds, which must read.
func testConfigNameTable(t *testing.T, head *ConfigHead) *protocol.ConfigNameTable {
	t.Helper()
	table, err := head.Names()
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// A key's name is one line a person can read, and only a person's own act on an Owner's or Admin's device files one.
func TestConfigAuthKeyNameRefusals(t *testing.T) {
	for name, want := range map[string]string{" CI runners ": "CI runners", "": "", strings.Repeat("é", 64): strings.Repeat("é", 64)} {
		if got, err := ConfigAuthKeyNameOf(name, nil); err != nil || got != want {
			t.Errorf("%q reads %q: %v", name, got, err)
		}
	}
	for _, name := range []string{"two\nlines", "a\x00b", string([]byte{0xff}), strings.Repeat("é", 65)} {
		if got, err := ConfigAuthKeyNameOf(name, nil); !errors.Is(err, ErrConfigAuthKeyNameInvalid) || got != "" {
			t.Errorf("%q reads %q: %v", name, got, err)
		}
	}
	world := newTestImplicitTagPreviewWorld(t, "auth key names", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	ref := world.activationWriter(world.net.owner)
	keyId := testConfigId("a named auth key")
	for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := running.SetAuthKeyName(t.Context(), keyId, "CI runners", origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("a name from origin %d: %v", origin, err)
		}
	}
	for _, c := range []struct {
		keyId Id
		name  string
	}{{keyId: keyId, name: "two\nlines"}, {name: "CI runners"}} {
		if err := running.SetAuthKeyName(t.Context(), c.keyId, c.name, SidecarActConfirmed); !errors.Is(err, ErrConfigAuthKeyNameInvalid) {
			t.Errorf("naming %s %q: %v", c.keyId, c.name, err)
		}
	}
	if names, ok := running.AuthKeyNames(); !ok || len(names) != 0 {
		t.Errorf("the verified config names %v, %t", names, ok)
	}
	if len(ref.prepared) != 0 {
		t.Fatal("a refused name prepared a head")
	}
	// the writer takes the head with the name in it and nothing else changed
	if err := running.SetAuthKeyName(t.Context(), keyId, " CI runners ", SidecarActConfirmed); !errors.Is(err, errTestImplicitTagActivationPrepared) || len(ref.prepared) != 1 {
		t.Fatalf("a confirmed name prepared %d heads: %v", len(ref.prepared), err)
	}
	if names, err := ref.prepared[0].AuthKeyNames(); err != nil || len(names) != 1 || names[keyId] != "CI runners" {
		t.Errorf("the prepared head names %v: %v", names, err)
	}
	for _, path := range world.head.Paths() {
		if path != ConfigHeadNamesPath && string(ref.prepared[0].File(path)) != string(world.head.File(path)) {
			t.Errorf("naming a key changed %s", path)
		}
	}

	admin := world.admitAdmin()
	member := testImplicitTagPreviewSidecar(world, admin)
	world.setAdmin(admin.memberId, false)
	world.publish()
	if err := member.SetAuthKeyName(t.Context(), keyId, "CI runners", SidecarActConfirmed); !errors.Is(err, ErrServiceSettingsSigner) {
		t.Errorf("a member's device named a key: %v", err)
	}
}
