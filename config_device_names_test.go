//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The devices' names in the config's names file (config_device_names.go).

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §7.7: a head keeps each device's name under its id beside the auth keys' names, which a change to one never touches;
// an empty name removes it, and the name a device has already changes nothing.
func TestConfigDeviceNamesLiveInTheNamesFile(t *testing.T) {
	net := newTestConfigNet(t)
	keyId := testConfigId("a named auth key")
	keys := &protocol.ConfigNameTable{AuthKeys: []*protocol.ConfigAuthKeyName{{AuthKeyId: keyId.Bytes(), Name: "CI runners"}}}
	head, err := testConfigHead(t, net).WithFile(ConfigHeadNamesPath, testConfigMarshal(t, keys))
	if err != nil {
		t.Fatal(err)
	}
	laptopId, phoneId := Id{1}, Id{2}
	name := func(head *ConfigHead, sidecarId Id, name string) *ConfigHead {
		t.Helper()
		named, err := head.withDeviceName(sidecarId, name)
		if err != nil {
			t.Fatal(err)
		}
		if names, err := named.AuthKeyNames(); err != nil || !maps.Equal(names, map[Id]string{keyId: "CI runners"}) {
			t.Errorf("naming a device left the auth keys %v: %v", names, err)
		}
		return named
	}
	requireNames := func(head *ConfigHead, want map[Id]string) {
		t.Helper()
		got := map[Id]string{}
		for _, row := range testConfigNameTable(t, head).GetNames() {
			got[Id(row.GetSidecarId())] = row.GetName()
		}
		if !maps.Equal(got, want) {
			t.Errorf("the head names %v, not %v", got, want)
		}
	}
	both := name(name(head, phoneId, "phone"), laptopId, "laptop")
	requireNames(both, map[Id]string{laptopId: "laptop", phoneId: "phone"})
	if name(both, laptopId, "laptop") != both || name(both, Id{3}, "") != both {
		t.Error("a name a device has already, or has not, changed the head")
	}
	requireNames(name(both, laptopId, "desk"), map[Id]string{laptopId: "desk", phoneId: "phone"})
	if !proto.Equal(testConfigNameTable(t, name(name(both, laptopId, ""), phoneId, "")), keys) {
		t.Error("a head whose last device name went is not the head before the first")
	}
	// the auth keys' own writer keeps the devices' names
	keyed, err := both.withAuthKeyName(keyId, nil, "Build farm", DefaultConfigAuthKeyNameSettings())
	if err != nil {
		t.Fatal(err)
	}
	requireNames(keyed, map[Id]string{laptopId: "laptop", phoneId: "phone"})
}

// Only a person's own act on an Owner's or Admin's device names a device, and only one the network holds, by a label a
// device may have. The act answers the name the network shows.
func TestConfigDeviceNameActs(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "device names", testImplicitTagPreviewTags(t))
	owner := world.net.owner
	running := testImplicitTagPreviewSidecar(world, owner)
	ref := world.activationWriter(owner)
	for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if _, err := running.SetDeviceName(t.Context(), owner.sidecarId, "laptop", origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("a name from origin %d: %v", origin, err)
		}
	}
	for _, c := range []struct {
		sidecarId Id
		name      string
		want      error
	}{
		{sidecarId: owner.sidecarId, name: "Dana's laptop", want: ErrConfigClientNameInvalid},
		{sidecarId: owner.sidecarId, name: "mail", want: ErrConfigClientNameReserved},
		{sidecarId: testConfigId("a device nobody admitted"), name: "laptop", want: ErrConfigDeviceNameUnknown},
	} {
		if _, err := running.SetDeviceName(t.Context(), c.sidecarId, c.name, SidecarActConfirmed); !errors.Is(err, c.want) {
			t.Errorf("naming %s %q: %v, not %v", c.sidecarId, c.name, err, c.want)
		}
	}
	if len(ref.prepared) != 0 {
		t.Fatal("a refused name prepared a head")
	}
	// the writer takes the head with the name in it and nothing else changed
	if _, err := running.SetDeviceName(t.Context(), owner.sidecarId, "laptop", SidecarActConfirmed); !errors.Is(err, errTestImplicitTagActivationPrepared) || len(ref.prepared) != 1 {
		t.Fatalf("a confirmed name prepared %d heads: %v", len(ref.prepared), err)
	}
	for _, path := range world.head.Paths() {
		if path != ConfigHeadNamesPath && string(ref.prepared[0].File(path)) != string(world.head.File(path)) {
			t.Errorf("naming a device changed %s", path)
		}
	}
	world.advanceHead(ref.prepared[0])
	world.publish()

	// an Admin's device names itself the same: the config takes it, and the network shows it after the first
	admin := world.admitAdmin()
	head, err := world.head.withDeviceName(admin.sidecarId, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	world.publish()
	if shown, err := running.SetDeviceName(t.Context(), admin.sidecarId, "laptop", SidecarActConfirmed); err != nil || shown != "laptop-2" {
		t.Errorf("the second laptop shows as %q: %v", shown, err)
	}
	if shown, err := running.SetDeviceName(t.Context(), owner.sidecarId, "laptop", SidecarActConfirmed); err != nil || shown != "laptop" {
		t.Errorf("the first laptop shows as %q: %v", shown, err)
	}
	if len(ref.prepared) != 1 {
		t.Error("the names the config holds already prepared a head")
	}

	member := testImplicitTagPreviewSidecar(world, admin)
	world.setAdmin(admin.memberId, false)
	world.publish()
	for _, name := range []string{"desk", ""} {
		if _, err := member.SetDeviceName(t.Context(), admin.sidecarId, name, SidecarActConfirmed); !errors.Is(err, ErrServiceSettingsSigner) {
			t.Errorf("a member's device named itself %q: %v", name, err)
		}
	}

	// an agent runs under a tag of the policy's, whose owner admits it
	tagId := testConfigId("tag:ci")
	policyBytes := []byte(fmt.Sprintf(`{
		"tagOwners":{"tag:ci":["autogroup:admin"]},
		"grants":[{"src":["sidecar:%s"],"dst":["autogroup:self"],"allow":["dial"]}]
	}`, owner.sidecarId))
	policy, err := ParseAclPolicy(policyBytes)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := aclSaveRuleTable(nil, policy, bytes.NewReader(bytes.Repeat([]byte{9}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	head = world.head
	for path, raw := range map[string][]byte{
		ConfigHeadTagsPath:   testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{{Name: "ci", AtomId: tagId.Bytes()}}}),
		ConfigHeadPolicyPath: policyBytes, ConfigHeadRulesPath: testConfigMarshal(t, rules),
	} {
		if head, err = head.WithFile(path, raw); err != nil {
			t.Fatal(err)
		}
	}
	world.advanceHead(head)
	agent := world.net.device("an agent", Id{})
	world.net.mustPost(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.net.admission(agent, []Id{tagId}, false, world.net.timeMs+24*testConfigHourMs, 0))
	world.publish()
	if _, err := testImplicitTagPreviewSidecar(world, agent).SetDeviceName(t.Context(), agent.sidecarId, "agent-one", SidecarActConfirmed); !errors.Is(err, ErrServiceSettingsSigner) {
		t.Errorf("an agent named itself: %v", err)
	}
}
