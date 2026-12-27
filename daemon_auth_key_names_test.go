//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The auth keys' names over the daemon (daemon_auth_key_names.go): an app that reaches its Sidecar through ur daemon
// files and reads them as one that holds the Sidecar itself does.

import (
	"encoding/json"
	"errors"
	"testing"
)

// QD-1763: a key named over the daemon goes into the network's encrypted config by the same act as on the device, only
// as a Confirm method; the names the config holds are listed in the order of the keys' ids, and a call that names no key
// or a field this build does not know is refused before anything is prepared.
func TestDaemonAuthKeyNamesAreTheConfigs(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "daemon auth key names", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	ref := world.activationWriter(world.net.owner)
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonAuthKeyNameMethods() {
		methods[method.Name] = method
		if !method.Network || method.Confirm != (method.Name == DaemonMethodAuthKeyName) {
			t.Errorf("%s: network %t, confirm %t", method.Name, method.Network, method.Confirm)
		}
	}
	call := func(name string, params string) (any, error) {
		return methods[name].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: json.RawMessage(params), Sidecar: running, Confirmed: true})
	}
	requireNames := func(want string) {
		t.Helper()
		reply, err := call(DaemonMethodAuthKeyNames, `{"network":"team-test"}`)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := json.Marshal(reply); err != nil || string(got) != want {
			t.Errorf("the daemon answers %s, not %s: %v", got, want, err)
		}
	}
	requireNames(`{"names":[]}`)
	first, second := Id{1}, Id{2}
	for name, refused := range map[string][]string{
		DaemonMethodAuthKeyNames: {`{"auth_key_id":"` + first.String() + `"}`},
		DaemonMethodAuthKeyName:  {``, `{"name":"CI runners"}`, `{"auth_key_id":"` + first.String() + `","label":"CI runners"}`},
	} {
		for _, params := range refused {
			if _, err := call(name, params); !errors.Is(err, errDaemonAuthKeyParams) {
				t.Errorf("%s of %s: %v", name, params, err)
			}
		}
	}
	if _, err := call(DaemonMethodAuthKeyName, `{"auth_key_id":"`+first.String()+`","name":"two\nlines"}`); !errors.Is(err, ErrConfigAuthKeyNameInvalid) {
		t.Errorf("a name of two lines: %v", err)
	}
	if len(ref.prepared) != 0 {
		t.Fatal("a refused name prepared a head")
	}
	for _, named := range []struct {
		authKeyId Id
		name      string
	}{{authKeyId: second, name: "Build farm"}, {authKeyId: first, name: "CI runners"}} {
		prepared := len(ref.prepared)
		_, err := call(DaemonMethodAuthKeyName, `{"network":"team-test","auth_key_id":"`+named.authKeyId.String()+`","name":"`+named.name+`"}`)
		if !errors.Is(err, errTestImplicitTagActivationPrepared) || len(ref.prepared) != prepared+1 {
			t.Fatalf("naming %s prepared %d heads: %v", named.authKeyId, len(ref.prepared)-prepared, err)
		}
		// the fixture's writer stops once a head is prepared
		world.advanceHead(ref.prepared[prepared])
	}
	requireNames(`{"names":[{"auth_key_id":"` + first.String() + `","name":"CI runners"},{"auth_key_id":"` + second.String() + `","name":"Build farm"}]}`)
}
