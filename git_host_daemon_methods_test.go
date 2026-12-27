//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

package sidecar

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A Sidecar whose git setup is the device's.
func testGitHostSidecar(device *testGitHostSetupDevice) *Sidecar {
	core := &Sidecar{log: NewNoopLogger(), settings: cheapKeychainSettings()}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(gitHostComponentName, func(sidecar *Sidecar) (*GitHostSetup, error) { return device.setup, nil }, nil),
	}))
	return core
}

// Each git host method over the daemon's own socket, as a page calls them in turn: every change answers the view after
// it, and none is made without the person's confirmation.
func TestDaemonGitHostsOverTheSocket(t *testing.T) {
	_, _, server, phone, _ := newTestGitHostViews(t)
	started, networkId := startTestDaemon(t, nil), NewId()
	confirms := []string{}
	for _, method := range DaemonGitHostMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		if method.Confirm {
			confirms = append(confirms, method.Name)
		}
	}
	if err := started.daemon.AddSidecar(networkId, withTestRuns(t, testGitHostSidecar(phone), networkId)); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	call := func(method string, params any) *DaemonGitHostsReply {
		t.Helper()
		reply := &DaemonGitHostsReply{}
		if slices.Contains(confirms, method) {
			var refused *DaemonRpcError
			if err := client.Call(t.Context(), method, params, false, reply); !errors.As(err, &refused) || refused.Code != DaemonRpcConfirmationRequired {
				t.Errorf("%s without a yes: %v", method, err)
			}
		}
		if err := client.Call(t.Context(), method, params, true, reply); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return reply
	}
	if view := call(DaemonMethodGitHostsShow, &DaemonGitHostsParams{}).View; view == nil || !view.CanChange || len(view.Hosts) != 1 {
		t.Errorf("%+v", view)
	}
	if view := call(DaemonMethodGitHostsNameSet, &DaemonGitHostsNameParams{Name: " Ada ", Email: "ada@mail.example"}).View; view.Person == nil || view.Person.Name != "Ada" {
		t.Errorf("%+v", view)
	}
	saved := call(DaemonMethodGitHostsKeySave, &DaemonGitHostsKeySaveParams{Name: "work"})
	if saved.Key == nil || saved.Key.Name != "work" || len(saved.View.Keys) != 1 {
		t.Fatalf("%+v", saved)
	}
	host := &DaemonGitHostsHostParams{Host: "git.own.example:2222"}
	if refused := call(DaemonMethodGitHostsRepositoryAllow, &DaemonGitHostsRepositoryParams{Address: "ssh://git@git.own.example:2222/srv/app"}); refused.Refusal == nil ||
		refused.Refusal.Code != GitHostCodeHostUnknown || refused.View != nil {
		t.Errorf("a host nobody confirmed: %+v", refused)
	}
	checked := call(DaemonMethodGitHostsHostCheck, host).Check
	if checked == nil || checked.State != GitHostCheckNew || checked.Shown == nil {
		t.Fatalf("%+v", checked)
	}
	host.Pin = checked.Shown
	if view := call(DaemonMethodGitHostsHostConfirm, host).View; len(view.Hosts) != 2 {
		t.Errorf("%+v", view)
	}
	allowed := call(DaemonMethodGitHostsRepositoryAllow, &DaemonGitHostsRepositoryParams{Address: "ssh://git@git.own.example:2222/srv/app"})
	if allowed.Refusal != nil || len(allowed.View.Repositories) != 1 || allowed.View.Repositories[0].KeyId != saved.Key.KeyId {
		t.Fatalf("%+v", allowed)
	}
	if view := call(DaemonMethodGitHostsRepositoryRemove, &DaemonGitHostsRepositoryParams{Repository: allowed.View.Repositories[0].Repository}).View; len(view.Repositories) != 0 {
		t.Errorf("%+v", view)
	}
	if view := call(DaemonMethodGitHostsHostRemove, &DaemonGitHostsHostParams{Host: "git.own.example:2222"}).View; len(view.Hosts) != 1 {
		t.Errorf("%+v", view)
	}
	if view := call(DaemonMethodGitHostsKeyRemove, &DaemonGitHostsKeyRemoveParams{KeyId: saved.Key.KeyId}).View; len(view.Keys) != 0 {
		t.Errorf("%+v", view)
	}
	if len(confirms) != 7 {
		t.Errorf("%q ask for the person's yes", confirms)
	}
	if notes := server.noted(); slices.ContainsFunc(notes, func(note string) bool { return strings.HasPrefix(note, "offer ") }) {
		t.Errorf("a key was offered while nothing was opened: %q", notes)
	}
}

// What a person's key came in is cleared once the call answers, whether the key was taken, refused or didn't decode.
func TestDaemonGitHostKeySaveClears(t *testing.T) {
	_, _, phone, _ := newTestGitHostSetup(t)
	core := testGitHostSidecar(phone)
	at := slices.IndexFunc(DaemonGitHostMethods(), func(method *DaemonMethod) bool { return method.Name == DaemonMethodGitHostsKeySave })
	method := DaemonGitHostMethods()[at]
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("open sesame"))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(&DaemonGitHostsKeySaveParams{Name: "work", Private: pem.EncodeToMemory(block), Passphrase: []byte("open sesame")})
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range []struct {
		name    string
		params  []byte
		sidecar *Sidecar
		refusal string
		fails   bool
	}{
		{name: "taken", params: encoded, sidecar: core},
		{name: "refused", params: []byte(`{"private":"bm90IGEga2V5"}`), sidecar: core, refusal: GitHostCodeKeyNotPrivate},
		{name: "no network", params: encoded, fails: true},
		{name: "a param it doesn't know", params: []byte(`{"private":"bm90IGEga2V5","newer":1}`), sidecar: core, fails: true},
		{name: "half a message", params: []byte(`{"private":"bm90IGEga2V5`), sidecar: core, fails: true},
	} {
		call := &DaemonCall{Params: slices.Clone(vector.params), Sidecar: vector.sidecar, Confirmed: true}
		reply, err := method.Handler(t.Context(), call)
		if (err != nil) != vector.fails {
			t.Errorf("%s: %v", vector.name, err)
		} else if err == nil {
			refusal := reply.(*DaemonGitHostsReply).Refusal
			if (refusal == nil) != (vector.refusal == "") || refusal != nil && refusal.Code != vector.refusal {
				t.Errorf("%s: %+v", vector.name, refusal)
			}
		}
		if slices.ContainsFunc(call.Params, func(b byte) bool { return b != 0 }) {
			t.Errorf("%s: the call still holds %d bytes of what was sent", vector.name, len(call.Params))
		}
	}
}

// The two repository methods over the daemon's own socket.
func TestDaemonGitRepositoriesOverTheSocket(t *testing.T) {
	_, _, _, phone, _ := newTestGitRepositories(t)
	started, networkId := startTestDaemon(t, nil), NewId()
	for _, method := range DaemonGitRepositoryMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := started.daemon.AddSidecar(networkId, withTestRuns(t, testGitHostSidecar(phone), networkId)); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	reply, notes := &DaemonGitRepositoriesReply{}, &DaemonGitRepositoriesCreateParams{Name: "notes"}
	var refused *DaemonRpcError
	if err := client.Call(t.Context(), DaemonMethodGitRepositoriesCreate, notes, false, reply); !errors.As(err, &refused) || refused.Code != DaemonRpcConfirmationRequired {
		t.Errorf("without a yes: %v", err)
	}
	if err := client.Call(t.Context(), DaemonMethodGitRepositoriesCreate, notes, true, reply); err != nil || reply.Refusal != nil || reply.Repository == nil || reply.Repository.Address == "" {
		t.Fatalf("%+v, %v", reply, err)
	}
	made := reply.Repository.RepoId
	reply = &DaemonGitRepositoriesReply{}
	if err := client.Call(t.Context(), DaemonMethodGitRepositoriesCreate, notes, true, reply); err != nil || reply.Refusal == nil || reply.Refusal.Code != GitRepositoryCodeTaken ||
		reply.Repository == nil || reply.Repository.RepoId != made {
		t.Errorf("the same name again: %+v, %v", reply, err)
	}
	reply = &DaemonGitRepositoriesReply{}
	if err := client.Call(t.Context(), DaemonMethodGitRepositoriesList, &DaemonGitRepositoriesParams{}, false, reply); err != nil || reply.View == nil ||
		!reply.View.CanMake || len(reply.View.Repositories) != 1 || reply.View.Repositories[0].RepoId != made {
		t.Errorf("%+v, %v", reply.View, err)
	}
}
