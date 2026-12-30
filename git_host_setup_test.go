//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// One of a person's devices with what they set up for git hosts.
type testGitHostSetupDevice struct {
	*testDeviceSealDevice
	repos *testConnectionRepos
	setup *GitHostSetup
	pokes int
}

func newTestGitHostSetupDevice(t *testing.T, world *testDeviceSealWorld, args *testDeviceSealDeviceArgs) *testGitHostSetupDevice {
	t.Helper()
	device := &testGitHostSetupDevice{testDeviceSealDevice: world.device(args)}
	device.repos = &testConnectionRepos{testDeviceSealDevice: device.testDeviceSealDevice}
	at := slices.IndexFunc(deviceSealRecordKinds, func(kind *DeviceSealRecordKind) bool { return kind.FileName == gitHostKeyFileName })
	if at < 0 {
		t.Fatal("no keeper shares an SSH key with the person's other devices")
	}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer, Store: device.testDeviceSealDevice, Kinds: deviceSealRecordKinds[at : at+1], Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	device.keeper = keeper
	setup, err := newGitHostSetup(&gitHostSetupArgs{
		Sealer: device.sealer, Repos: device.repos, Hosts: testGitHosts(), Allowed: func(ctx context.Context) error { return nil },
		Clock: world.clock, Poke: func() { device.pokes += 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	device.setup = setup
	return device
}

// A person with two devices.
func newTestGitHostSetup(t *testing.T) (*testDeviceSealWorld, Id, *testGitHostSetupDevice, *testGitHostSetupDevice) {
	t.Helper()
	world, member := newTestDeviceSealWorld(t), NewId()
	args := &testDeviceSealDeviceArgs{member: &member, consented: true}
	return world, member, newTestGitHostSetupDevice(t, world, args), newTestGitHostSetupDevice(t, world, args)
}

// Makes a key on the device.
func (self *testGitHostSetupDevice) makeKey(t *testing.T, name string) *GitHostKeyEntry {
	t.Helper()
	entry, err := self.setup.SaveKey(t.Context(), &GitHostKeySaveArgs{Confirmed: true, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

// What the device allows of an address.
func (self *testGitHostSetupDevice) allows(t *testing.T, address *GitHostAddress) *GitHostRepository {
	t.Helper()
	access, err := self.setup.Access(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	return access.Repository(address.Name())
}

func testGitHostAppAddress() *GitHostAddress {
	return &GitHostAddress{User: "git", Host: "code.example", Path: "acme/app.git"}
}

// A key made on one device signs there and at once on the person's others, and on one that joins later as soon as a
// device that holds it has shared it. Another member, a tagged sidecar, a cloud computer and a page get no copy, and no
// file holds it in the clear.
func TestGitHostKeyOnOwnDevicesOnly(t *testing.T) {
	world, member, phone, laptop := newTestGitHostSetup(t)
	ctx := t.Context()
	entry := phone.makeKey(t, "")
	if !entry.Here || entry.Record.Brought || len(entry.FormerSidecarIds) != 0 || phone.pokes != 1 {
		t.Fatalf("%+v, %d pokes", entry, phone.pokes)
	}
	signer, release, err := phone.setup.Signer(ctx, entry.KeyId)
	if err != nil {
		t.Fatal(err)
	}
	if public, err := entry.Record.PublicKey(); err != nil || !bytes.Equal(public.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatalf("the page shows another key: %v", err)
	}
	held, err := phone.setup.CustodyCredentials(ctx)
	if err != nil || len(held) != 1 {
		t.Fatalf("%d keys in the matcher, %v", len(held), err)
	}
	seed := held[0][len(held[0])-ed25519.SeedSize:]
	for _, content := range world.everything() {
		if bytes.Contains(content, seed) {
			t.Fatal("a file holds the key in the clear")
		}
	}
	release()
	if held, _ = phone.setup.CustodyCredentials(ctx); len(held) != 0 {
		t.Error("a released key stays in the matcher")
	}

	signs := func(name string, device *testGitHostSetupDevice, wantPokes int) {
		t.Helper()
		other, release, err := device.setup.Signer(ctx, entry.KeyId)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		release()
		if !bytes.Equal(other.PublicKey().Marshal(), signer.PublicKey().Marshal()) {
			t.Errorf("%s has another key", name)
		}
		if device.pokes != wantPokes {
			t.Errorf("%s: %d pokes, want %d", name, device.pokes, wantPokes)
		}
	}
	signs("the laptop", laptop, 0)
	tablet := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true})
	if _, _, err := tablet.setup.Signer(ctx, entry.KeyId); !errors.Is(err, ErrGitHostKeyWaiting) || tablet.pokes != 1 {
		t.Fatalf("a device with no copy: %v, %d pokes", err, tablet.pokes)
	}
	tablet.sync(entry.KeyId)
	phone.sync(entry.KeyId)
	signs("the tablet", tablet, 1)

	stranger := NewId()
	cloud := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true})
	world.stateLock.Lock()
	world.enclaveIds = append(world.enclaveIds, cloud.id)
	world.stateLock.Unlock()
	for name, device := range map[string]*testGitHostSetupDevice{
		"another member's device": newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &stranger, consented: true}),
		"a tagged sidecar":        newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member}),
		"a page":                  newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}),
		"a cloud computer":        cloud,
	} {
		if _, _, err := device.setup.Signer(ctx, entry.KeyId); err == nil {
			t.Errorf("%s opened the key", name)
		}
		if name != "a page" {
			world.plantAsk(entry.KeyId, device.testDeviceSealDevice)
			phone.sync(entry.KeyId)
		}
		record, err := parseGitHostKeyRecord(world.file(entry.KeyId, gitHostKeyFileName), DefaultGitHostSettings())
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(record.Key.Holders(), device.id) {
			t.Errorf("%s was sealed a copy", name)
		}
	}

	// with all of them there, a new key is sealed at once for the person's own devices, and for none of the others
	next := phone.makeKey(t, "next")
	if holders := next.Record.Key.Holders(); len(holders) != 3 || !slices.Contains(holders, phone.id) || !slices.Contains(holders, laptop.id) || !slices.Contains(holders, tablet.id) {
		t.Errorf("a key made beside every device is sealed for %v", holders)
	}
	if _, release, err := tablet.setup.Signer(ctx, next.KeyId); err != nil {
		t.Errorf("a key made while the tablet was there: %v", err)
	} else {
		release()
	}
}

// ur.io's page shows what stands: hosts, repositories, the keys' public halves and the name. It changes none of it and
// opens no repository by it. A cloud computer isn't shown it at all.
func TestGitHostSetupOnAPage(t *testing.T) {
	world, member, phone, _ := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	key := phone.makeKey(t, "")
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	if err := phone.setup.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@people.example"}); err != nil {
		t.Fatal(err)
	}
	page := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}).setup
	list, err := page.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Keys) != 1 || list.Keys[0].Here || len(list.Repositories) != 1 || list.Person == nil || len(page.KnownHosts()) != len(testGitHosts()) {
		t.Errorf("%+v", list)
	}
	writes := world.writes()
	_, _, signErr := page.Signer(ctx, key.KeyId)
	_, accessErr := page.Access(ctx, address)
	_, saveErr := page.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true})
	for name, err := range map[string]error{
		"signs": signErr, "opens a repository": accessErr, "makes a key": saveErr, "sets the name": page.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@other.example"}),
		"takes a repository off": page.RemoveRepository(ctx, true, address.Name()), "allows one": page.Allow(ctx, address, GitHostAskCloud),
	} {
		if !errors.Is(err, ErrGitHostDevice) {
			t.Errorf("a page %s: %v", name, err)
		}
	}
	if world.writes() != writes {
		t.Error("a page wrote something")
	}
	cloud := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true})
	world.stateLock.Lock()
	world.enclaveIds = append(world.enclaveIds, cloud.id)
	world.stateLock.Unlock()
	if _, err := cloud.setup.List(ctx); !errors.Is(err, ErrGitHostDevice) {
		t.Errorf("a cloud computer is shown it: %v", err)
	}
}

// A person's yes puts a repository on the list of all their devices, with the key they have.
func TestGitHostSetupAllow(t *testing.T) {
	world, _, phone, laptop := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	if err := phone.setup.Ready(ctx, address); !errors.Is(err, ErrGitHostNoKey) {
		t.Fatalf("ready with no key: %v", err)
	}
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); !errors.Is(err, ErrGitHostNoKey) {
		t.Fatalf("allowed with no key: %v", err)
	}
	key := phone.makeKey(t, "")
	if err := phone.setup.Ready(ctx, address); err != nil {
		t.Fatal(err)
	}
	if phone.allows(t, address) != nil {
		t.Fatal("a repository nobody allowed is allowed")
	}
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	for _, device := range []*testGitHostSetupDevice{phone, laptop} {
		if held := device.allows(t, address); held == nil || held.KeyId != key.KeyId || held.CloudComputers || held.Address.Path != "acme/app.git" {
			t.Fatalf("%+v", held)
		}
	}
	writes := world.writes()
	if err := laptop.setup.Allow(ctx, address, GitHostAskCloud); err != nil {
		t.Fatal(err)
	}
	if held := phone.allows(t, address); held == nil || !held.CloudComputers || world.writes() == writes {
		t.Fatalf("%+v", held)
	}

	// with a second key, a repository of the same host takes the one its neighbours have, and another host's waits for
	// the person
	phone.makeKey(t, "work")
	second := &GitHostAddress{User: "git", Host: "code.example", Path: "acme/tools.git"}
	if err := phone.setup.Allow(ctx, second, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	if held := phone.allows(t, second); held == nil || held.KeyId != key.KeyId {
		t.Errorf("%+v", held)
	}
	elsewhere := &GitHostAddress{User: "git", Host: "git.own.example", Port: 2222, Path: "srv/app"}
	if err := phone.setup.ConfirmHost(ctx, true, elsewhere, testGitHostPin(newTestGitHostKey(t).PublicKey()), false); err != nil {
		t.Fatal(err)
	}
	if err := phone.setup.Ready(ctx, elsewhere); !errors.Is(err, ErrGitHostWhichKey) {
		t.Errorf("ready with two keys to choose from: %v", err)
	}
	if err := phone.setup.SetRepository(ctx, true, elsewhere, key.KeyId, false); err != nil {
		t.Fatal(err)
	}
	if err := laptop.setup.Ready(ctx, elsewhere); err != nil {
		t.Error(err)
	}

	// a removed key opens nothing, and its repositories are asked again
	if err := laptop.setup.RemoveKey(ctx, true, key.KeyId); err != nil {
		t.Fatal(err)
	}
	if held := phone.allows(t, address); held != nil {
		t.Errorf("a repository whose key is gone is allowed: %+v", held)
	}
	if _, _, err := phone.setup.Signer(ctx, key.KeyId); !errors.Is(err, ErrGitHostNoKey) {
		t.Errorf("a removed key opened: %v", err)
	}
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	if held := laptop.allows(t, address); held == nil || held.KeyId == key.KeyId {
		t.Errorf("%+v", held)
	}
	if err := laptop.setup.RemoveRepository(ctx, true, address.Name()); err != nil {
		t.Fatal(err)
	}
	if held := phone.allows(t, address); held != nil {
		t.Errorf("a removed repository is allowed: %+v", held)
	}
}

// What a device wrote stops counting once the person removes it, or it turns out to be a cloud computer: the
// repository, the host and the name are asked again, and the next yes writes them anew.
func TestGitHostSetupOfARemovedDevice(t *testing.T) {
	world, member, phone, laptop := newTestGitHostSetup(t)
	ctx, address := t.Context(), &GitHostAddress{User: "git", Host: "git.own.example", Port: 2222, Path: "srv/app"}
	pin := testGitHostPin(newTestGitHostKey(t).PublicKey())
	key := phone.makeKey(t, "")
	laptop.sync(key.KeyId)
	phone.sync(key.KeyId)
	if err := laptop.setup.ConfirmHost(ctx, true, address, pin, false); err != nil {
		t.Fatal(err)
	}
	if err := laptop.setup.Allow(ctx, address, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	if err := laptop.setup.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@people.example"}); err != nil {
		t.Fatal(err)
	}
	if phone.allows(t, address) == nil || phone.setup.Ready(ctx, address) != nil {
		t.Fatal("what the laptop allowed doesn't reach the phone")
	}

	world.withdraw(member, laptop.id)
	access, err := phone.setup.Access(ctx, address)
	if err != nil || access.Repository(address.Name()) != nil || access.pins(address.HostName()) != nil {
		t.Errorf("a removed device's rows count: %+v, %v", access, err)
	}
	if person, err := phone.setup.Person(ctx); person != nil || err != nil {
		t.Errorf("a removed device's name counts: %+v, %v", person, err)
	}
	if err := phone.setup.Ready(ctx, address); !errors.Is(err, ErrGitHostKeyUnknown) {
		t.Errorf("a host a removed device confirmed is known: %v", err)
	}
	list, err := phone.setup.List(ctx)
	if err != nil || len(list.Repositories) != 0 || len(list.Hosts) != 0 || list.Unread != 0 {
		t.Errorf("%+v, %v", list, err)
	}
	// the key stays in use, and the page has the device that had it until a new one stands in its place
	if len(list.Keys) != 1 || !slices.Equal(list.Keys[0].FormerSidecarIds, []Id{laptop.id}) {
		t.Fatalf("%+v", list.Keys)
	}
	if _, release, err := phone.setup.Signer(ctx, key.KeyId); err != nil {
		t.Errorf("the key stopped: %v", err)
	} else {
		release()
	}
	phone.sync(key.KeyId)
	if list, err = phone.setup.List(ctx); err != nil || !slices.Equal(list.Keys[0].FormerSidecarIds, []Id{laptop.id}) {
		t.Errorf("the keeper's sync forgot who had the key: %+v, %v", list.Keys[0], err)
	}
	if err := phone.setup.ConfirmHost(ctx, true, address, pin, false); err != nil {
		t.Fatal(err)
	}
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); err != nil || phone.allows(t, address) == nil {
		t.Errorf("the person's new yes doesn't count: %v", err)
	}
}

// A new key takes the old one's place on every device under the same id, so no repository is asked again, and nothing
// keeps the old one.
func TestGitHostSetupReplaceKey(t *testing.T) {
	world, member, phone, laptop := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	key := phone.makeKey(t, "")
	laptop.sync(key.KeyId)
	phone.sync(key.KeyId)
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	gone := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true})
	gone.sync(key.KeyId)
	phone.sync(key.KeyId)
	world.withdraw(member, gone.id)
	next, err := laptop.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, KeyId: key.KeyId})
	if err != nil {
		t.Fatal(err)
	}
	if next.KeyId != key.KeyId || next.Record.Public == key.Record.Public || len(next.FormerSidecarIds) != 0 {
		t.Fatalf("%+v", next)
	}
	for _, device := range []*testGitHostSetupDevice{phone, laptop} {
		signer, release, err := device.setup.Signer(ctx, key.KeyId)
		if err != nil {
			t.Fatal(err)
		}
		release()
		if public, _ := next.Record.PublicKey(); !bytes.Equal(signer.PublicKey().Marshal(), public.Marshal()) {
			t.Error("a device signs with the old key")
		}
		if device.allows(t, address) == nil {
			t.Error("a repository has to be allowed again")
		}
	}
	if _, _, err := gone.setup.Signer(ctx, key.KeyId); err == nil {
		t.Error("a removed device has the new key")
	}
}

// A key the person brings, behind a passphrase, is kept without it; what is no key is refused in words that hold none
// of it.
func TestGitHostSetupBroughtKey(t *testing.T) {
	_, _, phone, _ := newTestGitHostSetup(t)
	ctx := t.Context()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "at home", []byte("open sesame"))
	if err != nil {
		t.Fatal(err)
	}
	args := &GitHostKeySaveArgs{Confirmed: true, Name: "laptop", Private: pem.EncodeToMemory(block)}
	if _, err := phone.setup.SaveKey(ctx, args); !errors.Is(err, ErrGitHostKeyPassphrase) {
		t.Fatalf("without the passphrase: %v", err)
	}
	args.Passphrase = []byte("open sesame")
	entry, err := phone.setup.SaveKey(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	signer, release, err := phone.setup.Signer(ctx, entry.KeyId)
	if err != nil {
		t.Fatal(err)
	}
	release()
	want, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if !entry.Record.Brought || entry.Record.Name != "laptop" || !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		t.Errorf("%+v", entry.Record)
	}
	if strings.Contains(entry.Record.Public, "at home") {
		t.Error("the file's comment is kept")
	}
}

// No part of a private key stands in a log line, an error, what a page is given or a stored file, whatever goes wrong
// with the key: a file that doesn't read, a store that takes nothing, a copy this device can't open, a host that refuses,
// and a key that the person removed.
func TestGitHostKeyInNoWords(t *testing.T) {
	world, member, phone, _ := newTestGitHostSetup(t)
	ctx, said := t.Context(), &testLineLogger{}
	phone.setup.log = said
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "at home")
	if err != nil {
		t.Fatal(err)
	}
	file := pem.EncodeToMemory(block)
	note := func(err error) {
		if err == nil {
			t.Error("a key that can't be used was taken")
			return
		}
		said.add(fmt.Sprintf("%v %+v %#v", err, err, err))
	}
	_, err = phone.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, Private: append(slices.Clone(file[:len(file)/2]), "?"...)})
	note(err)
	_, err = phone.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, Private: file[len(file)/4:]})
	note(err)
	world.stateLock.Lock()
	phone.repos.writeErr = errors.New("the store is away")
	world.stateLock.Unlock()
	_, err = phone.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, Private: file})
	note(err)
	world.stateLock.Lock()
	phone.repos.writeErr = nil
	world.stateLock.Unlock()
	entry, err := phone.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, Private: file})
	if err != nil {
		t.Fatal(err)
	}
	tablet := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true})
	tablet.setup.log = said
	_, _, err = tablet.setup.Signer(ctx, entry.KeyId)
	note(err)
	signer, release, err := phone.setup.Signer(ctx, entry.KeyId)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// a host that takes no key of theirs
	host := newTestGitHostWorld(t, "acme/app.git")
	host.authority.signer = signer
	_, err = host.open("git@code.example:acme/app.git")
	note(err)
	list, err := phone.setup.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	texts := append(world.everything(), page, []byte(fmt.Sprintf("%+v %#v %+v", list, list.Keys[0], list.Keys[0].Record)))
	// the person removes it: what is left in the store, the page after it, and what they hear who still ask for it
	if err := phone.setup.RemoveKey(ctx, true, entry.KeyId); err != nil {
		t.Fatal(err)
	}
	_, _, err = phone.setup.Signer(ctx, entry.KeyId)
	note(err)
	note(phone.setup.RemoveKey(ctx, true, entry.KeyId))
	if list, err = phone.setup.List(ctx); err != nil || len(list.Keys) != 0 {
		t.Fatalf("after the removal: %+v, %v", list, err)
	}
	if page, err = json.Marshal(list); err != nil {
		t.Fatal(err)
	}
	texts = append(append(texts, world.everything()...), page, []byte(said.text()))
	for _, secret := range [][]byte{private.Seed(), file[len(file)/2 : len(file)/2+24]} {
		for _, form := range []string{string(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret), fmt.Sprint(secret)} {
			for _, text := range texts {
				if strings.Contains(string(text), strings.Trim(form, "[]=")) {
					t.Errorf("a part of the key stands in %.200q", text)
				}
			}
		}
	}
}

// Nothing changes without the person's own act, on a device that only reads, or on a network that would keep a
// replaced key readable.
func TestGitHostSetupUnconfirmed(t *testing.T) {
	world, member, phone, _ := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	key := phone.makeKey(t, "")
	pin := testGitHostPin(newTestGitHostKey(t).PublicKey())
	own := &GitHostAddress{User: "git", Host: "git.own.example", Path: "srv/app"}
	person := &GitPerson{Name: "Ada", Email: "ada@people.example"}
	changes := func(setup *GitHostSetup, confirmed bool) map[string]error {
		_, saveErr := setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: confirmed})
		return map[string]error{
			"a key": saveErr, "a repository": setup.SetRepository(ctx, confirmed, address, key.KeyId, true), "a host": setup.ConfirmHost(ctx, confirmed, own, pin, false),
			"the name": setup.SetPerson(ctx, confirmed, person), "a repository off": setup.RemoveRepository(ctx, confirmed, address.Name()),
			"a host off": setup.RemoveHost(ctx, confirmed, own.HostName()), "a key off": setup.RemoveKey(ctx, confirmed, key.KeyId),
		}
	}
	writes := world.writes()
	for name, err := range changes(phone.setup, false) {
		if !errors.Is(err, ErrGitHostUnconfirmed) {
			t.Errorf("%s without the person: %v", name, err)
		}
	}
	reader := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true})
	for name, err := range changes(reader.setup, true) {
		if !errors.Is(err, ErrGitHostDevice) {
			t.Errorf("%s on a device that only reads: %v", name, err)
		}
	}
	if world.writes() != writes {
		t.Error("a refused change was written")
	}
}

// A host the release doesn't know is confirmed once. Another key for it is refused until the person removes the first,
// and a host of the release takes none.
func TestGitHostSetupConfirmHost(t *testing.T) {
	_, _, phone, laptop := newTestGitHostSetup(t)
	ctx := t.Context()
	phone.makeKey(t, "")
	address := &GitHostAddress{User: "git", Host: "git.own.example", Port: 2222, Path: "srv/app"}
	first, second := testGitHostPin(newTestGitHostKey(t).PublicKey()), testGitHostPin(newTestGitHostKey(t).PublicKey())
	if err := phone.setup.Ready(ctx, address); !errors.Is(err, ErrGitHostKeyUnknown) {
		t.Fatalf("%v", err)
	}
	if err := phone.setup.ConfirmHost(ctx, true, address, first, false); err != nil {
		t.Fatal(err)
	}
	if err := laptop.setup.Ready(ctx, address); err != nil {
		t.Fatal(err)
	}
	if err := laptop.setup.ConfirmHost(ctx, true, address, first, false); err != nil {
		t.Errorf("the same key again: %v", err)
	}
	if err := laptop.setup.ConfirmHost(ctx, true, address, second, false); !errors.Is(err, ErrGitHostKeyChanged) {
		t.Errorf("another key over the first: %v", err)
	}
	if err := laptop.setup.RemoveHost(ctx, true, address.HostName()); err != nil {
		t.Fatal(err)
	}
	if err := laptop.setup.ConfirmHost(ctx, true, address, second, false); err != nil {
		t.Fatal(err)
	}
	access, err := phone.setup.Access(ctx, address)
	if err != nil || !slices.Equal(access.pins(address.HostName()), []GitHostKeyPin{second}) {
		t.Errorf("%+v, %v", access, err)
	}
	if err := phone.setup.ConfirmHost(ctx, true, testGitHostAppAddress(), first, false); !errors.Is(err, ErrGitHostKeyChanged) {
		t.Errorf("a key for a host of the release: %v", err)
	}
}

// A row or a mark this build can't read refuses, and is never written over: a newer build's row may say less is allowed.
func TestGitHostSetupUnread(t *testing.T) {
	world, _, phone, laptop := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	phone.makeKey(t, "")
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	mainRepoId := phone.repos.created[len(phone.repos.created)-1]
	row := gitHostRowPath(gitHostRepositoryDirectory, address.Name())
	newer := bytes.Replace(world.file(mainRepoId, row), []byte(`{"format":1`), []byte(`{"format":1,"read_only":true`), 1)
	world.putAs(mainRepoId, row, newer, laptop.id)
	if _, err := phone.setup.Access(ctx, address); !errors.Is(err, ErrGitHostAccessInvalid) {
		t.Errorf("a newer build's row: %v", err)
	}
	if err := phone.setup.Allow(ctx, address, GitHostAskFirst); !errors.Is(err, ErrGitHostAccessInvalid) || !bytes.Equal(world.file(mainRepoId, row), newer) {
		t.Errorf("a newer build's row was written over: %v", err)
	}
	if list, err := phone.setup.List(ctx); err != nil || list.Unread != 1 || len(list.Repositories) != 0 {
		t.Errorf("%+v, %v", list, err)
	}
	// a row under another repository's name says nothing about either
	other := &GitHostAddress{User: "git", Host: "code.example", Path: "acme/private.git"}
	content, err := json.Marshal(&GitHostRepository{Format: gitHostAccessFormat, Address: *address, KeyId: phone.repos.created[0]})
	if err != nil {
		t.Fatal(err)
	}
	world.putAs(mainRepoId, gitHostRowPath(gitHostRepositoryDirectory, other.Name()), content, laptop.id)
	if _, err := phone.setup.Access(ctx, other); !errors.Is(err, ErrGitHostAccessInvalid) {
		t.Errorf("a row under another name: %v", err)
	}
	world.putAs(mainRepoId, gitHostMarkFileName, []byte(`{"format":2}`), laptop.id)
	if _, err := newTestGitHostSetupAgain(t, phone).Access(ctx, address); !errors.Is(err, ErrGitHostAccessInvalid) {
		t.Errorf("a newer build's mark: %v", err)
	}
}

// The device's setup after a restart.
func newTestGitHostSetupAgain(t *testing.T, device *testGitHostSetupDevice) *GitHostSetup {
	t.Helper()
	setup, err := newGitHostSetup(&gitHostSetupArgs{Sealer: device.sealer, Repos: device.repos, Hosts: testGitHosts(), Clock: device.world.clock,
		Allowed: func(ctx context.Context) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return setup
}

// Two devices that start at once may leave two repos of rows: every device then reads the same one.
func TestGitHostSetupTwoMains(t *testing.T) {
	world, member, phone, laptop := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	key := phone.makeKey(t, "")
	mainRepoIds := []Id{world.newRepo(member), world.newRepo(member)}
	slices.SortFunc(mainRepoIds, Id.Cmp)
	for at, path := range []string{"acme/app.git", "acme/private.git"} {
		world.putAs(mainRepoIds[at], gitHostMarkFileName, []byte(`{"format":1}`), phone.id)
		row := &GitHostRepository{Format: gitHostAccessFormat, Address: GitHostAddress{User: "git", Host: "code.example", Path: path}, KeyId: key.KeyId}
		content, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		world.putAs(mainRepoIds[at], gitHostRowPath(gitHostRepositoryDirectory, row.Address.Name()), content, phone.id)
	}
	for _, device := range []*testGitHostSetupDevice{phone, laptop} {
		if device.allows(t, address) == nil || device.allows(t, &GitHostAddress{User: "git", Host: "code.example", Path: "acme/private.git"}) != nil {
			t.Error("a device reads the other repo")
		}
	}
	if err := laptop.setup.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@people.example"}); err != nil {
		t.Fatal(err)
	}
	if person, err := phone.setup.Person(ctx); err != nil || person == nil || person.Name != "Ada" {
		t.Errorf("%+v, %v", person, err)
	}
}

// A name and an email go into every commit, so what git would refuse or a page would show otherwise is refused.
func TestGitHostSetupPerson(t *testing.T) {
	_, _, phone, _ := newTestGitHostSetup(t)
	ctx := t.Context()
	for _, person := range []*GitPerson{
		nil, {}, {Name: "Ada"}, {Email: "ada@people.example"}, {Name: "Ada", Email: "ada"}, {Name: "Ada\nCommitter: x", Email: "ada@people.example"},
		{Name: "Ada <x>", Email: "ada@people.example"}, {Name: "Ada\u202e", Email: "ada@people.example"}, {Name: "Ada", Email: "a da@people.example"},
		{Name: "Ada", Email: "ada@people@example"}, {Name: strings.Repeat("a", 300), Email: "ada@people.example"}, {Name: " ", Email: "ada@people.example"},
	} {
		if err := phone.setup.SetPerson(ctx, true, person); !errors.Is(err, ErrGitHostPersonInvalid) {
			t.Errorf("%+v: %v", person, err)
		}
	}
	want := &GitPerson{Name: "Åsa Öberg", Email: "git@asa.ur.network"}
	if err := phone.setup.SetPerson(ctx, true, want); err != nil {
		t.Fatal(err)
	}
	if held, err := newTestGitHostSetupAgain(t, phone).Person(ctx); err != nil || held == nil || *held != *want {
		t.Errorf("%+v, %v", held, err)
	}
}

// A person's setup opens a real transfer: their own key, their own row, and nothing the row doesn't name.
func TestGitHostOpenBySetup(t *testing.T) {
	_, _, phone, _ := newTestGitHostSetup(t)
	ctx := t.Context()
	host := newTestGitHostWorld(t, "acme/app.git", "acme/private.git")
	key := phone.makeKey(t, "")
	public, err := key.Record.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"acme/app.git", "acme/private.git"} {
		host.server.allow(public, name)
	}
	if err := phone.setup.Allow(ctx, testGitHostAppAddress(), GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	host.args.Authority = phone.setup
	session, err := host.open("git@code.example:acme/app.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAtLeast(session, make([]byte, 4), 4); err != nil {
		t.Error(err)
	}
	session.Close()
	if held, _ := phone.setup.CustodyCredentials(ctx); len(held) != 0 {
		t.Error("the key stays open after the handshake")
	}
	ask := (*GitHostAskError)(nil)
	if _, err := host.open("git@code.example:acme/private.git"); !errors.As(err, &ask) || ask.Address.Path != path.Join("acme", "private.git") {
		t.Errorf("a repository not on the list: %v", err)
	}
}
