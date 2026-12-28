//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A person's SSH keys for git hosts in ur.io's page Worker (git_host_page.go), and what a browser saves of git hosts on
// their presence key alone (git_host_presence.go). The Worker's own build runs no test here: which device stands is held
// by TestProviderKeyPageStands, the same rule, and what a page may do once it stands on the seal's world.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A browser of member's that stands as a device: its seal and its keeper have the purpose that the page's build gives.
func newTestGitHostPage(t *testing.T, world *testDeviceSealWorld, member Id) *testGitHostSetupDevice {
	t.Helper()
	page := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage})
	// what the page's build does in servicePageSealer, which a keeper there reads a repo's member by
	page.sealer.pagePurpose = servicePagePurpose
	page.setup.sealer.pagePurpose = gitHostKeyPagePurpose
	kind := *deviceSealRecordKinds[slices.IndexFunc(deviceSealRecordKinds, func(kind *DeviceSealRecordKind) bool { return kind.FileName == gitHostKeyFileName })]
	kind.Scope = func(base *DeviceSealer) *DeviceSealer { return page.setup.sealer }
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: page.sealer, Store: page.testDeviceSealDevice, Kinds: []*DeviceSealRecordKind{&kind}, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	page.keeper = keeper
	return page
}

// A key made on a computer signs in the browser once it asked, with the computer off. One made in the browser stands in its
// place everywhere, and a browser that the person removed is told of, signs no more and changes nothing.
func TestGitHostKeyOnThePage(t *testing.T) {
	world, member, laptop, phone := newTestGitHostSetup(t)
	ctx, address := t.Context(), testGitHostAppAddress()
	page := newTestGitHostPage(t, world, member)
	entry := laptop.makeKey(t, "")
	if _, _, err := page.setup.Signer(ctx, entry.KeyId); !errors.Is(err, ErrGitHostKeyWaiting) {
		t.Fatalf("a browser with no copy: %v", err)
	}
	if !page.sync(entry.KeyId).Asked {
		t.Fatal("the browser didn't ask")
	}
	if sealed := laptop.sync(entry.KeyId).Sealed; !slices.Equal(sealed, []Id{page.id}) {
		t.Fatalf("the laptop sealed for %v", sealed)
	}
	signs := func(device *testGitHostSetupDevice, want ssh.PublicKey) {
		t.Helper()
		signer, release, err := device.setup.Signer(ctx, entry.KeyId)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
			t.Error("it signs with another key")
		}
	}
	public, err := entry.Record.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	signs(page, public)

	if view, err := page.setup.View(ctx); err != nil || !view.CanChange || len(view.Keys) != 1 || !view.Keys[0].Here {
		t.Errorf("what the browser shows: %+v %v", view, err)
	}
	made, err := page.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, KeyId: entry.KeyId})
	if err != nil {
		t.Fatal(err)
	}
	if public, err = made.Record.PublicKey(); err != nil {
		t.Fatal(err)
	}
	page.sync(entry.KeyId)
	signs(laptop, public)
	if err := page.setup.SetRepository(ctx, true, address, entry.KeyId, false); err != nil || phone.allows(t, address) == nil {
		t.Errorf("a repository allowed in the browser: %v", err)
	}

	world.withdraw(member, page.id)
	if _, _, err := page.setup.Signer(ctx, entry.KeyId); !errors.Is(err, ErrGitHostDevice) {
		t.Errorf("a removed browser signs: %v", err)
	}
	if _, err := page.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true}); !errors.Is(err, ErrGitHostDevice) {
		t.Errorf("a removed browser makes a key: %v", err)
	}
	if phone.allows(t, address) != nil {
		t.Error("what a removed browser allowed counts on")
	}
	view, err := phone.setup.View(ctx)
	if err != nil || len(view.Keys) != 1 || !slices.ContainsFunc(view.Keys[0].FormerDevices, func(former GitHostFormerDevice) bool { return former.SidecarId == page.id }) {
		t.Errorf("a key that a removed browser had: %+v %v", view, err)
	}
}

// The page's purpose is an SSH key for git hosts, and neither host opens the other's values.
func TestGitHostKeyPagePurpose(t *testing.T) {
	key := &DeviceSealedSecret{Purpose: gitHostKeySealPurpose, Platform: DeviceSealPlatformAny}
	if !gitHostKeyPagePurpose(key) || !pageCanAsk(&GitHostKeyRecord{Key: key}) || providerKeyPagePurpose(key) || servicePagePurpose(key) || planPagePurpose(key) {
		t.Error("an SSH key isn't the git hosts' alone")
	}
	for _, secret := range []*DeviceSealedSecret{
		nil, {Purpose: gitHostKeySealPurpose, Platform: DeviceSealPlatformDesktop}, {Purpose: "", Platform: DeviceSealPlatformAny},
		{Purpose: gitHostKeySealPurpose + "/x", Platform: DeviceSealPlatformAny}, {Purpose: ProviderKeyPurpose(ProviderKeyAnthropic), Platform: DeviceSealPlatformAny},
	} {
		if gitHostKeyPagePurpose(secret) || pageCanAsk(&GitHostKeyRecord{Key: secret}) {
			t.Errorf("a page takes %+v as an SSH key", secret)
		}
	}
	if pageCanAsk((*GitHostKeyRecord)(nil)) {
		t.Error("a page may ask for no key")
	}
}

// Every other build is refused the installation, and its host has no page purpose.
func TestGitHostKeyPageNeedsItsBuild(t *testing.T) {
	if remove, err := (&Sidecar{}).InstallPageGitHostKeys(); remove != nil || !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("this build installed a page's keys: %v", err)
	}
	if (&Sidecar{}).gitHostPageMember(&deviceSealSelf{}) {
		t.Error("this build is a page")
	}
	_, _, laptop, _ := newTestGitHostSetup(t)
	if laptop.setup.sealer.pagePurpose != nil {
		t.Error("this build gives a page a purpose")
	}
}

// What opens something asks the person, in the core's own words. What only takes away asks nobody, and neither a key nor
// its passphrase is in anything that is shown or signed.
func TestGitHostInABrowserTakesPresence(t *testing.T) {
	world, member, _, _ := newTestGitHostSetup(t)
	page := newTestGitHostPage(t, world, member)
	browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	page.setup.gate = browser.core.openHarnessSave
	ctx, address := t.Context(), testGitHostAppAddress()
	expect := func(name string, want ...string) {
		t.Helper()
		asked := saver.facts
		saver.facts, saver.asked = nil, nil
		if want == nil {
			if len(asked) != 0 {
				t.Errorf("%s: the person was asked %q", name, testFactTexts(asked[0]))
			}
			return
		}
		if len(asked) != 1 || !slices.Equal(testFactTexts(asked[0]), want) {
			t.Errorf("%s: %d questions, the last says %q, not %q", name, len(asked), testFactTexts(slices.Concat(asked...)), want)
		}
	}
	fingerprint := func(entry *GitHostKeyEntry) string {
		t.Helper()
		public, err := entry.Record.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return "fingerprint: " + ssh.FingerprintSHA256(public)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	made := page.makeKey(t, "")
	expect("a key that is made", "act: git_key_made", "git_key: ssh-ed25519", fingerprint(made))

	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	passphrase := []byte("open sesame, PLANTED")
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "PLANTED at home", passphrase)
	must(err)
	brought, err := page.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, Name: "At home", Private: pem.EncodeToMemory(block), Passphrase: passphrase})
	must(err)
	for _, message := range saver.seen {
		if bytes.Contains(message, private.Seed()) || strings.Contains(string(message), "PLANTED") {
			t.Error("a key or its passphrase is in what is signed")
		}
	}
	expect("a key that is brought", "act: git_key_brought", "git_key: At home", fingerprint(brought))

	must(page.setup.SetRepository(ctx, true, address, made.KeyId, false))
	expect("a repository", "act: git_repository_allowed", "repository: "+address.Name(), "git_key: ssh-ed25519", fingerprint(made))
	must(page.setup.SetRepository(ctx, true, address, made.KeyId, false))
	expect("the same again")
	must(page.setup.SetRepository(ctx, true, address, brought.KeyId, true))
	expect("another key, and cloud computers", "act: git_repository_cloud", "repository: "+address.Name(), "git_key: At home", fingerprint(brought))
	must(page.setup.SetRepository(ctx, true, address, brought.KeyId, false))
	expect("cloud computers no more")

	replaced, err := page.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, KeyId: brought.KeyId, Name: "New"})
	must(err)
	expect("a key in another's place", "act: git_key_replaced", "git_key: New", fingerprint(replaced), "repository: "+address.Name())

	host := &GitHostAddress{User: "git", Host: "git.example", Path: "acme/app.git"}
	pin := GitHostKeyPin{Type: ssh.KeyAlgoED25519, Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	must(page.setup.ConfirmHost(ctx, true, host, pin, false))
	expect("a host's key", "act: git_host_trusted", "host: git.example", "fingerprint: ssh-ed25519 "+pin.Fingerprint)
	must(page.setup.ConfirmHost(ctx, true, host, pin, false))
	expect("the same host again")
	other := pin
	other.Fingerprint = "SHA256:" + strings.Repeat("B", 42) + "A"
	if err := page.setup.ConfirmHost(ctx, true, host, other, false); !errors.Is(err, ErrGitHostKeyChanged) {
		t.Errorf("a host that shows another key: %v", err)
	}
	expect("a host that shows another key")

	must(page.setup.RemoveRepository(ctx, true, address.Name()))
	must(page.setup.RemoveHost(ctx, true, "git.example"))
	must(page.setup.RemoveKey(ctx, true, made.KeyId))
	must(page.setup.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@people.example"}))
	expect("what is taken away, and the name on commits")
}

// Without the person's yes nothing is written, and what an approval opened before asks nobody twice.
func TestGitHostInABrowserWithoutAYes(t *testing.T) {
	world, member, _, _ := newTestGitHostSetup(t)
	page := newTestGitHostPage(t, world, member)
	browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	page.setup.gate = browser.core.openHarnessSave
	ctx, address := t.Context(), testGitHostAppAddress()
	made := page.makeKey(t, "")
	key := saver.key
	saver.key, saver.asked = nil, nil
	writes := world.writes()
	_, saveErr := page.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true})
	_, replaceErr := page.setup.SaveKey(ctx, &GitHostKeySaveArgs{Confirmed: true, KeyId: made.KeyId})
	for name, err := range map[string]error{
		"a key": saveErr, "another key in its place": replaceErr,
		"a repository": page.setup.SetRepository(ctx, true, address, made.KeyId, false),
		"a host":       page.setup.ConfirmHost(ctx, true, &GitHostAddress{User: "git", Host: "git.example", Path: "acme/app.git"}, GitHostKeyPin{Type: ssh.KeyAlgoED25519, Fingerprint: "SHA256:" + strings.Repeat("A", 43)}, false),
	} {
		if !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s without the person's yes: %v", name, err)
		}
	}
	if world.writes() != writes {
		t.Error("a save without the person's yes wrote something")
	}
	saver.key = key
	if err := page.setup.Allow(ctx, address, GitHostAskFirst); err != nil || len(saver.asked) != 0 {
		t.Errorf("a repository that an approval opened: %v, asked %v", err, saver.asked)
	}
	// the window is closed as the sheet is
	ended, cancel := context.WithCancel(ctx)
	saver.open = func(context.Context) { cancel() }
	if _, err := page.setup.SaveKey(ended, &GitHostKeySaveArgs{Confirmed: true}); err == nil {
		t.Error("an act that ended made a key")
	}
}
