//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A person's phone and laptop whose setup dials server and knows both by name.
func newTestGitHostViews(t *testing.T) (*testDeviceSealWorld, Id, *testGitHostServer, *testGitHostSetupDevice, *testGitHostSetupDevice) {
	t.Helper()
	world, member, phone, laptop := newTestGitHostSetup(t)
	server := newTestGitHostServer(t)
	for _, device := range []*testGitHostSetupDevice{phone, laptop} {
		device.setup.dial = server.dial
		device.setup.names = func() map[Id]string { return map[Id]string{phone.id: "Phone", laptop.id: "Laptop"} }
	}
	return world, member, server, phone, laptop
}

func (self *testGitHostSetupDevice) view(t *testing.T) *GitHostSetupView {
	t.Helper()
	view, err := self.setup.View(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return view
}

// The page's whole view: the release's hosts first, each key and host with the repositories that need it, and what a
// device that is the person's no more still had.
func TestGitHostViewJoins(t *testing.T) {
	world, member, server, phone, laptop := newTestGitHostViews(t)
	ctx := t.Context()
	if view := phone.view(t); !view.CanChange || view.Off != nil || view.Person != nil || len(view.Keys) != 0 || len(view.Hosts) != 1 || !view.Hosts[0].Known || view.Hosts[0].KeysPage == "" {
		t.Errorf("before anything is set up: %+v", view)
	}
	// the laptop joins as they are made, so it has no copy of either
	world.unseen(laptop.id)
	work, home := phone.makeKey(t, "work"), phone.makeKey(t, "home")
	if err := phone.setup.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@mail.example"}); err != nil {
		t.Fatal(err)
	}
	pin := testGitHostPin(server.hostKey.PublicKey())
	if err := phone.setup.ConfirmNamedHost(ctx, true, "git.own.example:2222", pin, false); err != nil {
		t.Fatal(err)
	}
	for text, keyId := range map[string]Id{"git@code.example:acme/app.git": work.KeyId, "ssh://git@git.own.example:2222/srv/tools": home.KeyId} {
		if err := phone.setup.AllowAddress(ctx, true, text, keyId, nil); err != nil {
			t.Fatal(err)
		}
	}
	view := laptop.view(t)
	if view.Person == nil || *view.Person != (GitPerson{Name: "Ada", Email: "ada@mail.example"}) || view.UnreadCount != 0 {
		t.Errorf("%+v", view)
	}
	if len(view.Keys) != 2 || view.Keys[0].Here || view.Keys[0].KeyId != work.KeyId || view.Keys[0].Name != "work" || view.Keys[0].Type != ssh.KeyAlgoED25519 ||
		!strings.HasPrefix(view.Keys[0].Fingerprint, "SHA256:") || !strings.HasPrefix(view.Keys[0].Public, "ssh-ed25519 ") ||
		!slices.Equal(view.Keys[0].Repositories, []string{"code.example/acme/app"}) ||
		!slices.Equal(view.Keys[1].Repositories, []string{"git.own.example:2222/srv/tools"}) {
		t.Errorf("the keys: %+v and %+v", view.Keys[0], view.Keys[1])
	}
	if len(view.Hosts) != 2 || view.Hosts[0].Host != "code.example" || !slices.Equal(view.Hosts[0].Repositories, []string{"code.example/acme/app"}) ||
		view.Hosts[1].Host != "git.own.example:2222" || view.Hosts[1].Known || view.Hosts[1].NeedsOwnConnection || view.Hosts[1].ConfirmedMs == 0 ||
		!slices.Equal(view.Hosts[1].Pins, []GitHostKeyPin{pin}) || !slices.Equal(view.Hosts[1].Repositories, []string{"git.own.example:2222/srv/tools"}) {
		t.Errorf("the hosts: %+v", view.Hosts)
	}
	if len(view.Repositories) != 2 || view.Repositories[0].Address != "git@code.example:acme/app.git" || view.Repositories[1].KeyId != home.KeyId {
		t.Errorf("the repositories: %+v", view.Repositories)
	}
	// their cloud computers' agents, once the person says so, and until they say otherwise
	yes, no := true, false
	for _, step := range []struct {
		says   *bool
		wanted bool
	}{{says: &yes, wanted: true}, {says: nil, wanted: true}, {says: &no, wanted: false}, {says: nil, wanted: false}} {
		if err := phone.setup.AllowAddress(ctx, true, "git@code.example:acme/app.git", Id{}, step.says); err != nil {
			t.Fatal(err)
		}
		if repository := laptop.view(t).Repositories[0]; repository.CloudComputers != step.wanted || repository.KeyId != work.KeyId {
			t.Errorf("after %+v: %+v", step, repository)
		}
	}

	// a team that turns outside hosts off: what stands is still shown
	laptop.setup.allowed = func(ctx context.Context) error { return ErrGitHostOff }
	if view := laptop.view(t); view.Off == nil || view.Off.Code != GitHostCodeOff || len(view.Repositories) != 2 {
		t.Errorf("turned off: %+v", view)
	}
	// a browser sees it, and changes nothing
	page := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage})
	if view := page.view(t); view.CanChange || len(view.Keys) != 2 || view.Keys[0].Here {
		t.Errorf("on a page: %+v", view)
	}
	world.withdraw(member, phone.id)
	if former := laptop.view(t).Keys[0].FormerDevices; len(former) != 1 || former[0] != (GitHostFormerDevice{SidecarId: phone.id, Name: "Phone"}) {
		t.Errorf("a removed device: %+v", former)
	}
}

// A person who set no name is offered one to save, on a device that can save it, until they have theirs.
func TestGitHostViewSuggestsAName(t *testing.T) {
	world, member, _, phone, _ := newTestGitHostViews(t)
	suggested := gitPersonOf(NetworkLabelRow{Root: "users.example", Label: "a7q2m9x4k1", Alias: "ada", LegacyName: "adas-place"})
	if *suggested != (GitPerson{Name: "adas-place", Email: "git@ada.users.example"}) {
		t.Fatalf("%+v", suggested)
	}
	if person := gitPersonOf(NetworkLabelRow{Root: "users.example", Label: "a7q2m9x4k1"}); *person != (GitPerson{Name: "a7q2m9x4k1", Email: "git@a7q2m9x4k1.users.example"}) {
		t.Errorf("a network with its label alone: %+v", person)
	}
	if person := gitPersonOf(NetworkLabelRow{Root: "users.example", LegacyName: "adas-place"}); person != nil {
		t.Errorf("a network without a label: %+v", person)
	}
	suggest := func(ctx context.Context) *GitPerson { return suggested }
	page := newTestGitHostSetupDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage})
	phone.setup.suggest, page.setup.suggest = suggest, suggest
	if view := phone.view(t); view.Suggested == nil || *view.Suggested != *suggested || view.Person != nil {
		t.Errorf("%+v", view)
	}
	if view := page.view(t); view.Suggested != nil {
		t.Errorf("on a page that can't save it: %+v", view.Suggested)
	}
	if err := phone.setup.SetPerson(t.Context(), true, phone.view(t).Suggested); err != nil {
		t.Fatal(err)
	}
	if view := phone.view(t); view.Suggested != nil || *view.Person != *suggested {
		t.Errorf("after they saved it: %+v", view)
	}
	phone.setup.suggest = func(ctx context.Context) *GitPerson {
		return &GitPerson{Name: "two\nlines", Email: "git@ada.users.example"}
	}
	if err := phone.setup.changeRow(t.Context(), gitHostPersonFileName, func(memberId Id, content []byte) (any, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if view := phone.view(t); view.Person != nil || view.Suggested != nil {
		t.Errorf("a name that couldn't be saved is offered: %+v", view.Suggested)
	}
}

// A page hears of each change this device makes and reads the setup again, from inside the call too. A commit that waits
// for the person's name says so once, until they set one.
func TestGitHostSetupChanged(t *testing.T) {
	_, _, _, phone, laptop := newTestGitHostViews(t)
	ctx := t.Context()
	heard := 0
	phone.setup.changed = func() {
		heard += 1
		phone.view(t)
		// the setup is free again
		phone.setup.writeLock.Lock()
		phone.setup.writeLock.Unlock()
	}
	expect := func(what string, want int, err error) {
		t.Helper()
		if err != nil || heard != want {
			t.Errorf("%s: heard %d, %v", what, heard, err)
		}
		heard = 0
	}
	phone.setup.WantPerson()
	phone.setup.WantPerson()
	expect("a commit without a name", 1, nil)
	if !phone.view(t).PersonWanted || laptop.view(t).PersonWanted {
		t.Error("the device where the commit waits isn't the one that asks")
	}
	expect("a name", 1, phone.setup.SetPerson(ctx, true, &GitPerson{Name: "Ada", Email: "ada@mail.example"}))
	if phone.view(t).PersonWanted {
		t.Error("a name that is set is asked for")
	}
	key := phone.makeKey(t, "work")
	expect("a key", 1, nil)
	expect("a repository", 1, phone.setup.AllowAddress(ctx, true, "git@code.example:acme/app.git", key.KeyId, nil))
	expect("no repository", 0, phone.setup.RemoveRepository(ctx, true, "code.example/acme/other"))
	expect("a removed repository", 1, phone.setup.RemoveRepository(ctx, true, "code.example/acme/app"))
	expect("a removed key", 1, phone.setup.RemoveKey(ctx, true, key.KeyId))
}

// One key that doesn't read hides nothing else, and the person can remove it.
func TestGitHostViewUnreadKey(t *testing.T) {
	world, _, _, phone, laptop := newTestGitHostViews(t)
	ctx := t.Context()
	good, bad := phone.makeKey(t, "good"), phone.makeKey(t, "bad")
	if err := phone.setup.AllowAddress(ctx, true, "git@code.example:acme/app.git", good.KeyId, nil); err != nil {
		t.Fatal(err)
	}
	record := world.file(bad.KeyId, gitHostKeyFileName)
	broken := bytes.Replace(record, []byte("ssh-ed25519 "), []byte("ssh-ed25519 !"), 1)
	if bytes.Equal(record, broken) {
		t.Fatal("the record holds no public half")
	}
	world.putAs(bad.KeyId, gitHostKeyFileName, broken, phone.id)
	view := laptop.view(t)
	if view.UnreadCount != 1 || !slices.Equal(view.UnreadKeyIds, []Id{bad.KeyId}) || len(view.Keys) != 1 || view.Keys[0].KeyId != good.KeyId || len(view.Repositories) != 1 {
		t.Errorf("%+v", view)
	}
	if err := laptop.setup.RemoveKey(ctx, true, bad.KeyId); err != nil {
		t.Fatal(err)
	}
	if view := laptop.view(t); view.UnreadCount != 0 || len(view.UnreadKeyIds) != 0 || len(view.Keys) != 1 {
		t.Errorf("after it was removed: %+v", view)
	}
}

// What a look at a host answers before and after the person confirmed it, for a host of the release, and for one whose
// port only the device's own connection carries.
func TestGitHostViewCheck(t *testing.T) {
	_, _, server, phone, _ := newTestGitHostViews(t)
	ctx, shown := t.Context(), testGitHostPin(server.hostKey.PublicKey())
	check := func(text string, want GitHostCheckState) *GitHostCheck {
		t.Helper()
		check, err := phone.setup.CheckHost(ctx, false, text, false)
		if err != nil || check.State != want {
			t.Fatalf("%s: %+v, %v", text, check, err)
		}
		return check
	}
	if known := check("ssh.code.example", GitHostCheckKnown); known.Host != "code.example" || known.Shown != nil || len(known.Pins) != 1 || len(server.noted()) != 0 {
		t.Errorf("a host of the release: %+v", known)
	}
	if found := check(" git.own.example:2222 ", GitHostCheckNew); found.Host != "git.own.example:2222" || *found.Shown != shown || len(found.Pins) != 0 {
		t.Errorf("a new one: %+v", found)
	}
	for text, want := range map[string]error{"git.own.example:2222": nil, "code.example": errGitHostKnown, "": ErrGitHostAddressInvalid} {
		if err := phone.setup.ConfirmNamedHost(ctx, true, text, shown, false); !errors.Is(err, want) {
			t.Errorf("%q: %v", text, err)
		}
	}
	check("git.own.example:2222", GitHostCheckConfirmed)
	server.hostKey = newTestGitHostKey(t)
	if changed := check("ssh://git@git.own.example:2222/srv/app", GitHostCheckChanged); *changed.Shown == shown || !slices.Equal(changed.Pins, []GitHostKeyPin{shown}) {
		t.Errorf("a changed one: %+v", changed)
	}
	if err := phone.setup.RemoveNamedHost(ctx, true, "code.example"); !errors.Is(err, errGitHostKnown) {
		t.Errorf("a host of the release: %v", err)
	}
	if err := phone.setup.RemoveNamedHost(ctx, true, "git.own.example:2222"); err != nil {
		t.Fatal(err)
	}
	check("git.own.example:2222", GitHostCheckNew)

	// the device's own connection is the person's to give, for the look too
	dialed := []int{}
	phone.setup.dialOwn = func(ctx context.Context, host string, port int) (net.Conn, error) {
		dialed = append(dialed, port)
		return server.dial(ctx, host, port)
	}
	if _, err := phone.setup.CheckHost(ctx, false, "git.old.example", true); !errors.Is(err, ErrGitHostUnconfirmed) || len(dialed) != 0 {
		t.Errorf("without their yes: %v, dialed %v", err, dialed)
	}
	if check, err := phone.setup.CheckHost(ctx, true, "git.old.example", true); err != nil || check.State != GitHostCheckNew || !slices.Equal(dialed, []int{22}) {
		t.Errorf("with it: %+v, %v, dialed %v", check, err, dialed)
	}
}

// Every refusal is one code with one sentence, also where another error wraps it, and says nothing a host sent.
func TestGitHostRefusals(t *testing.T) {
	codes := map[string]bool{}
	for _, refusal := range gitHostRefusals {
		found := GitHostRefusalOf(fmt.Errorf("%w: %w", errors.New("the host said \x1b[2J"), refusal.err))
		if found == nil || found.Message == "" || strings.ContainsAny(found.Message, "\n\x1b") || !strings.HasSuffix(found.Message, ".") {
			t.Errorf("%v: %+v", refusal.err, found)
			continue
		}
		codes[found.Code] = true
	}
	if len(codes) < 20 || GitHostRefusalOf(errors.New("another")) != nil || GitHostRefusalOf(nil) != nil {
		t.Errorf("%d codes", len(codes))
	}
}
