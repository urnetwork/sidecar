//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A host as the table holds one, under a reserved name.
func testGitHosts() []*GitHost {
	return []*GitHost{{
		Name: "code.example", Aliases: []string{"ssh.code.example"}, DialHost: "ssh.code.example", DialPort: 443,
		HostKeys: []GitHostKeyPin{{Type: ssh.KeyAlgoED25519, Fingerprint: "SHA256:" + strings.Repeat("A", 43)}},
		KeysPage: "https://code.example/keys",
	}}
}

// Every spelling of one repository gives one name, and the path stays as it was written.
func TestGitHostAddressForms(t *testing.T) {
	for _, vector := range []struct {
		text string
		name string
		path string
	}{
		{text: "git@code.example:acme/app.git", name: "code.example/acme/app", path: "acme/app.git"},
		{text: "git@code.example:acme/app", name: "code.example/acme/app", path: "acme/app"},
		{text: "code.example:acme/app", name: "code.example/acme/app", path: "acme/app"},
		{text: "git@CODE.example:acme/app", name: "code.example/acme/app", path: "acme/app"},
		{text: "git@ssh.code.example:acme/app", name: "code.example/acme/app", path: "acme/app"},
		{text: "ssh://git@code.example/acme/app.git", name: "code.example/acme/app", path: "/acme/app.git"},
		{text: "ssh://git@ssh.code.example:443/acme/app.git", name: "code.example/acme/app", path: "/acme/app.git"},
		{text: "ssh://git@code.example:22/acme/app.git", name: "code.example/acme/app", path: "/acme/app.git"},
		{text: "https://code.example/acme/app", name: "code.example/acme/app", path: "acme/app"},
		{text: "https://code.example/acme/app/", name: "code.example/acme/app", path: "acme/app"},
		{text: "git@git.own.example:a/b/c/d.git", name: "git.own.example/a/b/c/d", path: "a/b/c/d.git"},
		{text: "ssh://git@git.own.example:2222/srv/git/app.git", name: "git.own.example:2222/srv/git/app", path: "/srv/git/app.git"},
		{text: "ssh://git.own.example:22/app", name: "git.own.example/app", path: "/app"},
		{text: "deploy@git.own.example:app.git", name: "deploy@git.own.example/app", path: "app.git"},
		{text: "git@code.example:4711/app", name: "code.example/4711/app", path: "4711/app"},
		{text: "git@code.example:acme/.github", name: "code.example/acme/.github", path: "acme/.github"},
		// the case of a path is the host's to judge, so it is part of the name
		{text: "git@code.example:Acme/App", name: "code.example/Acme/App", path: "Acme/App"},
	} {
		address, err := ParseGitHostAddress(vector.text, testGitHosts(), DefaultGitHostSettings())
		if err != nil {
			t.Errorf("%q: %v", vector.text, err)
			continue
		}
		if address.Name() != vector.name || address.Path != vector.path || !address.valid(DefaultGitHostSettings()) {
			t.Errorf("%q reads %q with path %q", vector.text, address.Name(), address.Path)
		}
	}
}

// What the grammar refuses: other kinds of address, anything a shell or git could read as more than a path, and any
// letter that only looks like an ASCII one. The refusal never repeats the address.
func TestGitHostAddressRefusals(t *testing.T) {
	settings := DefaultGitHostSettings()
	for _, text := range []string{
		"", "app", "acme/app", "/srv/git/app.git", "git@code.example", "git@code.example:", "git@code.example:/", ":acme/app",
		"git@code.example:acme/app;id", "git@code.example:acme/app'", "git@code.example:acme/'app'", "git@code.example:acme/\"app",
		"git@code.example:acme/app name", "git@code.example:acme/app\n", "git@code.example:acme/app\x00", "git@code.example:acme/$HOME",
		"git@code.example:acme/`id`", "git@code.example:acme/a%2fb", "git@code.example:acme\\app", "git@code.example:acme/app?x", "git@code.example:acme/app#x",
		"git@code.example:~acme/app", "git@code.example:../app", "git@code.example:acme/../other/app", "git@code.example:acme/./app",
		"git@code.example:acme//app", "git@code.example:acme/app/", "git@code.example:acme/.git", "git@code.example://acme-app",
		"git@code.example:--upload-pack=x", "git@code.example:acme/-app", "-oProxyCommand=x@code.example:acme/app", "-code.example:acme/app",
		"git@code.example:acme/\u0430pp", "git@c\u043ede.example:acme/app", "git@code.example:acme/app\u202e", "git@code.example:acme/\u00e4pp",
		"git@code:acme/app", "git@192.0.2.1:acme/app", "ssh://git@[2001:db8::1]/acme/app", "git@code.example.:acme/app", "git@.code.example:acme/app",
		"git@code..example:acme/app", "git@code_x.example:acme/app", "git@-x.example:acme/app",
		"git@git.own.example:2222/app", "git@git.own.example:2222",
		"ssh://git@code.example", "ssh://git@code.example:/acme/app", "ssh://git@code.example:0/acme/app", "ssh://git@code.example:65536/acme/app",
		"ssh://git@code.example:0443/acme/app", "ssh://git@code.example:+443/acme/app", "ssh://git@code.example:2222/acme/app",
		"ssh://git:secret@code.example/acme/app", "ssh:///acme/app", "git@git@code.example:acme/app", "@code.example:acme/app",
		"http://code.example/acme/app", "git://code.example/acme/app", "file:///srv/app", "ur://net.example/id:x", "ext::sh -c id",
		"https://git.own.example/acme/app", "https://user@code.example/acme/app", "https://code.example:443/acme/app", "https://code.example",
		"git@code.example:" + strings.Repeat("a/", settings.PathPartCount) + "a", "git@code.example:" + strings.Repeat("a", settings.PathPartByteCount+1),
		"git@code.example:" + strings.Repeat("a", settings.AddressByteCount),
	} {
		address, err := ParseGitHostAddress(text, testGitHosts(), settings)
		if err == nil {
			t.Errorf("%q reads as %q", text, address.Name())
			continue
		}
		if !errors.Is(err, ErrGitHostAddressInvalid) && !errors.Is(err, ErrGitHostAddressNotSsh) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// Whatever reads as an address holds nothing but the grammar's characters, and reads again as itself.
func FuzzGitHostAddress(f *testing.F) {
	for _, text := range []string{"git@code.example:acme/app.git", "ssh://git@git.own.example:2222/srv/app", "https://code.example/a/b", "a@b.c:d'e", "ssh://x/-y"} {
		f.Add(text)
	}
	settings := DefaultGitHostSettings()
	f.Fuzz(func(t *testing.T, text string) {
		address, err := ParseGitHostAddress(text, testGitHosts(), settings)
		if err != nil {
			return
		}
		if !address.valid(settings) || strings.ContainsAny(address.Name()+address.Path, "'\"\\ \t\r\n\x00$`;&|<>*?[]{}()~%#!") {
			t.Fatalf("%q reads as %q, path %q", text, address.Name(), address.Path)
		}
		for _, part := range strings.Split(strings.TrimPrefix(address.Path, "/"), "/") {
			if part == "" || part == "." || part == ".." || part[0] == '-' {
				t.Fatalf("%q holds the part %q", text, part)
			}
		}
		if again, err := ParseGitHostAddress(address.Name(), testGitHosts(), settings); err == nil && again.Name() != address.Name() {
			t.Fatalf("%q named %q reads again as %q", text, address.Name(), again.Name())
		}
	})
}

// The release's hosts: each is reached on 443, which an exit carries, under one name, with one pin of each key type it
// publishes, and its own names never lead to another host.
func TestDefaultGitHosts(t *testing.T) {
	settings := DefaultGitHostSettings()
	names := []string{}
	for _, host := range DefaultGitHosts() {
		if host.DialPort != 443 || !gitHostNameValid(host.DialHost) || !strings.HasPrefix(host.KeysPage, "https://"+host.Name+"/") {
			t.Errorf("%s: %+v", host.Name, host)
		}
		types := []string{}
		for _, pin := range host.HostKeys {
			if !gitHostPinValid(pin) || slices.Contains(types, pin.Type) {
				t.Errorf("%s: the pin %+v", host.Name, pin)
			}
			types = append(types, pin.Type)
		}
		if !slices.Contains(types, ssh.KeyAlgoED25519) {
			t.Errorf("%s has no Ed25519 pin", host.Name)
		}
		for _, name := range append([]string{host.Name}, host.Aliases...) {
			if slices.Contains(names, name) {
				t.Errorf("%s stands twice", name)
			}
			names = append(names, name)
			address, err := ParseGitHostAddress("git@"+name+":acme/app.git", DefaultGitHosts(), settings)
			if err != nil || address.Name() != host.Name+"/acme/app" {
				t.Errorf("%s: %+v, %v", name, address, err)
			}
		}
	}
}
