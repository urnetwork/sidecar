//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

// An allowed repository opens however the agent spells it, and the host hears one program with the path the person's
// list holds. The key is opened once, after the host proved itself, and given back; the run is tainted and has the
// repository noted.
func TestGitHostOpen(t *testing.T) {
	for _, address := range []string{"git@code.example:acme/app.git", "https://code.example/acme/app", "ssh://git@ssh.code.example:443/acme/app"} {
		world := newTestGitHostWorld(t, "acme/app.git")
		world.server.words = "welcome\x1b[31m\u202e\n" + strings.Repeat("x", 2*world.args.Settings.MessageByteCount)
		session, err := world.open(address)
		if err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		// an empty repository lists its capabilities alone, then ends the list
		listed := make([]byte, 4)
		if _, err := io.ReadFull(session, listed); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		io.WriteString(session, "0000")
		io.Copy(io.Discard, session)
		if err := session.finish(context.Background()); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		session.Close()
		want := []string{"dial ssh.code.example:443", "offer " + ssh.FingerprintSHA256(world.authority.signer.PublicKey()), "exec git-upload-pack 'acme/app.git'"}
		if events := slices.Compact(world.server.noted()); !slices.Equal(events, want) {
			t.Fatalf("%s: the host heard %q", address, events)
		}
		if opened, released := world.authority.counts(); opened != 1 || released != 1 {
			t.Fatalf("%s: the key was opened %d times and given back %d times", address, opened, released)
		}
		if !world.run.tainted || !slices.Equal(world.run.opened, []string{"code.example/acme/app"}) {
			t.Fatalf("%s: the run holds %+v", address, world.run)
		}
		words := session.messages.Text()
		if !strings.HasPrefix(words, "welcome?[31m") || strings.ContainsAny(words, "\x1b\u202e") || world.args.Settings.MessageByteCount < len(words) {
			t.Fatalf("%s: the host's words read %.40q, %d bytes", address, words, len(words))
		}
	}
}

// Whatever refuses an open refuses it before anything is dialed and before the key is opened.
func TestGitHostOpenRefusesUndialed(t *testing.T) {
	broken := errors.New("a store that doesn't read")
	ask := func(reason GitHostAskReason, name string) func(err error) bool {
		return func(err error) bool {
			asked := &GitHostAskError{}
			return errors.As(err, &asked) && errors.Is(err, ErrGitHostAsk) && asked.Reason == reason && asked.Address.Name() == name
		}
	}
	is := func(target error) func(err error) bool {
		return func(err error) bool { return errors.Is(err, target) }
	}
	for _, vector := range []struct {
		name    string
		address string
		set     func(world *testGitHostWorld)
		refused func(err error) bool
	}{
		{name: "an option for a path", address: "git@code.example:--upload-pack=x", set: nil, refused: is(ErrGitHostAddressInvalid)},
		{name: "a quote", address: "git@code.example:acme/app.git';id'", set: nil, refused: is(ErrGitHostAddressInvalid)},
		{name: "another kind of address", address: "http://code.example/acme/app", set: nil, refused: is(ErrGitHostAddressNotSsh)},
		{name: "the team's switch", address: "", set: func(world *testGitHostWorld) { world.authority.allowedErr = ErrGitHostOff }, refused: is(ErrGitHostOff)},
		{name: "a switch that doesn't read", address: "", set: func(world *testGitHostWorld) { world.authority.allowedErr = broken }, refused: is(broken)},
		{name: "a list that doesn't read", address: "", set: func(world *testGitHostWorld) {
			world.authority.access, world.authority.accessErr = nil, ErrGitHostAccessInvalid
		}, refused: is(ErrGitHostAccessInvalid)},
		{name: "a repository not on the list", address: "git@code.example:acme/other.git", set: nil, refused: ask(GitHostAskFirst, "code.example/acme/other")},
		{name: "the same name in other letters", address: "git@code.example:acme/App.git", set: nil, refused: ask(GitHostAskFirst, "code.example/acme/App")},
		{name: "the same name for another user", address: "root@code.example:acme/app.git", set: nil, refused: ask(GitHostAskFirst, "root@code.example/acme/app")},
		{name: "the same path on another host", address: "git@git.own.example:acme/app.git", set: nil, refused: ask(GitHostAskFirst, "git.own.example/acme/app")},
		{name: "a cloud computer", address: "", set: func(world *testGitHostWorld) { world.args.CloudComputer = true }, refused: ask(GitHostAskCloud, "code.example/acme/app")},
		{name: "a second repository in a tainted run", address: "", set: func(world *testGitHostWorld) {
			world.run.tainted, world.run.opened = true, []string{"code.example/acme/second"}
		}, refused: ask(GitHostAskAgain, "code.example/acme/app")},
		{name: "a push nobody approved", address: "", set: func(world *testGitHostWorld) { world.args.Program = gitHostReceivePack }, refused: is(ErrGitHostPushNotApproved)},
		{name: "a push approved for another repository", address: "", set: func(world *testGitHostWorld) {
			world.args.Program, world.args.Push = gitHostReceivePack, &GitHostPush{Repository: "code.example/acme/second"}
		}, refused: is(ErrGitHostPushNotApproved)},
		{name: "another program", address: "", set: func(world *testGitHostWorld) { world.args.Program = "git-upload-archive" }, refused: is(ErrGitHostRefused)},
	} {
		world := newTestGitHostWorld(t, "acme/app.git", "acme/second.git")
		if vector.set != nil {
			vector.set(world)
		}
		address := vector.address
		if address == "" {
			address = "git@code.example:acme/app.git"
		}
		opened := slices.Clone(world.run.opened)
		session, err := world.open(address)
		if session != nil || !vector.refused(err) {
			t.Errorf("%s: %v", vector.name, err)
		}
		if events := world.server.noted(); len(events) != 0 {
			t.Errorf("%s: the host heard %q", vector.name, events)
		}
		if count, _ := world.authority.counts(); count != 0 || !slices.Equal(world.run.opened, opened) {
			t.Errorf("%s: the key was opened %d times, the run holds %v", vector.name, count, world.run.opened)
		}
		if err != nil && strings.Contains(err.Error(), "acme") {
			t.Errorf("%s: the error names the repository: %v", vector.name, err)
		}
	}
}

// Text in one allowed repository doesn't lead to a second: after the first is read, the second waits for the person,
// the first opens again, and one the person chose for the run opens unasked. The setting alone decides it.
func TestGitHostOpenSecondRepositoryAsks(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git", "acme/second.git", "acme/chosen.git")
	world.run.opened = []string{"code.example/acme/chosen"}
	for _, address := range []string{"git@code.example:acme/app.git", "git@code.example:acme/app.git", "git@code.example:acme/chosen.git"} {
		session, err := world.open(address)
		if err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		session.Close()
	}
	asked := &GitHostAskError{}
	if _, err := world.open("git@code.example:acme/second.git"); !errors.As(err, &asked) || asked.Reason != GitHostAskAgain {
		t.Fatalf("the second repository: %v", err)
	}
	if events := world.server.noted(); slices.Contains(events, "exec git-upload-pack 'acme/second.git'") {
		t.Fatalf("the host heard %q", events)
	}
	world.args.Settings.AskAgainInTaintedRun = false
	session, err := world.open("git@code.example:acme/second.git")
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
}

// A scheduled program's run, which nobody watches, opens what the person chose for it. It asks for any other of theirs
// though it has read nothing yet, with the setting off too, and for one that isn't on their list as every run does.
func TestGitHostOpenScheduledRun(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git", "acme/chosen.git", "acme/later.git")
	world.authority.access.Repositories = world.authority.access.Repositories[:2]
	world.run.scheduled, world.run.opened, world.args.Settings.AskAgainInTaintedRun = true, []string{"code.example/acme/chosen"}, false
	for address, reason := range map[string]GitHostAskReason{"git@code.example:acme/app.git": GitHostAskScheduled, "git@code.example:acme/later.git": GitHostAskFirst} {
		asked := &GitHostAskError{}
		if session, err := world.open(address); session != nil || !errors.As(err, &asked) || asked.Reason != reason {
			t.Errorf("%s: %v", address, err)
		}
	}
	if events := world.server.noted(); len(events) != 0 {
		t.Errorf("the host heard %q", events)
	}
	session, err := world.open("git@code.example:acme/chosen.git")
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
}

// A host that shows another key than the pinned one is refused before the person's key is opened, for a host of the
// table and for one the person confirmed, and trying again changes nothing.
func TestGitHostOpenChangedHostKey(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		world := newTestGitHostWorld(t, "acme/app.git")
		address := "git@code.example:acme/app.git"
		pins := []GitHostKeyPin{testGitHostPin(newTestGitHostKey(t).PublicKey())}
		if confirmed {
			address = "git@git.own.example:acme/app.git"
			world.authority.access.Repositories[0].Address.Host = "git.own.example"
			world.authority.access.Hosts = []*GitHostConfirmed{{HostName: "git.own.example", Pins: pins}}
		} else {
			world.args.Hosts[0].HostKeys = pins
			// a confirmation never stands in for the release's keys
			world.authority.access.Hosts = []*GitHostConfirmed{{HostName: "code.example", Pins: []GitHostKeyPin{testGitHostPin(world.server.hostKey.PublicKey())}}}
		}
		for range 2 {
			if session, err := world.open(address); session != nil || !errors.Is(err, ErrGitHostKeyChanged) {
				t.Fatalf("confirmed %v: %v", confirmed, err)
			}
		}
		if count, _ := world.authority.counts(); count != 0 || len(world.run.opened) != 0 {
			t.Fatalf("confirmed %v: the key was opened %d times, the run holds %v", confirmed, count, world.run.opened)
		}
		for _, event := range world.server.noted() {
			if !strings.HasPrefix(event, "dial ") {
				t.Fatalf("confirmed %v: the host heard %q", confirmed, event)
			}
		}
	}
}

// A host nobody confirmed is refused with the fingerprint to compare, before the person's key is opened; once confirmed
// for that host and port, it opens on the port its address names.
func TestGitHostOpenUnknownHost(t *testing.T) {
	world := newTestGitHostWorld(t, "srv/app.git")
	world.authority.access.Repositories[0].Address = GitHostAddress{User: "git", Host: "git.own.example", Port: 2222, Path: "/srv/app.git"}
	pin := testGitHostPin(world.server.hostKey.PublicKey())
	unknown := &GitHostKeyUnknownError{}
	if _, err := world.open("ssh://git@git.own.example:2222/srv/app.git"); !errors.As(err, &unknown) || !errors.Is(err, ErrGitHostKeyUnknown) {
		t.Fatal(err)
	}
	if count, _ := world.authority.counts(); unknown.HostName != "git.own.example:2222" || unknown.Pin != pin || count != 0 {
		t.Fatalf("%+v, the key was opened %d times", unknown, count)
	}
	// another port of the same host is another host to confirm
	world.authority.access.Hosts = []*GitHostConfirmed{{HostName: "git.own.example", Pins: []GitHostKeyPin{pin}}}
	if _, err := world.open("ssh://git@git.own.example:2222/srv/app.git"); !errors.Is(err, ErrGitHostKeyUnknown) {
		t.Fatal(err)
	}
	world.authority.access.Hosts[0].HostName = "git.own.example:2222"
	session, err := world.open("ssh://git@git.own.example:2222/srv/app.git")
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	events := world.server.noted()
	if events[len(events)-1] != "exec git-upload-pack '/srv/app.git'" || events[0] != "dial git.own.example:2222" {
		t.Fatalf("the host heard %q", events)
	}
}

// A key the host doesn't take, one that can't be opened, and a run whose file can't be written each end the open with
// no program started.
func TestGitHostOpenNoProgram(t *testing.T) {
	broken := errors.New("a store that doesn't write")
	for _, vector := range []struct {
		name string
		set  func(world *testGitHostWorld)
		want error
	}{
		{name: "another key", set: func(world *testGitHostWorld) { world.authority.signer = newTestGitHostKey(t) }, want: ErrGitHostKeyNotTaken},
		{name: "a key that doesn't open", set: func(world *testGitHostWorld) { world.authority.signerErr = broken }, want: broken},
		{name: "a run that isn't written", set: func(world *testGitHostWorld) { world.run.openErr = broken }, want: broken},
		{name: "no way out", set: func(world *testGitHostWorld) {
			world.args.Dial = func(context.Context, string, int) (net.Conn, error) { return nil, broken }
		}, want: ErrGitHostUnreachable},
	} {
		world := newTestGitHostWorld(t, "acme/app.git")
		vector.set(world)
		session, err := world.open("git@code.example:acme/app.git")
		if session != nil || !errors.Is(err, vector.want) {
			t.Errorf("%s: %v", vector.name, err)
		}
		if len(world.run.opened) != 0 || slices.ContainsFunc(world.server.noted(), func(event string) bool { return strings.HasPrefix(event, "exec ") }) {
			t.Errorf("%s: the run holds %v, the host heard %q", vector.name, world.run.opened, world.server.noted())
		}
		if opened, released := world.authority.counts(); world.authority.signerErr == nil && opened != released {
			t.Errorf("%s: the key was opened %d times and given back %d times", vector.name, opened, released)
		}
	}
}

// Whatever a host opens or asks for on the connection is refused: no forwarding of the person's key agent, no port and
// no other channel.
func TestGitHostOpenServesNothing(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	answers := make(chan string, 8)
	world.server.onClient = func(conn *ssh.ServerConn) {
		for _, channelType := range []string{"auth-agent@openssh.com", "x11", "forwarded-tcpip", "session"} {
			channel, _, err := conn.OpenChannel(channelType, nil)
			if err == nil {
				channel.Close()
			}
			refused := &ssh.OpenChannelError{}
			if errors.As(err, &refused) && refused.Reason == ssh.Prohibited {
				answers <- channelType
			} else {
				answers <- channelType + " was not refused"
			}
		}
		if taken, _, err := conn.SendRequest("hostkeys-00@openssh.com", true, nil); taken || err != nil {
			answers <- "a request was taken"
		}
		close(answers)
	}
	session, err := world.open("git@code.example:acme/app.git")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	got := []string{}
	for answer := range answers {
		got = append(got, answer)
	}
	if !slices.Equal(got, []string{"auth-agent@openssh.com", "x11", "forwarded-tcpip", "session"}) {
		t.Fatalf("%q", got)
	}
}

// A host that takes the connection and says nothing ends the open at the settings' time, and a canceled run at once.
func TestGitHostOpenSilentHost(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			settings := DefaultGitHostSettings()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			far, near := net.Pipe()
			defer far.Close()
			go io.Copy(io.Discard, far)
			authority := &testGitHostAuthority{access: &GitHostAccess{Repositories: []*GitHostRepository{
				{Address: GitHostAddress{User: "git", Host: "code.example", Path: "acme/app.git"}, KeyId: NewId()},
			}}}
			start := time.Now()
			if canceled {
				time.AfterFunc(time.Second, cancel)
			}
			_, err := gitHostOpen(ctx, &gitHostOpenArgs{
				Hosts: testGitHosts(), Settings: settings, Authority: authority, Run: &testGitHostRun{}, Address: "git@code.example:acme/app.git", Program: gitHostUploadPack,
				Dial: func(context.Context, string, int) (net.Conn, error) { return near, nil },
			})
			want, wantAfter := ErrGitHostUnreachable, settings.ConnectTimeout
			if canceled {
				want, wantAfter = context.Canceled, time.Second
			}
			if !errors.Is(err, want) || time.Since(start) != wantAfter {
				t.Errorf("canceled %v: %v after %v", canceled, err, time.Since(start))
			}
		})
	}
}

// A host that keeps sending ends with the session's time, however short each wait for it is; one that sends nothing ends
// with the idle time.
func TestGitHostConnEnds(t *testing.T) {
	for _, sends := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			settings := DefaultGitHostSettings()
			far, near := net.Pipe()
			defer near.Close()
			go func() {
				defer far.Close()
				for sends {
					select {
					case <-t.Context().Done():
						return
					case <-time.After(settings.IdleTimeout / 2):
					}
					if _, err := far.Write([]byte{0}); err != nil {
						return
					}
				}
				<-t.Context().Done()
			}()
			start := time.Now()
			_, err := io.Copy(io.Discard, newGitHostConn(near, settings))
			want := settings.IdleTimeout
			if sends {
				want = settings.SessionTimeout
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != want {
				t.Errorf("sends %v: %v after %v", sends, err, time.Since(start))
			}
		})
	}
}

// A run canceled in a transfer ends it.
func TestGitHostSessionCanceled(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	world.args.Address = "git@code.example:acme/app.git"
	session, err := gitHostOpen(ctx, world.args)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	cancel()
	if _, err := io.Copy(io.Discard, session); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Logf("the read ended with %v", err)
	}
	if err := session.finish(context.Background()); err == nil {
		t.Fatal("a canceled transfer ended without an error")
	}
}

// A row reads whole or not at all.
func TestParseGitHostRows(t *testing.T) {
	settings := DefaultGitHostSettings()
	keyId := NewId()
	content, err := json.Marshal(&GitHostRepository{Format: gitHostAccessFormat, KeyId: keyId, CloudComputers: true,
		Address: GitHostAddress{User: "git", Host: "code.example", Path: "acme/app.git"}})
	if err != nil {
		t.Fatal(err)
	}
	read, err := ParseGitHostRepository(content, settings)
	if err != nil {
		t.Fatal(err)
	}
	access := &GitHostAccess{Repositories: []*GitHostRepository{read}}
	if repository := access.Repository("code.example/acme/app"); repository == nil || !repository.CloudComputers || repository.KeyId != keyId {
		t.Fatalf("%+v", repository)
	}
	if access.Repository("code.example/acme/app.git") != nil || access.Repository("code.example/Acme/app") != nil || access.Repository("") != nil {
		t.Fatal("a name that isn't on the list was found")
	}
	text := string(content)
	for name, changed := range map[string]string{
		"nothing": "", "a cut row": text[:len(text)-1], "two rows": text + text, "a newer format": strings.Replace(text, `"format":1`, `"format":2`, 1),
		"a field of a newer build":  strings.Replace(text, `"cloud_computers":true`, `"cloud_computers":true,"read_only":true`, 1),
		"a path out of the grammar": strings.Replace(text, "acme/app.git", "acme/../app.git", 1), "a quote in a path": strings.Replace(text, "acme/app.git", "acme/app'", 1),
		"no key": strings.Replace(text, keyId.String(), Id{}.String(), 1), "null": "null",
	} {
		if changed == text {
			t.Fatalf("%s: the vector changed nothing", name)
		}
		if _, err := ParseGitHostRepository([]byte(changed), settings); !errors.Is(err, ErrGitHostAccessInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	pin := testGitHostPin(newTestGitHostKey(t).PublicKey())
	if content, err = json.Marshal(&GitHostConfirmed{Format: gitHostAccessFormat, HostName: "git.own.example:2222", Pins: []GitHostKeyPin{pin}}); err != nil {
		t.Fatal(err)
	}
	host, err := ParseGitHostConfirmed(content, settings)
	if err != nil {
		t.Fatal(err)
	}
	access = &GitHostAccess{Hosts: []*GitHostConfirmed{host}}
	if pins := access.pins("git.own.example:2222"); len(pins) != 1 || pins[0] != pin || access.pins("git.own.example") != nil {
		t.Fatalf("%+v", pins)
	}
	text = string(content)
	for name, changed := range map[string]string{
		"nothing": "", "a newer format": strings.Replace(text, `"format":1`, `"format":2`, 1), "a pin of no known type": strings.Replace(text, "ssh-ed25519", "ssh-dss", 1),
		"no pin": strings.Replace(text, `"keys":[`, `"keys":[],"others":[`, 1), "a host that is no name": strings.Replace(text, "git.own.example:2222", "git.own.example/x:2222", 1),
		"a user before it":     strings.Replace(text, "git.own.example:2222", "root@git.own.example:2222", 1),
		"an address in digits": strings.Replace(text, "git.own.example:2222", "192.0.2.1", 1), "null": "null",
	} {
		if changed == text {
			t.Fatalf("%s: the vector changed nothing", name)
		}
		if _, err := ParseGitHostConfirmed([]byte(changed), settings); !errors.Is(err, ErrGitHostAccessInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
