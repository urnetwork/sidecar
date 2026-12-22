//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network with a repo two of its members may use, and the registry over its verified config.
type testGitSshNet struct {
	*testEnclaveNet
	registry *SshKeyRegistry
	repoId   Id
	// the repo's owner on two devices, a second writer and a reader, who are other people, and a member with no grant
	host, laptop, writer, reader, stranger testConfigDevice
}

func newTestGitSshNet(t *testing.T) *testGitSshNet {
	t.Helper()
	net := newTestEnclaveNet(t)
	world := &testGitSshNet{testEnclaveNet: net, registry: NewSshKeyRegistry(newTestSshConfigClient(t, net)), repoId: testConfigId("git ssh repo")}
	world.host = net.owner
	world.laptop = net.device("git ssh laptop", net.owner.memberId)
	net.admitDevice(net.owner, world.laptop, 0)
	_, world.writer = net.consentedMember("git ssh writer")
	_, world.reader = net.consentedMember("git ssh reader")
	_, world.stranger = net.consentedMember("git ssh stranger")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	for subject, role := range map[Id]protocol.RepoGrantRole{
		world.host.memberId:   protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER,
		world.writer.memberId: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER,
		world.reader.memberId: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: net.header(), RepoId: world.repoId.Bytes(), Subject: subject.Bytes(), Role: role,
		})
	}
	return world
}

// Registers device's SSH key and answers it.
func (self *testGitSshNet) key(t *testing.T, device testConfigDevice, label string) ssh.PublicKey {
	t.Helper()
	public := testConfigDeviceKey(label).Public().(ed25519.PublicKey)
	testFileSshKey(self.testEnclaveNet, device, testConfigId(label), public)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A fetch takes any device that may read the repo; a push, which the host signs as its own, only a device of the
// host's own member; a stranger's key and an unregistered one take neither, and a right that ends ends at once.
func TestGitSshAdmitsReadersToFetchAndTheMembersOwnDevicesToPush(t *testing.T) {
	world := newTestGitSshNet(t)
	host := world.host.sidecarId
	if world.registry.gitExpected(host, []Id{world.repoId}) {
		t.Fatal("a network with no registered key expects a fetch")
	}
	stranger := world.key(t, world.stranger, "git ssh stranger's key")
	if world.registry.gitExpected(host, []Id{world.repoId}) {
		t.Fatal("a key that reads nothing opens the port")
	}
	own := world.key(t, world.host, "git ssh host's key")
	if world.registry.gitExpected(host, []Id{world.repoId}) {
		t.Fatal("the host's own key opens the port")
	}
	laptop := world.key(t, world.laptop, "git ssh laptop's key")
	if !world.registry.gitExpected(host, []Id{world.repoId}) || world.registry.gitExpected(host, []Id{testConfigId("another repo")}) {
		t.Fatal("a reader's key does not open the port for its repo alone")
	}
	writer := world.key(t, world.writer, "git ssh writer's key")
	reader := world.key(t, world.reader, "git ssh reader's key")
	unknown, err := ssh.NewPublicKey(testConfigDeviceKey("git ssh unregistered").Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		key   ssh.PublicKey
		fetch bool
		push  bool
	}{
		{name: "the host's own key", key: own, fetch: true, push: true},
		{name: "the same member's laptop", key: laptop, fetch: true, push: true},
		{name: "another member who may write", key: writer, fetch: true},
		{name: "another member who may read", key: reader, fetch: true},
		{name: "a member with no grant", key: stranger},
		{name: "an unregistered key", key: unknown},
	} {
		for service, want := range map[string]bool{daemonGitUploadPack: c.fetch, daemonGitReceivePack: c.push, "git-upload-archive": false} {
			if err := world.registry.gitAllowed(host, c.key, service, world.repoId); (err == nil) != want || err != nil && !errors.Is(err, ErrSshDeviceKeyRefused) {
				t.Errorf("%s, %s: %v", c.name, service, err)
			}
		}
	}
	// a host that may not read the repo serves it to nobody
	if err := world.registry.gitAllowed(world.stranger.sidecarId, laptop, daemonGitUploadPack, world.repoId); !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Errorf("a host that lost the repo: %v", err)
	}
	world.mustPost(world.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: world.header(), Subject: world.laptop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("git ssh laptop"),
	})
	if err := world.registry.gitAllowed(host, laptop, daemonGitUploadPack, world.repoId); !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Errorf("a suspended device: %v", err)
	}
}

// Rights a test sets by hand.
type testGitSshRights struct {
	// the key's wire form
	key string
	// each follow's callback
	changed chan func()

	stateLock sync.Mutex
	// the services the key may run, nil while no device could fetch
	services []string
}

// Lets the key run services alone.
func (self *testGitSshRights) set(services ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.services = append([]string{}, services...)
}

func (self *testGitSshRights) allowed(ctx context.Context, running *Sidecar, key ssh.PublicKey, service string, repoId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.key != string(key.Marshal()) || !slices.Contains(self.services, service) {
		return ErrSshDeviceKeyRefused
	}
	return nil
}

func (self *testGitSshRights) expected(running *Sidecar, repoIds []Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.services != nil
}

func (self *testGitSshRights) follow(running *Sidecar, changed func()) func() {
	self.changed <- changed
	return func() {}
}

// The daemon's git ssh stays closed while no device could use it, opens by itself at the first key that could, and then
// serves stock git over the post-quantum exchange: a fetch for a key that may fetch, a push for one that may push, and
// a key's right as it stands when each command starts. An implicit mount is not served.
func TestDaemonGitSshOpensForAKeyAndServesWhatItMay(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh client")
	}
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Local.FirstPort = 0
		settings.Listen = []string{"127.0.0.1"}
	})
	front := started.daemon.GitSsh()
	keyPath, public := evsTestSshKey(t)
	rights := &testGitSshRights{key: string(public.Marshal()), changed: make(chan func(), 1)}
	front.rights = rights
	running, _ := newTlsTestSidecar(t, newTlsTestClock())
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	if _, err := front.Serve(running, receiver.mounts); !errors.Is(err, ErrDaemonGitSshNoMount) {
		t.Fatalf("an implicit mount alone: %v", err)
	}
	mount, err := receiver.mounts.Add(t.Context(), evsTestId("a folder's repo"), &EvsMountArgs{Dir: receiver.clone(), AgentLabel: "agent one"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := front.Serve(running, receiver.mounts); !errors.Is(err, ErrDaemonGitSshNoKey) {
		t.Fatalf("a mount no device could fetch: %v", err)
	}
	if listeners := started.daemon.LocalListeners(); len(listeners) != 0 {
		t.Fatalf("a front with nobody to admit opened %+v", listeners)
	}

	// an entry that brings no key leaves it closed, and the one that does opens it, with no call of ur mount's
	changed := <-rights.changed
	changed()
	rights.set(daemonGitUploadPack)
	changed()
	<-front.opened
	status := front.status()
	if status.Service != DaemonLocalGitSsh || status.LanExposed || len(status.Addresses) != 1 {
		t.Fatalf("the listener %+v", status)
	}
	if again, err := front.Serve(running, receiver.mounts); err != nil || again.Addresses[0] != status.Addresses[0] || again.HostKey != status.HostKey {
		t.Fatalf("a second call %+v %v", again, err)
	}

	host, port, err := net.SplitHostPort(status.Addresses[0])
	if err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("["+host+"]:"+port+" "+status.HostKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := sshPath + " -F /dev/null -i " + keyPath + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" + knownHosts +
		" -o StrictHostKeyChecking=yes -o BatchMode=yes"
	base := "ssh://ur@" + status.Addresses[0]
	list := func(command string, repoId Id) (string, bool) {
		return evsTestGitWith(t, []string{"GIT_SSH_COMMAND=" + command}, "ls-remote", base+EvsGitHttpPath(repoId))
	}
	if out, ok := list(command, mount.RepoId); !ok {
		t.Fatalf("a fetch by a key that may: %s", out)
	}
	if out, ok := list(command+" -o KexAlgorithms=curve25519-sha256", mount.RepoId); ok {
		t.Fatalf("a classical key exchange was served: %s", out)
	}
	if out, ok := list(command, receiver.mount.RepoId); ok || !strings.Contains(out, "this key may use") {
		t.Fatalf("an implicit mount was served: %s", out)
	}
	strangerPath, _ := evsTestSshKey(t)
	if out, ok := list(strings.Replace(command, "-i "+keyPath, "-i "+strangerPath, 1), mount.RepoId); ok {
		t.Fatalf("an unknown key fetched: %s", out)
	}
	work := filepath.Join(t.TempDir(), "work")
	evsTestGit(t, filepath.Dir(work), "init", "-q", work)
	push := func() (string, bool) {
		return evsTestGitWith(t, []string{"GIT_SSH_COMMAND=" + command}, "-C", work, "push", "--dry-run", base+EvsGitHttpPath(mount.RepoId), ":refs/heads/none")
	}
	if out, ok := push(); ok || !strings.Contains(out, "this key may use") {
		t.Fatalf("a push by a key that may only fetch: %s", out)
	}
	rights.set(daemonGitUploadPack, daemonGitReceivePack)
	// receive-pack answers now: what it says of the branch is git's, not the front's
	if out, _ := push(); strings.Contains(out, "this key may use") {
		t.Fatalf("a push by a key that may push: %s", out)
	}

	// a key that loses its right on an open connection runs nothing more
	client := testGitSshClient(t, status, keyPath)
	if out := testGitSshExec(t, client, mount.RepoId); strings.Contains(out, "this key may use") {
		t.Fatalf("an open connection: %s", out)
	}
	rights.set()
	if out := testGitSshExec(t, client, mount.RepoId); !strings.Contains(out, "this key may use") {
		t.Fatalf("a key that lost its right ran another command: %s", out)
	}
}

// A connection to the front with keyPath's key.
func testGitSshClient(t *testing.T, status *DaemonGitSshStatus, keyPath string) *ssh.Client {
	t.Helper()
	private, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(status.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", status.Addresses[0], &ssh.ClientConfig{
		User: "ur", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(hostKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// What one git-upload-pack of repoId on client, its stdin closed at once, says on stderr.
func testGitSshExec(t *testing.T, client *ssh.Client, repoId Id) string {
	t.Helper()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	stderr := &bytes.Buffer{}
	session.Stderr = stderr
	// its exit is git's own for a client that hangs up, or the refusal's
	exit := &ssh.ExitError{}
	if err := session.Run(daemonGitUploadPack + " '" + EvsGitHttpPath(repoId) + "'"); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return stderr.String()
}

// The front closes a connection past the most it holds, and one whose handshake does not end.
func TestGitSshFrontBoundsItsConnections(t *testing.T) {
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	hostKey, err := receiver.mounts.SshHostKey()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	front := newEvsGitSshFront(&EvsGitSshFrontArgs{Mounts: receiver.mounts, Listener: listener, HostKey: hostKey}, nil,
		receiver.mounts.client.settings.RequestTimeout, 1)
	served := make(chan error, 1)
	go func() { served <- front.Serve(t.Context()) }()
	defer func() {
		front.Close()
		<-served
	}()
	first, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	banner := make([]byte, len("SSH-2.0-"))
	if _, err := first.Read(banner); err != nil {
		t.Fatalf("the first connection: %v", err)
	}
	second, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if n, err := second.Read(banner); err == nil {
		t.Fatalf("a connection past the bound read %d bytes", n)
	}

	stalled, server := net.Pipe()
	defer stalled.Close()
	impatient := newEvsGitSshFront(&EvsGitSshFrontArgs{Mounts: receiver.mounts, Listener: listener, HostKey: hostKey}, nil, 1, 0)
	impatient.serveConn(t.Context(), server)
}
