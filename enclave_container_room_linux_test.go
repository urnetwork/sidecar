//go:build linux && ur_enclave && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

// The agents' container as a room starts it: the image's own kernel, root file system, systemd, nspawn and nft, and the
// daemon's own firewall, overlay, scope, veth and seccomp shim. enclave/image/room-test.sh boots a built image's kernel
// with this binary and fails where one of these tests doesn't pass. Elsewhere they skip with what is missing.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A room's own scratch volume, or a folder of the test's on it.
func enclaveRoomSettings(t *testing.T) *EnclaveContainerSettings {
	t.Helper()
	enclaveTestNeedsRoot(t)
	settings := DefaultEnclaveContainerSettings()
	for _, needed := range []string{settings.NspawnPath, settings.SystemdRunPath, settings.NsenterPath, settings.RootFsPath, DefaultEnclaveFirewallSettings().NftPath} {
		if _, err := os.Stat(needed); err != nil {
			t.Skipf("needs the image's %s", needed)
		}
	}
	scratch, err := os.MkdirTemp(filepath.Dir(settings.ScratchPath), "room-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(scratch) })
	settings.ScratchPath = scratch
	settings.Socket.Path = filepath.Join(scratch, "socket", "ur.sock")
	if err := os.Mkdir(filepath.Dir(settings.Socket.Path), 0o711); err != nil {
		t.Fatal(err)
	}
	return settings
}

func enclaveRoomPlan(t *testing.T, settings *EnclaveContainerSettings) *EnclaveContainerPlan {
	t.Helper()
	plan, err := NewEnclaveContainerPlan(settings, EnclaveContainerRoleAgents, "")
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// Runs a shell command in the container as its root, and answers all that it wrote.
func enclaveRoomRun(t *testing.T, container *EnclaveContainer, script string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	var out bytes.Buffer
	process, err := container.Exec(ctx, &EnclaveContainerExec{User: "root", Argv: []string{"/bin/bash", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	defer context.AfterFunc(ctx, func() { process.Kill() })()
	code, err := process.Wait()
	if err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	return strings.TrimSpace(out.String()), code
}

func enclaveRoomOwner(t *testing.T, name string) uint32 {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Lstat(name, &stat); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return stat.Uid
}

// The agents' container behind the daemon's own firewall, started, its systemd up.
type enclaveRoom struct {
	t         *testing.T
	container *EnclaveContainer
}

func startEnclaveRoom(t *testing.T) *enclaveRoom {
	t.Helper()
	settings := enclaveRoomSettings(t)
	firewall := NewEnclaveHostFirewall(nil)
	if err := firewall.Install(t.Context(), &EnclaveFirewallPlan{TunInterface: "ur-room", Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	container, err := NewEnclaveContainer(&EnclaveContainerArgs{Settings: settings, Role: EnclaveContainerRoleAgents, Firewall: firewall})
	if err != nil {
		t.Fatal(err)
	}
	room := &enclaveRoom{t: t, container: container}
	room.start()
	t.Cleanup(room.stop)
	return room
}

func (self *enclaveRoom) start() {
	self.t.Helper()
	if err := self.container.Start(self.t.Context()); err != nil {
		self.t.Fatalf("the agents' container doesn't start: %v", err)
	}
	// its systemd answers a moment after it runs, and each question is a program of its own, which takes its time
	shown := ""
	for end := time.Now().Add(time.Minute); time.Now().Before(end); {
		if shown, _ = enclaveRoomRun(self.t, self.container, "cat /proc/1/comm; systemctl is-system-running --wait; systemctl --failed --no-legend --plain"); shown == "systemd\nrunning" {
			return
		}
	}
	self.t.Fatalf("its systemd: %s", shown)
}

func (self *enclaveRoom) stop() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := self.container.Stop(ctx); err != nil {
		self.t.Errorf("the agents' container doesn't stop: %v", err)
	}
}

func TestEnclaveContainerRunsInTheRoom(t *testing.T) {
	room := startEnclaveRoom(t)
	container := room.container
	plan := container.plan

	// the range is the plan's and no wider, its root is none outside, and the owners are the image's
	if shown, code := enclaveRoomRun(t, container, "id -u; cat /proc/self/uid_map /proc/self/gid_map | tr -s ' '; stat -c '%u:%g %a' / /etc/shadow /usr/bin/su"); code != 0 ||
		shown != "0\n 0 524288 65536\n 0 524288 65536\n0:0 755\n0:0 640\n0:0 4755" {
		t.Errorf("inside: %d %s", code, shown)
	}
	// the OOM killer takes it before the daemon, and its root can't change that
	if shown, _ := enclaveRoomRun(t, container, "cat /proc/1/oom_score_adj; echo 0 2>/dev/null > /proc/1/oom_score_adj || echo refused"); shown != "500\nrefused" {
		t.Errorf("its OOM score: %s", shown)
	}
	// it writes, and changes what the image brought, for itself alone
	if shown, code := enclaveRoomRun(t, container, "mkdir /root/work && echo one > /root/work/made && chown 1000:1000 /root/work/made && echo '# changed' >> /etc/passwd && rm /etc/debian_version && stat -c %u:%g /root/work/made"); code != 0 || shown != "1000:1000" {
		t.Errorf("its files: %d %s", code, shown)
	}
	if made, passwd := enclaveRoomOwner(t, filepath.Join(plan.UpperPath, "root/work/made")), enclaveRoomOwner(t, filepath.Join(plan.UpperPath, "etc/passwd")); made != 1000 || passwd != 0 {
		t.Errorf("on the scratch volume they are %d's and %d's", made, passwd)
	}
	if _, err := os.Stat(filepath.Join(plan.LowerPath, "etc/debian_version")); err != nil {
		t.Errorf("the image lost a file: %v", err)
	}
	// what its root may not
	for _, refused := range []string{"unshare --user true", "mknod /root/disk b 254 2", "echo 1 > /proc/sys/kernel/unprivileged_bpf_disabled",
		"echo x > /usr/local/bin/ur", "echo x > /etc/resolv.conf"} {
		if shown, code := enclaveRoomRun(t, container, refused); code == 0 {
			t.Errorf("its root may %s: %s", refused, shown)
		}
	}

	// the daemon's file tools save into it as its root
	root, err := container.RootHandle()
	if err != nil {
		t.Fatal(err)
	}
	service := &enclaveHarnessService{ctx: t.Context(), check: func(context.Context) error { return nil }}
	role := &enclaveHarnessRole{active: service}
	files := &harnessEnclaveFiles{role: role, service: service, root: root, uid: plan.UidBase, gid: plan.UidBase, limit: 1024}
	if _, err := files.write("root/work/new/saved", []byte("saved\n"), nil, true); err != nil {
		t.Errorf("the file tools can't save: %v", err)
	}
	files.Close()
	if shown, code := enclaveRoomRun(t, container, "stat -c '%u:%g %a' /root/work/new /root/work/new/saved && echo more >> /root/work/new/saved && cat /root/work/new/saved"); code != 0 ||
		shown != "0:0 700\n0:0 600\nsaved\nmore" {
		t.Errorf("what the file tools saved: %d %s", code, shown)
	}

	// its files stay over a stop
	room.stop()
	if mounted, err := enclaveContainerMounted(plan.RootPath); err != nil || mounted {
		t.Errorf("its root is still mounted: %v %v", mounted, err)
	}
	room.start()
	if shown, code := enclaveRoomRun(t, container, "cat /root/work/made /root/work/new/saved; tail -1 /etc/passwd; ls /etc/debian_version 2>/dev/null"); shown != "one\nsaved\nmore\n# changed" {
		t.Errorf("after a stop: %d %s", code, shown)
	}
}

// Waits until a thread of this program is gone: what ends with it has its signal by then. The program's first thread is
// parked for good.
func awaitEnclaveThreadGone(t *testing.T, threadId int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for threadId != os.Getpid() && !errors.Is(unix.Tgkill(os.Getpid(), threadId, 0), syscall.ESRCH) {
		select {
		case <-deadline:
			t.Fatalf("the thread %d lives on", threadId)
		default:
			runtime.Gosched()
		}
	}
}

// A container outlives every thread of the daemon's that ends, and starts again after its runtime was killed.
func TestEnclaveContainerOutlivesThreads(t *testing.T) {
	room := startEnclaveRoom(t)
	container := room.container
	for range 64 {
		threadId := 0
		if err := enclaveContainerAsRoot(container.plan.UidBase, container.plan.UidBase, func() error {
			threadId = unix.Gettid()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		awaitEnclaveThreadGone(t, threadId)
	}
	if shown, code := enclaveRoomRun(t, container, "echo runs"); code != 0 || shown != "runs" {
		t.Fatalf("it ended with a thread: %d %s", code, shown)
	}
	if err := container.supervisor.(*enclaveContainerLinuxProcess).cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-container.supervisorDone
	room.stop()
	room.start()
	if shown, code := enclaveRoomRun(t, container, "echo runs"); code != 0 || shown != "runs" {
		t.Errorf("after its runtime was killed: %d %s", code, shown)
	}
}

// Another computer, which this one reaches and could forward to: a network namespace at the far end of a veth pair, where
// something listens on port. It goes with its listener. Its address.
func startEnclaveRoomOutside(t *testing.T, port uint16) netip.Addr {
	t.Helper()
	const nearName, farName = "ur-room-near", "ur-room-far"
	near, far := netip.MustParsePrefix("192.0.2.1/30"), netip.MustParsePrefix("192.0.2.2/30")
	setUp := func(name string, prefix netip.Prefix) (int, error) {
		networkInterface, err := net.InterfaceByName(name)
		if err != nil {
			return 0, err
		}
		if err := enclaveNetlinkAddAddress(networkInterface.Index, prefix); err != nil {
			return 0, err
		}
		return networkInterface.Index, enclaveNetlinkSetUp(networkInterface.Index)
	}
	var listener net.Listener
	ends := make(chan error, 1)
	go func() {
		// never unlocked, so that nothing else runs on the thread
		runtime.LockOSThread()
		ends <- func() (err error) {
			own, err := os.Open("/proc/thread-self/ns/net")
			if err != nil {
				return err
			}
			defer own.Close()
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				return err
			}
			// the program's first thread doesn't end but is parked for good
			defer func() { err = errors.Join(err, unix.Setns(int(own.Fd()), unix.CLONE_NEWNET)) }()
			nested := func(attributeType uint16, value ...[]byte) []byte {
				return enclaveNetlinkAttribute(attributeType|unix.NLA_F_NESTED, slices.Concat(value...))
			}
			// linux/veth.h's VETH_INFO_PEER
			const vethInfoPeer = 1
			peer := nested(vethInfoPeer, make([]byte, unix.SizeofIfInfomsg), enclaveNetlinkAttribute(unix.IFLA_IFNAME, []byte(nearName)),
				enclaveNetlinkAttribute(unix.IFLA_NET_NS_FD, binary.NativeEndian.AppendUint32(nil, uint32(own.Fd()))))
			if err := enclaveNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(make([]byte, unix.SizeofIfInfomsg),
				enclaveNetlinkAttribute(unix.IFLA_IFNAME, []byte(farName)),
				nested(unix.IFLA_LINKINFO, enclaveNetlinkAttribute(unix.IFLA_INFO_KIND, []byte("veth")), nested(unix.IFLA_INFO_DATA, peer)))); err != nil {
				return fmt.Errorf("the pair: %w", err)
			}
			index, err := setUp(farName, far)
			if err != nil {
				return err
			}
			listener, err = net.Listen("tcp4", netip.AddrPortFrom(far.Addr(), port).String())
			if err != nil {
				return err
			}
			return enclaveNetlinkAddDefaultRoute(index, near.Addr())
		}()
	}()
	err := <-ends
	if listener != nil {
		t.Cleanup(func() { listener.Close() })
	}
	if err == nil {
		_, err = setUp(nearName, near)
	}
	if err != nil {
		t.Fatal(err)
	}
	// it answers this computer itself
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	return far.Addr()
}

// Nothing in the enclave's namespaces but the daemon's DNS port answers from the veth, and nothing outside it: under none
// the room has no internet.
func TestEnclaveContainerReachesOnlyDns(t *testing.T) {
	room := startEnclaveRoom(t)
	host := room.container.plan.Network.HostPrefix.Addr().String()
	for _, port := range []string{"53", "2222"} {
		listener, err := net.Listen("tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
	}
	outside := startEnclaveRoomOutside(t, 443)
	for address, reached := range map[string]bool{host + "/53": true, host + "/2222": false, outside.String() + "/443": false} {
		if shown, code := enclaveRoomRun(t, room.container, "timeout 3 bash -c 'exec 3<>/dev/tcp/"+address+"'"); (code == 0) != reached {
			t.Errorf("it reaches %s: %v %s", address, code == 0, shown)
		}
	}
}

// One image is the lower layer of every room's container: what one writes is in no other and not in the image.
func TestEnclaveContainerRootsAreApart(t *testing.T) {
	system := newEnclaveContainerLinuxSystem()
	plans := []*EnclaveContainerPlan{}
	for range 2 {
		plan := enclaveRoomPlan(t, enclaveRoomSettings(t))
		if err := system.PrepareRoot(t.Context(), plan); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { system.ReleaseRoot(plan) })
		plans = append(plans, plan)
	}
	one, other := plans[0], plans[1]
	before, err := os.ReadFile(filepath.Join(one.LowerPath, "etc/passwd"))
	if err != nil {
		t.Fatal(err)
	}
	if err := enclaveContainerAsRoot(one.UidBase, one.UidBase, func() error {
		return errors.Join(os.WriteFile(filepath.Join(one.RootPath, "etc/passwd"), []byte("one's\n"), 0o644), os.WriteFile(filepath.Join(one.RootPath, "one"), []byte("one's\n"), 0o644),
			os.Remove(filepath.Join(one.RootPath, "etc/debian_version")))
	}); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{other.RootPath, one.LowerPath} {
		if passwd, err := os.ReadFile(filepath.Join(root, "etc/passwd")); err != nil || !bytes.Equal(passwd, before) {
			t.Errorf("%s has what another container wrote: %s %v", root, passwd, err)
		}
		if _, err := os.Lstat(filepath.Join(root, "one")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s has another container's file: %v", root, err)
		}
		if _, err := os.Lstat(filepath.Join(root, "etc/debian_version")); err != nil {
			t.Errorf("%s lost what another container removed: %v", root, err)
		}
	}
	// the layers' own mounts are gone, so nothing leads around the overlay
	for _, layer := range []string{"image", "scratch"} {
		if mounted, err := enclaveContainerMounted(filepath.Join(one.StatePath, "layers", layer)); err != nil || mounted {
			t.Errorf("the layer %s stays mounted: %v %v", layer, mounted, err)
		}
	}
}

// A root that takes no file starts nothing, though the kernel said that it was mounted.
func TestEnclaveContainerRootThatTakesNoFile(t *testing.T) {
	system := newEnclaveContainerLinuxSystem()
	plan := enclaveRoomPlan(t, enclaveRoomSettings(t))
	if err := os.MkdirAll(plan.RootPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("none", plan.RootPath, "tmpfs", unix.MS_RDONLY, ""); err != nil {
		t.Fatal(err)
	}
	if err := system.PrepareRoot(t.Context(), plan); !errors.Is(err, ErrEnclaveContainerKernel) || !errors.Is(err, unix.EROFS) {
		t.Errorf("a read-only root: %v", err)
	}
	if mounted, err := enclaveContainerMounted(plan.RootPath); err != nil || mounted {
		t.Errorf("it stays mounted: %v %v", mounted, err)
	}
}

// The thread that works as a container's root ends with its work: no other goroutine's file is ever that root's.
func TestEnclaveContainerAsRootEndsWithItsThread(t *testing.T) {
	enclaveTestNeedsRoot(t)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	worked := 0
	for range 20 {
		if err := enclaveContainerAsRoot(0x80000, 0x80000, func() error {
			worked = unix.Gettid()
			return os.WriteFile(filepath.Join(directory, "mapped"), nil, 0o600)
		}); err != nil {
			t.Fatal(err)
		}
		awaitEnclaveThreadGone(t, worked)
	}
	if err := os.WriteFile(filepath.Join(directory, "own"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if mapped, own := enclaveRoomOwner(t, filepath.Join(directory, "mapped")), enclaveRoomOwner(t, filepath.Join(directory, "own")); mapped != 0x80000 || own != 0 {
		t.Errorf("the files are %d's and %d's", mapped, own)
	}
	tasks, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(tasks) == 0 {
		t.Fatal(tasks, err)
	}
	for _, task := range tasks {
		status, err := os.ReadFile(task)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(status), "\n") {
			if ids := strings.Fields(line); 0 < len(ids) && (ids[0] == "Uid:" || ids[0] == "Gid:") && strings.Join(ids[1:], " ") != "0 0 0 0" {
				t.Errorf("a thread is left as %s", line)
			}
		}
	}
}
