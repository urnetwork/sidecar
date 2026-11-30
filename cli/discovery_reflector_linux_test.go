//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
)

const (
	linuxMdnsPrivateAvahi  = "/run/ur-mdns-packet/etc/avahi"
	linuxMdnsReflectorNote = "Avahi's reflector is on (" + urAvahiConfigPath +
		"), which would repeat the proxy's answers onto the LAN, so the proxy stays off"
)

func expectLinuxMdnsReflectorFile(t *testing.T, value string) {
	t.Helper()
	read, err := os.ReadFile(urAvahiConfigPath)
	if err != nil || string(read) != "[reflector]\nenable-reflector="+value+"\n" {
		t.Fatalf("the private Avahi reflector file does not contain enable-reflector=%s: %v", value, err)
	}
}

// Replace the tmpfs backing file. The production name is still on a read-only bind mount.
func setLinuxMdnsReflectorFile(t *testing.T, value string) {
	t.Helper()
	requireLinuxMdnsPacketScope(t)
	visible, visibleErr := os.Lstat(filepath.Dir(urAvahiConfigPath))
	backing, backingErr := os.Lstat(linuxMdnsPrivateAvahi)
	if visibleErr != nil || backingErr != nil || !visible.IsDir() || !backing.IsDir() || !os.SameFile(visible, backing) {
		t.Fatalf("the fixture Avahi directory is not the bound directory: %v, %v", visibleErr, backingErr)
	}
	var mounted, source unix.Statfs_t
	if err := errors.Join(unix.Statfs(filepath.Dir(urAvahiConfigPath), &mounted), unix.Statfs(linuxMdnsPrivateAvahi, &source)); err != nil {
		t.Fatal(err)
	}
	if mounted.Flags&unix.ST_RDONLY == 0 || source.Flags&unix.ST_RDONLY != 0 || source.Type != unix.TMPFS_MAGIC {
		t.Fatal("the Avahi configuration does not have its read-only mount and writable private tmpfs backing")
	}
	file, err := os.CreateTemp(linuxMdnsPrivateAvahi, "reflector-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString("[reflector]\nenable-reflector=" + value + "\n")
	if err := errors.Join(writeErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file.Name(), filepath.Join(linuxMdnsPrivateAvahi, filepath.Base(urAvahiConfigPath))); err != nil {
		t.Fatal(err)
	}
	expectLinuxMdnsReflectorFile(t, value)
}

// The test keeps the exact Linux interface open. Reattaching discovery restarts just the native platform responder,
// whose constructor reads the production config file, without taking the TUN or control daemon down.
func checkLinuxMdnsReflectorGate(t *testing.T, ctx context.Context, iface net.Interface, built *urBridgeNetwork,
	view []*sidecar.BridgeDiscoveryViewInstance, captures []*linuxMdnsCapture, tunCapture *linuxMdnsCapture,
	status func() *sidecar.DaemonBridgeDevicesReply,
) {
	t.Helper()
	discovery := built.discovery
	nativeTun, ok := func() (*urTun, bool) {
		discovery.stateLock.Lock()
		defer discovery.stateLock.Unlock()
		link, ok := discovery.link.(*urTun)
		return link, ok
	}()
	if !ok || nativeTun == nil || nativeTun.name != iface.Name {
		t.Fatalf("no native discovery on %s", iface.Name)
	}
	discovery.setViewing(nil)
	awaitLinuxMdnsPackets(t, ctx, captures, "packet drain after the baseline proxy stops", func() bool { return true })

	setLinuxMdnsReflectorFile(t, "yes")
	tunCapture.reflectorQuiet = true
	discovery.setViewing(nativeTun)
	discovery.onView(view)
	requireLinuxMdnsReflectorRegistration(t, discovery)
	awaitLinuxMdnsPackets(t, ctx, captures, "Avahi reflector reason from the daemon", func() bool {
		return linuxMdnsReflectorStatus(status(), linuxMdnsReflectorNote, 0)
	})
	t.Log(linuxMdnsReflectorNote)

	probes := sampleLinuxMdnsReflectorSilence(t, ctx, iface, built.bridge, captures, tunCapture, 0x5156, linuxMdnsReflector)
	requireLinuxMdnsReflectorRegistration(t, discovery)
	discovery.setViewing(nil)
	awaitLinuxMdnsPackets(t, ctx, captures, "packet drain after the configured-on proxy closes", func() bool { return true })
	requireLinuxMdnsReflectorSilence(t, tunCapture, probes)
	tunCapture.reflectorQuiet = false
	t.Log("private Avahi reflector configuration suppressed native IPv4 and IPv6 proxy packets")

	setLinuxMdnsReflectorFile(t, "no")
	tunCapture.announcements = 0
	tunCapture.goodbyes = 0
	discovery.setViewing(nativeTun)
	discovery.onView(view)
	awaitLinuxMdnsPackets(t, ctx, captures, "native announcements and daemon status after the reflector file is disabled", func() bool {
		reply := status()
		return tunCapture.announcements == linuxMdnsAllRecords && linuxMdnsReflectorStatus(reply, "", 1)
	})
	current, err := net.InterfaceByName(iface.Name)
	if err != nil || current.Index != iface.Index {
		t.Fatalf("native TUN interface changed identity: %v, %v", current, err)
	}
	checkLinuxMdnsTunBrowses(t, ctx, iface, built.bridge, captures, 0x5158)

	if os.Getenv("UR_MDNS_REFLECTOR_POLL_TEST") == "1" {
		checkLinuxMdnsReflectorPolling(t, ctx, iface, built, captures, tunCapture, status)
	}
	discovery.onView(nil)
	awaitLinuxMdnsPackets(t, ctx, captures, "native goodbyes after the no-reflector recovery", func() bool {
		return tunCapture.goodbyes == linuxMdnsAllRecords
	})
	t.Log("native proxy recovered on the same TUN after disabling the reflector in the private file")
}

func linuxMdnsReflectorStatus(reply *sidecar.DaemonBridgeDevicesReply, note string, count int) bool {
	return reply.Proxy && reply.ProxyStatus != nil && reply.ProxyStatus.RegisteredCount == count &&
		reply.ProxyStatus.RefusedCount == 0 && reply.ProxyStatus.Note == note
}

// Rotate the real private file twice on the same live platform proxy. Only its ordinary timer can observe the
// changes, while the remote view and the kernel link remain installed.
func checkLinuxMdnsReflectorPolling(t *testing.T, ctx context.Context, iface net.Interface, built *urBridgeNetwork,
	captures []*linuxMdnsCapture, tunCapture *linuxMdnsCapture, status func() *sidecar.DaemonBridgeDevicesReply,
) {
	t.Helper()
	discovery := built.discovery
	proxy := requireLinuxMdnsReflectorRegistration(t, discovery)
	if proxy.settings.ReflectorInterval != time.Minute {
		t.Fatalf("the native reflector poll interval is %s, want one minute", proxy.settings.ReflectorInterval)
	}
	requireSameProxy := func() {
		if requireLinuxMdnsReflectorRegistration(t, discovery) != proxy {
			t.Fatal("the native discovery proxy restarted during the reflector file changes")
		}
		select {
		case <-proxy.done:
			t.Fatal("the original native discovery proxy exited during the reflector file changes")
		default:
		}
	}
	waitForStatus := func(what, note string, count int, ready func() bool) {
		var nextRead time.Time
		awaitLinuxMdnsPacketsFor(t, ctx, captures, time.Minute+8*time.Second, what, func() bool {
			now := time.Now()
			if now.Before(nextRead) {
				return false
			}
			nextRead = now.Add(time.Second)
			requireSameProxy()
			return linuxMdnsReflectorStatus(status(), note, count) && ready()
		})
	}

	setLinuxMdnsReflectorFile(t, "yes")
	changed := time.Now()
	tunCapture.goodbyes = 0
	waitForStatus("enabled reflector file to reach the running proxy", linuxMdnsReflectorNote, 0, func() bool { return true })
	tunCapture.reflectorQuiet = true
	waitLinuxMdnsResolver(t, ctx, iface, "no")
	probes := sampleLinuxMdnsReflectorSilence(t, ctx, iface, built.bridge, captures, tunCapture, 0x515c, linuxMdnsPollControl)
	requireSameProxy()
	if tunCapture.goodbyes != 0 {
		t.Fatal("the live reflector transition emitted a TTL-zero withdrawal")
	}
	requireLinuxMdnsReflectorSilence(t, tunCapture, probes)
	t.Logf("running native proxy reread enable-reflector=yes and suppressed both IP families after %s", time.Since(changed).Round(time.Millisecond))

	tunCapture.announcements = 0
	tunCapture.reflectorQuiet = false
	setLinuxMdnsReflectorFile(t, "no")
	changed = time.Now()
	waitForStatus("disabled reflector file and fresh native announcements from the running proxy", "", 1, func() bool {
		return tunCapture.announcements == linuxMdnsAllRecords
	})
	waitLinuxMdnsResolver(t, ctx, iface, "yes")
	current, err := net.InterfaceByName(iface.Name)
	if err != nil || current.Index != iface.Index {
		t.Fatalf("native TUN interface changed identity while polling: %v, %v", current, err)
	}
	checkLinuxMdnsTunBrowses(t, ctx, iface, built.bridge, captures, 0x515e)
	requireSameProxy()
	t.Logf("running native proxy reread enable-reflector=no and restored both IP families after %s", time.Since(changed).Round(time.Millisecond))
}

func sampleLinuxMdnsReflectorSilence(t *testing.T, ctx context.Context, iface net.Interface, native urTunBridge,
	captures []*linuxMdnsCapture, tunCapture *linuxMdnsCapture, firstID, controlID uint16,
) []*linuxMdnsBrowse {
	t.Helper()
	probes := []*linuxMdnsBrowse{}
	for i, family := range linuxMdnsBrowseFamilies(t, iface, native) {
		fd, destination, client := openLinuxMdnsBrowseSocket(t, iface, family.client, family.group)
		browse := family.probe(firstID+uint16(i), client)
		probes = append(probes, browse)
		for _, capture := range captures {
			capture.browses = append(capture.browses, browse)
		}
		if err := unix.Sendto(fd, packLinuxMdnsControl(t, browse.id, linuxMdnsServiceName), 0, destination); err != nil {
			t.Fatalf("%s PTR under reflector configuration: %v", family.name, err)
		}
	}
	sendLinuxMdnsControl(t, linuxMdnsLan, linuxMdnsLanSource, linuxMdnsGroup, controlID, linuxMdnsCatalogName)
	sendLinuxMdnsControl(t, "lo", linuxMdnsLoopback, linuxMdnsLoopback, controlID, linuxMdnsCatalogName)
	awaitLinuxMdnsPackets(t, ctx, captures, "both private TUN queries and the reflector-interval capture controls", func() bool {
		for _, capture := range captures {
			if capture != tunCapture && !capture.queries[controlID] {
				return false
			}
		}
		return probes[0].sawQuestion && probes[1].sawQuestion
	})

	// Drain the live capture for longer than the proxy's second-announcement interval.
	quietUntil := time.Now().Add(2 * time.Second)
	awaitLinuxMdnsPackets(t, ctx, captures, "configured-on quiet interval", func() bool {
		return !time.Now().Before(quietUntil)
	})
	return probes
}

func requireLinuxMdnsReflectorSilence(t *testing.T, tunCapture *linuxMdnsCapture, probes []*linuxMdnsBrowse) {
	t.Helper()
	if tunCapture.reflectorResponse || probes[0].reply != nil || probes[1].reply != nil {
		t.Fatal("the native TUN carried a proxy answer while the Avahi configuration enabled the reflector")
	}
}

func requireLinuxMdnsReflectorRegistration(t *testing.T, discovery *urBridgeDiscovery) *urMdnsDiscoveryProxy {
	t.Helper()
	discovery.stateLock.Lock()
	defer discovery.stateLock.Unlock()
	proxy, ok := discovery.proxy.(*urMdnsDiscoveryProxy)
	if !ok {
		t.Fatal("the production Linux proxy is not attached")
	}
	proxy.stateLock.Lock()
	defer proxy.stateLock.Unlock()
	// The same view that registered during the baseline was passed to the gated proxy.
	for _, want := range proxy.want {
		if want.record.rrtype == urMdnsTypeSrv && want.record.name.equal(urMdnsNameParse(linuxMdnsInstance+"."+linuxMdnsServiceName)) &&
			want.record.port == 8631 && want.record.target.equal(urMdnsNameParse(linuxMdnsTarget+"."+linuxMdnsHost+".local.")) {
			return proxy
		}
	}
	t.Fatal("the gated native proxy did not receive the fixture service registration")
	return nil
}
