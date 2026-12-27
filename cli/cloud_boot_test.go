// Synthetic boot records, every serial write going to a function in the test, and a cloud VM's first start through
// ur daemon's own composition on sidecartest's Net: its invite read from a FakeCloudVm's metadata service, the
// enrollment through urDaemonNetwork.enroll on the Net's api, the boot record on the fake's serial port, and the
// wizard's device proposing the admission from that record alone (OpenCloudIndexerAdmission).

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Keep the production target checked on every CLI test host.
var _ cloudBootConsoleTarget = (*sidecar.Sidecar)(nil)

// The fixture's safety number: genesis bytes 1 to 32 and the hash of a double identity key, bridge.SigningPublicKeySize
// bytes counting up from 33 and wrapping.
const cloudBootConsoleTestSafety = "181321389010923712580488528855425669171074755597313532579892"

// A committed first client, with a hook to deliver the adoption event during a status read.
type cloudBootConsoleFixture struct {
	invite   *cloudBootMetadataInvite
	record   sidecar.SidecarNetworkRecord
	status   sidecar.SidecarStatus
	identity *sidecar.SidecarIdentity
	anchor   *sidecar.SidecarAnchor
	admitted bool
	callback sidecar.SidecarEventFunction
	onRead   func()
}

// Keep the real metadata decoder and the core's safety-number vector on this path.
func newCloudBootConsoleFixture(t *testing.T) *cloudBootConsoleFixture {
	t.Helper()
	bundle := cloudBootMetadataTestBundle(nil)
	for i := range bundle.GenesisSha256 {
		bundle.GenesisSha256[i] = byte(i + 1)
	}
	key := make([]byte, bridge.SigningPublicKeySize)
	for i := range key {
		key[i] = byte(i + 33)
	}
	text := cloudBootMetadataTestText(t, cloudBootMetadataTestKey(5), bundle)
	invite, err := parseCloudBootMetadataInvite([]byte(text), sidecar.DefaultAuthKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	// Enroll erases its bearer before returning. Nothing here requests enrollment.
	invite.credential.Erase()
	id, err := sidecar.ParseId("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	record := sidecar.SidecarNetworkRecord{
		NetworkId: sidecar.Id{1}, ClientId: sidecar.Id{2}, SidecarId: id, Generation: 1,
	}
	return &cloudBootConsoleFixture{
		invite: invite,
		record: record,
		status: sidecar.SidecarStatus{State: sidecar.SidecarStateOffline, Generation: 1},
		identity: &sidecar.SidecarIdentity{
			NetworkId: record.NetworkId, ClientId: record.ClientId, SidecarId: id, Generation: 1, IdentityPublicKey: key,
		},
		anchor: &sidecar.SidecarAnchor{
			GenesisSha256: bytes.Clone(bundle.GenesisSha256), Source: sidecar.SidecarAnchorInvite,
			Head: &bridge.AuthPin{Version: bundle.Head.Version, Chain: bytes.Clone(bundle.Head.Chain)},
		},
	}
}

// The state subscription belongs to one attempt.
func (self *cloudBootConsoleFixture) AddEventCallback(callback sidecar.SidecarEventFunction) func() {
	self.callback = callback
	return func() { self.callback = nil }
}

// The callback can arrive after the snapshot but before its caller waits.
func (self *cloudBootConsoleFixture) Status() sidecar.SidecarStatus {
	snapshot := self.status
	if hook := self.onRead; hook != nil {
		self.onRead = nil
		hook()
	}
	return snapshot
}

// Public material only.
func (self *cloudBootConsoleFixture) Identity() *sidecar.SidecarIdentity {
	return self.identity
}

// A separate copy of the invite's pin.
func (self *cloudBootConsoleFixture) Anchor() (*sidecar.SidecarAnchor, error) {
	return self.anchor, nil
}

// The VM waits for admission by the wizard.
func (self *cloudBootConsoleFixture) Admitted() bool {
	return self.admitted
}

// The T65 reader's vector includes leading zeroes in both fields.
func TestCloudBootConsoleLineVector(t *testing.T) {
	fixture := newCloudBootConsoleFixture(t)
	const digits = "012345678901234567890123456789012345678901234567890123456789"
	const want = "ur-cloud-v1 boot sidecar_id=0123456789abcdef0123456789abcdef safety=" + digits + "\n"
	if line := cloudBootConsoleLine(fixture.record.SidecarId, digits); string(line) != want {
		t.Fatal("the boot line differs from the console parser vector")
	}
}

// A state transition during the first read must wake the writer. Only the derived number goes out.
func TestCloudBootConsolePublishesFirstBindingOnce(t *testing.T) {
	f := newCloudBootConsoleFixture(t)
	f.status = sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled}
	f.onRead = func() {
		if f.callback == nil {
			t.Fatal("read the state before subscribing")
		}
		f.status = sidecar.SidecarStatus{State: sidecar.SidecarStateOffline, Generation: 1}
		f.callback(sidecar.SidecarEvent{Kind: sidecar.SidecarEventState})
	}
	settings := defaultCloudBootConsoleSettings()
	settings.DevicePath = "/dev/fixture"
	calls := 0
	// the core's number over the identity key's hash (QD-1731), which the wizard's admitter compares
	number, err := sidecar.SafetyNumber(f.anchor.GenesisSha256, bridge.SigningKeyHash(f.identity.IdentityPublicKey))
	if err != nil || number != cloudBootConsoleTestSafety {
		t.Fatalf("the fixture's safety number is %s", number)
	}
	write := func(device string, line []byte) (int, error) {
		calls++
		const want = "ur-cloud-v1 boot sidecar_id=0123456789abcdef0123456789abcdef safety=" + cloudBootConsoleTestSafety + "\n"
		if device != "/dev/fixture" || string(line) != want {
			t.Fatalf("unexpected device or serial record: %s %q", device, line)
		}
		return len(line), nil
	}
	if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); err != nil {
		t.Fatal(err)
	}
	if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); !errors.Is(err, errCloudBootConsoleClaimed) {
		t.Fatalf("second attempt returned %v", err)
	}
	if calls != 1 || f.callback != nil || f.admitted {
		t.Fatal("unexpected write count, retained subscription or admission")
	}
}

// An unbound, stale, replaced or already admitted identity cannot announce a new first boot.
func TestCloudBootConsoleRefusesUnmatchedEnrollment(t *testing.T) {
	cases := []struct {
		name   string
		change func(*cloudBootConsoleFixture)
	}{
		{name: "unspent", change: func(f *cloudBootConsoleFixture) { f.invite.credential.AuthKey = cloudBootMetadataTestKey(6) }},
		{name: "missing record", change: func(f *cloudBootConsoleFixture) { f.record = sidecar.SidecarNetworkRecord{} }},
		{name: "child", change: func(f *cloudBootConsoleFixture) { f.record.Child = true }},
		{name: "restored", change: func(f *cloudBootConsoleFixture) { f.record.ReplaceRequired = true }},
		{name: "reenrolled", change: func(f *cloudBootConsoleFixture) { f.record.Generation++ }},
		{name: "zero id", change: func(f *cloudBootConsoleFixture) { f.record.SidecarId = sidecar.Id{} }},
		{name: "revoked", change: func(f *cloudBootConsoleFixture) { f.status.State = sidecar.SidecarStateRevoked }},
		{name: "other generation", change: func(f *cloudBootConsoleFixture) { f.status.Generation++ }},
		{name: "no identity", change: func(f *cloudBootConsoleFixture) { f.identity = nil }},
		{name: "other sidecar", change: func(f *cloudBootConsoleFixture) { f.identity.SidecarId[0]++ }},
		{name: "other client", change: func(f *cloudBootConsoleFixture) { f.identity.ClientId[0]++ }},
		{name: "other network", change: func(f *cloudBootConsoleFixture) { f.identity.NetworkId[0]++ }},
		{name: "short key", change: func(f *cloudBootConsoleFixture) { f.identity.IdentityPublicKey = nil }},
		{name: "classical key", change: func(f *cloudBootConsoleFixture) { f.identity.IdentityPublicKey = f.identity.IdentityPublicKey[:32] }},
		{name: "no anchor", change: func(f *cloudBootConsoleFixture) { f.anchor = nil }},
		{name: "first use", change: func(f *cloudBootConsoleFixture) { f.anchor.Source = sidecar.SidecarAnchorFirstUse }},
		{name: "other genesis", change: func(f *cloudBootConsoleFixture) { f.anchor.GenesisSha256[0]++ }},
		{name: "missing head", change: func(f *cloudBootConsoleFixture) { f.anchor.Head = nil }},
		{name: "other version", change: func(f *cloudBootConsoleFixture) { f.anchor.Head.Version++ }},
		{name: "other chain", change: func(f *cloudBootConsoleFixture) { f.anchor.Head.Chain[0]++ }},
		{name: "admitted", change: func(f *cloudBootConsoleFixture) { f.admitted = true }},
		{name: "generation changed", change: func(f *cloudBootConsoleFixture) {
			f.onRead = func() { f.status.Generation++ }
		}},
	}
	for _, c := range cases {
		f := newCloudBootConsoleFixture(t)
		c.change(f)
		err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, nil, func(string, []byte) (int, error) {
			t.Fatalf("%s reached serial output", c.name)
			return 0, nil
		})
		f.invite.credential.Erase()
		if !errors.Is(err, errCloudBootConsoleIdentity) || f.callback != nil {
			t.Fatalf("%s left a callback or returned %v", c.name, err)
		}
	}
}

// Invalid settings or cancellation while waiting cannot touch the device.
func TestCloudBootConsoleRefusesBadDeviceAndCancellation(t *testing.T) {
	f := newCloudBootConsoleFixture(t)
	write := func(string, []byte) (int, error) {
		t.Fatal("unexpected serial write")
		return 0, nil
	}
	settings := defaultCloudBootConsoleSettings()
	for _, device := range []string{"", ".", "fixture", "/tmp/fixture", "/dev/../fixture", "/dev/fixture/child", "/dev/fixture\x00"} {
		settings.DevicePath = device
		if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); !errors.Is(err, errCloudBootConsoleDevice) {
			t.Fatalf("bad device returned %v", err)
		}
	}
	settings.DevicePath = "/dev/fixture"
	settings.IdentityWait = 0
	if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); !errors.Is(err, errCloudBootConsoleDevice) {
		t.Fatalf("invalid wait returned %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.status = sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled}
	f.onRead = cancel
	err := f.invite.writeCloudBootConsole(ctx, f, f.record, nil, write)
	if !errors.Is(err, context.Canceled) || f.callback != nil {
		t.Fatalf("canceled wait retained a callback or returned %v", err)
	}
}

// A short write or failing close leaves the outcome uncertain. Never append a second record.
func TestCloudBootConsoleDoesNotRepeatAmbiguousWrite(t *testing.T) {
	for _, short := range []bool{true, false} {
		f := newCloudBootConsoleFixture(t)
		calls := 0
		write := func(device string, line []byte) (int, error) {
			calls++
			if device != "/dev/ttyS0" {
				t.Fatal("default serial path changed")
			}
			if short {
				return len(line) - 1, nil
			}
			return len(line), errors.New("synthetic close failure")
		}
		if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, nil, write); err != errCloudBootConsoleWrite {
			t.Fatalf("ambiguous write returned %v", err)
		}
		if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, nil, write); !errors.Is(err, errCloudBootConsoleClaimed) || calls != 1 {
			t.Fatalf("ambiguous write repeated or returned %v", err)
		}
	}
}

// A cloud VM on a Net (the file's comment): the Net's api mints the wizard's invites in its default network, each
// carrying the same synthetic anchor, and each start of the VM's daemon composes a urDaemonNetwork over the VM's running
// instance, which starts its Sidecars on that instance as the daemon's start does.
type testCloudBootWorld struct {
	t      *testing.T
	ctx    context.Context
	net    *sidecartest.Net
	api    *sidecartest.FakeApi
	vm     *sidecartest.FakeCloudVm
	bundle *protocol.AuthKeyBundle
	// the running start's daemon, and its end
	daemon     *sidecar.Daemon
	daemonDone chan struct{}
}

// A VM of cloud with an empty environment, no invite in its metadata and no network on its instance.
func newTestCloudBootWorld(t *testing.T, cloud string) *testCloudBootWorld {
	t.Helper()
	cloudBootMetadataTestEnvironment(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	vm, err := net.StartFakeCloudVm("vm", cloud, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vm.Close)
	world := &testCloudBootWorld{t: t, ctx: ctx, net: net, api: api, vm: vm, bundle: cloudBootMetadataTestBundle(nil)}
	t.Cleanup(world.stop)
	return world
}

// Mints a single-use invite of the wizard's 15 minutes in the network and puts it in the VM's metadata, as the wizard's
// create does; answers its key.
func (self *testCloudBootWorld) invite() string {
	self.t.Helper()
	key := self.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: self.net.DefaultNetworkId(), Timeout: 15 * time.Minute})
	self.vm.SetInvite(cloudBootMetadataTestText(self.t, key, self.bundle) + "\n")
	return key
}

// The invite's anchor, as a device enrolled under it records it.
func (self *testCloudBootWorld) anchor() *sidecar.SidecarEnrollAnchor {
	return &sidecar.SidecarEnrollAnchor{
		GenesisSha256: bytes.Clone(self.bundle.GenesisSha256),
		HeadVersion:   self.bundle.Head.GetVersion(),
		HeadChain:     bytes.Clone(self.bundle.Head.GetChain()),
	}
}

// One start of the VM's daemon, the previous one ended: a Daemon serving a socket of its own and the urDaemonNetwork
// the first start runs on.
func (self *testCloudBootWorld) start() *urDaemonNetwork {
	self.t.Helper()
	self.stop()
	directory := shortTestDirectory(self.t)
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "cloud-vm",
		StateDirectory: directory,
		SocketPath:     filepath.Join(directory, "s"),
		Local:          sidecar.DefaultSidecarSettings().LocalSettings,
		Ingest:         sidecartest.IngestFrom(os.Getpid()),
		Version:        sidecar.Version,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	self.daemon, self.daemonDone = daemon, done
	return &urDaemonNetwork{instance: self.vm.Instance().Instance(), daemon: daemon, start: self.vm.StartSidecar}
}

// Ends the running start's daemon, if any.
func (self *testCloudBootWorld) stop() {
	if self.daemon == nil {
		return
	}
	self.daemon.Close()
	<-self.daemonDone
	self.daemon, self.daemonDone = nil, nil
}

// The first start through the VM's metadata service and serial port, with the default settings.
func (self *testCloudBootWorld) boot(network *urDaemonNetwork, provider cloudBootProvider) (bool, error) {
	ctx, cancel := context.WithTimeout(self.ctx, urTestTimeout)
	defer cancel()
	return network.cloudBoot(ctx, provider, nil, &cloudBootHost{Transport: self.vm.MetadataTransport(), Write: self.vm.WriteSerial})
}

// An unenrolled device on the Net enrolling with credential, which answers its error, and Online once it enrolled.
func (self *testCloudBootWorld) enrollAnother(name string, credential *sidecar.SidecarEnrollCredential) (*sidecartest.TestSidecar, error) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.ctx, urTestTimeout)
	defer cancel()
	other, err := self.net.StartSidecar(name, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := other.AwaitState(ctx, sidecar.SidecarStateUnenrolled); err != nil {
		self.t.Fatal(err)
	}
	if err := other.EnrollWith(ctx, credential); err != nil {
		return other, err
	}
	if err := other.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		self.t.Fatal(err)
	}
	return other, nil
}

// The one boot record the console output holds, as the wizard reads it: its sidecar id and safety number. Read by the
// line format TestCloudBootConsoleLineVector pins, since the wizard's parser (cloud-engine's ParseCloudBootConsole) has
// not landed.
func testCloudBootRecord(t *testing.T, vm *sidecartest.FakeCloudVm) (sidecar.Id, string) {
	t.Helper()
	lines := vm.ConsoleLines("ur-cloud-v1 boot ")
	if len(lines) != 1 {
		t.Fatalf("the console holds %d boot records", len(lines))
	}
	fields := strings.Fields(lines[0])
	if len(fields) != 4 || !strings.HasSuffix(lines[0], "\n") {
		t.Fatalf("the boot record %q", lines[0])
	}
	idText, hasId := strings.CutPrefix(fields[2], "sidecar_id=")
	safety, hasSafety := strings.CutPrefix(fields[3], "safety=")
	id, err := sidecar.ParseId(idText)
	if !hasId || !hasSafety || err != nil || len(safety) != 60 {
		t.Fatalf("the boot record %q", lines[0])
	}
	return id, safety
}

// The first start enrolls from the invite it read into memory, once: the network recorded at generation 1, the record
// naming the enrolled sidecar and its own safety number (written only once the key is erased), the sidecar
// unadmitted, the metadata read once and the record written once; the same start asked again does nothing, and the
// spent key enrolls no other device.
func TestCloudBootEnrollsFromMemoryOnce(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	key := world.invite()
	network := world.start()
	enrolled, err := world.boot(network, cloudBootGcp)
	if err != nil || !enrolled {
		t.Fatalf("the first start did not enroll: %v", err)
	}
	records := network.instance.Networks()
	hosted := network.hosted()
	if len(records) != 1 || records[0].NetworkId != world.net.DefaultNetworkId() || records[0].Generation != 1 ||
		len(hosted) != 1 || hosted[0].NetworkId != records[0].NetworkId {
		t.Fatalf("the enrollment recorded %v and hosts %d", records, len(hosted))
	}
	running := hosted[0].Sidecar
	id, safety := testCloudBootRecord(t, world.vm)
	number, err := running.SafetyNumber()
	if err != nil || id != running.Identity().SidecarId || safety != number {
		t.Fatalf("the record names %s %s, not the enrolled sidecar's number (%v)", id, safety, err)
	}
	anchor, err := running.Anchor()
	if err != nil || anchor.Source != sidecar.SidecarAnchorInvite || !bytes.Equal(anchor.GenesisSha256, world.bundle.GenesisSha256) {
		t.Fatalf("the invite's anchor was not recorded: %v", err)
	}
	if running.Admitted() {
		t.Fatal("admitted by its own start")
	}
	if world.vm.MetadataReads() != 1 || world.vm.SerialWrites() != 1 {
		t.Fatalf("%d metadata reads and %d serial writes", world.vm.MetadataReads(), world.vm.SerialWrites())
	}
	enrolled, err = world.boot(network, cloudBootGcp)
	if enrolled || err != nil || world.vm.MetadataReads() != 1 || world.vm.SerialWrites() != 1 {
		t.Fatalf("the start asked again enrolled %t (%v)", enrolled, err)
	}
	if _, err := world.enrollAnother("other", &sidecar.SidecarEnrollCredential{AuthKey: key}); err == nil {
		t.Fatal("the spent invite enrolled a second device")
	}
}

// A start that cannot write its record, or whose Sidecar is given no time to stand ready, ends before it reads the
// metadata, so it spends no invite: the VM records no network and the metadata service saw no request.
func TestCloudBootRefusesBeforeReadingMetadata(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	world.invite()
	network := world.start()
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	if enrolled, err := network.cloudBoot(ctx, cloudBootGcp, nil, &cloudBootHost{Transport: world.vm.MetadataTransport()}); enrolled || !errors.Is(err, errCloudBootHost) {
		t.Fatalf("no serial port: enrolled %t (%v)", enrolled, err)
	}
	settings := defaultCloudBootSettings()
	settings.ReadyWait = 0
	host := &cloudBootHost{Transport: world.vm.MetadataTransport(), Write: world.vm.WriteSerial}
	if enrolled, err := network.cloudBoot(ctx, cloudBootGcp, settings, host); enrolled || !errors.Is(err, errCloudBootReady) {
		t.Fatalf("no ready wait: enrolled %t (%v)", enrolled, err)
	}
	if len(world.vm.MetadataRequests()) != 0 || len(network.instance.Networks()) != 0 || world.vm.SerialWrites() != 0 {
		t.Fatalf("a refused start made %d metadata requests", len(world.vm.MetadataRequests()))
	}
}

// After enrolling, a start never reads the metadata again, even with a new invite there: an AWS VM's reboot makes no
// metadata request, writes no second record and keeps generation 1, and the new invite stays unspent.
func TestCloudBootNeverRereadsAfterEnrollment(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmAws)
	world.invite()
	network := world.start()
	if enrolled, err := world.boot(network, cloudBootAws); err != nil || !enrolled {
		t.Fatalf("the first start did not enroll: %v", err)
	}
	requests := world.vm.MetadataRequests()
	if len(requests) != 2 || !strings.HasPrefix(requests[0], "PUT ") {
		t.Fatalf("the first start's requests %v", requests)
	}
	unspent := world.invite()
	world.stop()
	if err := world.vm.Reboot(); err != nil {
		t.Fatal(err)
	}
	network = world.start()
	enrolled, err := world.boot(network, cloudBootAws)
	if enrolled || err != nil || len(world.vm.MetadataRequests()) != len(requests) || world.vm.SerialWrites() != 1 {
		t.Fatalf("the enrolled VM's start enrolled %t, made %d requests (%v)", enrolled, len(world.vm.MetadataRequests()), err)
	}
	if records := network.instance.Networks(); len(records) != 1 || records[0].Generation != 1 {
		t.Fatalf("the reboot left %v", records)
	}
	if _, err := world.enrollAnother("other", &sidecar.SidecarEnrollCredential{AuthKey: unspent}); err != nil {
		t.Fatalf("the invite the enrolled VM never read was spent: %v", err)
	}
}

// A start before enrolling reads the metadata anew: the first invite lapsed before the VM booted, so that start ends
// with nothing recorded and no record written; the wizard's one replacement, set while the VM was stopped as EC2's
// user data must be, enrolls it at the next start.
func TestCloudBootReplacedInviteAtNextBoot(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmAws)
	world.invite()
	world.net.Clock().Advance(16 * time.Minute)
	network := world.start()
	enrolled, err := world.boot(network, cloudBootAws)
	if enrolled || err == nil || len(network.instance.Networks()) != 0 || world.vm.SerialWrites() != 0 || world.vm.MetadataReads() != 1 {
		t.Fatalf("the lapsed invite enrolled %t (%v)", enrolled, err)
	}
	world.stop()
	world.invite()
	if err := world.vm.Reboot(); err != nil {
		t.Fatal(err)
	}
	network = world.start()
	enrolled, err = world.boot(network, cloudBootAws)
	if !enrolled || err != nil || world.vm.MetadataReads() != 2 || world.vm.SerialWrites() != 1 {
		t.Fatalf("the replaced invite enrolled %t after %d reads (%v)", enrolled, world.vm.MetadataReads(), err)
	}
	if records := network.instance.Networks(); len(records) != 1 || records[0].Generation != 1 {
		t.Fatalf("the replaced invite recorded %v", records)
	}
	testCloudBootRecord(t, world.vm)
}

// The first path (D-CORE-26): the VM's daemon reads its invite from GCE's metadata, enrolls and writes its record; the
// wizard's device, enrolled under the same anchor as its member's consented device, reads the console output and
// proposes the admission for the sidecar the record names alone, a second read answering the same pending approval;
// a record naming another device, or another number, proposes nothing, and the VM waits unadmitted.
func TestCloudBootDaemonToWizardAdmission(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	phone, err := world.enrollAnother("phone", &sidecar.SidecarEnrollCredential{
		AuthKey: world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: world.net.DefaultNetworkId()}),
		Anchor:  world.anchor(),
	})
	if err != nil {
		t.Fatal(err)
	}
	authority := sidecartest.NewFakeAuthority()
	defer phone.Sidecar().InstallAuthority(authority)()
	memberId := sidecar.NewId()
	phoneId := phone.Sidecar().Identity().SidecarId
	authority.AdmitSidecar(&sidecartest.FakeAuthorityAdmission{SidecarId: phoneId, MemberId: memberId})
	authority.SetConsented(phoneId, memberId, true)
	authority.SetPin(&bridge.AuthPin{Version: world.bundle.Head.GetVersion(), Chain: bytes.Clone(world.bundle.Head.GetChain())})

	world.invite()
	network := world.start()
	if enrolled, err := world.boot(network, cloudBootGcp); err != nil || !enrolled {
		t.Fatalf("the first start did not enroll: %v", err)
	}
	vm := network.hosted()[0].Sidecar
	serialId, safety := testCloudBootRecord(t, world.vm)
	if serialId != vm.Identity().SidecarId {
		t.Fatal("the record names another sidecar")
	}

	other, err := world.enrollAnother("other", &sidecar.SidecarEnrollCredential{
		AuthKey: world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: world.net.DefaultNetworkId()}),
		Anchor:  world.anchor(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Sidecar().OpenCloudIndexerAdmission(ctx, other.Sidecar().Identity().SidecarId, safety); !errors.Is(err, sidecar.ErrCloudIndexerSerial) {
		t.Fatalf("a record naming another device: %v", err)
	}
	if _, err := phone.Sidecar().OpenCloudIndexerAdmission(ctx, serialId, strings.Repeat("0", len(safety))); !errors.Is(err, sidecar.ErrCloudIndexerSerial) {
		t.Fatalf("a record with another number: %v", err)
	}
	approvalId, err := phone.Sidecar().OpenCloudIndexerAdmission(ctx, serialId, safety)
	if err != nil || approvalId == (sidecar.Id{}) {
		t.Fatalf("the wizard proposed no admission for the VM's record: %v", err)
	}
	again, err := phone.Sidecar().OpenCloudIndexerAdmission(ctx, serialId, safety)
	if err != nil || again != approvalId {
		t.Fatalf("a second read answered %s (%v), not the pending approval", again, err)
	}
	if vm.Admitted() {
		t.Fatal("the VM was admitted before any device approved it")
	}
}

// A cloud VM's daemon, on either cloud, opens no port of its own to the internet (D-SOCK-20), so an Admin who names it a
// direct MX has nothing bound there; any other daemon may.
func TestCloudBootDaemonIsEgressOnly(t *testing.T) {
	for provider, want := range map[cloudBootProvider]bool{"": false, cloudBootGcp: true, cloudBootAws: true} {
		settings := newUrDaemonSettings("work", sidecar.NewNoopLogger(), provider)
		if settings.LocalSettings.EgressOnly != want || settings.Instance != "work" || settings.Log == nil {
			t.Errorf("--cloud-boot=%s: egress only %t of instance %q, want %t", provider, settings.LocalSettings.EgressOnly, settings.Instance, want)
		}
	}
}

// --cloud-boot's checks before the daemon starts: gcp or aws, a host with a serial port, state on disk under the unit,
// --listen naming loopback alone, and no root; through ur itself, an unknown cloud and a host with no serial port
// refuse before anything starts.
func TestCloudBootDaemonOptions(t *testing.T) {
	write := func(string, []byte) (int, error) { return 0, nil }
	options := func(edit func(docopt.Opts)) docopt.Opts {
		values := docopt.Opts{"--cloud-boot": "gcp", "--ephemeral": false, "--auto-spawned": false, "--unit": true, "--listen": []string{"127.0.0.1"}}
		if edit != nil {
			edit(values)
		}
		return values
	}
	if provider, err := urCloudBootProvider(docopt.Opts{"--cloud-boot": nil}, 1000, nil); provider != "" || err != nil {
		t.Fatalf("no --cloud-boot answered %q (%v)", provider, err)
	}
	if provider, err := urCloudBootProvider(options(nil), 1000, write); provider != cloudBootGcp || err != nil {
		t.Fatalf("gcp answered %q (%v)", provider, err)
	}
	aws := options(func(values docopt.Opts) {
		values["--cloud-boot"] = "aws"
		values["--listen"] = []string{"127.0.0.1", "::1"}
	})
	if provider, err := urCloudBootProvider(aws, 1000, write); provider != cloudBootAws || err != nil {
		t.Fatalf("aws answered %q (%v)", provider, err)
	}
	cases := []struct {
		options docopt.Opts
		euid    int
		write   func(string, []byte) (int, error)
		want    error
	}{
		{options(func(values docopt.Opts) { values["--cloud-boot"] = "azure" }), 1000, write, errCloudBootMetadataProvider},
		{options(func(values docopt.Opts) { values["--cloud-boot"] = "" }), 1000, write, errCloudBootMetadataProvider},
		{options(nil), 1000, nil, errCloudBootHost},
		{options(func(values docopt.Opts) { values["--ephemeral"] = true }), 1000, write, errCloudBootEphemeral},
		{options(func(values docopt.Opts) { values["--auto-spawned"] = true }), 1000, write, errCloudBootEphemeral},
		{options(func(values docopt.Opts) { values["--listen"] = []string{} }), 1000, write, errCloudBootListen},
		{options(func(values docopt.Opts) { values["--listen"] = []string{"127.0.0.1", "0.0.0.0"} }), 1000, write, errCloudBootListen},
		{options(func(values docopt.Opts) { values["--listen"] = []string{"localhost"} }), 1000, write, errCloudBootListen},
		{options(nil), 0, write, errCloudBootRoot},
	}
	for i, each := range cases {
		if provider, err := urCloudBootProvider(each.options, each.euid, each.write); provider != "" || !errors.Is(err, each.want) {
			t.Errorf("case %d answered %q (%v), want %v", i, provider, err, each.want)
		}
	}

	run := func(args ...string) (int, string) {
		cli, _, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "s"))
		code := cli.main(t.Context(), append([]string{"ur", "daemon"}, args...))
		return code, stderr.String()
	}
	if code, stderr := run("--cloud-boot=azure", "--listen=127.0.0.1"); code == urExitOk || !strings.Contains(stderr, errCloudBootMetadataProvider.Error()) {
		t.Errorf("ur daemon --cloud-boot=azure: %d %q", code, stderr)
	}
	if cloudBootSerialWrite == nil {
		if code, stderr := run("--cloud-boot=gcp", "--listen=127.0.0.1"); code == urExitOk || !strings.Contains(stderr, errCloudBootHost.Error()) {
			t.Errorf("ur daemon --cloud-boot=gcp on a host with no serial port: %d %q", code, stderr)
		}
	}
}
