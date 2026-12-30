//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A run continued in the person's enclave while this device's own agent writes its keys and its repo
// (harness_remote_continue.go).

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person's device with the settings of their running agents' enclave "studio", whose admission, evidence and host key
// are testSshIncarnation's.
//
// follow reads the network's compute policy at the log's newest statement, as the device does a moment after each.
func newTestHarnessContinueLink(t *testing.T) (link *harnessContinueLink, devices *testSshDevices, directory *testEnclaveDirectory, host *sshEnclaveInstance, follow func()) {
	t.Helper()
	var world *testEnclaveVerifyWorld
	devices, world, host = testSshIncarnation(t)
	net, phone := devices.net, devices.net.sponsorDevice.sidecarId
	keys, err := proto.Marshal(host.keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := proto.Marshal(host.result)
	if err != nil {
		t.Fatal(err)
	}
	data, err := MarshalEnclaveSettingsFile(&EnclaveSettingsFile{
		Version: enclaveSettingsVersion, EnclaveId: host.id, Name: "studio", Role: "agents", Egress: string(EnclaveEgressAuto),
		Provider: host.result.GetProvider(), Label: host.result.GetLabel(),
		Incarnations: []*EnclaveProvisionState{{
			Step: EnclaveStepRunning, Tries: 1, SidecarId: &host.device, Incarnation: host.incarnation,
			Keys: keys, Attestation: result, Bootstrap: host.bootstrap,
		}},
	}, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}

	stored := newTestEnclaveStoreWorld()
	stored.authority.members[phone], stored.authority.consented[phone] = net.member, true
	stored.authority.vaults[net.member] = stored.vaultId
	var store *EnclaveSettingsStore
	store, directory = testEnclaveDirectoryStore(t, stored, phone)
	path := EnclaveSettingsPath(host.id)
	directory.put(path, phone, data)
	directory.listing.Entries = []*EvsListEntry{{
		Name: []byte(strings.TrimPrefix(path, enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE,
	}}

	core := newTestRemoteHarnessCore(t, net, net.sponsorDevice)
	entries, setTiers := testHarnessRemoteEnclaveTiers(t, core, net, host.result.GetProvider(), store)
	previous := core.compute.Swap(&sidecarComputeComponents{entries: append(entries, testAreasEntry(enclaveVerifierComponentName, world.verifier))})
	t.Cleanup(func() { core.compute.Store(previous) })
	return &harnessContinueLink{owner: core}, devices, directory, host, func() { setTiers(nil) }
}

// ENC-3. The device's own agent holds what the member's scope reads for a moment, as the keys of its new repo are kept.
// Looking for the enclave waits for that, but not for ever.
func TestHarnessContinueWaitsForABusyScope(t *testing.T) {
	link, devices, _, host, _ := newTestHarnessContinueLink(t)
	core, net := link.owner, devices.net
	want, err := link.resolveAs(t.Context(), devices.local, "studio", nil)
	if err != nil || want.EnclaveId != host.id || want.SidecarId != host.device || want.SponsorId != net.member ||
		want.Incarnation != host.incarnation || want.Name != "studio" || want.Role != "agents" {
		t.Fatalf("the enclave of an idle device: %+v, %v", want, err)
	}
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.member)
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		target SessionEnclaveTarget
		err    error
	}
	for name, held := range map[string]struct {
		lock   sync.Locker
		parked string
	}{
		"enrollment":      {lock: &core.enrollLock, parked: "sidecar.recordLockContext"},
		"sidecar":         {lock: &core.stateLock, parked: "sidecar.recordLockContext"},
		"config follower": {lock: &scope.follower.stateLock, parked: "sidecar.recordLockContext"},
		"keychain write":  {lock: scope.keychain.persistLock, parked: "sidecar.(*MemberTeamScope).waitForKeychainIdle"},
	} {
		answered := make(chan answer, 1)
		func() {
			held.lock.Lock()
			// let go on a failure too, as the device's close takes it
			defer held.lock.Unlock()
			core.settings.Ssh.ScopeBusyTimeout = time.Millisecond
			if target, err := link.resolveAs(t.Context(), devices.local, "studio", nil); target != (SessionEnclaveTarget{}) || !errors.Is(err, ErrSessionContinueEnclave) {
				t.Fatalf("with the %s lock held for good: %+v, %v", name, target, err)
			}
			core.settings.Ssh.ScopeBusyTimeout = time.Hour
			go func() {
				target, err := link.resolveAs(t.Context(), devices.local, "studio", nil)
				answered <- answer{target: target, err: err}
			}()
			awaitTestParked(t, "the enclave with the "+name+" lock held", "select", held.parked, answered)
		}()
		if got := <-answered; got.err != nil || got.target != want {
			t.Fatalf("once the %s lock was let go: %+v, %v", name, got.target, got.err)
		}
	}
}

// ENC-3. The agent's new repo moves the configuration while the enclave is looked for, and takes nobody's right to reach
// it away: the look waits for the policy of that configuration, which says whether the enclave's privacy tier is on.
// Another device of the member may, so that look refuses and the next is judged by it. An ended enclave is none.
func TestHarnessContinueStandsThroughANewRepo(t *testing.T) {
	link, devices, directory, host, follow := newTestHarnessContinueLink(t)
	net := devices.net
	// the policy of a new statement is read while the look waits for it, so only the scope refuses one
	waits := 0
	link.owner.clock = &testWaitClock{fixedClock: fixedClock{at: link.owner.clock.Now()}, until: func() {
		waits += 1
		follow()
	}}
	during := func(change func()) (*harnessCrossingView, error) {
		moved := false
		waits = 0
		directory.pushed = func() {
			if !moved {
				moved = true
				change()
			}
		}
		var captured *harnessCrossingView
		target, err := link.resolveAs(t.Context(), devices.local, "studio", &captured)
		if !moved || (err == nil) != (captured != nil) || (err == nil) != (target.EnclaveId == host.id) {
			t.Fatalf("moved %t, %+v, view %t, %v", moved, target, captured != nil, err)
		}
		return captured, err
	}

	before := net.log.State()
	view, err := during(func() {
		net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId("the agent's repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
	})
	if err != nil || view.guest != host.device || net.log.State() == before || waits != 1 {
		t.Fatalf("a new repo ended the look: %v, after %d waits for its policy", err, waits)
	}
	if _, err := during(func() { net.admitRemoteHarnessDevice("tablet") }); !errors.Is(err, ErrSessionContinueEnclave) {
		t.Fatalf("a device admitted during the look: %v", err)
	}
	if _, err := during(func() {}); err != nil {
		t.Fatalf("the look after that device: %v", err)
	}
	net.revokeLost(net.sponsorDevice, host.device)
	if _, err := during(func() {}); !errors.Is(err, ErrSessionContinueEnclave) {
		t.Fatalf("an ended enclave: %v", err)
	}
}

// ENC-3. The enclave is looked for again under each configuration that arrives meanwhile, and refused under one that
// stands.
func TestHarnessContinueFollowsConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestSshDevices(t)
		net, client := world.net, world.server.local.registry.client
		client.position = NewMonitorValue(net.n)
		client.stopped = NewMonitorValue[*ConfigForkError](nil)
		core := &Sidecar{settings: DefaultSidecarSettings()}
		core.authorities.authority = &ConfigAuthority{client: client}
		moves, looks := 0, 0
		core.log = &testToldLog{told: func(line string) {
			if !strings.HasPrefix(line, "[harness]no enclave to continue a run in: ") {
				t.Errorf("the log says %q", line)
			}
			looks += 1
			if looks <= moves {
				client.noteHint(net.n + 1)
				net.admitRemoteHarnessDevice(fmt.Sprintf("tablet%d", net.n))
				client.position.Set(net.n)
			}
		}}
		link := &harnessContinueLink{owner: core}
		for _, moves = range []int{0, 1, 3} {
			looks = 0
			if target, err := link.LocalTarget(t.Context(), "studio"); target != (SessionEnclaveTarget{}) || !errors.Is(err, ErrSessionContinueEnclave) || looks != moves+1 {
				t.Errorf("%d configurations arrived: %d looks, %v", moves, looks, err)
			}
		}
	})
}

// ENC-3. The enclave hears of the configuration the caller's agent made before it has followed it. Both of its checks wait
// for that one, and refuse where it never comes or ends the enclave.
func TestHarnessContinueReceiverFollowsConfig(t *testing.T) {
	// its provider's server stays outside the bubble, whose time it would hold
	devices, _, host := testSshIncarnation(t)
	synctest.Test(t, func(t *testing.T) {
		net, local, core := devices.net, devices.server.local, &Sidecar{}
		local.core = core
		client := local.registry.client
		client.ctx, client.position, client.stopped = t.Context(), NewMonitorValue(net.n), NewMonitorValue[*ConfigForkError](nil)
		role := &testHarnessCrossingRole{view: &harnessCrossingView{
			owner: core, guest: host.device, sponsor: net.member, mode: EnclaveEgressNone, pin: &bridge.AuthPin{},
			enclave: &protocol.EnclaveFields{EnclaveId: host.id.Bytes(), Name: "studio", Provider: "ur", Shape: "cpu-1", Incarnation: host.incarnation},
		}}
		grant := func() *sshDeviceGrant {
			return &sshDeviceGrant{local: local, enclave: host, source: AclSidecarSubject(devices.local.device), target: host.device,
				sourceKey: devices.local.signer.PublicKey(), targetKey: local.signer.PublicKey()}
		}
		target := func() error {
			got, err := grant().continuationTarget(t.Context(), core, role)
			if (err == nil) != (got.EnclaveId == host.id && got.SidecarId == host.device && got.SponsorId == net.member) {
				t.Errorf("the enclave says it is %+v, %v", got, err)
			}
			return err
		}
		// this device records no runs, so past the check it receives none
		receiver := func() error {
			link := &sshDeviceLink{grant: grant(), header: HarnessAttachHeader{
				SidecarId: devices.local.device, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
			}}
			_, err := (&Harness{container: role}).continuationReceiver(t.Context(), link, devices.local.device)
			return err
		}
		if err := target(); err != nil {
			t.Fatal(err)
		}
		for _, change := range []struct {
			name string
			ask  func() error
			post func()
			want error
		}{
			{name: "a new repo", ask: target, post: func() {
				net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
					Header: net.header(), RepoId: testConfigId("the agent's repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
				})
			}},
			{name: "another device, at the first check", ask: receiver, post: func() { net.admitRemoteHarnessDevice("tablet") }, want: ErrSessionContinueEnclave},
			{name: "nothing", ask: target, want: ErrSessionContinueEnclave},
			{name: "the enclave's end", ask: target, post: func() { net.revokeLost(net.sponsorDevice, host.device) }, want: ErrSessionContinueEnclave},
		} {
			client.noteHint(net.n + 1)
			begun, done := time.Now(), make(chan error, 1)
			go func() { done <- change.ask() }()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("%s: the enclave didn't wait for the configuration: %v", change.name, err)
			default:
			}
			if change.post != nil {
				change.post()
				client.position.Set(net.n)
			}
			if err := <-done; !errors.Is(err, change.want) {
				t.Fatalf("%s: the enclave gave %v, want %v", change.name, err, change.want)
			}
			if took := time.Since(begun); change.post == nil && took != local.settings.ConfigWaitTimeout || change.post != nil && took != 0 {
				t.Fatalf("%s: the enclave took %s", change.name, took)
			}
		}
	})
}
