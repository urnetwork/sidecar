//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A Team's indexer enclave among the receivers of a block set (mail_indexer_enclave.go).

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Team's indexer enclave is designated by its enclave, never by the device an incarnation is, so the devices'
// designations do not name it. It counts as a receiver from the end of the Team's notice: the block set goes to it, so
// it takes no mail of a sender the member blocked, and her app asks for no other indexer.
func TestIndexerEnclaveCountsAmongTheReceivers(t *testing.T) {
	net, gate, world := testEnclaveMailGate(t, true)
	designation, ok := net.log.State().EnclaveIndexer(net.timeMs, gate.Settings.IndexerTeamReceptionDelay, nil)
	if !ok {
		t.Fatal("missing Team designation")
	}
	net.grantMailListen(testConfigDevice{sidecarId: gate.SidecarId})
	client := &MailClient{clock: world.clock, sidecarId: net.owner.sidecarId}
	check := func(when string, services MailIndexerServices, want ...Id) {
		t.Helper()
		config := net.log.State()
		acl, err := config.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if ids := client.enclaveReceivers(config, services); !slices.Equal(ids, want) {
			t.Errorf("%s: the enclave's receivers are %v, not %v", when, ids, want)
		}
		if ids, err := client.blockReceivers(&MailBinding{Config: gate.State, IndexerServices: services}, acl, net.owner.memberId); err != nil || !slices.Equal(ids, want) {
			t.Errorf("%s: a block set goes to %v, not %v: %v", when, ids, want, err)
		}
	}
	begins := time.UnixMilli(designation.TimeMs).Add(gate.Settings.IndexerTeamReceptionDelay)
	world.clock.Advance(begins.Sub(world.clock.Now()) - time.Millisecond)
	check("before the notice has run", gate.Services)
	world.clock.Advance(time.Millisecond)
	check("once it receives", gate.Services, gate.SidecarId)
	check("designated for search alone", testConfigSearchServices)
}

// From the end of the notice such an enclave covers its network's mail: a member's app reads so, and so does the binding
// that the device makes itself. Beside a device that the Team named for its mail too, what the enclave took raises no
// alarm, and what another device took does.
func TestIndexerEnclaveCoversItsNetworksMail(t *testing.T) {
	net, gate, world := testEnclaveMailGate(t, true)
	designation, ok := net.log.State().EnclaveIndexer(net.timeMs, gate.Settings.IndexerTeamReceptionDelay, nil)
	if !ok {
		t.Fatal("missing Team designation")
	}
	net.grantMailListen(testConfigDevice{sidecarId: gate.SidecarId})

	app := newMailClientTestWorld(t).client
	app.clock = world.clock
	bound, _, err := app.bound()
	if err != nil {
		t.Fatal(err)
	}
	events := []SidecarEvent{}
	binding := *bound
	binding.Config, binding.IndexerServices = gate.State, gate.Services
	binding.Event = func(event SidecarEvent) { events = append(events, event) }
	app.Bind(&binding)

	device := newTestSidecar(t)
	gkm := newTestMailIndexerGkm(testConfigSealKey(3))
	device.leg = &sidecarConnectLeg{
		sidecar: device, tls: newTlsDeviceState(device.settings.Tls),
		components: []SidecarComponent{&EvsComponent{client: &EvsClient{args: &EvsClientArgs{Gkm: gkm}}}},
	}
	config := &ConfigClient{}
	config.configLog.Store(net.log)
	func() {
		device.authorities.stateLock.Lock()
		defer device.authorities.stateLock.Unlock()
		device.authorities.authority = config.Authority()
	}()
	own, err := NewMailClient(&MailClientArgs{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, Store: newTestMemoryStore(), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(own.Close)
	own.sidecar = device
	own.bindFromSidecar(context.Background(), nil)
	ownBinding := func() *MailBinding {
		own.stateLock.Lock()
		defer own.stateLock.Unlock()
		return own.binding
	}()
	if ownBinding == nil || ownBinding.MailIndexer == nil {
		t.Fatal("the device bound no mail")
	}

	check := func(when string, covered bool) {
		t.Helper()
		if coverage, err := app.ReceiverCoverage(t.Context()); err != nil || (coverage == MailCoverageIndexer) != covered {
			t.Errorf("%s: the mail's coverage is %s: %v", when, coverage, err)
		}
		if stands, err := ownBinding.MailIndexer(); err != nil || stands != covered {
			t.Errorf("%s: the device's own binding says %t of an indexer: %v", when, stands, err)
		}
	}
	begins := time.UnixMilli(designation.TimeMs).Add(gate.Settings.IndexerTeamReceptionDelay)
	world.clock.Advance(begins.Sub(world.clock.Now()) - time.Millisecond)
	check("before the notice has run", false)
	world.clock.Advance(time.Millisecond)
	check("once it receives", true)

	tagId := testConfigId("tag mail")
	net.withTagOwner(tagId, net.member)
	named := net.device("mail indexer", Id{})
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(named, []Id{tagId}, false, net.timeMs+30*24*testConfigHourMs, 0))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.sealedIndexerSet(named, protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		testConfigSealKey(3), protocol.IndexerService_INDEXER_SERVICE_MAIL))
	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
		AuthFeatures: uint32(AuthFeatureEnclaves), TeamMail: protocol.TeamMailMode_TEAM_MAIL_MODE_INDEXERS,
	}
	if verdict := net.fold(net.owner, net.n, configVersion); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	other := NewId()
	for _, taker := range []Id{gate.SidecarId, named.sidecarId, other} {
		app.judgeReceiver(&binding, &MailMessage{RepoId: NewId(), Id: NewId(), DepositorId: taker, ReceiverDeposit: true, Sni: "mx.acme.root.example"})
	}
	if len(events) != 1 || events[0].MailReceiverAlarm != SidecarMailReceiverAlarmUndesignated || *events[0].SidecarId != other {
		t.Errorf("the mail of the enclave, the named device and another one raised %+v", events)
	}
}
