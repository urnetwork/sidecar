//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The network's mail indexer as each member's device sees it (§11.10; owner decision 1499): whom it takes for it, what the
// notice says whether or not that computer answered, what the room for it costs, and which key it gets.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a room at Cathedral answers as the network's indexer, with the full key that the peer has.
func testEnclaveIndexerAnswer(t *testing.T, change func(args *EnclaveBootstrapArgs)) (*protocol.EnclaveEvidenceResult, []byte, *EnclaveBootstrapArgs) {
	t.Helper()
	_, args := testEnclaveBootstrap(t)
	args.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	named := *args
	if change != nil {
		change(args)
	}
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := testEnclaveKeys(t)
	identity := bridge.TestSigningKey("the network's indexer").PublicKey()
	hash := bridge.SigningKeyHash(identity)
	keys.IdentityPublicKey = hash[:]
	return &protocol.EnclaveEvidenceResult{Answer: &protocol.EnclaveEvidenceAnswer{Keys: keys}, Bootstrap: bootstrap, MailReceiverUp: true, SearchUp: true}, identity, &named
}

// Only the enclave that the log names, in its role and with its key, is taken for the network's indexer. One in a person's
// own cloud isn't: its evidence is judged nowhere yet.
func TestTheNetworksIndexerAnswersAsItself(t *testing.T) {
	formats := DefaultEnclaveFormatSettings()
	result, identity, args := testEnclaveIndexerAnswer(t, nil)
	hash := bridge.SigningKeyHash(identity)
	row := &bridge.SidecarRow{IdentityKeySha256: hash[:]}
	if bootstrap, err := enclaveIndexerAnswered(result, row, identity, args.NetworkId, args.EnclaveId, formats); err != nil || bootstrap == nil {
		t.Fatalf("its own answer: %v, %v", bootstrap, err)
	}
	if !enclaveIndexerChecks(EnclaveProviderCathedral) || enclaveIndexerChecks(EnclaveProviderGcp) || enclaveIndexerChecks(EnclaveProviderAws) || enclaveIndexerChecks("") {
		t.Error("where a reader can be looked at")
	}
	refused := func(what string, result *protocol.EnclaveEvidenceResult, identity []byte) {
		t.Helper()
		if bootstrap, err := enclaveIndexerAnswered(result, row, identity, args.NetworkId, args.EnclaveId, formats); bootstrap != nil || !errors.Is(err, ErrEnclaveIndexerGrant) {
			t.Errorf("%s: %v, %v", what, bootstrap, err)
		}
	}
	for what, change := range map[string]func(*EnclaveBootstrapArgs){
		"another network's":       func(args *EnclaveBootstrapArgs) { args.NetworkId = testConfigId("another network") },
		"another enclave":         func(args *EnclaveBootstrapArgs) { args.EnclaveId = testConfigId("another enclave") },
		"an agents' enclave":      func(args *EnclaveBootstrapArgs) { args.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS },
		"one in a person's cloud": func(args *EnclaveBootstrapArgs) { args.Cloud, args.BrokerUrl = EnclaveProviderGcp, "" },
	} {
		other, identity, _ := testEnclaveIndexerAnswer(t, change)
		refused(what, other, identity)
	}
	refused("another computer's key", result, bridge.TestSigningKey("another computer").PublicKey())
	for what, change := range map[string]func(*protocol.EnclaveEvidenceResult){
		"no bootstrap":         func(result *protocol.EnclaveEvidenceResult) { result.Bootstrap = nil },
		"no keys":              func(result *protocol.EnclaveEvidenceResult) { result.Answer.Keys = nil },
		"no answer":            func(result *protocol.EnclaveEvidenceResult) { result.Answer = nil },
		"an agents' readiness": func(result *protocol.EnclaveEvidenceResult) { result.HarnessServing = true },
		"evidence beside keys": func(result *protocol.EnclaveEvidenceResult) { result.Answer.Evidence = []byte{1} },
		"no search":            func(result *protocol.EnclaveEvidenceResult) { result.SearchUp = false },
	} {
		other := proto.Clone(result).(*protocol.EnclaveEvidenceResult)
		change(other)
		refused(what, other, identity)
	}
}

// A member's device on the net of a Team that has set an indexer up, with the component every Sidecar has.
func testIndexerMember(t *testing.T, net *testEnclaveNet, member testConfigDevice) (*Sidecar, *enclaveMailboxComponent) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, member.sidecarId)
	device.settings.Enclave = DefaultEnclaveSettings()
	clock := newMailReceiverTestClock()
	clock.now = time.UnixMilli(net.timeMs)
	device.clock = clock
	component := &enclaveMailboxComponent{check: newEnclaveIndexerCheck(device)}
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveMailboxComponentName}, component: component},
	}})
	device.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()})
	return device, component
}

// Another member than the one who set it up is told at once: who did it, who can read the mail there, and when it begins.
// That it hasn't answered this device takes nothing of that away, and that it did is said with the time.
func TestEveryMemberIsToldOfTheNetworksIndexer(t *testing.T) {
	net := newTestEnclaveNet(t)
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Repos = append(rows.Repos, &protocol.AclRepo{RepoId: testConfigId("team record").Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD})
	})
	key := testConfigSealKey(1)
	device, component := testIndexerMember(t, net, net.sponsorDevice)
	t.Cleanup(device.InstallConfigKeys(&testConfigKeys{key: key}))
	if notice, err := device.EnclaveIndexerNotice(t.Context()); err != nil || notice != nil {
		t.Fatalf("with no indexer: %+v, %v", notice, err)
	}
	if err := device.AskEnclaveIndexer(t.Context()); err != nil {
		t.Fatalf("nothing to ask: %v", err)
	}

	enclaveId := testConfigId("the network's enclave")
	host := net.incarnation("the network's incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(host, enclaveId))
	statement := net.sealedIndexerSet(host, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL, protocol.IndexerService_INDEXER_SERVICE_SEARCH)
	statement.SidecarId, statement.EnclaveId = nil, enclaveId.Bytes()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, statement)
	device.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()})
	ownerId, _ := configRowMember(net.log.State().SidecarRow(net.owner.sidecarId))

	notice, err := device.EnclaveIndexerNotice(t.Context())
	if err != nil || notice == nil {
		t.Fatalf("the notice: %+v, %v", notice, err)
	}
	if notice.EnclaveId != enclaveId || notice.SignerId != net.owner.sidecarId || notice.SignerMemberId != ownerId || ownerId == (Id{}) ||
		notice.StarterId != net.owner.sidecarId || notice.StarterMemberId != ownerId || notice.SidecarId != host.sidecarId {
		t.Fatalf("who set it up: %+v", notice)
	}
	if notice.Mine || notice.Administrator || notice.Restarted || notice.Key() != enclaveId.String() {
		t.Fatalf("what a member is told: %+v", notice)
	}
	if notice.ReadAt.Sub(notice.Designated) != 24*time.Hour || notice.Receiving || !notice.Answered.IsZero() {
		t.Fatalf("when it begins: %+v", notice)
	}
	if notice.Provider != EnclaveProviderCathedral || notice.Disclosure == "" || !strings.Contains(notice.MailAccess, enclaveIndexerCathedralMailWarning) {
		t.Fatalf("who can read there: %+v", notice)
	}
	for _, word := range []string{"genuine", "verified", "checked", "secure"} {
		if strings.Contains(strings.ToLower(notice.MailAccess+notice.Disclosure), word) {
			t.Errorf("the notice says %q of a room that gives no evidence", word)
		}
	}

	// it answered: the time stands beside the same warning
	at := device.clock.Now()
	component.check.keep(enclaveIndexerAnswer{enclaveId: enclaveId, sidecarId: host.sidecarId, provider: EnclaveProviderCathedral, receiving: true, at: at}, []Id{host.sidecarId})
	if !component.check.receives(host.sidecarId) || component.check.receives(net.owner.sidecarId) {
		t.Error("who told this device that it receives")
	}
	if notice, err = device.EnclaveIndexerNotice(t.Context()); err != nil || !notice.Answered.Equal(at) || !strings.Contains(notice.MailAccess, enclaveIndexerCathedralMailWarning) {
		t.Fatalf("after its answer: %+v, %v", notice, err)
	}
	// a day later its time has come: it receives now only while it said so a short time ago, and the log lets it listen
	device.clock.(*mailReceiverTestClock).Advance(24 * time.Hour)
	if notice, err = device.EnclaveIndexerNotice(t.Context()); err != nil || notice.Receiving || component.check.receives(host.sidecarId) {
		t.Fatalf("a day later: %+v, %v", notice, err)
	}
	says := func(receiving bool) {
		component.check.keep(enclaveIndexerAnswer{enclaveId: enclaveId, sidecarId: host.sidecarId, provider: EnclaveProviderCathedral,
			receiving: receiving, at: device.clock.Now()}, []Id{host.sidecarId})
	}
	says(true)
	if notice, err = device.EnclaveIndexerNotice(t.Context()); err != nil || notice.Receiving {
		t.Fatalf("it says that it receives, and nobody let it listen: %+v, %v", notice, err)
	}
	for configVersion := net.log.State().Base().GetConfigVersion() + 1; configVersion <= testEnclaveConfigVersionCount; configVersion += 1 {
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves | AuthFeatureEnclaveMail)}
	}
	if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	again := net.sealedIndexerSet(host, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL, protocol.IndexerService_INDEXER_SERVICE_SEARCH)
	again.SidecarId, again.EnclaveId = nil, enclaveId.Bytes()
	again.SealedServices, again.SealedMailServices = nil, again.SealedServices
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, again)
	device.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()})
	device.clock.(*mailReceiverTestClock).Advance(24 * time.Hour)
	says(true)
	if notice, err = device.EnclaveIndexerNotice(t.Context()); err != nil || !notice.Receiving {
		t.Fatalf("with the yes to its mail and its answer: %+v, %v", notice, err)
	}
	says(false)
	if notice, err = device.EnclaveIndexerNotice(t.Context()); err != nil || notice.Receiving {
		t.Fatalf("it says that the mail edge doesn't have it: %+v, %v", notice, err)
	}

	// whom the device would ask at all
	agents := net.incarnation("an agents' incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(agents, net.member, testConfigId("an agents' enclave")))
	device.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()})
	for _, each := range []struct {
		what      string
		enclaveId Id
		sidecarId Id
		want      bool
	}{
		{what: "the indexer", enclaveId: enclaveId, sidecarId: host.sidecarId, want: true},
		{what: "it under another enclave's name", enclaveId: testConfigId("another enclave"), sidecarId: host.sidecarId},
		{what: "an agents' enclave", enclaveId: testConfigId("an agents' enclave"), sidecarId: agents.sidecarId},
		{what: "a member's device", enclaveId: enclaveId, sidecarId: net.owner.sidecarId},
		{what: "nobody", enclaveId: enclaveId, sidecarId: testConfigId("nobody")},
	} {
		if got := component.check.admitted(each.enclaveId, each.sidecarId); got != each.want {
			t.Errorf("%s: %t", each.what, got)
		}
	}
	if _, err := component.check.verify(t.Context(), enclaveId, net.owner.sidecarId); !errors.Is(err, ErrEnclaveIndexerGrant) {
		t.Errorf("a device in the indexer's place: %v", err)
	}
	// with no connection nothing is taken for an answer
	if _, err := component.check.verify(t.Context(), enclaveId, host.sidecarId); err == nil {
		t.Error("an answer without a connection")
	}
	if err := device.AskEnclaveIndexer(t.Context()); err == nil {
		t.Error("asked without a connection")
	}
}

// The room's price: the size that the mailboxes need, the hour as offered, and exactly 30 days set aside, or none.
func TestTheIndexersRoomIsAnOrdinaryOne(t *testing.T) {
	shapes := []*EnclaveShape{
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-1", HourNanoUsd: 6_000_000},
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2s", HourNanoUsd: 12_000_000},
	}
	net, setup, _ := testIndexerSetup(t)
	for _, each := range []struct {
		mailboxCount int
		shape        string
		hourNanoUsd  int64
	}{{mailboxCount: 1, shape: "cpu-1", hourNanoUsd: 6_000_000}, {mailboxCount: 6, shape: "cpu-2s", hourNanoUsd: 12_000_000}} {
		for _, month := range []bool{true, false} {
			quote, err := enclaveIndexerQuoteOf(shapes, each.mailboxCount, month)
			if err != nil || quote.Shape != each.shape || quote.HourNanoUsd != each.hourNanoUsd || quote.MonthlyNanoUsd != uint64(730*each.hourNanoUsd) ||
				month != (quote.ReserveNanoUsd == uint64(720*each.hourNanoUsd)) || quote.ReserveOptOut == month || quote.ReserveFunded || quote.PersistentVolume {
				t.Fatalf("%d mailboxes, month %t: %+v, %v", each.mailboxCount, month, quote, err)
			}
			// the setup takes it as it is, and asks for credit where the month isn't covered
			quote.Tier, quote.Disclosure = enclaveTierTeam, "A line."
			setup.Quote = func(context.Context) (EnclaveIndexerQuote, error) { return quote, nil }
			offer, err := setup.Offer(t.Context())
			if err != nil || offer.CreditFirst != month || !strings.Contains(offer.MailAccess, enclaveIndexerCathedralMailWarning) {
				t.Fatalf("the offer: %+v, %v", offer, err)
			}
		}
	}
	none := (*EnclaveNoProviderError)(nil)
	if _, err := enclaveIndexerQuoteOf(nil, 1, true); !errors.As(err, &none) {
		t.Errorf("with nothing on sale: %v", err)
	}
	if _, err := enclaveIndexerQuoteOf(shapes[:1], 6, true); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Errorf("the size isn't on sale: %v", err)
	}
	// a network without mail config is counted by its members, each of whose mail the indexer will receive
	source := &enclaveBrokerSource{groupInboxes: func(context.Context) (map[Id]bool, error) {
		t.Error("read the groups of a network that has no mail config")
		return nil, nil
	}}
	if count, err := source.mailboxCount(t.Context(), net.log.State()); err != nil || count != len(net.log.State().MemberIds()) {
		t.Errorf("a network without mail has %d mailboxes, %v", count, err)
	}
}

// An indexer's key is asked for by its enclave and incarnation alone, with this device's own proof, and its answer is
// never shown. An agents' enclave's isn't asked for there.
func TestTheIndexersKeyNamesItsEnclave(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	key, err := (&testCloudMinter{}).MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Erase()
	transport := answerWith(http.StatusOK, `{"auth_key":"`+key.Bearer()+`"}`)
	api := newTestSidecarApi(t, transport)
	token := testCloudDeviceToken(world.sidecar.currentIdentity())
	api.SetByJwt(token)
	publicKey := installTestDpopSigner(t, api)
	world.sidecar.sidecarApi = api
	host := &cloudDeviceInviteMinter{sidecar: world.sidecar}
	enclaveId := NewEnclaveId()
	for _, bad := range []struct {
		enclaveId   Id
		incarnation uint64
		lifetime    time.Duration
	}{{incarnation: 1, lifetime: 15 * time.Minute}, {enclaveId: enclaveId, lifetime: 15 * time.Minute}, {enclaveId: enclaveId, incarnation: 1, lifetime: 24 * time.Hour}} {
		if got, err := host.MintIndexerKey(t.Context(), bad.enclaveId, bad.incarnation, bad.lifetime); got != nil || err == nil {
			t.Errorf("asked for %+v", bad)
		}
	}
	if transport.requestCount() != 0 {
		t.Fatal("a bad request was sent")
	}
	got, err := host.MintIndexerKey(t.Context(), enclaveId, 2, 15*time.Minute)
	if err != nil || got.Bearer() != key.Bearer() {
		t.Fatal("no key", err)
	}
	defer got.Erase()
	request, body := transport.onlyRequest(t)
	if request.Method != http.MethodPost || request.URL.String() != "https://api.example/sidecar/enclave-invite" || request.Header.Get("Authorization") != "Bearer "+token {
		t.Fatal("the key used the wrong credential or route")
	}
	checkTestDpopHeader(t, request, publicKey, "POST", request.URL.String(), token)
	fields := map[string]any{}
	if json.Unmarshal(body, &fields) != nil || len(fields) != 3 || fields["duration_seconds"] != 900.0 || fields["enclave_id"] != enclaveId.String() || fields["incarnation"] != 2.0 {
		t.Fatalf("the request says %s", body)
	}
	// the general command still takes no tag
	command := &AdminCommand{Method: enclaveAuthKeyMethod, Path: enclaveAuthKeyPath, Body: []byte(`{"duration_seconds":900,"max_uses":1,"tags":["tag:enclave"]}`)}
	if _, err := (&enclaveBrokerSource{device: world.sidecar}).RunAdminCommand(t.Context(), command); !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a tagged key by the general command: %v", err)
	}
}

// After a loss the keeper starts the indexer again twice in a week. The next time a person is asked, and a week later it
// goes on. An agents' enclave has no such count.
func TestTheIndexersKeeperStartsTwiceAWeek(t *testing.T) {
	for _, indexer := range []bool{true, false} {
		world := newTestKeeperWorld(t, indexer, EnclaveProviderCathedral)
		world.facts.View.State, world.facts.ProviderLost, world.facts.Revoked = protocol.EnclaveState_ENCLAVE_STATE_FAILED, true, true
		// the last two incarnations before this one were the keeper's own
		read, err := world.keeper.Store.Read(t.Context(), world.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		now := world.clock.Now()
		for at := range 2 {
			state := *read.File.Incarnations[len(read.File.Incarnations)-1]
			key, err := EnclaveStartEffectKey(EnclaveStartKeeper, state.Bootstrap)
			if err != nil {
				t.Fatal(err)
			}
			state.EffectKey, state.StepMs = enclaveWireKey(key[:]), now.Add(-time.Duration(at+1)*24*time.Hour).UnixMilli()
			if at == 0 {
				read.File.Incarnations[len(read.File.Incarnations)-1] = &state
			}
			if count := enclaveKeeperStarts(&EnclaveSettingsFile{Incarnations: []*EnclaveProvisionState{&state, &state}}, now.Add(-7*24*time.Hour)); count != 2 {
				t.Fatalf("%d starts of the keeper's", count)
			}
			if count := enclaveKeeperStarts(&EnclaveSettingsFile{Incarnations: []*EnclaveProvisionState{&state}}, now); count != 0 {
				t.Fatalf("an old start counts: %d", count)
			}
			state.EffectKey = "a person's"
			if count := enclaveKeeperStarts(&EnclaveSettingsFile{Incarnations: []*EnclaveProvisionState{&state}}, now.Add(-7*24*time.Hour)); count != 0 {
				t.Fatalf("a person's start counts: %d", count)
			}
			state.EffectKey = enclaveWireKey(key[:])
		}
		world.keeper.Store.settings.KeeperNewMachineMaxPerWeek = 1
		if _, err := world.keeper.Store.Write(t.Context(), read, read.File); err != nil {
			t.Fatal(err)
		}
		card, err := world.keeper.Card(t.Context(), world.enclaveId)
		if err != nil || card.Restart == indexer || card.AskPerson != indexer {
			t.Fatalf("indexer %t, one start of one: %+v, %v", indexer, card, err)
		}
		world.keeper.Store.settings.KeeperNewMachineMaxPerWeek = 2
		if card, err = world.keeper.Card(t.Context(), world.enclaveId); err != nil || !card.Restart || card.AskPerson {
			t.Fatalf("indexer %t, one start of two: %+v, %v", indexer, card, err)
		}
	}
}
