//go:build !sidecar_http && !ios_extension && !js

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

type communityWitnessRegistryKeys struct {
	key ed25519.PrivateKey
}

func (self communityWitnessRegistryKeys) SigningKey() (string, ed25519.PrivateKey, bool) {
	return "test-witness", self.key, true
}

func (self communityWitnessRegistryKeys) VerifyKeys() []*sidecar.SocketTicketKey {
	return []*sidecar.SocketTicketKey{{
		KeyId: "test-witness", PublicKey: self.key.Public().(ed25519.PublicKey), ExpireTimeMillis: 1 << 62,
	}}
}

// Enrolled peers, ordinary signed K_sock/ACL policy, the production sockets engine with its real projection gate,
// and the actual socket dispatcher exchange on a private in-process Net. No EVS or GKM origin is provided.
func TestCommunityStoreSocketWitnessOnlyAcceptsTheSignedHolder(t *testing.T) {
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	genesis := world.genesis(network)
	enrollment := communityStoreEnrollAnchor(genesis, network.Tip())
	reader := world.host(network, enrollment)
	startDevice := func(name string) *sidecar.Sidecar {
		t.Helper()
		instance, err := world.net.StartInstance(name, &sidecartest.TestInstanceArgs{Start: world.follow})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(instance.Close)
		running, err := instance.AddSidecarIn(network.NetworkId(), enrollment)
		if err != nil {
			t.Fatal(err)
		}
		network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
		return running
	}
	decoy, holder := startDevice("other listener"), startDevice("designated NAS")
	holderIdentity, decoyIdentity := holder.Identity(), decoy.Identity()

	key := sidecar.NewSocketKeyFile()
	defer clear(key.GetCurrentKey())
	wireKey, err := sidecar.MarshalSocketKeyFile(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wireKey)
	network.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadSocketKeyPath, wireKey)
	})
	network.SaveAclPolicy([]byte(fmt.Sprintf(`{"grants":[
		{"src":["sidecar:%s","sidecar:%s"],"dst":["sock:evs/store"],"allow":["listen"]},
		{"src":["sidecar:%s"],"dst":["sock:evs/store"],"allow":["dial"]}
	]}`, holderIdentity.SidecarId, decoyIdentity.SidecarId, reader.Identity().SidecarId)), sidecartest.AclSaveMembers{})
	// This record is signed by the fixture's genuine Owner and names the actual enrolled holder and its log pin.
	designation := publishCommunityStoreForFollower(t, network, &sidecartest.AdmissionDevice{SidecarId: holderIdentity.SidecarId})
	readerClient := world.standing(reader, network)
	for _, running := range []*sidecar.Sidecar{reader, decoy, holder} {
		world.standing(running, network)
		component, err := running.NewSocketComponent(ctx)
		if err != nil {
			t.Fatal(err)
		}
		remove, err := running.AddComponent(component)
		if err != nil {
			component.Close()
			t.Fatal(err)
		}
		t.Cleanup(remove)
		acl := running.ConfigFollower().AclFollower()
		for {
			_, changed := acl.Local()
			if running.SocketKeyRing() != nil && running.ConfigFollower().AclEngine().Pin().GetVersion() >= designation.GetVersion() {
				break
			}
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatal("the ordinary socket component did not install its signed policy")
			}
		}
	}

	if err := world.net.Fakes().Gates.Set("sidecar:\n  sockets: {enabled: true, percent: 100}\n"); err != nil {
		t.Fatal(err)
	}
	host := world.net.Host()
	settings := socketsservice.DefaultSocketsSettings()
	settings.Gate.Cache.PollJitter = 0
	gate, err := socketsservice.NewSocketProjectionGate(ctx, host, sidecar.NewAclGateDirectSource(nil, host.Blobs, nil), settings.Gate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.Close)
	store := sidecartest.NewFakeSocketStore(world.net.Clock(), nil, nil)
	registry, err := socketsservice.NewSocketsService(ctx, host, store, gate, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(registry.Close)
	seed := sha256.Sum256([]byte("socket witness fixture service key"))
	registry.SetTicketKeys(communityWitnessRegistryKeys{key: ed25519.NewKeyFromSeed(seed[:])})
	waitStoreWitnessRegistry(t, ctx, registry, gate, connect.Id(network.NetworkId()))
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	api.ServeService("sockets", registry.Handler())
	var storageTraffic atomic.Int32
	for _, audience := range []string{"evs", "gkm"} {
		api.ServeService(audience, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			storageTraffic.Add(1)
			http.Error(w, "no storage origin in the socket witness fixture", http.StatusServiceUnavailable)
		}))
	}

	otherListener, err := decoy.Listen(ctx, "evs/store", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { otherListener.Close() })
	// Positive control for the decoy, not a simulated mismatch. Ordinary Dial really opens its granted listener.
	conn, err := reader.Dial(ctx, "evs/store", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Abort()
	otherConn, err := otherListener.AcceptSocket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(conn.Ticket().GetListenerClientId(), decoyIdentity.ClientId.Bytes()) ||
		!bytes.Equal(otherConn.Ticket().GetDialerClientId(), reader.Identity().ClientId.Bytes()) {
		t.Fatal("ordinary positive control did not reach the other listener")
	}
	otherConn.Abort()
	conn.Abort()
	openCount := countStoreWitnessOpens(world.net)
	if sidecartest.HooksLinked && openCount == 0 {
		t.Fatal("the ordinary Dial did not reach the stream OPEN capture")
	}
	if witness, err := reader.WitnessCommunityEvsStoreSocket(ctx); witness != (sidecar.EvsStoreSocketWitness{}) || !errors.Is(err, sidecar.ErrEvsStoreSocketUnwitnessed) {
		t.Fatalf("accepted an ordinary listener that was not the designated holder: %+v, %v", witness, err)
	}
	requireStoreWitnessUnopened(t, otherListener)

	listener, err := holder.Listen(ctx, "evs/store", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	// The other registered listener stays live. Only the exact holder's signed claim and admitted Hello can count.
	witness, err := reader.WitnessCommunityEvsStoreSocket(ctx)
	if err != nil || witness.ListenerClientId != holderIdentity.ClientId || witness.ListenId == (sidecar.Id{}) ||
		witness.TicketExpiresAtMillis <= uint64(world.net.Clock().Now().UnixMilli()) ||
		witness.Target.NetworkId != network.NetworkId() || witness.Target.GenesisSha256 != genesis ||
		witness.Target.SidecarId != holderIdentity.SidecarId || !bytes.Equal(witness.Target.IdentityPublicKey[:], holderIdentity.IdentityPublicKey) ||
		witness.Target.DesignatedAt != designation.GetVersion() || !proto.Equal(witness.Target.VerifiedAt, readerClient.Pin()) {
		t.Fatalf("selected socket witness = %+v, %v", witness, err)
	}
	requireStoreWitnessUnopened(t, listener)
	requireStoreWitnessUnopened(t, otherListener)
	if count := countStoreWitnessOpens(world.net); count != openCount {
		t.Fatalf("the witness sent %d stream OPENs", count-openCount)
	}
	if storageTraffic.Load() != 0 {
		t.Fatal("socket witnessing used an EVS or GKM route")
	}
}

func waitStoreWitnessRegistry(t *testing.T, ctx context.Context, registry *socketsservice.SocketsService,
	gate *socketsservice.SocketProjectionGate, networkId connect.Id) {
	t.Helper()
	for {
		_, probeChanged := registry.Probes()
		_, limitsChanged := gate.OverLimitReads()
		if registry.Ready() {
			break
		}
		select {
		case <-probeChanged:
		case <-limitsChanged:
		case <-ctx.Done():
			t.Fatal("the socket registry did not become ready")
		}
	}
	for {
		_, changed := gate.Loads()
		if _, err := gate.View(networkId); err == nil {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("the socket registry did not load the real signed ACL")
		}
	}
}

func countStoreWitnessOpens(net *sidecartest.Net) int {
	count := 0
	for _, event := range net.Barriers().Trace() {
		if event.Name == "stream.open.before" {
			count++
		}
	}
	return count
}

func requireStoreWitnessUnopened(t *testing.T, listener *sidecar.SocketListener) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	conn, err := listener.AcceptSocket(ctx)
	if conn != nil {
		conn.Abort()
	}
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("the witness opened an application socket: %v", err)
	}
}
