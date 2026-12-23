//go:build !sidecar_http && !sidecar_page && !ios_extension

// Island pairing on PairingNet (pairing_net.go; §7.9's pair, unpair and retire rows; FS-148's T2 clauses): islands D, E
// and U of one Community network, each a real storage service with its own log and the Sidecar's pairing engine and
// route. D and E pair, each island admitting the other device with bit 5 only once both persons confirmed, both
// showing one number; U stays unpaired and reaches nothing; a bit-5 device takes the reach answer and no evs, gkm or
// log route; a substituted key gives two numbers and a mismatch cancels both; a kill before filing leaves no
// admission and the pairing runs again; a tagged client, Pro and a network store are refused; an unpairing is handed
// off, retried while the peer is away, and ends both directions. Concurrent unpairings stay pending across
// store refusals and restarts. Acknowledging signed revocations restores no rights.

package sidecartest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long a test may run before its waits fail, times the run's time factor: a guard, never a wait the test depends
// on.
const pairingNetTestGuardTimeout = 60 * time.Second

// The retry interval of the hand-offs, whose deadlines other timers may share.
const pairingNetTestRetryInterval = 37 * time.Second

type pairingNetTest struct {
	t     *testing.T
	ctx   context.Context
	clock *FakeClock
	net   *PairingNet
}

func newPairingNetTest(t *testing.T) *pairingNetTest {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), Scaled(pairingNetTestGuardTimeout))
	t.Cleanup(cancel)
	clock := NewFakeClock(DefaultClockStart())
	net, err := NewPairingNet(ctx, &PairingNetArgs{Clock: clock, Settings: &sidecar.SidecarStoragePairingSettings{
		PairingOpenTimeout: 5 * time.Minute, EndedRetention: time.Hour, UnpairRetryInterval: pairingNetTestRetryInterval,
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(net.Close)
	return &pairingNetTest{t: t, ctx: ctx, clock: clock, net: net}
}

func (self *pairingNetTest) island(name string) *PairingIsland {
	self.t.Helper()
	island, err := self.net.Island(name)
	if err != nil {
		self.t.Fatal(err)
	}
	return island
}

func (self *pairingNetTest) open(islands ...*PairingIsland) {
	self.t.Helper()
	for _, island := range islands {
		if err := island.Pairing().Open(); err != nil {
			self.t.Fatalf("%s opens pairing: %v", island.Name(), err)
		}
	}
}

// The island's listing of peer, nil for none.
func (self *pairingNetTest) pairing(island *PairingIsland, peer *PairingIsland) *sidecar.IslandPairing {
	self.t.Helper()
	pairings, err := island.Pairing().Pairings(self.ctx)
	if err != nil {
		self.t.Fatalf("%s's pairings: %v", island.Name(), err)
	}
	for _, pairing := range pairings.Pairings {
		if pairing.PeerId == peer.SidecarId() {
			return pairing
		}
	}
	return nil
}

// a offers, b accepts: the number each device shows.
func (self *pairingNetTest) offer(a *PairingIsland, b *PairingIsland) (string, string) {
	self.t.Helper()
	offered, err := a.Pairing().Start(self.ctx, b.SidecarId())
	if err != nil || offered.State != sidecar.IslandPairingOffered {
		self.t.Fatalf("%s's offer: %+v %v", a.Name(), offered, err)
	}
	accepted, err := b.Pairing().Start(self.ctx, a.SidecarId())
	if err != nil || accepted.State != sidecar.IslandPairingConfirming {
		self.t.Fatalf("%s's acceptance: %+v %v", b.Name(), accepted, err)
	}
	return offered.Number, accepted.Number
}

// Pairs a and b through the whole flow.
func (self *pairingNetTest) pair(a *PairingIsland, b *PairingIsland) {
	self.t.Helper()
	self.open(a, b)
	if numberA, numberB := self.offer(a, b); numberA != numberB {
		self.t.Fatalf("the devices show %s and %s", numberA, numberB)
	}
	if _, err := a.Pairing().Confirm(self.ctx, b.SidecarId(), true); err != nil {
		self.t.Fatal(err)
	}
	paired, err := b.Pairing().Confirm(self.ctx, a.SidecarId(), true)
	if err != nil || paired.State != sidecar.IslandPairingPaired {
		self.t.Fatalf("the second confirm: %+v %v", paired, err)
	}
	self.admits(a, b, true)
	self.admits(b, a, true)
}

// Whether island's log holds a standing bit-5 admission with peer's identity key hash.
func (self *pairingNetTest) admits(island *PairingIsland, peer *PairingIsland, want bool) {
	self.t.Helper()
	keySha256, standing, revoked := island.Admission(peer.SidecarId())
	if standing != want || (want && (revoked || keySha256 != bridge.SigningKeyHash(peer.IdentityPublicKey()))) {
		self.t.Fatalf("%s's log on %s: key hash %x, standing %t, revoked %t, wanted standing %t", island.Name(), peer.Name(), keySha256, standing, revoked, want)
	}
}

// One request on a stream from one island's device to another's store: the status and the body.
func (self *pairingNetTest) request(from *PairingIsland, to *PairingIsland, method string, path string, body string) (int, []byte) {
	self.t.Helper()
	transport := from.StreamTo(to)
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(self.ctx, method, sidecar.StorageServiceUrl+path, strings.NewReader(body))
	if err != nil {
		self.t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		self.t.Fatalf("%s's stream to %s: %v", from.Name(), to.Name(), err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	return response.StatusCode, answer
}

// The sorted names of a JSON object's fields.
func pairingNetTestFields(t *testing.T, object []byte) (map[string]json.RawMessage, []string) {
	t.Helper()
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(object, &fields); err != nil {
		t.Fatalf("%q is no JSON object: %v", object, err)
	}
	names := []string{}
	for name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	return fields, names
}

// The pairing stream presents the identity that signed this island's Genesis and that base 1 admits.
func TestPairingNetPresentsItsGenesisSigner(t *testing.T) {
	island := newPairingNetTest(t).island("owner")
	key := island.IdentityPublicKey()
	var signed bridge.Signed
	if err := proto.Unmarshal(island.genesis, &signed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.GetSignerId(), island.SidecarId().Bytes()) || !island.states.current().Config.IdentityKeyMatches(island.SidecarId(), key) {
		t.Fatal("the pairing identity differs from the island's admitted owner")
	}
	if err := bridge.VerifySigned(&signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_GENESIS, bridge.SignedKeyAlgDouble, key); err != nil {
		t.Fatalf("the pairing key does not verify its own Genesis: %v", err)
	}
}

// D and E pair: an offer and one confirmation admit nothing, both logs take a bit-5 admission of the other device
// once both persons confirmed, and both devices showed the one number over the two identity keys. U, a third island
// of the network, stays unpaired: neither island admits it and neither answers its reach.
func TestPairingNetPairsTwoIslandsAndLeavesTheThirdUnpaired(t *testing.T) {
	test := newPairingNetTest(t)
	d, e, u := test.island("d"), test.island("e"), test.island("u")
	// pairing closed on D: nothing is offered; open on D alone: E is not listed
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingClosed) {
		t.Fatalf("an offer with pairing closed: %v", err)
	}
	test.open(d)
	if !d.Listed() || e.Listed() {
		t.Fatalf("the listings with D open: D %t, E %t", d.Listed(), e.Listed())
	}
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingOffline) {
		t.Fatalf("an offer to a device that is not listed: %v", err)
	}
	test.open(e)
	numberD, numberE := test.offer(d, e)
	want, err := sidecar.PairingNumber(test.net.NetworkId(), bridge.SigningKeyHash(d.IdentityPublicKey()), bridge.SigningKeyHash(e.IdentityPublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if numberD != want || numberE != want || len(want) != 60 {
		t.Fatalf("the devices show %s and %s, the number over their keys is %s", numberD, numberE, want)
	}
	// the request names the asking device
	if listed := test.pairing(e, d); listed == nil || listed.PeerId != d.SidecarId() || listed.DeviceName != "" && listed.DeviceName != d.Name() {
		t.Fatalf("E's listing of the request: %+v", listed)
	}
	for _, island := range []*PairingIsland{d, e} {
		if held, filed := island.Counts(); held != 0 || filed != 0 || island.LogPosition() != 1 {
			t.Fatalf("an offer left %s with %d held, %d filed, its log at %d", island.Name(), held, filed, island.LogPosition())
		}
	}
	// one person confirms: signed and held on D, nothing in either log
	first, err := d.Pairing().Confirm(test.ctx, e.SidecarId(), true)
	if err != nil || first.State != sidecar.IslandPairingConfirming || !first.Confirmed || first.PeerConfirmed {
		t.Fatalf("the first confirm: %+v %v", first, err)
	}
	if held, filed := d.Counts(); held != 1 || filed != 0 || d.LogPosition() != 1 || e.LogPosition() != 1 {
		t.Fatalf("one confirmation: %d held, %d filed, the logs at %d and %d", held, filed, d.LogPosition(), e.LogPosition())
	}
	test.admits(d, e, false)
	test.admits(e, d, false)
	// the other confirms: both file
	second, err := e.Pairing().Confirm(test.ctx, d.SidecarId(), true)
	if err != nil || second.State != sidecar.IslandPairingPaired {
		t.Fatalf("the second confirm: %+v %v", second, err)
	}
	test.admits(d, e, true)
	test.admits(e, d, true)
	for _, island := range []*PairingIsland{d, e} {
		if held, filed := island.Counts(); held != 1 || filed != 1 || island.LogPosition() != 2 {
			t.Fatalf("%s once paired: %d held, %d filed, its log at %d", island.Name(), held, filed, island.LogPosition())
		}
	}
	if listed := test.pairing(d, e); listed == nil || listed.State != sidecar.IslandPairingPaired || listed.Number != "" {
		t.Fatalf("D's listing once paired: %+v", listed)
	}
	// U: admitted by neither, and neither answers its reach
	test.admits(d, u, false)
	test.admits(e, u, false)
	if keySha256, _, _ := d.Admission(u.SidecarId()); keySha256 != ([bridge.SigningKeyHashSize]byte{}) {
		t.Fatal("D's log holds a row of U")
	}
	if _, err := u.Pairing().Reach(test.ctx, d.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingUnknown) {
		t.Fatalf("U's reach ask of D: %v", err)
	}
	status, body := test.request(u, d, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`)
	if status != http.StatusForbidden || !strings.Contains(string(body), sidecar.IslandPairingRefusalRefused) || strings.Contains(string(body), "address") {
		t.Fatalf("U's reach form at D: %d %s", status, body)
	}
	// the windows close: the paired islands stay listed, and U, opening, is answered closed by D
	test.net.Advance(6 * time.Minute)
	if !d.Listed() || !e.Listed() || u.Listed() {
		t.Fatalf("the listings past the window: D %t, E %t, U %t", d.Listed(), e.Listed(), u.Listed())
	}
	test.open(u)
	if _, err := u.Pairing().Start(test.ctx, d.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingClosed) {
		t.Fatalf("U's offer to D with D's pairing closed: %v", err)
	}
	if listed := test.pairing(d, u); listed != nil {
		t.Fatalf("D lists a pairing with U: %+v", listed)
	}
	if listed := test.pairing(d, e); listed == nil || listed.State != sidecar.IslandPairingPaired {
		t.Fatalf("the pairing past the window: %+v", listed)
	}
}

// Paired, each device answers the other's reach form with its derived address and i, the routes and the token paths
// its policy opens to the asker, and nothing else; and the island's store gives a bit-5 device no evs, gkm or log
// route, and a device it is not paired with nothing but the pairing route.
func TestPairingNetReachAnswerAndNoOtherRoute(t *testing.T) {
	test := newPairingNetTest(t)
	d, e, u := test.island("d"), test.island("e"), test.island("u")
	test.pair(d, e)
	tokenPath := bytes.Repeat([]byte{9}, 32)
	e.SetReach(d.SidecarId(), []string{"192.0.2.0/24"}, []*sidecar.PairReachSocket{{Name: "app/db1", TokenPaths: [][]byte{tokenPath}}})
	reach, err := d.Pairing().Reach(test.ctx, e.SidecarId())
	if err != nil {
		t.Fatal(err)
	}
	address, err := e.DerivedAddress()
	if err != nil {
		t.Fatal(err)
	}
	if reach.Address != address || reach.Derivation != 0 || !slices.Equal(reach.Routes, []string{"192.0.2.0/24"}) ||
		len(reach.Sockets) != 1 || reach.Sockets[0].Name != "app/db1" || len(reach.Sockets[0].TokenPaths) != 1 || !bytes.Equal(reach.Sockets[0].TokenPaths[0], tokenPath) {
		t.Fatalf("E's reach answer to D: %+v", reach)
	}
	// the policy is per asker: E asks D, whose policy opens it nothing
	back, err := e.Pairing().Reach(test.ctx, d.SidecarId())
	if err != nil {
		t.Fatal(err)
	}
	if own, _ := d.DerivedAddress(); back.Address != own || back.Address == reach.Address || len(back.Routes) != 0 || len(back.Sockets) != 0 {
		t.Fatalf("D's reach answer to E: %+v", back)
	}
	// the answer as it crosses the stream: its fields alone
	status, body := test.request(d, e, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`)
	if status != http.StatusOK {
		t.Fatalf("the reach form: %d %s", status, body)
	}
	answer, names := pairingNetTestFields(t, body)
	if !slices.Equal(names, []string{"reach", "state"}) {
		t.Fatalf("the reach form's answer holds %v", names)
	}
	reachFields, names := pairingNetTestFields(t, answer["reach"])
	if !slices.Equal(names, []string{"address", "derivation", "routes", "signed", "sockets"}) {
		t.Fatalf("the reach answer holds %v", names)
	}
	sockets := []json.RawMessage{}
	if err := json.Unmarshal(reachFields["sockets"], &sockets); err != nil || len(sockets) != 1 {
		t.Fatalf("the sockets: %s", reachFields["sockets"])
	}
	if _, names := pairingNetTestFields(t, sockets[0]); !slices.Equal(names, []string{"name", "token_paths"}) {
		t.Fatalf("a socket holds %v", names)
	}
	// a bit-5 device at the island's store: the pairing route, and no evs, gkm or log route
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/network/config/projection"},
		{http.MethodPost, "/network/config/delta"},
		{http.MethodGet, "/evs/v1/repos"},
		{http.MethodGet, "/gkm/wraps"},
	} {
		for _, caller := range []*PairingIsland{d, u} {
			if status, body := test.request(caller, e, route.method, route.path, ""); status != http.StatusForbidden {
				t.Errorf("%s's %s %s at E's store: %d %s", caller.Name(), route.method, route.path, status, body)
			}
		}
	}
	// E's log took nothing from either caller
	if e.LogPosition() != 2 {
		t.Fatalf("E's log stands at %d", e.LogPosition())
	}
	// a caller that proves another key than the one the island admits the device under is refused every route
	test.net.Substitute(d, e, bridge.TestSigningKey("pairing-net-relay").PublicKey())
	if status, body := test.request(d, e, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`); status != http.StatusForbidden || strings.Contains(string(body), "address") {
		t.Fatalf("the paired id under another key: %d %s", status, body)
	}
	if _, err := d.Pairing().Reach(test.ctx, e.SidecarId()); err == nil {
		t.Fatal("D took a reach answer from a stream that proved another key than E's")
	}
}

// A relay that substitutes a key makes the two devices show different numbers, neither the number over their own
// keys; the person's mismatch on either device cancels the pairing on both, and nothing is admitted.
func TestPairingNetSubstitutedKeyGivesDifferentNumbers(t *testing.T) {
	test := newPairingNetTest(t)
	d, e := test.island("d"), test.island("e")
	test.net.Substitute(d, e, bridge.TestSigningKey("pairing-net-relay").PublicKey())
	test.open(d, e)
	numberD, numberE := test.offer(d, e)
	honest, err := sidecar.PairingNumber(test.net.NetworkId(), bridge.SigningKeyHash(d.IdentityPublicKey()), bridge.SigningKeyHash(e.IdentityPublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if numberD == numberE || numberD == honest || numberE == honest || len(numberD) != 60 || len(numberE) != 60 {
		t.Fatalf("with a substituted key the devices show %s and %s; over their own keys %s", numberD, numberE, honest)
	}
	// D's person, not comparing, confirms; E's person sees the numbers differ
	if _, err := d.Pairing().Confirm(test.ctx, e.SidecarId(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pairing().Confirm(test.ctx, d.SidecarId(), false); !errors.Is(err, sidecar.ErrIslandPairingMismatch) {
		t.Fatalf("E's mismatch: %v", err)
	}
	for _, pair := range [][2]*PairingIsland{{d, e}, {e, d}} {
		if listed := test.pairing(pair[0], pair[1]); listed == nil || listed.State != sidecar.IslandPairingEnded {
			t.Fatalf("%s's listing after the mismatch: %+v", pair[0].Name(), listed)
		}
		test.admits(pair[0], pair[1], false)
		if _, filed := pair[0].Counts(); filed != 0 || pair[0].LogPosition() != 1 {
			t.Fatalf("%s filed %d, its log at %d", pair[0].Name(), filed, pair[0].LogPosition())
		}
	}
	// D's later confirm files nothing: the pairing is gone on both
	if _, err := d.Pairing().Confirm(test.ctx, e.SidecarId(), true); err == nil {
		t.Fatal("a confirm of a cancelled pairing")
	}
	if d.LogPosition() != 1 || e.LogPosition() != 1 {
		t.Fatalf("the logs moved to %d and %d", d.LogPosition(), e.LogPosition())
	}
}

// An honest pairing's mismatch, a person's refusal on either device, cancels both too.
func TestPairingNetMismatchCancelsBoth(t *testing.T) {
	test := newPairingNetTest(t)
	d, e := test.island("d"), test.island("e")
	test.open(d, e)
	test.offer(d, e)
	if _, err := e.Pairing().Confirm(test.ctx, d.SidecarId(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pairing().Confirm(test.ctx, e.SidecarId(), false); !errors.Is(err, sidecar.ErrIslandPairingMismatch) {
		t.Fatalf("D's mismatch: %v", err)
	}
	for _, pair := range [][2]*PairingIsland{{d, e}, {e, d}} {
		if listed := test.pairing(pair[0], pair[1]); listed == nil || listed.State != sidecar.IslandPairingEnded {
			t.Fatalf("%s's listing after the mismatch: %+v", pair[0].Name(), listed)
		}
		test.admits(pair[0], pair[1], false)
	}
	if held, filed := e.Counts(); held != 1 || filed != 0 || e.LogPosition() != 1 || d.LogPosition() != 1 {
		t.Fatalf("E held %d and filed %d; the logs at %d and %d", held, filed, d.LogPosition(), e.LogPosition())
	}
}

// A device killed after its person confirmed and before its admission filed leaves none: its signed admission lived
// in memory alone, the peer's confirm finds no pairing and files nothing, and the pairing runs again to the end.
func TestPairingNetKillBeforeFilingLeavesNoAdmission(t *testing.T) {
	test := newPairingNetTest(t)
	d, e := test.island("d"), test.island("e")
	test.open(d, e)
	test.offer(d, e)
	if _, err := d.Pairing().Confirm(test.ctx, e.SidecarId(), true); err != nil {
		t.Fatal(err)
	}
	if held, filed := d.Counts(); held != 1 || filed != 0 {
		t.Fatalf("D before the kill: %d held, %d filed", held, filed)
	}
	if err := d.Restart(); err != nil {
		t.Fatal(err)
	}
	if listed := test.pairing(d, e); listed != nil {
		t.Fatalf("the restarted D lists %+v", listed)
	}
	// E's person confirms: D's route, its pairing closed by the kill, answers closed, and E files nothing
	if _, err := e.Pairing().Confirm(test.ctx, d.SidecarId(), true); err == nil {
		t.Fatal("E's confirm landed on a device that forgot the pairing")
	}
	test.admits(d, e, false)
	test.admits(e, d, false)
	if _, filed := e.Counts(); filed != 0 || d.LogPosition() != 1 || e.LogPosition() != 1 {
		t.Fatalf("after the kill E filed %d; the logs at %d and %d", filed, d.LogPosition(), e.LogPosition())
	}
	// the pairing runs again
	test.net.Advance(6 * time.Minute)
	test.pair(d, e)
	if d.LogPosition() != 2 || e.LogPosition() != 2 {
		t.Fatalf("the second run left the logs at %d and %d", d.LogPosition(), e.LogPosition())
	}
	// a paired island killed and started again lists its pairing from its log, and lists itself again
	if err := e.Restart(); err != nil {
		t.Fatal(err)
	}
	if listed := test.pairing(e, d); listed == nil || listed.State != sidecar.IslandPairingPaired || !e.Listed() {
		t.Fatalf("the restarted E: %+v, listed %t", listed, e.Listed())
	}
	if _, err := d.Pairing().Reach(test.ctx, e.SidecarId()); err != nil {
		t.Fatalf("D's reach ask of the restarted E: %v", err)
	}
}

// A client api lists as tagged is refused on the side that offers and on the side offered to, api's silence being a
// refusal; Pro and Team refuse every pairing call and form; and a network store retires the pairings.
func TestPairingNetRefusesATaggedClientProAndANetworkStore(t *testing.T) {
	test := newPairingNetTest(t)
	d, e, pro := test.island("d"), test.island("e"), test.island("pro")
	test.open(d, e)
	// the offering side asks of the listed client
	d.SetTagged(e.ClientId(), true)
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("an offer to a tagged client: %v", err)
	}
	if listed := test.pairing(e, d); listed != nil {
		t.Fatalf("the refused offer reached E: %+v", listed)
	}
	d.SetTagged(e.ClientId(), false)
	// the offered side asks of the asking client
	e.SetTagged(d.ClientId(), true)
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("a tagged client's offer: %v", err)
	}
	e.SetTagged(d.ClientId(), false)
	e.SetTaggedError(errors.New("api did not answer"))
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("an offer api says nothing of: %v", err)
	}
	e.SetTaggedError(nil)
	if listed := test.pairing(e, d); listed != nil {
		t.Fatalf("a refused offer left E %+v", listed)
	}
	if d.LogPosition() != 1 || e.LogPosition() != 1 {
		t.Fatalf("the refusals moved the logs to %d and %d", d.LogPosition(), e.LogPosition())
	}
	// Pro: no pairing call and no form
	pro.SetRefusal(sidecar.ErrIslandPairingRefused)
	if err := pro.Pairing().Open(); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("open on Pro: %v", err)
	}
	if _, err := pro.Pairing().Start(test.ctx, d.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("an offer from Pro: %v", err)
	}
	if _, err := pro.Pairing().Pairings(test.ctx); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("the list on Pro: %v", err)
	}
	if pro.Listed() {
		t.Fatal("a Pro device listed itself for pairing")
	}
	for _, form := range []string{"offer", "confirm", "cancel", "unpair", "reach"} {
		status, body := test.request(d, pro, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"`+form+`"}`)
		if status != http.StatusForbidden || !strings.Contains(string(body), sidecar.IslandPairingRefusalRefused) {
			t.Errorf("the %s form on Pro: %d %s", form, status, body)
		}
	}
	// a network store: the pairing D and E made is retired on the device that reads the designation
	test.pair(d, e)
	d.SetRetired(true)
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("an offer with a network store: %v", err)
	}
	if err := d.Pairing().Unpair(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("an unpairing with a network store: %v", err)
	}
	if _, err := e.Pairing().Reach(test.ctx, d.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("E's reach ask of a retired pairing: %v", err)
	}
	pairings, err := d.Pairing().Pairings(test.ctx)
	if err != nil {
		t.Fatalf("the retired list: %v", err)
	}
	if len(pairings.Pairings) != 1 || pairings.Pairings[0].State != sidecar.IslandPairingRetired || len(pairings.Candidates) != 0 || pairings.Open {
		t.Fatalf("the retired list: %+v", pairings)
	}
}

// An unpairing ends both directions: D files SidecarRevoke{unpaired} in its own log and refuses E at once; its
// hand-off to E waits while E is away and lands at the retry; E verifies it under D's key, refuses D at once, and
// files its own revocation at its person's answer. Another pairing requires two fresh confirmations.
func TestPairingNetUnpairHandsOffAndEndsBothDirections(t *testing.T) {
	test := newPairingNetTest(t)
	d, e, u := test.island("d"), test.island("e"), test.island("u")
	test.pair(d, e)
	if err := u.Pairing().Unpair(test.ctx, d.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingUnknown) {
		t.Fatalf("an unpairing of a device U never paired with: %v", err)
	}
	e.SetOffline(true)
	if err := d.Pairing().Unpair(test.ctx, e.SidecarId()); err != nil {
		t.Fatal(err)
	}
	keySha256, standing, revoked := d.Admission(e.SidecarId())
	if standing || !revoked || keySha256 != bridge.SigningKeyHash(e.IdentityPublicKey()) || d.LogPosition() != 3 {
		t.Fatalf("D's log after its unpairing: standing %t, revoked %t, at %d", standing, revoked, d.LogPosition())
	}
	if !d.Pairing().PeerRefused(e.SidecarId()) {
		t.Fatal("D does not refuse the device it unpaired")
	}
	if listed := test.pairing(d, e); listed == nil || listed.State != sidecar.IslandPairingEnded || !listed.HandOffPending {
		t.Fatalf("D's listing with the hand-off waiting: %+v", listed)
	}
	// E, away, still admits D; D stays listed for the hand-off
	test.admits(e, d, true)
	if e.Pairing().PeerRefused(d.SidecarId()) || !d.Listed() {
		t.Fatalf("with the hand-off waiting: E refuses D %t, D listed %t", e.Pairing().PeerRefused(d.SidecarId()), d.Listed())
	}
	// the hand-off parks at its retry; E returns, and the retry lands
	if err := test.net.AwaitTimer(test.ctx, pairingNetTestRetryInterval); err != nil {
		t.Fatalf("the hand-off never parked at its retry: %v", err)
	}
	e.SetOffline(false)
	test.net.Advance(pairingNetTestRetryInterval)
	if err := d.Pairing().Await(test.ctx, func() bool {
		listed := test.pairing(d, e)
		return listed != nil && !listed.HandOffPending
	}); err != nil {
		t.Fatalf("the hand-off never landed: %v", err)
	}
	if !e.Pairing().PeerRefused(d.SidecarId()) {
		t.Fatal("E does not refuse the device that unpaired it")
	}
	if listed := test.pairing(e, d); listed == nil || listed.State != sidecar.IslandPairingEnded || !listed.UnpairedByPeer {
		t.Fatalf("E's listing after the hand-off: %+v", listed)
	}
	// Both routes refuse reach, even before E's own log records the unpairing.
	if _, err := e.Pairing().Reach(test.ctx, d.SidecarId()); err == nil {
		t.Fatal("E reached D after D's unpairing")
	}
	if _, err := d.Pairing().Reach(test.ctx, e.SidecarId()); err == nil {
		t.Fatal("D reached E after its own unpairing")
	}
	if status, body := test.request(d, e, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`); status != http.StatusForbidden || strings.Contains(string(body), "address") {
		t.Fatalf("D's reach form at E after the hand-off: %d %s", status, body)
	}
	if status, _ := test.request(e, d, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`); status != http.StatusForbidden {
		t.Fatalf("E's reach form at D's store after the revocation: %d", status)
	}
	if e.LogPosition() != 2 {
		t.Fatalf("E's log moved to %d before its person answered", e.LogPosition())
	}
	// A new comparison cannot replace an unanswered revocation.
	if _, err := e.Pairing().Start(test.ctx, d.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("E started pairing with an outstanding notice: %v", err)
	}
	// E's person answers with a local revocation and no hand-off back.
	if err := e.Pairing().Unpair(test.ctx, d.SidecarId()); err != nil {
		t.Fatal(err)
	}
	if _, standing, revoked := e.Admission(d.SidecarId()); standing || !revoked || e.LogPosition() != 3 {
		t.Fatalf("E's log after its answer: standing %t, revoked %t, at %d", standing, revoked, e.LogPosition())
	}
	if listed := test.pairing(e, d); listed == nil || listed.State != sidecar.IslandPairingEnded || listed.UnpairedByPeer || listed.HandOffPending {
		t.Fatalf("E's listing after its answer: %+v", listed)
	}
	// Wait for both listings to close, including the sender's hand-off worker.
	test.net.Advance(6 * time.Minute)
	for _, island := range []*PairingIsland{d, e} {
		if err := island.Pairing().Await(test.ctx, func() bool { return !island.Listed() }); err != nil {
			t.Fatalf("%s stayed listed after unpairing: %v", island.Name(), err)
		}
	}
	test.open(d, e)
	test.net.Substitute(d, e, bridge.TestSigningKey("unpaired replacement").PublicKey())
	test.storeRefusesUnpair(d, e)
	test.net.Substitute(d, e, nil)
	if numberD, numberE := test.offer(d, e); numberD != numberE {
		t.Fatalf("different pairing numbers: %s, %s", numberD, numberE)
	}
	if _, err := d.Pairing().Confirm(test.ctx, e.SidecarId(), true); err != nil {
		t.Fatal(err)
	}
	test.stillRevoked(d, e)
	test.stillRevoked(e, d)
	if _, err := e.Pairing().Confirm(test.ctx, d.SidecarId(), true); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*PairingIsland{{d, e}, {e, d}} {
		island, peer := pair[0], pair[1]
		test.admits(island, peer, true)
		if island.LogPosition() != 4 || island.Pairing().PeerRefused(peer.SidecarId()) {
			t.Fatalf("%s did not restore the pairing after both confirmations", island.Name())
		}
	}
}

// A stronger reason survives restart even for the same member and key. The local
// admission check and the remote caller's store gate must both see the stronger row.
func TestPairingNetStrongerRevocationStaysClosed(t *testing.T) {
	test := newPairingNetTest(t)
	d, e := test.island("d"), test.island("e")
	test.pair(d, e)
	for _, reason := range []bridge.SidecarRevokeReason{
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	} {
		if _, err := d.post(test.ctx, nil, func() []byte {
			return d.world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
				Header: d.world.Header(), SidecarId: e.SidecarId().Bytes(), Reason: reason,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Restart(); err != nil {
		t.Fatal(err)
	}
	test.open(d)
	if _, err := d.Pairing().Start(test.ctx, e.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
		t.Fatalf("D offered a fresh comparison after a lost-device revocation: %v", err)
	}
	test.storeRefusesUnpair(e, d)
	if d.LogPosition() != 4 || e.LogPosition() != 2 {
		t.Fatalf("the logs moved to %d and %d", d.LogPosition(), e.LogPosition())
	}
}

// A different key or a tagged caller fails at the store before the pairing route sees a form.
func (self *pairingNetTest) storeRefusesUnpair(from, to *PairingIsland) {
	self.t.Helper()
	status, body := self.request(from, to, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"unpair"}`)
	if status != http.StatusForbidden || string(body) != "storage peer refused\n" {
		self.t.Fatalf("%s's form at %s's store: %d %s", from.Name(), to.Name(), status, body)
	}
}

// Even a verified same-key caller gets no reach, admission or acknowledgement of an unsigned form.
func (self *pairingNetTest) stillRevoked(island, peer *PairingIsland) {
	self.t.Helper()
	key, standing, revoked := island.Admission(peer.SidecarId())
	if standing || !revoked || key != bridge.SigningKeyHash(peer.IdentityPublicKey()) || island.LogPosition() != 3 {
		self.t.Fatalf("%s's revoked admission: standing %t, revoked %t, at %d", island.Name(), standing, revoked, island.LogPosition())
	}
	if !island.Pairing().PeerRefused(peer.SidecarId()) || len(island.PairedPeers()) != 0 {
		self.t.Fatalf("%s no longer refuses %s", island.Name(), peer.Name())
	}
	for _, form := range []string{"unpair", "reach"} {
		status, body := self.request(peer, island, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"`+form+`"}`)
		fields, names := pairingNetTestFields(self.t, body)
		var refusal string
		if status != http.StatusForbidden || !slices.Equal(names, []string{"refusal"}) ||
			json.Unmarshal(fields["refusal"], &refusal) != nil || refusal != sidecar.IslandPairingRefusalRefused {
			self.t.Fatalf("%s's %s at %s: %d %s", peer.Name(), form, island.Name(), status, body)
		}
	}
	for _, path := range []string{"/network/config/projection", "/evs/v1/repos", "/gkm/wraps"} {
		if status, body := self.request(peer, island, http.MethodGet, path, ""); status != http.StatusForbidden {
			self.t.Fatalf("%s's %s at %s: %d %s", peer.Name(), path, island.Name(), status, body)
		}
	}
}

// Both islands file their own revocations before either can deliver its signed statement.
func (self *pairingNetTest) concurrentUnpairs() (*PairingIsland, *PairingIsland) {
	self.t.Helper()
	d, e := self.island("d"), self.island("e")
	self.pair(d, e)
	// both pairing windows close: only the pairing and its hand-offs keep the islands listed
	self.net.Advance(6 * time.Minute)
	e.SetOffline(true)
	if err := d.Pairing().Unpair(self.ctx, e.SidecarId()); err != nil {
		self.t.Fatal(err)
	}
	if err := self.net.AwaitTimer(self.ctx, pairingNetTestRetryInterval); err != nil {
		self.t.Fatalf("D's hand-off never parked at its retry: %v", err)
	}
	e.SetOffline(false)
	d.SetOffline(true)
	if err := e.Pairing().Unpair(self.ctx, d.SidecarId()); err != nil {
		self.t.Fatal(err)
	}
	if err := self.net.awaitRetries(self.ctx, pairingNetTestRetryInterval, 2); err != nil {
		self.t.Fatalf("the two hand-offs never parked at their retry: %v", err)
	}
	d.SetOffline(false)
	self.stillRevoked(d, e)
	self.stillRevoked(e, d)
	return d, e
}

// Both signed revocations can be acknowledged once the same-key peers reconnect. Keep
// both listeners open so the first acknowledgement cannot remove the second destination.
func TestPairingNetConcurrentUnpairsAcknowledgeSignedRevocations(t *testing.T) {
	test := newPairingNetTest(t)
	d, e := test.concurrentUnpairs()
	test.open(d, e)
	for _, pair := range [][2]*PairingIsland{{d, e}, {e, d}} {
		if _, err := pair[0].Pairing().Start(test.ctx, pair[1].SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			t.Fatalf("%s replaced a pending hand-off: %v", pair[0].Name(), err)
		}
	}
	test.net.Advance(pairingNetTestRetryInterval)
	for _, pair := range [][2]*PairingIsland{{d, e}, {e, d}} {
		island, peer := pair[0], pair[1]
		if err := island.Pairing().Await(test.ctx, func() bool {
			listed := test.pairing(island, peer)
			return listed != nil && !listed.HandOffPending
		}); err != nil {
			t.Fatalf("%s's signed hand-off stayed pending: %v", island.Name(), err)
		}
		test.stillRevoked(island, peer)
	}
}

// A tagged client is refused before the pairing route. Both revocations and pending
// hand-offs must survive retries and restart without a signed acknowledgement.
func TestPairingNetConcurrentUnpairsResumePendingHandOffs(t *testing.T) {
	test := newPairingNetTest(t)
	d, e := test.concurrentUnpairs()
	d.SetTagged(e.ClientId(), true)
	e.SetTagged(d.ClientId(), true)
	test.storeRefusesUnpair(d, e)
	test.storeRefusesUnpair(e, d)
	// Arm a disk sample during the fourth advance, due with the fifth retry.
	// The two hand-offs must each park even with a third timer at that deadline.
	const collision = 5
	sampleInterval := sidecar.DefaultStorageCapSettings().DiskSampleInterval
	var sample <-chan time.Time
	test.clock.AfterFunc(collision*pairingNetTestRetryInterval-sampleInterval, func() {
		sample = test.clock.After(sampleInterval)
	})
	for try := range 11 {
		test.net.Advance(pairingNetTestRetryInterval)
		if err := test.net.awaitRetries(test.ctx, pairingNetTestRetryInterval, 2); err != nil {
			t.Fatalf("the hand-offs stopped retrying after refusal %d: %v", try+1, err)
		}
		if try+1 == collision {
			select {
			case at := <-sample:
				if !at.Equal(test.clock.Now()) {
					t.Fatalf("the disk sample fired at %v, wanted %v", at, test.clock.Now())
				}
			default:
				t.Fatal("the disk sample missed the fifth retry")
			}
		}
	}
	for _, island := range []*PairingIsland{d, e} {
		if err := island.Restart(); err != nil {
			t.Fatal(err)
		}
		if !island.Listed() {
			t.Fatalf("%s did not start listening for its pending hand-off after restart", island.Name())
		}
	}
	// The previous engines' timers still stand at this deadline. Require a
	// fresh retry from each restarted engine before inspecting its journal.
	if err := test.net.awaitRetries(test.ctx, pairingNetTestRetryInterval, 2); err != nil {
		t.Fatalf("the two hand-offs did not resume after restart: %v", err)
	}
	for _, pair := range [][2]*PairingIsland{{d, e}, {e, d}} {
		island, peer := pair[0], pair[1]
		test.storeRefusesUnpair(peer, island)
		if listed := test.pairing(island, peer); listed == nil || listed.State != sidecar.IslandPairingEnded || !listed.HandOffPending || listed.UnpairedByPeer {
			t.Fatalf("%s's listing after restarting the refused hand-off: %+v", island.Name(), listed)
		}
		if !island.Pairing().PeerRefused(peer.SidecarId()) {
			t.Fatalf("%s no longer refuses the device it unpaired", island.Name())
		}
		if _, standing, revoked := island.Admission(peer.SidecarId()); standing || !revoked || island.LogPosition() != 3 {
			t.Fatalf("%s's log after the hand-offs: standing %t, revoked %t, at %d", island.Name(), standing, revoked, island.LogPosition())
		}
	}
}
