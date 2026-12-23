//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-148 (§7.9's pair, unpair and retire rows, §8's D-ACL-29, §11.13.1's pair row, D-TEAM-41, D-TEAM-42, D-TRUST-13;
// owner decision 816's answer 19; STORAGE-814 T50) on T2: islands D, E and U of one Community network on
// sidecartest's PairingNet, each a real storage service over the Net's FakeFs with its own log, the Sidecar's pairing
// engine and its route, the CLI's calls being the engine's own acts (sidecar.IslandPairingHarness):
//
//   - the main case, Fs148UnpairedIslandReachesNothing: D and E pair by `ur pair add`'s acts, both devices showing
//     one number over the two identity key hashes, each island's log taking the other device's bit-5 admission only once
//     both persons confirmed; a confirmation killed before its admission files leaves none, and the pairing runs
//     again; each answers the other's reach form with its derived address and i, its routes and token paths, and
//     nothing else; a bit-5 device gets no evs, gkm or log route; U, unpaired, is refused the reach form by both and
//     admitted by neither; a client api lists as tagged and a Pro device are refused; a network store retires the
//     pairing; and D's unpairing files SidecarRevoke{unpaired}, hands it to E, and ends both directions.
//     Its twin, Fs148PairedIslandsReach: the same islands with the refused act made legal, U pairing with D and
//     taking its reach answer.
//   - the forged case, Fs148SubstitutedKeyAdmitsNothing: a relay substitutes a key on the stream between D and E, so
//     the two devices show different numbers, and the mismatch one person refuses cancels the pairing on both,
//     nothing admitted. Its twin, Fs148HonestKeysPair: the same two islands with no relay, one number, both admitted.
//
// Readings and gaps. What PairingNet stands in is its file's comment: the evs/store stream and its Hello (the
// in-process stream stack as the calling device), the listeners list, api's tagged word, and the reach answer's
// policy half. The bridge compile takes D's verified config and E's reach answer and uses a fixture for E's client
// binding and D's held block. The bridge lane exercises live flows and the receiving policy. The mail, app-host and
// send cases, the listeners part and the remote Harness attach are their own cases and milestones. T3 is not
// registered here. I-4 and I-15 are
// checked as this schedule's own invariant after every step, a bit-5 admission standing in a log only under the
// admitted device's own key and only where both persons confirmed; FI-11's and FI-34's oracles are not bound for
// islands (fault.FI fails closed), so the schedule states what it holds itself. Exhaustive schedules are the review
// phase's.

package fault

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs148       = Register("FS-148", "", []Tier{TierT2}, Twin(Fs148UnpairedIslandReachesNothing, Fs148PairedIslandsReach))
	Fs148Forged = Register("FS-148", "forged", []Tier{TierT2}, Twin(Fs148SubstitutedKeyAdmitsNothing, Fs148HonestKeysPair))
)

// The retry interval a hand-off parks at: one no other timer of an island shares.
const fs148RetryInterval = 37 * time.Second

// The window pairing stays open on a device.
const fs148OpenTimeout = 5 * time.Minute

type fs148PairWorld struct {
	pairing *sidecartest.PairingNet
	islands map[string]*sidecartest.PairingIsland
	// the number each device showed for its pairing with another, by "<device> <peer>"
	numbers map[string]string
	// the persons' matches, by "<device> <peer>": what a filed admission must rest on
	confirmed map[string]bool
	// the devices never paired with anything
	unpaired []string
}

func newFs148PairWorld() *fs148PairWorld {
	return &fs148PairWorld{islands: map[string]*sidecartest.PairingIsland{}, numbers: map[string]string{}, confirmed: map[string]bool{}}
}

// The network's islands, each on the Net's clock and a FakeFs of the Net's faults.
func (self *fs148PairWorld) start(names ...string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		pairing, err := sidecartest.NewPairingNet(net.Context(), &sidecartest.PairingNetArgs{
			Clock: net.Clock(),
			NewFs: func() sidecar.StorageFs { return sidecartest.NewFakeFs(net.Faults(), nil) },
			Settings: &sidecar.SidecarStoragePairingSettings{
				PairingOpenTimeout: fs148OpenTimeout, EndedRetention: time.Hour, UnpairRetryInterval: fs148RetryInterval,
			},
		})
		if err != nil {
			return err
		}
		context.AfterFunc(net.Context(), pairing.Close)
		self.pairing = pairing
		for _, name := range names {
			island, err := pairing.Island(name)
			if err != nil {
				return err
			}
			self.islands[name] = island
		}
		return nil
	}
}

// `ur pair add` with no device: the person opens pairing on each.
func (self *fs148PairWorld) open(names ...string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		for _, name := range names {
			if err := self.islands[name].Pairing().Open(); err != nil {
				return fmt.Errorf("%s opens pairing: %w", name, err)
			}
		}
		return nil
	}
}

// `ur pair add <device>` on from: its offer, or its acceptance of to's, each answering the number its device shows.
func (self *fs148PairWorld) add(from string, to string, wantState string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		pairing, err := self.islands[from].Pairing().Start(ctx, self.islands[to].SidecarId())
		if err != nil {
			return fmt.Errorf("%s's ur pair add %s: %w", from, to, err)
		}
		if pairing.State != wantState || len(pairing.Number) != 60 {
			return fmt.Errorf("%s's ur pair add %s answered %s with number %q", from, to, pairing.State, pairing.Number)
		}
		self.numbers[from+" "+to] = pairing.Number
		return nil
	}
}

// `ur pair add <device>` refused with want.
func (self *fs148PairWorld) addRefused(from string, to string, want error) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		if pairing, err := self.islands[from].Pairing().Start(ctx, self.islands[to].SidecarId()); !errors.Is(err, want) {
			return fmt.Errorf("%s's ur pair add %s answered %+v, %v; wanted %v", from, to, pairing, err, want)
		}
		return nil
	}
}

// Both devices show one number over the network's id and their two identity key hashes. With a substituted key
// each number differs from the number over the devices' own hashes and from the other device's number.
func (self *fs148PairWorld) numbersAgree(a string, b string, want bool) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		keySha256A := bridge.SigningKeyHash(self.islands[a].IdentityPublicKey())
		keySha256B := bridge.SigningKeyHash(self.islands[b].IdentityPublicKey())
		honest, err := sidecar.PairingNumber(self.pairing.NetworkId(), keySha256A, keySha256B)
		if err != nil {
			return err
		}
		numberA, numberB := self.numbers[a+" "+b], self.numbers[b+" "+a]
		if want {
			if numberA != honest || numberB != honest {
				return fmt.Errorf("%s shows %s and %s shows %s; the number over their keys is %s", a, numberA, b, numberB, honest)
			}
			return nil
		}
		if numberA == numberB || numberA == honest || numberB == honest {
			return fmt.Errorf("with a substituted key %s shows %s and %s shows %s; over their own keys %s", a, numberA, b, numberB, honest)
		}
		return nil
	}
}

// The person's answer on from's device: a match, which must leave the pairing in wantState, or a mismatch, which
// must cancel it.
func (self *fs148PairWorld) answer(from string, to string, match bool, wantState string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		if match {
			// the person's word stands whether or not the act lands: an admission may rest on it
			self.confirmed[from+" "+to] = true
		}
		pairing, err := self.islands[from].Pairing().Confirm(ctx, self.islands[to].SidecarId(), match)
		if !match {
			if !errors.Is(err, sidecar.ErrIslandPairingMismatch) {
				return fmt.Errorf("%s's mismatch answered %+v, %v", from, pairing, err)
			}
			delete(self.confirmed, from+" "+to)
			delete(self.confirmed, to+" "+from)
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s's match: %w", from, err)
		}
		if pairing.State != wantState {
			return fmt.Errorf("%s's match left the pairing %s, wanted %s", from, pairing.State, wantState)
		}
		return nil
	}
}

// A match on from's device that finds no pairing to confirm: the peer forgot it.
func (self *fs148PairWorld) answerFails(from string, to string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		if pairing, err := self.islands[from].Pairing().Confirm(ctx, self.islands[to].SidecarId(), true); err == nil {
			return fmt.Errorf("%s's match landed on a pairing %s forgot: %+v", from, to, pairing)
		}
		delete(self.confirmed, from+" "+to)
		delete(self.confirmed, to+" "+from)
		return nil
	}
}

// What each island's log holds of the other device: a standing bit-5 admission under its own key, or nothing
// standing; and how far each log stands.
func (self *fs148PairWorld) admitted(a string, b string, want bool, position uint64) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		for _, pair := range [][2]string{{a, b}, {b, a}} {
			island, peer := self.islands[pair[0]], self.islands[pair[1]]
			keySha256, standing, revoked := island.Admission(peer.SidecarId())
			if standing != want || (want && (revoked || keySha256 != bridge.SigningKeyHash(peer.IdentityPublicKey()))) {
				return fmt.Errorf("%s's log on %s: standing %t, revoked %t, wanted standing %t", pair[0], pair[1], standing, revoked, want)
			}
			if island.LogPosition() != position {
				return fmt.Errorf("%s's log stands at %d, wanted %d", pair[0], island.LogPosition(), position)
			}
		}
		return nil
	}
}

// A kill of the device's process, and its start.
func (self *fs148PairWorld) kill(name string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		return self.islands[name].Restart()
	}
}

// The windows close.
func (self *fs148PairWorld) closeWindows(ctx context.Context, net *Net) error {
	self.pairing.Advance(fs148OpenTimeout + time.Minute)
	return nil
}

// One request on a stream from one device to another's store.
func (self *fs148PairWorld) request(ctx context.Context, from string, to string, method string, path string, body string) (int, []byte, error) {
	transport := self.islands[from].StreamTo(self.islands[to])
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, method, sidecar.StorageServiceUrl+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	return response.StatusCode, answer, err
}

// The sorted names of a JSON object's fields.
func fs148Fields(object []byte) (map[string]json.RawMessage, []string, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(object, &fields); err != nil {
		return nil, nil, err
	}
	names := []string{}
	for name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	return fields, names, nil
}

// from asks to's reach form and takes its derived address and i, the routes and the token paths to's policy opens
// to it, signed for it as it stands, and no other field.
func (self *fs148PairWorld) reaches(from string, to string, routes []string, sockets []string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		reach, err := self.islands[from].Pairing().Reach(ctx, self.islands[to].SidecarId())
		if err != nil {
			return fmt.Errorf("%s's reach ask of %s: %w", from, to, err)
		}
		address, err := self.islands[to].DerivedAddress()
		if err != nil {
			return err
		}
		names := []string{}
		for _, socket := range reach.Sockets {
			if len(socket.TokenPaths) == 0 {
				return fmt.Errorf("%s's reach answer names %s with no token path", to, socket.Name)
			}
			names = append(names, socket.Name)
		}
		if reach.Address != address || reach.Derivation != 0 || !slices.Equal(reach.Routes, routes) || !slices.Equal(names, sockets) {
			return fmt.Errorf("%s's reach answer to %s: %+v, sockets %v; wanted %s, %v, %v", to, from, reach, names, address, routes, sockets)
		}
		// as it crosses the stream: its fields alone
		status, body, err := self.request(ctx, from, to, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`)
		if err != nil || status != http.StatusOK {
			return fmt.Errorf("%s's reach form at %s: %d %s: %v", from, to, status, body, err)
		}
		answer, fields, err := fs148Fields(body)
		if err != nil || !slices.Equal(fields, []string{"reach", "state"}) {
			return fmt.Errorf("the reach form's answer holds %v: %v", fields, err)
		}
		reachFields, fields, err := fs148Fields(answer["reach"])
		if err != nil || !slices.Equal(fields, []string{"address", "derivation", "routes", "signed", "sockets"}) {
			return fmt.Errorf("the reach answer holds %v: %v", fields, err)
		}
		// the signed part states the same answer, from to for from alone, and no socket
		var signedBytes []byte
		if err := json.Unmarshal(reachFields["signed"], &signedBytes); err != nil {
			return err
		}
		signed, stated := &bridge.Signed{}, &bridge.PairedReach{}
		if err := errors.Join(proto.Unmarshal(signedBytes, signed), proto.Unmarshal(signed.GetBody(), stated)); err != nil {
			return err
		}
		if signed.GetType() != uint32(bridge.SignedType_SIGNED_PAIRED_REACH) || stated.GetAddress() != address || stated.GetDerivation() != 0 ||
			!slices.Equal(stated.GetRoutes(), routes) || !bytes.Equal(stated.GetSidecarId(), self.islands[to].SidecarId().Bytes()) ||
			!bytes.Equal(stated.GetPeerSidecarId(), self.islands[from].SidecarId().Bytes()) {
			return fmt.Errorf("%s signed another answer to %s: %v", to, from, stated)
		}
		socketObjects := []json.RawMessage{}
		if err := json.Unmarshal(reachFields["sockets"], &socketObjects); err != nil {
			return err
		}
		for _, socket := range socketObjects {
			if _, fields, err := fs148Fields(socket); err != nil || !slices.Equal(fields, []string{"name", "token_paths"}) {
				return fmt.Errorf("a socket of the reach answer holds %v: %v", fields, err)
			}
		}
		return nil
	}
}

// from's reach of to is refused: by its own engine, which holds no pairing or refuses the peer, and by to's store or
// route, which answers 403 and no address.
func (self *fs148PairWorld) reachRefused(from string, to string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		if reach, err := self.islands[from].Pairing().Reach(ctx, self.islands[to].SidecarId()); err == nil {
			return fmt.Errorf("%s reached %s: %+v", from, to, reach)
		}
		status, body, err := self.request(ctx, from, to, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"reach"}`)
		if err != nil {
			return err
		}
		if status != http.StatusForbidden || strings.Contains(string(body), "address") {
			return fmt.Errorf("%s's reach form at %s: %d %s", from, to, status, body)
		}
		return nil
	}
}

// from, a bit-5 device or one never paired, gets no evs, gkm or log route of to's store, and to's log takes nothing
// from it.
func (self *fs148PairWorld) noOtherRoute(from string, to string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		position := self.islands[to].LogPosition()
		for _, route := range [][2]string{
			{http.MethodGet, "/network/config/projection"},
			{http.MethodPost, "/network/config/delta"},
			{http.MethodGet, "/evs/v1/repos"},
			{http.MethodGet, "/gkm/wraps"},
		} {
			status, body, err := self.request(ctx, from, to, route[0], route[1], "")
			if err != nil {
				return err
			}
			if status != http.StatusForbidden {
				return fmt.Errorf("%s's %s %s at %s's store: %d %s", from, route[0], route[1], to, status, body)
			}
		}
		if self.islands[to].LogPosition() != position {
			return fmt.Errorf("%s's log moved to %d", to, self.islands[to].LogPosition())
		}
		return nil
	}
}

// api lists from's client as tagged, as to's ask reads it: from's offer is refused there, and to lists nothing of it.
func (self *fs148PairWorld) taggedRefused(from string, to string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		asking, asked := self.islands[from], self.islands[to]
		asked.SetTagged(asking.ClientId(), true)
		defer asked.SetTagged(asking.ClientId(), false)
		if pairing, err := asking.Pairing().Start(ctx, asked.SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			return fmt.Errorf("a tagged client's offer answered %+v, %v", pairing, err)
		}
		pairings, err := asked.Pairing().Pairings(ctx)
		if err != nil {
			return err
		}
		for _, pairing := range pairings.Pairings {
			if pairing.PeerId == asking.SidecarId() {
				return fmt.Errorf("%s lists the tagged client's offer: %+v", to, pairing)
			}
		}
		return nil
	}
}

// name is on Pro: its own pairing calls answer STORAGE_REFUSED's error, it lists itself nowhere, and every form at
// its route answers 403 STORAGE_REFUSED.
func (self *fs148PairWorld) proRefused(name string, caller string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		pro := self.islands[name]
		pro.SetRefusal(sidecar.ErrIslandPairingRefused)
		if err := pro.Pairing().Open(); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			return fmt.Errorf("ur pair add on Pro: %v", err)
		}
		if _, err := pro.Pairing().Start(ctx, self.islands[caller].SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			return fmt.Errorf("ur pair add <device> on Pro: %v", err)
		}
		if _, err := pro.Pairing().Pairings(ctx); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			return fmt.Errorf("ur pair ls on Pro: %v", err)
		}
		if pro.Listed() {
			return errors.New("a Pro device listed itself for pairing")
		}
		for _, form := range []string{sidecar.IslandPairingFormOffer, sidecar.IslandPairingFormConfirm, sidecar.IslandPairingFormCancel, sidecar.IslandPairingFormUnpair, sidecar.IslandPairingFormReach} {
			status, body, err := self.request(ctx, caller, name, http.MethodPost, sidecar.StorageStorePairRoute, `{"form":"`+form+`"}`)
			if err != nil {
				return err
			}
			if status != http.StatusForbidden || !strings.Contains(string(body), sidecar.IslandPairingRefusalRefused) {
				return fmt.Errorf("the %s form on Pro: %d %s", form, status, body)
			}
		}
		return nil
	}
}

// A network store stands, as name reads it: its pairing with peer lists retired and every pairing call is refused;
// then the designation is taken back, so the schedule's unpairing runs on the island.
func (self *fs148PairWorld) retired(name string, peer string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[name]
		island.SetRetired(true)
		defer island.SetRetired(false)
		pairings, err := island.Pairing().Pairings(ctx)
		if err != nil {
			return err
		}
		if len(pairings.Pairings) != 1 || pairings.Pairings[0].State != sidecar.IslandPairingRetired || pairings.Pairings[0].PeerId != self.islands[peer].SidecarId() {
			return fmt.Errorf("%s's pairings with a network store: %+v", name, pairings.Pairings)
		}
		if err := island.Pairing().Unpair(ctx, self.islands[peer].SidecarId()); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			return fmt.Errorf("ur pair rm with a network store: %v", err)
		}
		if err := island.Pairing().Open(); !errors.Is(err, sidecar.ErrIslandPairingRefused) {
			return fmt.Errorf("ur pair add with a network store: %v", err)
		}
		return nil
	}
}

// `ur pair rm <device>` on from while to is away: from's log revokes to as unpaired, from refuses to at once, and its
// hand-off parks at its retry.
func (self *fs148PairWorld) unpairWhileAway(from string, to string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island, peer := self.islands[from], self.islands[to]
		peer.SetOffline(true)
		if err := island.Pairing().Unpair(ctx, peer.SidecarId()); err != nil {
			return fmt.Errorf("%s's ur pair rm %s: %w", from, to, err)
		}
		if _, standing, revoked := island.Admission(peer.SidecarId()); standing || !revoked {
			return fmt.Errorf("%s's log after its unpairing: standing %t, revoked %t", from, standing, revoked)
		}
		if !island.Pairing().PeerRefused(peer.SidecarId()) {
			return fmt.Errorf("%s does not refuse the device it unpaired", from)
		}
		if _, standing, _ := peer.Admission(island.SidecarId()); !standing || peer.Pairing().PeerRefused(island.SidecarId()) {
			return fmt.Errorf("%s, away, already ended its side", to)
		}
		return self.pairing.AwaitTimer(ctx, fs148RetryInterval)
	}
}

// to returns and from's retry lands: to verifies the revocation under from's key and refuses from at once, its own
// log unmoved until its person answers.
func (self *fs148PairWorld) handOffLands(from string, to string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island, peer := self.islands[from], self.islands[to]
		position := peer.LogPosition()
		peer.SetOffline(false)
		self.pairing.Advance(fs148RetryInterval)
		var listErr error
		if err := island.Pairing().Await(ctx, func() bool {
			pairings, err := island.Pairing().Pairings(ctx)
			if err != nil {
				listErr = err
				return true
			}
			for _, pairing := range pairings.Pairings {
				if pairing.PeerId == peer.SidecarId() {
					return !pairing.HandOffPending
				}
			}
			return false
		}); err != nil || listErr != nil {
			return fmt.Errorf("%s's hand-off never landed: %w", from, errors.Join(err, listErr))
		}
		if !peer.Pairing().PeerRefused(island.SidecarId()) {
			return fmt.Errorf("%s does not refuse the device that unpaired it", to)
		}
		if _, standing, _ := peer.Admission(island.SidecarId()); !standing || peer.LogPosition() != position {
			return fmt.Errorf("%s's log moved before its person answered", to)
		}
		return nil
	}
}

// to's person answers the unpairing: its own SidecarRevoke{unpaired} of from, with no hand-off back.
func (self *fs148PairWorld) answersUnpair(to string, from string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island, peer := self.islands[to], self.islands[from]
		if err := island.Pairing().Unpair(ctx, peer.SidecarId()); err != nil {
			return fmt.Errorf("%s's ur pair rm %s: %w", to, from, err)
		}
		if _, standing, revoked := island.Admission(peer.SidecarId()); standing || !revoked {
			return fmt.Errorf("%s's log after its answer: standing %t, revoked %t", to, standing, revoked)
		}
		pairings, err := island.Pairing().Pairings(ctx)
		if err != nil {
			return err
		}
		for _, pairing := range pairings.Pairings {
			if pairing.PeerId == peer.SidecarId() && (pairing.State != sidecar.IslandPairingEnded || pairing.HandOffPending || pairing.UnpairedByPeer) {
				return fmt.Errorf("%s's listing after its answer: %+v", to, pairing)
			}
		}
		return nil
	}
}

// A relay on the streams between a and b, which substitutes its own key for each end's.
func (self *fs148PairWorld) relay(a string, b string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		self.pairing.Substitute(self.islands[a], self.islands[b], bridge.TestSigningKey("fs148-relay").PublicKey())
		return nil
	}
}

// After every step: a standing bit-5 admission in an island's log names the admitted device's own identity key,
// never another's, and stands only where both persons confirmed a match; and no log holds any row of a device that
// paired with nothing.
func (self *fs148PairWorld) consent() Invariant {
	return NewInvariant("FS-148 a pairing admits only on both persons' match", func(ctx context.Context, oracle *Oracle) error {
		for name, island := range self.islands {
			for peerName, peer := range self.islands {
				if name == peerName {
					continue
				}
				keySha256, standing, _ := island.Admission(peer.SidecarId())
				if slices.Contains(self.unpaired, peerName) && keySha256 != ([bridge.SigningKeyHashSize]byte{}) {
					return fmt.Errorf("%s's log holds a row of %s, which paired with nothing", name, peerName)
				}
				if !standing {
					continue
				}
				if keySha256 != bridge.SigningKeyHash(peer.IdentityPublicKey()) {
					return fmt.Errorf("%s's log admits %s under a key that is not its own", name, peerName)
				}
				if !self.confirmed[name+" "+peerName] || !self.confirmed[peerName+" "+name] {
					return fmt.Errorf("%s's log admits %s with %s's match %t and %s's match %t", name, peerName,
						name, self.confirmed[name+" "+peerName], peerName, self.confirmed[peerName+" "+name])
				}
			}
		}
		return nil
	})
}

// D and E paired through the whole flow, a confirmation killed before its admission files on the way where killed.
func (self *fs148PairWorld) pairSteps(killed bool) []*Step {
	steps := []*Step{
		{Actor: "deviceD", Action: self.open("d")},
		{Actor: "deviceE", Action: self.open("e")},
		{Actor: "deviceD", Action: self.add("d", "e", sidecar.IslandPairingOffered)},
		{Actor: "deviceE", Action: self.add("e", "d", sidecar.IslandPairingConfirming)},
		{Actor: "check", Action: self.numbersAgree("d", "e", true)},
		// an offer nobody confirmed admits nothing
		{Actor: "check", Action: self.admitted("d", "e", false, 1)},
		{Actor: "deviceD", Action: self.answer("d", "e", true, sidecar.IslandPairingConfirming)},
		// nor does one person's match
		{Actor: "check", Action: self.admitted("d", "e", false, 1)},
	}
	if killed {
		steps = append(steps,
			// D dies holding its signed admission, which lived in its memory alone
			&Step{Actor: "deviceD", Action: self.kill("d")},
			&Step{Actor: "deviceE", Action: self.answerFails("e", "d")},
			&Step{Actor: "check", Action: self.admitted("d", "e", false, 1)},
			// and the pairing runs again
			&Step{Actor: "check", Action: self.closeWindows},
			&Step{Actor: "deviceD", Action: self.open("d")},
			&Step{Actor: "deviceE", Action: self.open("e")},
			&Step{Actor: "deviceD", Action: self.add("d", "e", sidecar.IslandPairingOffered)},
			&Step{Actor: "deviceE", Action: self.add("e", "d", sidecar.IslandPairingConfirming)},
			&Step{Actor: "check", Action: self.numbersAgree("d", "e", true)},
			&Step{Actor: "deviceD", Action: self.answer("d", "e", true, sidecar.IslandPairingConfirming)},
			&Step{Actor: "check", Action: self.admitted("d", "e", false, 1)},
		)
	}
	return append(steps,
		&Step{Actor: "deviceE", Action: self.answer("e", "d", true, sidecar.IslandPairingPaired)},
		&Step{Actor: "check", Action: self.admitted("d", "e", true, 2)},
	)
}

// What E's policy opens to D, for the reach answers: one route and one blinded name.
func (self *fs148PairWorld) policy(ctx context.Context, net *Net) error {
	self.islands["e"].SetReach(self.islands["d"].SidecarId(), []string{"192.0.2.0/24"},
		[]*sidecar.PairReachSocket{{Name: "app/db1", TokenPaths: [][]byte{bytes.Repeat([]byte{9}, 32)}}})
	return nil
}

// Compiles the reach the pairing route gave, using the asking island's verified log. The /32 and policy's subnet
// appear together on the peer's client only while the pairing stands.
func (self *fs148PairWorld) bridgeReach(from string, to string, routed bool) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island, peer := self.islands[from], self.islands[to]
		peerId := peer.SidecarId()
		reach, err := island.Pairing().Reach(ctx, peerId)
		if (routed && (err != nil || reach == nil)) || (!routed && !errors.Is(err, sidecar.ErrIslandPairingUnknown)) {
			return fmt.Errorf("bridge reach from %s to %s: %+v, %v", from, to, reach, err)
		}
		networkId := self.pairing.NetworkId()
		state, err := island.Service().ConfigSequencer().State(ctx, networkId)
		if err != nil {
			return err
		}
		view, err := sidecar.NewBridgeConfigView(state, nil, nil, nil, nil)
		if err != nil {
			return err
		}
		bindings := sidecar.NewBridgeBindingCache(time.Hour, 1)
		bindings.Record(&sidecar.BridgeBinding{SidecarId: peerId, ClientId: peer.ClientId(),
			IdentityPublicKey: peer.IdentityPublicKey(), Generation: 1}, net.Clock().Now())
		local := &sidecar.BridgeCompileLocal{SidecarId: island.SidecarId(), Community: true, Bindings: bindings.Snapshot(),
			PreviousBlock: &bridge.BridgeBlock{Ipv4Prefix: sidecar.CommunityBridgeBlock(networkId)}}
		if routed {
			local.PairedPeers = []*sidecar.BridgePairedPeer{sidecar.BridgePairedPeerOf(peerId, reach)}
		}
		compiled, err := sidecar.CompileBridgeState(view, local, nil)
		if err != nil {
			return err
		}
		rules := &bridge.BridgeRules{}
		if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
			return err
		}
		var linked []string
		for _, entry := range rules.GetEntries() {
			for _, link := range entry.GetLinks() {
				if !bytes.Equal(link.GetTargetSidecarId(), peerId.Bytes()) {
					continue
				}
				if !bytes.Equal(link.GetTargetClientId(), peer.ClientId().Bytes()) ||
					!bytes.Equal(link.GetTargetIdentityKeySha256(), sidecartest.SigningKeyHashOf(peer.IdentityPublicKey())) {
					return fmt.Errorf("%s's bridge linked %s to a different client or key", from, to)
				}
				var ipv4 [4]byte
				binary.BigEndian.PutUint32(ipv4[:], entry.GetPrefix().GetAddress())
				linked = append(linked, netip.PrefixFrom(netip.AddrFrom4(ipv4), int(entry.GetPrefix().GetLength())).String())
			}
		}
		var want []string
		if routed {
			want = []string{reach.Address + "/32", "192.0.2.0/24"}
			slices.Sort(want)
		}
		slices.Sort(linked)
		if !slices.Equal(linked, want) {
			return fmt.Errorf("%s's bridge links to %s are %v, want %v", from, to, linked, want)
		}
		return nil
	}
}

// See the file header.
func Fs148UnpairedIslandReachesNothing(net *Net) *Schedule {
	world := newFs148PairWorld()
	world.unpaired = []string{"u", "pro"}
	steps := []*Step{{Actor: "check", Action: world.start("d", "e", "u", "pro")}}
	steps = append(steps, world.pairSteps(true)...)
	steps = append(steps,
		&Step{Actor: "check", Action: world.policy},
		&Step{Actor: "deviceD", Action: world.reaches("d", "e", []string{"192.0.2.0/24"}, []string{"app/db1"})},
		&Step{Actor: "deviceD", Action: world.bridgeReach("d", "e", true)},
		&Step{Actor: "deviceE", Action: world.reaches("e", "d", []string{}, []string{})},
		// a bit-5 device at the other island's store
		&Step{Actor: "deviceD", Action: world.noOtherRoute("d", "e")},
		&Step{Actor: "deviceE", Action: world.noOtherRoute("e", "d")},
		// U, unpaired: no reach at either, no route, and pairing closed on D once its window ended
		&Step{Actor: "deviceU", Action: world.reachRefused("u", "d")},
		&Step{Actor: "deviceU", Action: world.reachRefused("u", "e")},
		&Step{Actor: "deviceU", Action: world.bridgeReach("u", "e", false)},
		&Step{Actor: "deviceU", Action: world.noOtherRoute("u", "d")},
		&Step{Actor: "check", Action: world.closeWindows},
		&Step{Actor: "deviceU", Action: world.open("u")},
		&Step{Actor: "deviceU", Action: world.addRefused("u", "d", sidecar.ErrIslandPairingClosed)},
		// a client api lists as tagged, with pairing open on both
		&Step{Actor: "deviceD", Action: world.open("d")},
		&Step{Actor: "deviceU", Action: world.taggedRefused("u", "d")},
		// Pro
		&Step{Actor: "devicePro", Action: world.proRefused("pro", "d")},
		// a network store's designation retires the pairing
		&Step{Actor: "deviceD", Action: world.retired("d", "e")},
		// unpairing ends both directions
		&Step{Actor: "deviceD", Action: world.unpairWhileAway("d", "e")},
		&Step{Actor: "deviceD", Action: world.handOffLands("d", "e")},
		&Step{Actor: "deviceE", Action: world.reachRefused("e", "d")},
		&Step{Actor: "deviceD", Action: world.reachRefused("d", "e")},
		&Step{Actor: "deviceD", Action: world.bridgeReach("d", "e", false)},
		&Step{Actor: "deviceE", Action: world.answersUnpair("e", "d")},
		&Step{Actor: "check", Action: world.admitted("d", "e", false, 3)},
		&Step{Actor: "deviceE", Action: world.reachRefused("e", "d")},
		&Step{Actor: "deviceD", Action: world.reachRefused("d", "e")},
	)
	return &Schedule{
		Id: "FS-148", Steps: steps, Check: []Invariant{world.consent()}, Tiers: []Tier{TierT2},
		Refuses: "an unpaired island's device at both islands' reach forms and store routes, a tagged client's offer, a Pro device's pairing, and each device's reach of the other once unpaired",
	}
}

// See the file header.
func Fs148PairedIslandsReach(net *Net) *Schedule {
	world := newFs148PairWorld()
	steps := []*Step{{Actor: "check", Action: world.start("d", "e", "u")}}
	steps = append(steps, world.pairSteps(false)...)
	steps = append(steps,
		&Step{Actor: "check", Action: world.policy},
		&Step{Actor: "deviceD", Action: world.reaches("d", "e", []string{"192.0.2.0/24"}, []string{"app/db1"})},
		&Step{Actor: "deviceD", Action: world.bridgeReach("d", "e", true)},
		&Step{Actor: "deviceE", Action: world.reaches("e", "d", []string{}, []string{})},
		// the refused act made legal: pairing is pairwise, so U pairs with D to reach it
		&Step{Actor: "check", Action: world.closeWindows},
		&Step{Actor: "deviceU", Action: world.open("u")},
		&Step{Actor: "deviceD", Action: world.open("d")},
		&Step{Actor: "deviceU", Action: world.add("u", "d", sidecar.IslandPairingOffered)},
		&Step{Actor: "deviceD", Action: world.add("d", "u", sidecar.IslandPairingConfirming)},
		&Step{Actor: "check", Action: world.numbersAgree("u", "d", true)},
		&Step{Actor: "deviceU", Action: world.answer("u", "d", true, sidecar.IslandPairingConfirming)},
		&Step{Actor: "deviceD", Action: world.answer("d", "u", true, sidecar.IslandPairingPaired)},
		&Step{Actor: "deviceU", Action: world.reaches("u", "d", []string{}, []string{})},
		&Step{Actor: "deviceD", Action: world.reaches("d", "u", []string{}, []string{})},
		// and D's pairing with E stands beside it
		&Step{Actor: "deviceD", Action: world.reaches("d", "e", []string{"192.0.2.0/24"}, []string{"app/db1"})},
	)
	return &Schedule{Id: "FS-148", Steps: steps, Check: []Invariant{world.consent()}, Tiers: []Tier{TierT2}}
}

// See the file header.
func Fs148SubstitutedKeyAdmitsNothing(net *Net) *Schedule {
	world := newFs148PairWorld()
	steps := []*Step{
		{Actor: "check", Action: world.start("d", "e")},
		{Actor: "relay", Action: world.relay("d", "e")},
		{Actor: "deviceD", Action: world.open("d")},
		{Actor: "deviceE", Action: world.open("e")},
		{Actor: "deviceD", Action: world.add("d", "e", sidecar.IslandPairingOffered)},
		{Actor: "deviceE", Action: world.add("e", "d", sidecar.IslandPairingConfirming)},
		{Actor: "check", Action: world.numbersAgree("d", "e", false)},
		// D's person does not compare; E's sees two numbers
		{Actor: "deviceD", Action: world.answer("d", "e", true, sidecar.IslandPairingConfirming)},
		{Actor: "deviceE", Action: world.answer("e", "d", false, "")},
		{Actor: "check", Action: world.admitted("d", "e", false, 1)},
		// the pairing is gone on both: a later match files nothing
		{Actor: "deviceD", Action: world.answerFails("d", "e")},
		{Actor: "check", Action: world.admitted("d", "e", false, 1)},
	}
	return &Schedule{
		Id: "FS-148 forged", Steps: steps, Check: []Invariant{world.consent()}, Tiers: []Tier{TierT2}, Forged: true,
		Refuses: "a pairing over a stream whose key a relay substituted: two numbers, cancelled on both, nothing admitted",
	}
}

// See the file header.
func Fs148HonestKeysPair(net *Net) *Schedule {
	world := newFs148PairWorld()
	steps := []*Step{{Actor: "check", Action: world.start("d", "e")}}
	steps = append(steps, world.pairSteps(false)...)
	steps = append(steps,
		&Step{Actor: "deviceD", Action: world.reaches("d", "e", []string{}, []string{})},
		&Step{Actor: "deviceE", Action: world.reaches("e", "d", []string{}, []string{})},
	)
	return &Schedule{Id: "FS-148 forged", Steps: steps, Check: []Invariant{world.consent()}, Tiers: []Tier{TierT2}}
}
