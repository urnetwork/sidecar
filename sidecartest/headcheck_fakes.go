// §6.4's HeadCheck sources in memory (the root's rpc_headcheck_sources.go), so PROTO-M2-03's transport
// and every HeadCheck schedule run before TEAM-M2-10, KEYS-M2-23, EVS1-M2-23 and CORE-M2-01 land them
// for real.
//
// FakeHeadCheckApi is one network's authorization log as api holds it: TICK entries chained by
// bridge.AuthChainDigest, which it can withhold from any device past a position, as a server that
// splits its readers does, and fork after a position, as one that serves two histories does. Each
// device's FakeHeadCheckAuth keeps its own verbatim entries and digests, fetches from an api, serves a
// HeadCheckProof from its newest entries within its retain bytes (ProtocolSettings.HeadCheckMaxProofByteCount, 1 MiB, on every
// sidecar, phones included, as §7.9's retain row has it) and checks a peer's proof by its chain.
// FakeHeadCheckHeads holds a device's generation, epoch and ref pins with what the store holds past
// them, and FakeHeadCheckPeers its view of who is admitted, revoked, parked or suspended.
//
// What the fakes do not keep: signatures, since a fake log holds only ticks, which are unsigned, so a
// proof is checked by its chain alone (ConfigClient's VerifyAuthProof checks §7.9's verify row); bases
// and their rows; §7.9's precedence rule, as HoldVeto only records what it is handed; and the real
// sources' forward reads, which FakeHeadCheckHeads answers from what a test sets as the store's truth.
//
// On Community the log is a store's, its holder's sequencer answering every read (D-PROTO-23), and a holder
// that lies is FS-140's: FakeHeadCheckHolder is such a holder H, a real ConfigSequencer core twice over, the
// admission world's network (AdmissionNet) starting on it, every append landing on both cores until H lies and
// sequences each alone. Each device of the store reads through H's log routes as its stream's caller, over the
// core and through the position its FakeHeadCheckHolderView shows it, with TEAM-M2-10's ConfigClient
// (AdmissionNet.StoreFollower) as the auth source its HeadCheck compares, set in a HeadCheckAuthSlot so a device
// attaches before its follower is made and compares the one it restarted with. HeadCheckNet.OtherStores says which
// two devices are of two current stores, whose auth pins name two logs (D-PROTO-26), as FI-10's oracle reads them.
//
// Safe for concurrent use. A device's fake never holds its lock while it calls its api.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a fake's fetch or forward read refuses with when what it was served does not chain onto what it
// holds: the fork a real source refuses and reports.
var ErrFakeHeadCheckFork = errors.New("fake head check source: served a fork")

// One network's authorization log as api holds it.
type FakeHeadCheckApi struct {
	networkId sidecar.Id
	// what distinguishes this history's ticks from another's after a fork
	branch string

	stateLock sync.Mutex
	// entry n at index n-1, verbatim
	entries [][]byte
	// A_n at index n, A_0 the network's genesis digest
	chains [][]byte
	// for each device api withholds from, the last position it serves it
	withheldAfter map[sidecar.Id]uint64
}

// A log holding only its genesis, whose digest is synthetic and fixed by the network id.
func NewFakeHeadCheckApi(networkId sidecar.Id) *FakeHeadCheckApi {
	genesis := sha256.Sum256(append([]byte("urnetwork-sidecar-test/head-check-genesis/"), networkId.Bytes()...))
	return &FakeHeadCheckApi{
		networkId:     networkId,
		branch:        "main",
		chains:        [][]byte{genesis[:]},
		withheldAfter: map[sidecar.Id]uint64{},
	}
}

// The network.
func (self *FakeHeadCheckApi) NetworkId() sidecar.Id {
	return self.networkId
}

// Sequences count ticks and answers the new tip.
func (self *FakeHeadCheckApi) Append(count int) *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for range count {
		n := uint64(len(self.entries) + 1)
		prevChain := self.chains[n-1]
		body := fmt.Appendf(nil, "fake tick %s %d", self.branch, n)
		chain, err := bridge.AuthChainDigest(n, prevChain, bridge.AuthEntryKindTick, int64(n), body)
		if err != nil {
			panic(err)
		}
		entry := &bridge.AuthEntry{
			NetworkId: self.networkId.Bytes(),
			N:         n,
			PrevChain: bytes.Clone(prevChain),
			Kind:      bridge.AuthEntryKindTick,
			TimeMs:    int64(n),
			Body:      body,
		}
		entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
		if err != nil {
			panic(err)
		}
		self.entries = append(self.entries, entryBytes)
		self.chains = append(self.chains, chain[:])
	}
	return self.pinWithLock(uint64(len(self.entries)))
}

// (version, A_version) as api holds it, nil past its tip.
func (self *FakeHeadCheckApi) Pin(version uint64) *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pinWithLock(version)
}

// The pin at version, nil past the tip.
func (self *FakeHeadCheckApi) pinWithLock(version uint64) *bridge.AuthPin {
	if uint64(len(self.entries)) < version {
		return nil
	}
	return &bridge.AuthPin{Version: version, Chain: bytes.Clone(self.chains[version])}
}

// The newest pin.
func (self *FakeHeadCheckApi) Tip() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pinWithLock(uint64(len(self.entries)))
}

// From now on serves the device nothing past position after, until Serve.
func (self *FakeHeadCheckApi) Withhold(sidecarId sidecar.Id, after uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.withheldAfter[sidecarId] = after
}

// Ends Withhold for the device.
func (self *FakeHeadCheckApi) Serve(sidecarId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.withheldAfter, sidecarId)
}

// A second history sharing this one's entries through position at and diverging after it, as a server
// serving two views would. Withholding does not carry over.
func (self *FakeHeadCheckApi) Fork(at uint64, branch string) *FakeHeadCheckApi {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at = min(at, uint64(len(self.entries)))
	fork := &FakeHeadCheckApi{
		networkId:     self.networkId,
		branch:        branch,
		withheldAfter: map[sidecar.Id]uint64{},
	}
	for _, entryBytes := range self.entries[:at] {
		fork.entries = append(fork.entries, bytes.Clone(entryBytes))
	}
	for _, chain := range self.chains[:at+1] {
		fork.chains = append(fork.chains, bytes.Clone(chain))
	}
	return fork
}

// The entries after position after that api serves sidecarId, verbatim: through its tip, or through
// where it withholds.
func (self *FakeHeadCheckApi) entriesFor(sidecarId sidecar.Id, after uint64) [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	through := uint64(len(self.entries))
	if withheldAfter, withheld := self.withheldAfter[sidecarId]; withheld {
		through = min(through, withheldAfter)
	}
	entries := [][]byte{}
	for n := after + 1; n <= through; n += 1 {
		entries = append(entries, bytes.Clone(self.entries[n-1]))
	}
	return entries
}

// Every entry through version, verbatim, whatever api withholds: what a holder that saw them before a
// split keeps.
func (self *FakeHeadCheckApi) entriesThrough(version uint64) [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := [][]byte{}
	for n := uint64(1); n <= min(version, uint64(len(self.entries))); n += 1 {
		entries = append(entries, bytes.Clone(self.entries[n-1]))
	}
	return entries
}

// One device's view of the authorization log: a sidecar.HeadCheckAuthSource.
type FakeHeadCheckAuth struct {
	sidecarId sidecar.Id
	api       *FakeHeadCheckApi

	stateLock sync.Mutex
	// the position before the first entry kept
	keptFrom uint64
	// entry keptFrom+1 at index 0, through the pin
	entries [][]byte
	// A_k for each k from keptFrom through the pin
	chains map[uint64][]byte
	pin    *bridge.AuthPin
	// the newest entries' bytes a proof serves from
	retainByteCount int
	vetoes          [][]byte
	heldVetoes      [][]byte
	// the pin's version as it moves, which a test waits on (AwaitPin)
	pinVersion *sidecar.MonitorValue[uint64]
}

// A device at api's genesis, keeping every entry it applies, serving proofs from its newest
// ProtocolSettings.HeadCheckMaxProofByteCount of them.
func NewFakeHeadCheckAuth(sidecarId sidecar.Id, api *FakeHeadCheckApi) *FakeHeadCheckAuth {
	genesis := api.Pin(0)
	return &FakeHeadCheckAuth{
		sidecarId:       sidecarId,
		api:             api,
		chains:          map[uint64][]byte{0: genesis.GetChain()},
		pin:             genesis,
		retainByteCount: sidecar.DefaultSidecarProtocolSettings().HeadCheckMaxProofByteCount,
		pinVersion:      sidecar.NewMonitorValue[uint64](0),
	}
}

// Waits until the pin reaches version, as a fetch HeadCheck runs in the background moves it, or ctx ends.
func (self *FakeHeadCheckAuth) AwaitPin(ctx context.Context, version uint64) error {
	for {
		current, changed := self.pinVersion.Get()
		if version <= current {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("pin at %d, not %d: %w", current, version, ctx.Err())
		}
	}
}

// What its proofs serve from: fewer bytes model a holder whose kept entries reach back less far.
func (self *FakeHeadCheckAuth) SetRetainByteCount(retainByteCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.retainByteCount = retainByteCount
}

// Applies entries after the pin from api, through version, whatever api withholds: a device that saw
// them before a split.
func (self *FakeHeadCheckAuth) ReachFromApi(version uint64) error {
	pin := self.Pin()
	entries := self.api.entriesThrough(version)
	if uint64(len(entries)) <= pin.GetVersion() {
		return nil
	}
	return self.apply(pin, entries[pin.GetVersion():])
}

// Drops the entries and digests before position keptFrom, as a device whose retention point moved.
func (self *FakeHeadCheckAuth) Forget(keptFrom uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if keptFrom <= self.keptFrom || self.pin.GetVersion() < keptFrom {
		return
	}
	self.entries = self.entries[keptFrom-self.keptFrom:]
	for k := self.keptFrom; k < keptFrom; k += 1 {
		delete(self.chains, k)
	}
	self.keptFrom = keptFrom
}

// Applies entries onto pin, refusing at the first that does not chain onto it. pin is what the caller
// read; a pin that moved meanwhile applies only what still follows it.
func (self *FakeHeadCheckAuth) apply(pin *bridge.AuthPin, entries [][]byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entryBytes := range entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return err
		}
		if entry.GetN() <= self.pin.GetVersion() {
			continue
		}
		if entry.GetN() != self.pin.GetVersion()+1 || !bytes.Equal(entry.GetPrevChain(), self.pin.GetChain()) {
			return ErrFakeHeadCheckFork
		}
		chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			return err
		}
		self.entries = append(self.entries, bytes.Clone(entryBytes))
		self.chains[entry.GetN()] = chain[:]
		self.pin = &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
		self.pinVersion.Set(entry.GetN())
	}
	return nil
}

// The vetoes its HeadCheck carries.
func (self *FakeHeadCheckAuth) SetVetoes(vetoes [][]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vetoes = slices.Clone(vetoes)
}

// What HoldVeto was handed, in order.
func (self *FakeHeadCheckAuth) HeldVetoes() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.heldVetoes)
}

// A copy of the pin.
func (self *FakeHeadCheckAuth) Pin() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return proto.CloneOf(self.pin)
}

// A kept digest.
func (self *FakeHeadCheckAuth) ChainAt(version uint64) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	chain, kept := self.chains[version]
	return bytes.Clone(chain), kept
}

// The vetoes set.
func (self *FakeHeadCheckAuth) Vetoes() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.vetoes)
}

// Applies what api serves this device after its pin, its whole tip unless it withholds. A history that
// does not chain onto the pin answers ErrFakeHeadCheckFork, having applied what did.
func (self *FakeHeadCheckAuth) FetchAuth(ctx context.Context, through *bridge.AuthPin) error {
	pin := self.Pin()
	return self.apply(pin, self.api.entriesFor(self.sidecarId, pin.GetVersion()))
}

// Checks that entries chain from the pin to through, and applies nothing.
func (self *FakeHeadCheckAuth) VerifyAuthProof(ctx context.Context, entries [][]byte, through *bridge.AuthPin) error {
	at := self.Pin()
	for _, entryBytes := range entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return fmt.Errorf("%w: %w", sidecar.ErrHeadCheckProofInvalid, err)
		}
		if !bytes.Equal(entry.GetNetworkId(), self.api.networkId.Bytes()) || entry.GetN() != at.GetVersion()+1 ||
			!bytes.Equal(entry.GetPrevChain(), at.GetChain()) {
			return sidecar.ErrHeadCheckProofInvalid
		}
		chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			return fmt.Errorf("%w: %w", sidecar.ErrHeadCheckProofInvalid, err)
		}
		at = &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
	}
	if at.GetVersion() != through.GetVersion() || !bytes.Equal(at.GetChain(), through.GetChain()) {
		return sidecar.ErrHeadCheckProofInvalid
	}
	return nil
}

// The entries after position after through the pin, if they lie within its newest retain bytes;
// ErrHeadCheckProofNotFound if its kept entries do not reach back that far within them.
func (self *FakeHeadCheckAuth) AuthProof(after uint64) ([][]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pin.GetVersion() <= after {
		return [][]byte{}, nil
	}
	if after < self.keptFrom {
		return nil, sidecar.ErrHeadCheckProofNotFound
	}
	entries := self.entries[after-self.keptFrom:]
	byteCount := 0
	for _, entryBytes := range entries {
		byteCount += len(entryBytes)
	}
	if self.retainByteCount < byteCount {
		return nil, sidecar.ErrHeadCheckProofNotFound
	}
	proof := make([][]byte, 0, len(entries))
	for _, entryBytes := range entries {
		proof = append(proof, bytes.Clone(entryBytes))
	}
	return proof, nil
}

// Records the veto; an empty one is refused.
func (self *FakeHeadCheckAuth) HoldVeto(ctx context.Context, signedVeto []byte) error {
	if len(signedVeto) == 0 {
		return errors.New("fake head check source: empty veto")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.heldVetoes = append(self.heldVetoes, bytes.Clone(signedVeto))
	return nil
}

// One device's generation, epoch and ref pins, with what the store holds past them for its forward
// reads: a sidecar.HeadCheckGenSource, HeadCheckGroupSource and HeadCheckRefSource. Every pin is shared
// with every peer.
type FakeHeadCheckHeads struct {
	stateLock sync.Mutex
	gens      map[sidecar.Id]*protocol.GenHead
	groups    map[sidecar.Id]*protocol.GroupHead
	refs      map[[2]sidecar.Id]sidecar.HeadCheckRef
	// what gen/ and the refs' statements hold, by group and generation, and by ref and version
	storeGens map[sidecar.Id]map[uint64]*protocol.GenHead
	storeRefs map[[2]sidecar.Id]map[uint64]*protocol.RefHead
}

// No pins.
func NewFakeHeadCheckHeads() *FakeHeadCheckHeads {
	return &FakeHeadCheckHeads{
		gens:      map[sidecar.Id]*protocol.GenHead{},
		groups:    map[sidecar.Id]*protocol.GroupHead{},
		refs:      map[[2]sidecar.Id]sidecar.HeadCheckRef{},
		storeGens: map[sidecar.Id]map[uint64]*protocol.GenHead{},
		storeRefs: map[[2]sidecar.Id]map[uint64]*protocol.RefHead{},
	}
}

// Pins a generation, replacing the group's pin.
func (self *FakeHeadCheckHeads) SetGen(gen *protocol.GenHead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.gens[sidecar.Id(gen.GetGroupId())] = proto.CloneOf(gen)
}

// Pins an epoch, replacing the group's pin.
func (self *FakeHeadCheckHeads) SetGroup(group *protocol.GroupHead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.groups[sidecar.Id(group.GetGroupId())] = proto.CloneOf(group)
}

// Pins a ref, whose repo seals under groupId, replacing the ref's pin.
func (self *FakeHeadCheckHeads) SetRef(ref *protocol.RefHead, groupId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refs[[2]sidecar.Id{sidecar.Id(ref.GetRepoId()), sidecar.Id(ref.GetRefId())}] = sidecar.HeadCheckRef{Head: proto.CloneOf(ref), GroupId: groupId}
}

// What gen/ holds at gen's generation, which a forward read compares.
func (self *FakeHeadCheckHeads) StoreGen(gen *protocol.GenHead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	groupId := sidecar.Id(gen.GetGroupId())
	if self.storeGens[groupId] == nil {
		self.storeGens[groupId] = map[uint64]*protocol.GenHead{}
	}
	self.storeGens[groupId][gen.GetGeneration()] = proto.CloneOf(gen)
}

// What the ref's statements come to at ref's version, which a forward read compares.
func (self *FakeHeadCheckHeads) StoreRef(ref *protocol.RefHead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refKey := [2]sidecar.Id{sidecar.Id(ref.GetRepoId()), sidecar.Id(ref.GetRefId())}
	if self.storeRefs[refKey] == nil {
		self.storeRefs[refKey] = map[uint64]*protocol.RefHead{}
	}
	self.storeRefs[refKey][ref.GetVersion()] = proto.CloneOf(ref)
}

// Every generation pin, by group id.
func (self *FakeHeadCheckHeads) GenHeads(peerSidecarId sidecar.Id) []*protocol.GenHead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gens := []*protocol.GenHead{}
	for _, gen := range self.gens {
		gens = append(gens, proto.CloneOf(gen))
	}
	slices.SortFunc(gens, func(a *protocol.GenHead, b *protocol.GenHead) int {
		return bytes.Compare(a.GetGroupId(), b.GetGroupId())
	})
	return gens
}

// One generation pin.
func (self *FakeHeadCheckHeads) GenHead(groupId sidecar.Id) (*protocol.GenHead, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gen, held := self.gens[groupId]
	if !held {
		return nil, false
	}
	return proto.CloneOf(gen), true
}

// Reached, and pinned, when the store holds through's commitment at its generation; forked when it
// holds another; unserved when it holds none.
func (self *FakeHeadCheckHeads) CatchUpGen(ctx context.Context, through *protocol.GenHead) (sidecar.HeadCheckCatchUp, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stored, served := self.storeGens[sidecar.Id(through.GetGroupId())][through.GetGeneration()]
	switch {
	case !served:
		return sidecar.HeadCheckCatchUpUnserved, nil
	case !bytes.Equal(stored.GetCommitment(), through.GetCommitment()):
		return sidecar.HeadCheckCatchUpForked, nil
	}
	self.gens[sidecar.Id(through.GetGroupId())] = proto.CloneOf(stored)
	return sidecar.HeadCheckCaughtUp, nil
}

// Every epoch pin, by group id.
func (self *FakeHeadCheckHeads) GroupHeads(peerSidecarId sidecar.Id) []*protocol.GroupHead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	groups := []*protocol.GroupHead{}
	for _, group := range self.groups {
		groups = append(groups, proto.CloneOf(group))
	}
	slices.SortFunc(groups, func(a *protocol.GroupHead, b *protocol.GroupHead) int {
		return bytes.Compare(a.GetGroupId(), b.GetGroupId())
	})
	return groups
}

// One epoch pin.
func (self *FakeHeadCheckHeads) GroupHead(groupId sidecar.Id) (*protocol.GroupHead, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	group, held := self.groups[groupId]
	if !held {
		return nil, false
	}
	return proto.CloneOf(group), true
}

// Every ref pin, by repo and ref id.
func (self *FakeHeadCheckHeads) RefHeads(peerSidecarId sidecar.Id) []*protocol.RefHead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refs := []*protocol.RefHead{}
	for _, ref := range self.refs {
		refs = append(refs, proto.CloneOf(ref.Head))
	}
	slices.SortFunc(refs, func(a *protocol.RefHead, b *protocol.RefHead) int {
		return bytes.Compare(append(slices.Clone(a.GetRepoId()), a.GetRefId()...), append(slices.Clone(b.GetRepoId()), b.GetRefId()...))
	})
	return refs
}

// One ref pin.
func (self *FakeHeadCheckHeads) RefHead(repoId sidecar.Id, refId sidecar.Id) (sidecar.HeadCheckRef, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ref, held := self.refs[[2]sidecar.Id{repoId, refId}]
	if !held {
		return sidecar.HeadCheckRef{}, false
	}
	return sidecar.HeadCheckRef{Head: proto.CloneOf(ref.Head), GroupId: ref.GroupId}, true
}

// The fixture shares a generation with each participant.
func (self *FakeHeadCheckHeads) sharesGen(peerSidecarId sidecar.Id, groupId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.gens[groupId] != nil || self.groups[groupId] != nil
}

// Each repo the fixture holds a ref for is shared by its participants.
func (self *FakeHeadCheckHeads) sharesRepo(peerSidecarId sidecar.Id, repoId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for ref := range self.refs {
		if ref[0] == repoId {
			return true
		}
	}
	return false
}

// As CatchUpGen, for a ref's chain at through's version.
func (self *FakeHeadCheckHeads) CatchUpRef(ctx context.Context, through *protocol.RefHead) (sidecar.HeadCheckCatchUp, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refKey := [2]sidecar.Id{sidecar.Id(through.GetRepoId()), sidecar.Id(through.GetRefId())}
	stored, served := self.storeRefs[refKey][through.GetVersion()]
	switch {
	case !served:
		return sidecar.HeadCheckCatchUpUnserved, nil
	case !bytes.Equal(stored.GetChain(), through.GetChain()):
		return sidecar.HeadCheckCatchUpForked, nil
	}
	if ref, held := self.refs[refKey]; held {
		self.refs[refKey] = sidecar.HeadCheckRef{Head: proto.CloneOf(stored), GroupId: ref.GroupId}
	}
	return sidecar.HeadCheckCaughtUp, nil
}

// One device's view of who stands: a sidecar.HeadCheckPeerState.
type FakeHeadCheckPeers struct {
	stateLock sync.Mutex
	peers     map[sidecar.Id]sidecar.HeadCheckPeer
}

// No one admitted.
func NewFakeHeadCheckPeers() *FakeHeadCheckPeers {
	return &FakeHeadCheckPeers{peers: map[sidecar.Id]sidecar.HeadCheckPeer{}}
}

// Admits each, standing.
func (self *FakeHeadCheckPeers) Admit(sidecarIds ...sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, sidecarId := range sidecarIds {
		self.peers[sidecarId] = sidecar.HeadCheckPeer{Admitted: true}
	}
}

// Sets how the state holds the sidecar.
func (self *FakeHeadCheckPeers) Set(sidecarId sidecar.Id, peer sidecar.HeadCheckPeer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peers[sidecarId] = peer
}

// The peer as set, or one no admission names.
func (self *FakeHeadCheckPeers) HeadCheckPeer(sidecarId sidecar.Id) sidecar.HeadCheckPeer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.peers[sidecarId]
}

// One device's sources, together.
type FakeHeadCheckDevice struct {
	Auth  *FakeHeadCheckAuth
	Heads *FakeHeadCheckHeads
	Peers *FakeHeadCheckPeers
}

// A device at api's genesis with no other pins and no one admitted.
func NewFakeHeadCheckDevice(sidecarId sidecar.Id, api *FakeHeadCheckApi) *FakeHeadCheckDevice {
	return &FakeHeadCheckDevice{
		Auth:  NewFakeHeadCheckAuth(sidecarId, api),
		Heads: NewFakeHeadCheckHeads(),
		Peers: NewFakeHeadCheckPeers(),
	}
}

// The device's HeadCheck sources and shared read scope.
func (self *FakeHeadCheckDevice) Sources() *sidecar.HeadCheckSources {
	return &sidecar.HeadCheckSources{
		Auth: self.Auth, Gens: self.Heads, Groups: self.Heads, Refs: self.Heads, Peers: self.Peers,
		SharesGen: self.Heads.sharesGen, SharesRepo: self.Heads.sharesRepo,
	}
}

var (
	_ sidecar.HeadCheckAuthSource  = (*FakeHeadCheckAuth)(nil)
	_ sidecar.HeadCheckGenSource   = (*FakeHeadCheckHeads)(nil)
	_ sidecar.HeadCheckGroupSource = (*FakeHeadCheckHeads)(nil)
	_ sidecar.HeadCheckRefSource   = (*FakeHeadCheckHeads)(nil)
	_ sidecar.HeadCheckPeerState   = (*FakeHeadCheckPeers)(nil)
)

// What a split holder answers an append that would land on both cores.
var errFakeHeadCheckHolderSplit = errors.New("fake head check holder: its cores have parted, and each takes its own appends")

// FS-140's lying holder H of a Community store (D-PROTO-23): its log sequenced by two ConfigSequencer cores, each
// over a cluster of its own on one clock. Until Split each append lands on both, which must answer it alike, so the
// cores hold one history; after it H sequences on one core at a time (AppendStatementTo), and each device reads the
// core its view shows it, so H shows two devices different entries at one position. As an AdmissionApi it starts the
// admission world's network, its reads core 0's.
type FakeHeadCheckHolder struct {
	cores [2]ConfigSequencerAdmission

	// holds an append to both cores whole, so two appends never interleave across them
	appendLock sync.Mutex
	stateLock  sync.Mutex
	split      bool
}

// A holder whose core 0 is over cluster and core 1 over a cluster of its own, both on clock.
func NewFakeHeadCheckHolder(clock Clock, cluster sidecar.BlobCluster) (*FakeHeadCheckHolder, error) {
	second, err := NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		return nil, err
	}
	return &FakeHeadCheckHolder{cores: [2]ConfigSequencerAdmission{
		{Core: NewConfigLogFixtureSequencer(clock, cluster, &ConfigLogMemoryControl{}, nil)},
		{Core: NewConfigLogFixtureSequencer(clock, second, &ConfigLogMemoryControl{}, nil)},
	}}, nil
}

// From now on H sequences on one core at a time, and an append to both is refused.
func (self *FakeHeadCheckHolder) Split() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.split = true
}

// Lands one append on both cores, which must answer it alike: the pin both give, or the first's refusal.
func (self *FakeHeadCheckHolder) both(append func(core ConfigSequencerAdmission) (*bridge.AuthPin, error)) (*bridge.AuthPin, error) {
	self.appendLock.Lock()
	defer self.appendLock.Unlock()
	split := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.split
	}()
	if split {
		return nil, errFakeHeadCheckHolderSplit
	}
	pin, err := append(self.cores[0])
	otherPin, otherErr := append(self.cores[1])
	if (err == nil) != (otherErr == nil) || (err == nil && !proto.Equal(pin, otherPin)) {
		return nil, fmt.Errorf("fake head check holder: its cores parted at one append: %v (%v) and %v (%v)", pin, err, otherPin, otherErr)
	}
	return pin, err
}

// §7.9's statement row, on both cores.
func (self *FakeHeadCheckHolder) AppendStatement(ctx context.Context, networkId sidecar.Id, signed []byte) (*bridge.AuthPin, error) {
	return self.both(func(core ConfigSequencerAdmission) (*bridge.AuthPin, error) {
		return core.AppendStatement(ctx, networkId, signed)
	})
}

// §7.9's base row, on both cores.
func (self *FakeHeadCheckHolder) AppendBase(ctx context.Context, networkId sidecar.Id, signedHeader []byte, rows []byte, genesis []byte, configPushes [][]byte) (*bridge.AuthPin, error) {
	return self.both(func(core ConfigSequencerAdmission) (*bridge.AuthPin, error) {
		return core.AppendBase(ctx, networkId, signedHeader, rows, genesis, configPushes)
	})
}

// §7.9's tick row, on both cores.
func (self *FakeHeadCheckHolder) AppendTick(ctx context.Context, networkId sidecar.Id, tick *bridge.ApiTick) (*bridge.AuthPin, error) {
	return self.both(func(core ConfigSequencerAdmission) (*bridge.AuthPin, error) {
		return core.AppendTick(ctx, networkId, tick)
	})
}

// Core 0's page after after.
func (self *FakeHeadCheckHolder) ReadConfigProjection(ctx context.Context, networkId sidecar.Id, after uint64) (*sidecar.ConfigProjection, error) {
	return self.cores[0].ReadConfigProjection(ctx, networkId, after)
}

// Refused: H's cores verify every append.
func (self *FakeHeadCheckHolder) SequenceAnyway(ctx context.Context, networkId sidecar.Id, kind uint32, body []byte) (*bridge.AuthPin, error) {
	return self.cores[0].SequenceAnyway(ctx, networkId, kind, body)
}

// H sequences signed on core alone, once Split: what it shows the devices reading that core, and no other.
func (self *FakeHeadCheckHolder) AppendStatementTo(ctx context.Context, networkId sidecar.Id, core int, signed []byte) (*bridge.AuthPin, error) {
	self.appendLock.Lock()
	defer self.appendLock.Unlock()
	split := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.split
	}()
	if !split {
		return nil, errors.New("fake head check holder: one core takes an append alone only once they have parted")
	}
	return self.cores[core].AppendStatement(ctx, networkId, signed)
}

// What H shows one device of networkId's store through its log routes, as caller, the identity the device's
// stream proved or H's own sidecar in process: core's log, all of it, until the view says otherwise.
func (self *FakeHeadCheckHolder) View(networkId sidecar.Id, caller sidecar.ConfigLogCaller, core int) *FakeHeadCheckHolderView {
	caller.IdentityPublicKey = bytes.Clone(caller.IdentityPublicKey)
	return &FakeHeadCheckHolderView{
		caller: caller,
		routes: [2]*sidecar.ConfigLogRoutes{
			sidecar.NewConfigLogRoutes(self.cores[0].Core, networkId, nil),
			sidecar.NewConfigLogRoutes(self.cores[1].Core, networkId, nil),
		},
		core: core,
	}
}

var _ AdmissionApi = (*FakeHeadCheckHolder)(nil)

// One device's GET /network/config/projection on a FakeHeadCheckHolder's log routes: the core H shows it, read as
// its caller, all of it or only through the position H serves it, as H withholding past the device's pin, or
// rolling it back below, serves it. A sidecar.ConfigProjectionReader, which a ConfigClient follows.
type FakeHeadCheckHolderView struct {
	caller sidecar.ConfigLogCaller
	routes [2]*sidecar.ConfigLogRoutes

	stateLock sync.Mutex
	core      int
	// the last position H serves the device, which serves it all when unset
	through    uint64
	throughSet bool
}

// From now on H shows the device core's log.
func (self *FakeHeadCheckHolderView) Show(core int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.core = core
}

// From now on H serves the device nothing past position through: withholding at its pin, a rollback below it.
func (self *FakeHeadCheckHolderView) ServeThrough(through uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.through = through
	self.throughSet = true
}

// Ends ServeThrough: H serves the device the whole log again.
func (self *FakeHeadCheckHolderView) ServeAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.through = 0
	self.throughSet = false
}

// The routes' page after after, cut past the position H serves through, whose tip is then its last entry's, or on a page
// left with none the entry's H's log ends at, as a holder names it (ConfigSequencer.Read).
func (self *FakeHeadCheckHolderView) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	routes, through, throughSet := func() (*sidecar.ConfigLogRoutes, uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.routes[self.core], self.through, self.throughSet
	}()
	projection, err := routes.ReadConfigProjection(ctx, self.caller, after)
	if err != nil || !throughSet {
		return projection, err
	}
	for i, entryBytes := range projection.Entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return nil, err
		}
		if through < entry.GetN() {
			projection.Entries = projection.Entries[:i]
			projection.More = false
			break
		}
	}
	projection.Tip = nil
	if count := len(projection.Entries); 0 < count {
		last := &bridge.AuthEntry{}
		if err := proto.Unmarshal(projection.Entries[count-1], last); err != nil {
			return nil, err
		}
		chain, err := bridge.AuthChainDigest(last.GetN(), last.GetPrevChain(), last.GetKind(), last.GetTimeMs(), last.GetBody())
		if err != nil {
			return nil, err
		}
		projection.Tip = &bridge.AuthPin{Version: last.GetN(), Chain: bytes.Clone(chain[:])}
	} else if end := min(after, through); 0 < end {
		// the page from before the entry there is cut to it, and names it
		held, err := self.ReadConfigProjection(ctx, end-1)
		if err != nil {
			return nil, err
		}
		projection.Tip = held.Tip
	}
	return projection, nil
}

var _ sidecar.ConfigProjectionReader = (*FakeHeadCheckHolderView)(nil)

// A device follower of the admission world's network reading projection: TEAM-M2-10's ConfigClient on the world's
// clock, context, config heads and log settings, keeping its log in store (§5.9's authlog/, nil keeping nothing),
// with a phone's retention, its pin and as much of its newest entries and bases' rows as fit in retainedByteCount. What a device of a Community store follows through its
// holder's log routes (D-PROTO-23), its HeadCheck's auth source, the events it raises going to emit. It has read nothing
// yet; it ends at Close or with the world.
func (self *AdmissionNet) StoreFollower(projection sidecar.ConfigProjectionReader, store sidecar.SidecarStore, retainedByteCount int, emit sidecar.SidecarEventFunction) (*sidecar.ConfigClient, error) {
	clientSettings := sidecar.DefaultConfigClientSettings()
	clientSettings.RetainedEntryByteCount = retainedByteCount
	clientSettings.Log = sidecar.NewNoopLogger()
	clientSettings.LogSettings = self.logSettings()
	return sidecar.NewConfigClient(self.ctx, &sidecar.ConfigClientArgs{
		NetworkId:    self.networkId,
		GenesisChain: self.genesisChain,
		Projection:   projection,
		Heads:        self.heads,
		Store:        store,
		Clock:        self.clock,
		Settings:     clientSettings,
		Emit:         emit,
	})
}

// What an empty HeadCheckAuthSlot answers a fetch or a veto with.
var errHeadCheckAuthSlotEmpty = errors.New("head check auth slot: no source set")

// A HeadCheck auth source standing for the one set last: a device's HeadCheck attaches before its follower is made,
// and compares the follower it restarted with once that is set. Empty, it holds no state, as a device that verified
// none: no pin, no kept digest, no proof, and fetches and vetoes refused.
type HeadCheckAuthSlot struct {
	stateLock sync.Mutex
	source    sidecar.HeadCheckAuthSource
}

// An empty slot.
func NewHeadCheckAuthSlot() *HeadCheckAuthSlot {
	return &HeadCheckAuthSlot{}
}

// From now on the slot stands for source.
func (self *HeadCheckAuthSlot) Set(source sidecar.HeadCheckAuthSource) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.source = source
}

// The source set last, nil for none.
func (self *HeadCheckAuthSlot) Source() sidecar.HeadCheckAuthSource {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.source
}

func (self *HeadCheckAuthSlot) Pin() *bridge.AuthPin {
	if source := self.Source(); source != nil {
		return source.Pin()
	}
	return nil
}

func (self *HeadCheckAuthSlot) ChainAt(version uint64) ([]byte, bool) {
	if source := self.Source(); source != nil {
		return source.ChainAt(version)
	}
	return nil, false
}

func (self *HeadCheckAuthSlot) Vetoes() [][]byte {
	if source := self.Source(); source != nil {
		return source.Vetoes()
	}
	return nil
}

func (self *HeadCheckAuthSlot) VetoOrigins() (own [][]byte, peers [][]byte) {
	source := self.Source()
	if origins, ok := source.(sidecar.HeadCheckVetoOrigins); ok {
		return origins.VetoOrigins()
	}
	return nil, self.Vetoes()
}

// Whether the source was served the log through pin past an activation it refuses; false of a source that doesn't tell.
func (self *HeadCheckAuthSlot) ReadPast(pin *bridge.AuthPin) bool {
	past, ok := self.Source().(interface{ ReadPast(*bridge.AuthPin) bool })
	return ok && past.ReadPast(pin)
}

func (self *HeadCheckAuthSlot) FetchAuth(ctx context.Context, through *bridge.AuthPin) error {
	if source := self.Source(); source != nil {
		return source.FetchAuth(ctx, through)
	}
	return errHeadCheckAuthSlotEmpty
}

func (self *HeadCheckAuthSlot) VerifyAuthProof(ctx context.Context, entries [][]byte, through *bridge.AuthPin) error {
	if source := self.Source(); source != nil {
		return source.VerifyAuthProof(ctx, entries, through)
	}
	return sidecar.ErrHeadCheckProofInvalid
}

func (self *HeadCheckAuthSlot) AuthProof(after uint64) ([][]byte, error) {
	if source := self.Source(); source != nil {
		return source.AuthProof(after)
	}
	return nil, sidecar.ErrHeadCheckProofNotFound
}

func (self *HeadCheckAuthSlot) HoldVeto(ctx context.Context, signedVeto []byte) error {
	if source := self.Source(); source != nil {
		return source.HoldVeto(ctx, signedVeto)
	}
	return errHeadCheckAuthSlotEmpty
}

var (
	_ sidecar.HeadCheckAuthSource  = (*HeadCheckAuthSlot)(nil)
	_ sidecar.HeadCheckVetoOrigins = (*HeadCheckAuthSlot)(nil)
)

// Whether a and b are of two current stores as either's HeadCheck holds the other (D-PROTO-26): either's state
// holds the other as of another store, or the authority Hello reads admits either with capability bit 5, a paired
// device of another island, so the other's session shows it. Their auth pins name two logs and their epochs two
// stores' groups, so FI-10's oracle compares only their generations and ref heads (sidecartest/fault/fi10.go).
func (self *HeadCheckNet) OtherStores(a *HeadCheckSidecar, b *HeadCheckSidecar) bool {
	if a.peerState().HeadCheckPeer(b.SidecarId).OtherStore || b.peerState().HeadCheckPeer(a.SidecarId).OtherStore {
		return true
	}
	if self.Authority == nil {
		return false
	}
	paired := uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
	for _, side := range []*HeadCheckSidecar{a, b} {
		if admission := self.Authority.Admission(side.SidecarId); admission != nil && admission.Row.GetCapabilities()&paired != 0 {
			return true
		}
	}
	return false
}
