//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// §22.8's tier rule on an island (owner decision 816; QD-1751; D-TEST-19; FI-34): the Community cases of FS-14,
// FS-16 to FS-19, FS-98, FS-102 and FS-124, and FS-102's and FS-124's community-forged cases, with an island's storage
// service in api's place. Each schedule's first step points the Net's admission tier at a holder
// (sidecartest.Net.SetAdmissionTier), which opens one real storage service per network the world makes, over a
// sidecartest FakeFs disk of its own on the Net's clock, the store's verified state its own sequencer's: the world's
// appends go to the holder's sequencer (sidecar.StorageService.ConfigSequencer, the core its log routes serve), its
// readers read the holder's local store, and every refusal the schedule expects of api it must get from the holder,
// by the same code at the same position. A community-forged case's holder lies: SequenceAnyway plants the entry in
// the holder's store unverified, as a modified service would, and every reader refuses it at its position (T2 alone,
// its twin on the honest holder).
//
// FS-14, FS-16, FS-19, FS-98, FS-102 and FS-124 rerun the row's registered hosted schedules unchanged. FS-17's and
// FS-18's hosted schedules name no authorization-log sequencer (FS-17's api is sidecartest's FakeHeadCheckApi, FS-18's
// Suspend is gkmschedule's), so their community cases are the clauses of each row that name api, written here on the
// admission world:
//
//   - FS-17: two device followers of the holder's log, real ConfigClients, witness each other at the holder's tip
//     through HeadCheck; the holder sequences n+1 and withholds it from the second, which learns the higher pin from
//     the first, is not served it at its first fetch, its halfway try or by HeadCheckFetchTimeout, asks the first
//     for a proof, verifies it (ConfigClient.AuthProof and VerifyAuthProof), alarms withheld and stops sealing at
//     once, counting no witness from the pin's first word to the end. Its twin is the honest holder's,
//     Fs14AclConnectedReaders: both followers read n+1 and witness each other there.
//   - FS-18: a SidecarAdmit by Delegation D's key naming other tags than D's, more tags, or a non-ephemeral sidecar
//     with a not_after before D's is refused by the holder and every reader, a new device and a gate at each base
//     included; D's admission count, and a revoked Delegation's end, carried through a fold, refuse its key's
//     admissions past them. Its twin: D's key admits a sidecar under D's tags and not_after, and an ephemeral one
//     under its own, across a fold.
//
// Every rerun ends with two checks of the holder itself. The exchange's token clauses become the holder's refusal by
// the caller's peer identity (§22.8's tier rule; §6.4's local stores rule): the island's own StorageAuthenticator
// gives each sidecar its log admits, shown under its admission's identity key, a principal exactly while the
// admission stands, holding the config's r and no repo scope §7.8's exchange would refuse at that state
// (sidecar.AclExchangeScopes); the same sidecar under another key or another network, one whose admission no longer
// stands, and a client the store does not admit, are refused. And api holds no entry of an island's log: the Net's
// store takes no write under the network's proj/ or projrows/ keys, and api's Quota counts no byte for it (FS-128's
// clause, which every rerun keeps).
//
// Island alone: a network store exists only from M5, whose tracks add the network store's runs. Registered on T2
// alone. The gate file names a sidecart3 test for every community case but FS-18's, and none of the nine is written:
// the catalog names T3 for the community cases of FS-19, FS-98, FS-102 and FS-124, which are not registered there and
// read missing on T3 (fault.Missing), and a forged case's twin runs on T3 too, FS-14's, FS-16's and FS-17's and the
// two community-forged cases'. server's sidecart3 runs a T3 case, or a twin, from a Builder a non-test file exports
// (§22.8's builders rule), and these builders are in this test file, QD-1751's track's whole list; the track that
// writes the sidecart3 tests moves them out. FS-98's community gate stays M3-out, the catalog's.
//
// The rows' other clauses that name api, each a named hosted schedule a T2 test runs fixed (fs_team.go), run fixed
// on the island too (TestCommunityClauses), outside the catalog: they are no case of their own. An island activates a
// recovery window by itself at its end, beside the schedule, whose own tick may come before that or after it;
// TestCommunityHolderActivatesAWindowItself holds the order in which the holder is first.

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs14Community        = Register("FS-14", "community", []Tier{TierT2}, communityRerun(Twin(Fs14LyingBase, Fs14HonestBase)))
	Fs16Community        = Register("FS-16", "community", []Tier{TierT2}, communityRerun(Twin(Fs16ForgedActivation, Fs16VetoWins)))
	Fs17Community        = Register("FS-17", "community", []Tier{TierT2}, communityRerun(Twin(Fs17CommunityWithheld, Fs14AclConnectedReaders)))
	Fs18Community        = Register("FS-18", "community", []Tier{TierT2}, communityRerun(Twin(Fs18CommunityRefusedAdmissions, Fs18CommunityAdmitted)))
	Fs19Community        = Register("FS-19", "community", []Tier{TierT2}, communityRerun(Fs19ConfigRead))
	Fs98Community        = Register("FS-98", "community", []Tier{TierT2}, communityRerun(Twin(Fs98CliRefusedPaths, Fs98CliLost)))
	Fs102Community       = Register("FS-102", "community", []Tier{TierT2}, communityRerun(Twin(Fs102CopiedBundle, Fs102AdmittedBeforeTheEnd)))
	Fs102CommunityForged = Register("FS-102", "community-forged", []Tier{TierT2}, communityRerun(Twin(Fs102ForgedAdmission, Fs102AdmittedBeforeTheEnd)))
	Fs124Community       = Register("FS-124", "community", []Tier{TierT2}, communityRerun(Twin(Fs124Uncountersigned, Fs124Countersigned)))
	Fs124CommunityForged = Register("FS-124", "community-forged", []Tier{TierT2}, communityRerun(Twin(Fs124ForgedUncountersigned, Fs124Countersigned)))
)

// builder's schedule, and its twin's, with an island's holder in api's place from the first step on, and the holder's
// own judgment of its peers its last. A registered case builds one schedule for each seed, each with a holder of its own.
func communityRerun(builder Builder) Builder {
	return func(net *Net) *Schedule {
		return communityRerunOn(&communityHolder{}, builder)(net)
	}
}

// communityRerun of a builder whose steps ask holder, for one schedule: a second would find the first's closed islands.
func communityRerunOn(holder *communityHolder, builder Builder) Builder {
	return func(net *Net) *Schedule {
		schedule := builder(net)
		schedule.Steps = append([]*Step{{Actor: "island", Action: holder.stand}}, schedule.Steps...)
		schedule.Steps = append(schedule.Steps, &Step{Actor: "island", Action: holder.judged})
		if schedule.Twin != nil {
			schedule.Twin = communityRerun(schedule.Twin)
		}
		schedule.Check = append(schedule.Check, holder.apiHoldsNothing())
		return schedule
	}
}

// The holder of every network a schedule makes: one island each, the only sequencer of its network's log.
type communityHolder struct {
	net *Net

	stateLock sync.Mutex
	// in the order the world first named each network
	islands []*communityIsland
}

// One island: a storage service over a disk of its own, its network's log in its local store.
type communityIsland struct {
	networkId sidecar.Id
	clock     *sidecartest.FakeClock
	service   *sidecar.StorageService
	cluster   sidecar.BlobCluster
	// reads the log's objects, as a daemon's gate does
	reader *sidecar.ConfigSequencer
}

// How often an island's deletion view reads its clocks, in place of §19.6's every second (storage_clock.go). The view
// gates the engines' deleting jobs, and these islands' engines are inert, so no rerun reads it; but its samples run on
// the Net's clock, one for every second a schedule moves it, each between two barriers under the hooks. FS-16 moves
// the clock across its recovery windows, days at a time, which at a second's interval cost one of its runs over half
// a minute under the hooks, the hosted run taking 50 ms.
const communityClockSampleInterval = time.Hour

// The first step: every admission tier asked from here on appends to and reads the holder.
func (self *communityHolder) stand(ctx context.Context, net *Net) error {
	self.net = net
	net.SetAdmissionTier(func(tier *sidecartest.AdmissionTier) error {
		// the tier's cluster stays api's, which the world reads nothing from: the log is in the island's store
		tier.NewApi = func(sidecar.Clock, sidecar.BlobCluster) sidecartest.AdmissionApi {
			return &communityHolderApi{holder: self}
		}
		return nil
	})
	return nil
}

// The island of a network, opened at the world's first word of it: the real service, its engines inert (no schedule
// here reaches evs or gkm), its peers classified by the verified state of its own sequencer.
func (self *communityHolder) island(networkId sidecar.Id) (*communityIsland, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, island := range self.islands {
		if island.networkId == networkId {
			return island, nil
		}
	}
	net := self.net
	island := &communityIsland{networkId: networkId, clock: net.Clock()}
	tuning := sidecar.DefaultStorageServiceTuning()
	tuning.Clock = sidecar.DefaultStorageClockSettings()
	tuning.Clock.SampleInterval = communityClockSampleInterval
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: networkId,
		Fs:        sidecartest.NewFakeFs(net.Faults(), nil),
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return fs128Engine{}, fs128Engine{}, nil
		},
		Clock:   net.Clock(),
		OsClock: fs128OsClock{clock: net.Clock()},
		States:  communityIslandStates{island: island, ctx: net.Context()},
		Tuning:  tuning,
	})
	if err != nil {
		return nil, err
	}
	context.AfterFunc(net.Context(), func() { _ = service.Close() })
	island.cluster, err = service.Backend().BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	island.reader = sidecar.NewConfigSequencer(island.cluster, nil, nil)
	island.service = service
	self.islands = append(self.islands, island)
	return island, nil
}

func (self *communityHolder) held() []*communityIsland {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.islands)
}

// The store's verified state as its classifier reads it: the log's objects at their tip, read at each call where a
// daemon's gate cache (evs's, which these inert engines do not build) loads behind, so a schedule's island judges a peer
// at the entry just sequenced. The holder's own sequencer can't be asked: it waits for this answer with the network's
// lock held (StorageService.awaitGate). A log that does not verify, a forked holder's, has no state, and its store
// answers no peer.
type communityIslandStates struct {
	island *communityIsland
	ctx    context.Context
}

func (self communityIslandStates) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	service := self.island.service
	if service == nil || networkId != self.island.networkId {
		return nil, sidecar.AclGateUnknown
	}
	snapshot, err := self.island.snapshotOf(self.ctx, self.island.reader)
	if err != nil || snapshot == nil {
		return nil, sidecar.AclGateNotLoaded
	}
	return snapshot, sidecar.AclGateLoaded
}

func (self communityIslandStates) Changed(networkId sidecar.Id) {}

// The holder's verified state at its tip, nil for a log it holds none of.
func (self *communityIsland) snapshot(ctx context.Context) (*sidecar.AclGateSnapshot, error) {
	return self.snapshotOf(ctx, self.service.ConfigSequencer())
}

// The same as sequencer reads it.
func (self *communityIsland) snapshotOf(ctx context.Context, sequencer *sidecar.ConfigSequencer) (*sidecar.AclGateSnapshot, error) {
	state, err := sequencer.State(ctx, self.networkId)
	if err != nil || state == nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	return &sidecar.AclGateSnapshot{Pin: state.Pin(), Config: state, Acl: acl}, nil
}

// An id of the tier rule's own, fixed by the network and a label.
func communityId(networkId sidecar.Id, label string) sidecar.Id {
	digest := sha256.Sum256(append(networkId.Bytes(), []byte("tier rule "+label)...))
	return sidecar.Id(digest[:len(sidecar.Id{})])
}

// The last step: every network the world made stands on its island, and each island judges its callers by their peer
// identity as the file header says.
func (self *communityHolder) judged(ctx context.Context, net *Net) error {
	islands := self.held()
	if len(islands) == 0 {
		return errors.New("the world appended nothing through a holder")
	}
	for _, island := range islands {
		if err := island.judged(ctx); err != nil {
			return fmt.Errorf("the island of network %s: %w", island.networkId, err)
		}
	}
	return nil
}

func (self *communityIsland) judged(ctx context.Context) error {
	tip, err := self.service.ConfigSequencer().Tip(ctx, self.networkId)
	if err != nil {
		return err
	}
	if tip == nil || tip.GetVersion() == 0 {
		return errors.New("the holder holds no log")
	}
	host := self.service.Host()
	authenticate := func(peer *sidecar.StoragePeer, audience string) (*sidecar.Principal, error) {
		return host.Authenticate(sidecar.WithStoragePeer(ctx, peer), audience, "")
	}
	stranger := &sidecar.StoragePeer{
		NetworkId: self.networkId, ClientId: communityId(self.networkId, "stranger client"),
		SidecarId: communityId(self.networkId, "stranger"), IdentityPublicKey: bytes.Repeat([]byte{0x5a}, 32),
	}
	snapshot, err := self.snapshot(ctx)
	if err != nil || snapshot == nil {
		// a lying holder's own verifier forked on what it planted (FS-14's lying base): its store answers no peer
		if principal, err := authenticate(stranger, "evs"); err == nil {
			return fmt.Errorf("a holder with no verified state answered a peer: %+v", principal)
		}
		return nil
	}
	state, acl := snapshot.Config, snapshot.Acl
	if !proto.Equal(state.Pin(), tip) {
		return fmt.Errorf("the holder's verified state stands at %d, its log at %d", state.Pin().GetVersion(), tip.GetVersion())
	}
	configRepoId, err := sidecar.IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	if _, err := authenticate(stranger, "evs"); !errors.Is(err, sidecar.ErrAuthenticationRefused) {
		return fmt.Errorf("a client the store does not admit: %v, want a refusal", err)
	}
	now := self.clock.Now()
	stood := 0
	for _, row := range state.Rows().GetSidecars() {
		sidecarId, err := sidecar.IdFromBytes(row.GetSidecarId())
		if err != nil {
			return err
		}
		key := state.IdentityKey(sidecarId)
		peer := &sidecar.StoragePeer{
			NetworkId: self.networkId, ClientId: communityId(self.networkId, "client of "+sidecarId.String()),
			SidecarId: sidecarId, IdentityPublicKey: key,
		}
		// §7.8's standing, as the exchange judges a sidecar (§8.6's hard denies); a paired device's admission is for
		// reach alone
		stands := 0 < len(key) && acl.Admitted(sidecarId) && !state.Parked(sidecarId) && !state.Suspended(sidecarId) &&
			(row.GetNotAfter() == 0 || now.UnixMilli() < row.GetNotAfter()) &&
			row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) == 0
		for _, audience := range []struct {
			name string
			acl  sidecar.AclTokenAudience
		}{{"evs", sidecar.AclTokenAudienceEvs}, {"gkm", sidecar.AclTokenAudienceGkm}} {
			principal, err := authenticate(peer, audience.name)
			if !stands {
				if !errors.Is(err, sidecar.ErrAuthenticationRefused) {
					return fmt.Errorf("sidecar %s, whose admission does not stand, at %s: %v, want a refusal", sidecarId, audience.name, err)
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("sidecar %s at %s: %w", sidecarId, audience.name, err)
			}
			if principal.SidecarId == nil || *principal.SidecarId != connect.Id(sidecarId) || principal.ProjVersion != tip.GetVersion() {
				return fmt.Errorf("sidecar %s's principal at %s names %v at %d", sidecarId, audience.name, principal.SidecarId, principal.ProjVersion)
			}
			if err := self.judgedScopes(state, sidecarId, configRepoId, audience.acl, principal.Scopes, now); err != nil {
				return fmt.Errorf("sidecar %s at %s: %w", sidecarId, audience.name, err)
			}
		}
		if !stands {
			continue
		}
		stood += 1
		// the binding's key must be the admission's, and the network the store's
		otherKey := bytes.Clone(key)
		otherKey[0] ^= 0xff
		for name, other := range map[string]*sidecar.StoragePeer{
			"another identity key": {NetworkId: self.networkId, ClientId: peer.ClientId, SidecarId: sidecarId, IdentityPublicKey: otherKey},
			"another network":      {NetworkId: communityId(self.networkId, "another network"), ClientId: peer.ClientId, SidecarId: sidecarId, IdentityPublicKey: key},
		} {
			if _, err := authenticate(other, "evs"); !errors.Is(err, sidecar.ErrAuthenticationRefused) {
				return fmt.Errorf("sidecar %s under %s: %v, want a refusal", sidecarId, name, err)
			}
		}
	}
	if stood == 0 {
		return errors.New("the holder's state admits no standing sidecar")
	}
	return nil
}

// The scopes the holder gave a standing sidecar by its peer identity: the config's r, as every admitted sidecar's, and
// nothing §7.8's exchange refuses at the same state.
func (self *communityIsland) judgedScopes(state *sidecar.ConfigState, sidecarId sidecar.Id, configRepoId sidecar.Id, audience sidecar.AclTokenAudience, scopes []string, now time.Time) error {
	if !slices.Contains(scopes, aclScope(configRepoId, "r")) {
		return fmt.Errorf("no config read among %v", scopes)
	}
	repoScopes := []string{}
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "repo:") {
			repoScopes = append(repoScopes, scope)
		}
	}
	for asked := range slices.Chunk(repoScopes, sidecar.DefaultAclExchangeSettings().RepoScopeMaxCount) {
		grant, err := sidecar.AclExchangeScopes(state, &sidecar.AclExchangeRequest{SidecarId: sidecarId, Audience: audience, Scopes: asked, Now: now})
		if err != nil {
			return err
		}
		if !slices.Equal(grant.Scopes, asked) || 0 < len(grant.Refused) {
			return fmt.Errorf("the holder gave %v, of which the exchange refuses %v", asked, grant.Refused)
		}
	}
	return nil
}

// api holds no entry of any island's log, and counts no stored byte of its network: see the file header.
func (self *communityHolder) apiHoldsNothing() Invariant {
	return NewInvariant("tier rule: api holds no island log", func(ctx context.Context, oracle *Oracle) error {
		islands := self.held()
		quota := oracle.Net.Fakes().Quota
		for _, island := range islands {
			if delta := quota.StoredDelta(connect.Id(island.networkId)); delta != 0 {
				return fmt.Errorf("api counts %d stored bytes for the island's network %s", delta, island.networkId)
			}
		}
		for _, entry := range oracle.Changed() {
			switch entry.Op {
			case sidecartest.BlobHistoryPutIfNoneMatch, sidecartest.BlobHistoryPutIfMatch, sidecartest.BlobHistoryPutStream:
			default:
				continue
			}
			for _, island := range islands {
				if strings.HasPrefix(entry.Key, sidecar.ConfigEntryKeyPrefix(island.networkId)) ||
					strings.HasPrefix(entry.Key, fmt.Sprintf("projrows/%s/", island.networkId)) {
					return fmt.Errorf("api's store took %s, an object of an island's log", entry.Key)
				}
			}
		}
		return nil
	})
}

// The holder's service as the world's api: each network's own island's sequencer for every append and read.
type communityHolderApi struct {
	holder *communityHolder
}

func (self *communityHolderApi) core(networkId sidecar.Id) (sidecartest.ConfigSequencerAdmission, *communityIsland, error) {
	island, err := self.holder.island(networkId)
	if err != nil {
		return sidecartest.ConfigSequencerAdmission{}, nil, &sidecartest.ConfigLogRefusal{Status: http.StatusServiceUnavailable, Err: err}
	}
	return sidecartest.ConfigSequencerAdmission{Core: island.service.ConfigSequencer()}, island, nil
}

func (self *communityHolderApi) AppendStatement(ctx context.Context, networkId sidecar.Id, signed []byte) (*bridge.AuthPin, error) {
	core, _, err := self.core(networkId)
	if err != nil {
		return nil, err
	}
	return core.AppendStatement(ctx, networkId, signed)
}

func (self *communityHolderApi) AppendBase(ctx context.Context, networkId sidecar.Id, header []byte, rows []byte, genesis []byte, pushes [][]byte) (*bridge.AuthPin, error) {
	core, _, err := self.core(networkId)
	if err != nil {
		return nil, err
	}
	return core.AppendBase(ctx, networkId, header, rows, genesis, pushes)
}

func (self *communityHolderApi) AppendTick(ctx context.Context, networkId sidecar.Id, tick *bridge.ApiTick) (*bridge.AuthPin, error) {
	core, _, err := self.core(networkId)
	if err != nil {
		return nil, err
	}
	return core.AppendTick(ctx, networkId, tick)
}

func (self *communityHolderApi) ReadConfigProjection(ctx context.Context, networkId sidecar.Id, after uint64) (*sidecar.ConfigProjection, error) {
	core, _, err := self.core(networkId)
	if err != nil {
		return nil, err
	}
	return core.ReadConfigProjection(ctx, networkId, after)
}

// A lying holder (a modified service, T2 alone): the entry written into its own store at the tip, unverified.
func (self *communityHolderApi) SequenceAnyway(ctx context.Context, networkId sidecar.Id, kind uint32, body []byte) (*bridge.AuthPin, error) {
	_, island, err := self.core(networkId)
	if err != nil {
		return nil, err
	}
	sequencer := island.service.ConfigSequencer()
	pin, err := sequencer.Tip(ctx, networkId)
	if err != nil {
		return nil, &sidecartest.ConfigLogRefusal{Status: http.StatusServiceUnavailable, Err: err}
	}
	if pin == nil {
		return nil, &sidecartest.ConfigLogRefusal{Status: http.StatusForbidden, Err: errors.New("a forged entry needs an existing log")}
	}
	n := pin.GetVersion() + 1
	timeMs := island.clock.Now().UnixMilli()
	entry, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.AuthEntry{
		NetworkId: networkId.Bytes(), N: n, PrevChain: pin.GetChain(), Kind: kind, TimeMs: timeMs, Body: body,
	})
	if err != nil {
		return nil, err
	}
	if _, err := island.cluster.PutIfNoneMatch(ctx, sidecar.ConfigEntryKey(networkId, n), entry, nil); err != nil {
		return nil, &sidecartest.ConfigLogRefusal{Status: http.StatusServiceUnavailable, Tip: pin, Err: err}
	}
	if err := sequencer.Forget(ctx, networkId); err != nil {
		return nil, err
	}
	chain, err := bridge.AuthChainDigest(n, pin.GetChain(), kind, timeMs, body)
	if err != nil {
		return nil, err
	}
	return &bridge.AuthPin{Version: n, Chain: chain[:]}, nil
}

// How long before the holder sequences n+1 the followers last said Hello, in FS-17's community case: past half of
// HelloCacheTimeout, so the Hellos of the witness at the tip lapse before the fetch's halfway try and the exchange
// there renews them, to stand at the fetch's deadline. AddHeadCheckSidecarsOver's sidecars are enrolled in the Net's
// default network while their stops are of the admission world's, so a claimant whose Hello has lapsed resolves by no
// binding there (headcheck_net.go's identity), and a proof request at the deadline must find the Hello standing.
const fs17CommunityHelloAge = 6 * time.Minute

// FS-17's community case: see the file header. The first follower, one, is the holder's own view; the second, two, is
// served the holder's log through the tip it stood at alone, whatever the holder sequences after.
func Fs17CommunityWithheld(net *Net) *Schedule {
	world := &fs14ForkWorld{fsTeamWorld: newFsTeamWorld()}
	var tip *bridge.AuthPin
	var learned time.Time
	half := fs17Settings.HeadCheckFetchTimeout / 2
	two := func(body func(ctx context.Context, net *Net, one *sidecartest.HeadCheckSidecar, two *sidecartest.HeadCheckSidecar) error) *Step {
		return fs14ForkDo("two", world, func(ctx context.Context, net *Net, admission *sidecartest.AdmissionNet) error {
			return body(ctx, net, world.headCheck.Sidecar("one"), world.headCheck.Sidecar("two"))
		})
	}
	// two asks one, a pin ahead, which counts as no witness
	exchange := func() *Step {
		return two(func(ctx context.Context, net *Net, one *sidecartest.HeadCheckSidecar, two *sidecartest.HeadCheckSidecar) error {
			if counted, err := two.HeadCheckWith(ctx, one); err != nil || counted {
				return fmt.Errorf("two's exchange with one, a pin ahead, counted %t: %v", counted, err)
			}
			return nil
		})
	}
	seal := func(cause sidecar.HeadStopCause) *Step {
		return two(func(ctx context.Context, net *Net, one *sidecartest.HeadCheckSidecar, two *sidecartest.HeadCheckSidecar) error {
			err := two.Stop.SealAllowed(fs17GroupId)
			stopped := &sidecar.HeadStopError{}
			switch {
			case cause == "" && err != nil:
				return fmt.Errorf("two stopped sealing: %w", err)
			case cause != "" && (!errors.As(err, &stopped) || stopped.Cause != cause):
				return fmt.Errorf("two's seal: %v, want a %s stop", err, cause)
			}
			return nil
		})
	}
	schedule := fsTeamSchedule("FS-17 community withheld", world.fsTeamWorld,
		fs14AclStart(world.fsTeamWorld),
		fs14AclFollowersAtTheTip(world, func(admission *sidecartest.AdmissionNet) []*sidecar.ConfigClient {
			return []*sidecar.ConfigClient{admission.Follower(), admission.ForkedFollower().Client}
		}),
		fs14AclWitnessTheTip(world),
		fs14ForkDo("island", world, func(ctx context.Context, net *Net, admission *sidecartest.AdmissionNet) error {
			net.Clock().Advance(fs17CommunityHelloAge)
			tip = admission.AdmitDevice(world.devices["m first"], admission.Device("m tablet", world.devices["m first"].MemberId), 0).Pin
			if _, err := world.clients[0].WaitFor(ctx, tip.GetVersion()); err != nil {
				return fmt.Errorf("one at %d: %w", tip.GetVersion(), err)
			}
			if !proto.Equal(world.clients[0].Pin(), tip) || !proto.Equal(world.clients[1].Pin(), world.parted) {
				return fmt.Errorf("one stands at %d and two at %d, want the holder's %d and the withheld %d",
					world.clients[0].Pin().GetVersion(), world.clients[1].Pin().GetVersion(), tip.GetVersion(), world.parted.GetVersion())
			}
			learned = net.Clock().Now()
			return nil
		}),
		// two learns one's pin: its fetch is unserved, due HeadCheckFetchTimeout from here
		exchange(),
		seal(""),
		// the halfway try, which the holder serves nothing either, once its wait is set (fs17FetchTimesOut's first half)
		two(func(ctx context.Context, net *Net, one *sidecartest.HeadCheckSidecar, two *sidecartest.HeadCheckSidecar) error {
			net.Clock().Advance(half)
			return fs17AwaitTimer(ctx, net, learned.Add(half+fs17Settings.HeadCheckTimeout))
		}),
		// the peers meet again, both ways, their Hellos new: one still a pin ahead, no witness
		exchange(),
		fs14ForkDo("one", world, func(ctx context.Context, net *Net, admission *sidecartest.AdmissionNet) error {
			if _, err := world.headCheck.Sidecar("one").HeadCheckWith(ctx, world.headCheck.Sidecar("two")); err != nil {
				return fmt.Errorf("one's exchange with two: %w", err)
			}
			return nil
		}),
		seal(""),
		// the deadline: the holder has not served n+1, so two asks one, its claimant, for a proof, which verifies
		two(func(ctx context.Context, net *Net, one *sidecartest.HeadCheckSidecar, two *sidecartest.HeadCheckSidecar) error {
			net.Clock().AdvanceTo(learned.Add(fs17Settings.HeadCheckFetchTimeout))
			// the deadline's judgment raises one alarm: withheld for a proof that verified, unverified for any other
			if err := two.AwaitAlarm(ctx, ""); err != nil {
				return err
			}
			if alarms := two.Alarms(""); len(alarms) != 1 || alarms[0].HeadAlarm != sidecar.SidecarHeadAlarmWithheld {
				kinds := []sidecar.SidecarHeadAlarm{}
				for _, alarm := range alarms {
					kinds = append(kinds, alarm.HeadAlarm)
				}
				return fmt.Errorf("two raised %v, want one withheld alarm", kinds)
			}
			if len(one.Alarms("")) != 0 || len(two.Stop.Unverified()) != 0 {
				return fmt.Errorf("one raised %d alarms and two holds %d UNVERIFIED pins", len(one.Alarms("")), len(two.Stop.Unverified()))
			}
			return nil
		}),
		seal(sidecar.HeadStopWithheld),
		exchange(),
		two(func(ctx context.Context, net *Net, one *sidecartest.HeadCheckSidecar, two *sidecartest.HeadCheckSidecar) error {
			// every exchange and act either side still runs ends here
			for _, pair := range world.pairs() {
				pair[0].Detach()
			}
			if !proto.Equal(world.clients[1].Pin(), world.parted) {
				return fmt.Errorf("two stands at %d, served past what the holder withheld", world.clients[1].Pin().GetVersion())
			}
			// its witness is the one at the tip both stood at: none since refreshed it
			if !two.Stop.WitnessedAt().Equal(world.witnessedAt) || !proto.Equal(two.Stop.WitnessedPin(), world.parted) {
				return fmt.Errorf("two witnessed %d at %s, want %d at %s", two.Stop.WitnessedPin().GetVersion(), two.Stop.WitnessedAt(),
					world.parted.GetVersion(), world.witnessedAt)
			}
			return nil
		}),
	)
	schedule.Check = append(schedule.Check, FI(10))
	schedule.Tiers = []Tier{TierT2}
	schedule.Forged = true
	schedule.Refuses = "the withheld follower's seal, and its peer as a witness, once the peer's proof shows the holder withheld n+1"
	return schedule
}

// FS-18's community start: tags ci and deploy, the owner's, and Delegation D over ci alone with max_admits 2.
func fs18CommunityStart(world *fsTeamWorld) *Step {
	return fsTeamSetup(world, func(net *sidecartest.AdmissionNet) error {
		owner := net.Owner()
		ci, deploy := net.Id("tag ci"), net.Id("tag deploy")
		net.SetTagOwners(map[sidecar.Id]sidecar.Id{ci: owner.MemberId, deploy: owner.MemberId})
		world.delegations["d"] = net.Delegate(owner, "d", []sidecar.Id{ci}, 2, net.Clock().Now().Add(30*24*time.Hour).UnixMilli())
		return nil
	})
}

// A SidecarAdmit of the agent label names, signed by Delegation name's key.
func fs18CommunityAdmit(world *fsTeamWorld, net *sidecartest.AdmissionNet, name string, label string, tagIds []sidecar.Id, ephemeral bool, notAfter int64) []byte {
	agent := net.Device(label, sidecar.Id{})
	world.devices[label] = agent
	return net.SignByDelegation(world.delegations[name], bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.Admission(agent, tagIds, ephemeral, notAfter, 0))
}

// FS-18's community case: see the file header. Each refusal is the holder's 403 at its tip, appending nothing, and
// every reader's at that position, the new device and the gate each fold starts among them.
func Fs18CommunityRefusedAdmissions(net *Net) *Schedule {
	world := newFsTeamWorld()
	schedule := fsTeamSchedule("FS-18 community refused admissions", world,
		fs18CommunityStart(world),
		fsTeamDo("agent", world, func(net *sidecartest.AdmissionNet) error {
			delegation := world.delegations["d"]
			ci, deploy := net.Id("tag ci"), net.Id("tag deploy")
			net.MustRefuse(fs18CommunityAdmit(world, net, "d", "other tags", []sidecar.Id{deploy}, false, delegation.NotAfter), sidecar.ErrConfigRefused)
			net.MustRefuse(fs18CommunityAdmit(world, net, "d", "more tags", []sidecar.Id{ci, deploy}, false, delegation.NotAfter), sidecar.ErrConfigRefused)
			net.MustRefuse(fs18CommunityAdmit(world, net, "d", "an early not_after", delegation.TagIds, false, delegation.NotAfter-1), sidecar.ErrConfigRefused)
			for _, label := range []string{"other tags", "more tags", "an early not_after"} {
				if net.Admitted(world.devices[label]) {
					return fmt.Errorf("the agent of %s stands", label)
				}
			}
			// a refused admission spent none of D's two: both land, one each side of a fold
			net.MustLand(fs18CommunityAdmit(world, net, "d", "agent a", delegation.TagIds, false, delegation.NotAfter))
			net.Fold(true)
			net.MustRefuse(fs18CommunityAdmit(world, net, "d", "other tags after the fold", []sidecar.Id{deploy}, false, delegation.NotAfter), sidecar.ErrConfigRefused)
			net.MustLand(fs18CommunityAdmit(world, net, "d", "agent b", delegation.TagIds, true, net.Clock().Now().Add(time.Hour).UnixMilli()))
			return nil
		}),
		fsTeamDo("agent", world, func(net *sidecartest.AdmissionNet) error {
			// D's count, carried through a fold, refuses its key's third admission at a new device as at a long-running reader
			delegation := world.delegations["d"]
			net.MustRefuse(fs18CommunityAdmit(world, net, "d", "past max_admits", delegation.TagIds, false, delegation.NotAfter), sidecar.ErrConfigRefused)
			net.Fold(true)
			net.MustRefuse(fs18CommunityAdmit(world, net, "d", "past max_admits after the fold", delegation.TagIds, true, net.Clock().Now().Add(time.Hour).UnixMilli()), sidecar.ErrConfigRefused)
			if !net.Admitted(world.devices["agent a"]) || !net.Admitted(world.devices["agent b"]) || net.Admitted(world.devices["past max_admits"]) {
				return errors.New("D's two agents do not stand, or a third does")
			}
			return nil
		}),
		fsTeamDo("owner", world, func(net *sidecartest.AdmissionNet) error {
			// a second Delegation's end, carried through a fold, refuses its key's admissions after it
			owner := net.Owner()
			second := net.Delegate(owner, "second", []sidecar.Id{net.Id("tag ci")}, 10, world.delegations["d"].NotAfter)
			world.delegations["second"] = second
			landed := net.MustLand(net.Sign(owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, net.DelegationRevoke(second.Id, 0)))
			if at, ended := net.State().DelegationEnded(second.Id); !ended || at != landed.Pin.GetVersion() {
				return fmt.Errorf("the revoked Delegation ended at %d (%t), its revocation at %d", at, ended, landed.Pin.GetVersion())
			}
			net.MustRefuse(fs18CommunityAdmit(world, net, "second", "after the end", second.TagIds, false, second.NotAfter), sidecar.ErrConfigRefused)
			net.Fold(true)
			net.MustRefuse(fs18CommunityAdmit(world, net, "second", "after the end and the fold", second.TagIds, false, second.NotAfter), sidecar.ErrConfigRefused)
			return nil
		}),
	)
	schedule.Refuses = "D's key's admissions naming other tags than D's or a non-ephemeral not_after before D's, and any past a Delegation's count or end, across a fold"
	return schedule
}

// FS-18's community twin: D's key admits a non-ephemeral sidecar under D's own tags and not_after, and, past a fold,
// an ephemeral one under a not_after of its own; both stand at every reader and D has not ended.
func Fs18CommunityAdmitted(net *Net) *Schedule {
	world := newFsTeamWorld()
	return fsTeamSchedule("FS-18 community admitted", world,
		fs18CommunityStart(world),
		fsTeamDo("agent", world, func(net *sidecartest.AdmissionNet) error {
			delegation := world.delegations["d"]
			net.MustLand(fs18CommunityAdmit(world, net, "d", "agent a", delegation.TagIds, false, delegation.NotAfter))
			net.Fold(true)
			net.MustLand(fs18CommunityAdmit(world, net, "d", "agent b", delegation.TagIds, true, net.Clock().Now().Add(time.Hour).UnixMilli()))
			net.Fold(true)
			if !net.Admitted(world.devices["agent a"]) || !net.Admitted(world.devices["agent b"]) {
				return errors.New("an agent D's key admitted does not stand")
			}
			if _, ended := net.State().DelegationEnded(delegation.Id); ended {
				return errors.New("D ended with no revocation")
			}
			return nil
		}),
	)
}

func TestFs14Community(t *testing.T) {
	RunRow(t, "FS-14", "community", nil)
}

func TestFs16Community(t *testing.T) {
	RunRow(t, "FS-16", "community", nil)
}

func TestFs17Community(t *testing.T) {
	RunRow(t, "FS-17", "community", nil)
}

func TestFs18Community(t *testing.T) {
	RunRow(t, "FS-18", "community", nil)
}

func TestFs19Community(t *testing.T) {
	RunRow(t, "FS-19", "community", nil)
}

func TestFs98Community(t *testing.T) {
	RunRow(t, "FS-98", "community", nil)
}

func TestFs102Community(t *testing.T) {
	RunRow(t, "FS-102", "community", nil)
}

func TestFs102CommunityForged(t *testing.T) {
	RunRow(t, "FS-102", "community-forged", nil)
}

func TestFs124Community(t *testing.T) {
	RunRow(t, "FS-124", "community", nil)
}

func TestFs124CommunityForged(t *testing.T) {
	RunRow(t, "FS-124", "community-forged", nil)
}

// The rows' other clauses that name api as the log's verifier or sequencer (fs_team.go), fixed, on the island: the
// holder refuses and lands what api does there, and judges its peers after.
func TestCommunityClauses(t *testing.T) {
	for _, clause := range []struct {
		name    string
		builder Builder
	}{
		{"FS-14 re-signed base", Fs14ReSignedBase},
		{"FS-14 stale compile", Fs14StaleCompile},
		{"FS-14 fold rule", Fs14FoldRule},
		{"FS-14 replay rules", Fs14ReplayRules},
		{"FS-14 vetoed replay after a fold", Fs14VetoedReplayAfterAFold},
		{"FS-16 activation across folds", Fs16ActivationAcrossFolds},
		{"FS-102 removed agent", Fs102RemovedAgent},
		{"FS-102 max_admits", Fs102MaxAdmits},
		{"FS-124 five-statement act", Fs124FiveStatementAct},
		{"FS-124 no key and sign-out", Fs124NoKeyAndSignOut},
	} {
		communityClauseRun(t, clause.name, clause.builder)
	}
}

// One clause's schedule on a Net of its own, an island's holder in api's place, a failure reported under the clause's
// name with its trace, so the table's later clauses still run.
func communityClauseRun(t *testing.T, name string, builder Builder) {
	t.Helper()
	communityClauseRunOn(t, name, &communityHolder{}, builder)
}

// communityClauseRun of a builder whose steps ask holder (communityRerunOn).
func communityClauseRunOn(t *testing.T, name string, holder *communityHolder, builder Builder) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	if result := Run(t.Context(), communityRerunOn(holder, builder)(net), net); result.Err != nil {
		t.Errorf("%s: %s", name, result)
	}
}

// A window that ran is activated by its holder with nobody asking for it, at the moment it ends: FS-16's activation
// across folds, where the holder's queue has done what was due before the schedule's own tick is asked for. Every reader
// then takes the device from the holder's tick, and the schedule's own, whose proposal is closed, is refused.
func TestCommunityHolderActivatesAWindowItself(t *testing.T) {
	holder := &communityHolder{}
	communityClauseRunOn(t, "FS-16 the holder's own activation", holder, func(net *Net) *Schedule {
		schedule := Fs16ActivationAcrossFolds(net)
		schedule.Id = "FS-16 the holder's own activation"
		end := 0
		for i, step := range schedule.Steps {
			if 0 < step.Advance {
				end = i
			}
		}
		schedule.Steps = slices.Insert(schedule.Steps, end+1, &Step{Actor: "island", Action: holder.activated})
		return schedule
	})
}

// Waits until each island's queue has run what is due, and fails where a recovery window is still open after it.
func (self *communityHolder) activated(ctx context.Context, net *Net) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	islands := self.held()
	if len(islands) == 0 {
		return errors.New("the world appended nothing through a holder")
	}
	for _, island := range islands {
		tasks, ok := island.service.Host().Tasks.(*sidecar.StorageTasks)
		if !ok {
			return errors.New("the island runs no queue of its own")
		}
		for {
			_, changed := tasks.EndedRunCount()
			due := slices.ContainsFunc(tasks.PendingRequests(), func(request *sidecar.TaskRequest) bool {
				return !island.clock.Now().Before(request.RunAt)
			})
			if !due && len(tasks.Running()) == 0 {
				break
			}
			select {
			case <-changed:
			case <-ctx.Done():
				return fmt.Errorf("the island's queue did not settle: %v run, %d wait", tasks.Running(), len(tasks.PendingRequests()))
			}
		}
		state, err := island.service.ConfigSequencer().State(ctx, island.networkId)
		if err != nil {
			return err
		}
		if pending := state.PendingProposals(); len(pending) != 0 {
			return fmt.Errorf("the holder left %d proposals whose window ran", len(pending))
		}
	}
	return nil
}

// The ten cases QD-1751 names and no other, each registered here on T2 alone, at M2-out but for FS-98's at M3-out, so
// neither gate reads a rerun missing on T2.
func TestCommunityCasesRegistered(t *testing.T) {
	wants := [][2]string{
		{"FS-14", "community"}, {"FS-16", "community"}, {"FS-17", "community"}, {"FS-18", "community"},
		{"FS-19", "community"}, {"FS-98", "community"}, {"FS-102", "community"}, {"FS-102", "community-forged"},
		{"FS-124", "community"}, {"FS-124", "community-forged"},
	}
	for _, want := range wants {
		testCase := DefaultCatalog().Case(want[0], want[1])
		if testCase == nil {
			t.Errorf("the catalog holds no %s %s", want[0], want[1])
			continue
		}
		if registration := Lookup(want[0], want[1], TierT2); registration == nil {
			t.Errorf("%s %s is not registered on T2", want[0], want[1])
		} else if !slices.Equal(registration.Tiers, []Tier{TierT2}) {
			t.Errorf("%s %s is registered on %v, want T2 alone", want[0], want[1], registration.Tiers)
		}
		gate := "M2-out"
		if want[0] == "FS-98" {
			gate = "M3-out"
		}
		if len(testCase.Gates) != 1 || testCase.Gates[0] != gate {
			t.Errorf("%s %s gates at %v, want %s", want[0], want[1], testCase.Gates, gate)
		}
	}
	// in row and case order, as Registered lists them
	registered := [][2]string{}
	for _, registration := range Registered() {
		if registration.Case == "community" || registration.Case == "community-forged" {
			registered = append(registered, [2]string{registration.Row, registration.Case})
		}
	}
	if !slices.Equal(registered, wants) {
		t.Errorf("the tier rule's registered cases are %v, want %v", registered, wants)
	}
	for _, gate := range []string{"M2-out", "M3-out"} {
		for _, testCase := range Missing(gate, TierT2) {
			if testCase.Name == "community" || testCase.Name == "community-forged" {
				t.Errorf("%s reads missing at %s on T2", testCase, gate)
			}
		}
	}
}
