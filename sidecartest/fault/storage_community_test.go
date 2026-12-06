//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// §22.8's tier rule on an island (owner decision 816; QD-1751; D-TEST-19; FI-34): the Community cases of FS-14,
// FS-16, FS-19, FS-98, FS-102 and FS-124, and FS-102's and FS-124's community-forged cases, rerun the row's
// registered hosted schedules unchanged with one island's storage service in api's place. Each schedule's first step
// opens a real storage service over sidecartest's FakeFs on the Net's clock and points the Net's admission tier at it
// (sidecartest.Net.SetAdmissionTier): the world's appends go to the holder's sequencer
// (sidecar.StorageService.ConfigSequencer, the core its log routes serve), its readers read the holder's local store,
// and every refusal the schedule expects of api it must get from the holder, by the same code at the same position.
// A community-forged case's holder lies: SequenceAnyway plants the entry in the holder's store unverified, as a
// modified service would, and every reader refuses it at its position (T2 alone, its twin on the honest holder).
//
// Island alone: a network store exists only from M5, whose tracks add the network store's runs. Registered on T2;
// the catalog's T3 for FS-19's, FS-98's, FS-102's and FS-124's community cases is not registered here (a T3 Net's
// holder is server's, outside this package). FS-17's and FS-18's community cases are not registered: their
// schedules name no authorization-log sequencer (FS-17's api is sidecartest's FakeHeadCheckApi, FS-18's Suspend is
// gkmschedule's), so they read missing until a world with a holder exists for them.
//
// FS-98's community gate stays M3-out, the catalog's.

package fault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	Fs14Community        = Register("FS-14", "community", []Tier{TierT2}, communityRerun(Twin(Fs14LyingBase, Fs14HonestBase)))
	Fs16Community        = Register("FS-16", "community", []Tier{TierT2}, communityRerun(Twin(Fs16ForgedActivation, Fs16VetoWins)))
	Fs19Community        = Register("FS-19", "community", []Tier{TierT2}, communityRerun(Fs19ConfigRead))
	Fs98Community        = Register("FS-98", "community", []Tier{TierT2}, communityRerun(Twin(Fs98CliRefusedPaths, Fs98CliLost)))
	Fs102Community       = Register("FS-102", "community", []Tier{TierT2}, communityRerun(Twin(Fs102CopiedBundle, Fs102AdmittedBeforeTheEnd)))
	Fs102CommunityForged = Register("FS-102", "community-forged", []Tier{TierT2}, communityRerun(Twin(Fs102ForgedAdmission, Fs102AdmittedBeforeTheEnd)))
	Fs124Community       = Register("FS-124", "community", []Tier{TierT2}, communityRerun(Twin(Fs124Uncountersigned, Fs124Countersigned)))
	Fs124CommunityForged = Register("FS-124", "community-forged", []Tier{TierT2}, communityRerun(Twin(Fs124ForgedUncountersigned, Fs124Countersigned)))
)

// builder's schedule, and its twin's, with an island's holder in api's place from the first step on.
func communityRerun(builder Builder) Builder {
	return func(net *Net) *Schedule {
		schedule := builder(net)
		holder := &communityHolder{}
		schedule.Steps = append([]*Step{{Actor: "holder", Action: holder.open}}, schedule.Steps...)
		schedule.Steps = append(schedule.Steps, &Step{Actor: "holder", Action: holder.sequencedAll})
		if schedule.Twin != nil {
			schedule.Twin = communityRerun(schedule.Twin)
		}
		schedule.Check = append(schedule.Check, holder.apiHoldsNothing())
		return schedule
	}
}

// One island: its own service over its own disk, the only sequencer of the networks the schedule makes.
type communityHolder struct {
	service *sidecar.StorageService
	clock   *sidecartest.FakeClock
	// every network the world asked the holder to sequence
	networkIds []sidecar.Id
}

func (self *communityHolder) open(ctx context.Context, net *Net) error {
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: sidecar.NewId(),
		Fs:        sidecartest.NewFakeFs(net.Faults(), nil),
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return fs128Engine{}, fs128Engine{}, nil
		},
		Clock:   net.Clock(),
		OsClock: fs128OsClock{clock: net.Clock()},
	})
	if err != nil {
		return err
	}
	context.AfterFunc(net.Context(), func() { _ = service.Close() })
	self.service = service
	self.clock = net.Clock()
	cluster, err := service.Backend().BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	net.SetAdmissionTier(func(tier *sidecartest.AdmissionTier) error {
		tier.Cluster = cluster
		tier.NewApi = func(sidecar.Clock, sidecar.BlobCluster) sidecartest.AdmissionApi {
			return &communityHolderApi{holder: self, cluster: cluster}
		}
		return nil
	})
	return nil
}

// The world's logs stand on the holder: each network it appended to has a tip in the holder's own store.
func (self *communityHolder) sequencedAll(ctx context.Context, net *Net) error {
	if len(self.networkIds) == 0 {
		return errors.New("the world appended nothing through the holder")
	}
	for _, networkId := range self.networkIds {
		tip, err := self.service.ConfigSequencer().Tip(ctx, networkId)
		if err != nil {
			return err
		}
		if tip == nil || tip.GetVersion() == 0 {
			return fmt.Errorf("the holder holds no log of network %s", networkId)
		}
	}
	return nil
}

// api counts no stored byte of any network the holder sequences, and lists none over its limit: api holds no entry
// of an island's log (FS-128's clause, which every rerun keeps).
func (self *communityHolder) apiHoldsNothing() Invariant {
	return NewInvariant("tier rule: api holds no island log", func(ctx context.Context, oracle *Oracle) error {
		quota := oracle.Net.Fakes().Quota
		for _, networkId := range self.networkIds {
			if delta := quota.StoredDelta(connect.Id(networkId)); delta != 0 {
				return errors.New("api counts stored bytes for an island's network")
			}
		}
		return nil
	})
}

// The holder's service as the world's api: the holder's own sequencer for every append and read.
type communityHolderApi struct {
	holder  *communityHolder
	cluster sidecar.BlobCluster
}

func (self *communityHolderApi) core() sidecartest.ConfigSequencerAdmission {
	return sidecartest.ConfigSequencerAdmission{Core: self.holder.service.ConfigSequencer()}
}

func (self *communityHolderApi) seen(networkId sidecar.Id) {
	for _, id := range self.holder.networkIds {
		if id == networkId {
			return
		}
	}
	self.holder.networkIds = append(self.holder.networkIds, networkId)
}

func (self *communityHolderApi) AppendStatement(ctx context.Context, networkId sidecar.Id, signed []byte) (*bridge.AuthPin, error) {
	self.seen(networkId)
	return self.core().AppendStatement(ctx, networkId, signed)
}

func (self *communityHolderApi) AppendBase(ctx context.Context, networkId sidecar.Id, header []byte, rows []byte, genesis []byte, pushes [][]byte) (*bridge.AuthPin, error) {
	self.seen(networkId)
	return self.core().AppendBase(ctx, networkId, header, rows, genesis, pushes)
}

func (self *communityHolderApi) AppendTick(ctx context.Context, networkId sidecar.Id, tick *bridge.ApiTick) (*bridge.AuthPin, error) {
	self.seen(networkId)
	return self.core().AppendTick(ctx, networkId, tick)
}

func (self *communityHolderApi) ReadConfigProjection(ctx context.Context, networkId sidecar.Id, after uint64) (*sidecar.ConfigProjection, error) {
	return self.core().ReadConfigProjection(ctx, networkId, after)
}

// A lying holder (a modified service, T2 alone): the entry written into its own store at the tip, unverified.
func (self *communityHolderApi) SequenceAnyway(ctx context.Context, networkId sidecar.Id, kind uint32, body []byte) (*bridge.AuthPin, error) {
	sequencer := self.holder.service.ConfigSequencer()
	pin, err := sequencer.Tip(ctx, networkId)
	if err != nil {
		return nil, &sidecartest.ConfigLogRefusal{Status: http.StatusServiceUnavailable, Err: err}
	}
	if pin == nil {
		return nil, &sidecartest.ConfigLogRefusal{Status: http.StatusForbidden, Err: errors.New("a forged entry needs an existing log")}
	}
	n := pin.GetVersion() + 1
	timeMs := self.holder.clock.Now().UnixMilli()
	entry, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.AuthEntry{
		NetworkId: networkId.Bytes(), N: n, PrevChain: pin.GetChain(), Kind: kind, TimeMs: timeMs, Body: body,
	})
	if err != nil {
		return nil, err
	}
	if _, err := self.cluster.PutIfNoneMatch(ctx, sidecar.ConfigEntryKey(networkId, n), entry, nil); err != nil {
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

func TestFs14Community(t *testing.T) {
	RunRow(t, "FS-14", "community", nil)
}

func TestFs16Community(t *testing.T) {
	RunRow(t, "FS-16", "community", nil)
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

// The ten cases QD-1751 names: eight registered on T2 here, FS-17's and FS-18's reading missing, never passed.
func TestCommunityCasesRegistered(t *testing.T) {
	for _, want := range []struct {
		row, name string
		covered   bool
	}{
		{"FS-14", "community", true}, {"FS-16", "community", true}, {"FS-17", "community", false},
		{"FS-18", "community", false}, {"FS-19", "community", true}, {"FS-98", "community", true},
		{"FS-102", "community", true}, {"FS-102", "community-forged", true},
		{"FS-124", "community", true}, {"FS-124", "community-forged", true},
	} {
		if DefaultCatalog().Case(want.row, want.name) == nil {
			t.Errorf("the catalog holds no %s %s", want.row, want.name)
		}
		if covered := Lookup(want.row, want.name, TierT2) != nil; covered != want.covered {
			t.Errorf("%s %s registered on T2: %v, want %v", want.row, want.name, covered, want.covered)
		}
	}
	gate := DefaultCatalog().Case("FS-98", "community").Gates
	if len(gate) != 1 || gate[0] != "M3-out" {
		t.Errorf("FS-98's community gate is %v, want M3-out", gate)
	}
}
