//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-128 (§7.9's Local stores, island and TOFU rows, §11.13.1, D-EVS-73, D-TEAM-34; owner decision 816; STORAGE-814
// T14) on T2, the desktop case: two devices of one Community network, each holding its own island, a real storage
// service over sidecartest's FakeFs whose log the device reaches in process through its store handle
// (sidecar.NewStorageInProcessStoreHandle, the island's handle.Log(), no token):
//
//   - each island's first use posts its own Genesis and base 1 to its own service, and each log holds its own Genesis,
//     its own config repo and owner device, at position 1: two islands, two logs, two config repos, so a repo of the
//     same name on each is two repos;
//   - a statement signed under the other island's Genesis is refused by an island's log, as naming a log, and repos,
//     it does not know;
//   - neither handle carries a token function, and api (the Net's fakes) counts no stored byte and lists no
//     over-limit entry for the network: api holds no log entry, proj/ object or token of an island.
//
// The twin, Fs128ProSharesOneStore: the Pro shape, both devices on one store: the second device's own Genesis is
// refused there and it reads the first's, the one log both share.
//
// Readings and gaps: groups and generations per island, the evs call naming another island's repo and the tier rule
// refusing what api refuses need the local evs and gkm engines on the island's service (storage-conformance's suites
// run them); here the engines are inert and those clauses are checked at the log, which is where an island's repos
// are named. FI-31 and FI-34's oracles are not bound for islands (fault.FI fails closed), so the schedule checks its
// own invariants after each step. Exhaustive schedules are the review phase's.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs128 = Register("FS-128", "", []Tier{TierT2}, Twin(Fs128IslandsEachTheirOwn, Fs128ProSharesOneStore))

// An engine that serves nothing: the island's evs and gkm are not this row's.
type fs128Engine struct{}

func (fs128Engine) Ready() bool { return true }
func (fs128Engine) Drain()      {}
func (fs128Engine) Close()      {}
func (fs128Engine) Handler() http.Handler {
	return http.NotFoundHandler()
}

// The OS clock a test's service reads: the Net's fake clock, its wall known.
type fs128OsClock struct {
	clock *sidecartest.FakeClock
}

func (self fs128OsClock) Read() sidecar.StorageOsClockReading {
	now := self.clock.Now()
	return sidecar.StorageOsClockReading{WallKnown: true, Wall: now, Monotonic: now.Sub(sidecartest.DefaultClockStart())}
}

// One device's island: its service, its handle and the network its first use signs.
type fs128Island struct {
	name    string
	peer    *sidecar.StoragePeer
	service *sidecar.StorageService
	handle  *sidecar.StorageStoreHandle
	world   *sidecartest.ConfigLogSuiteWorld
	genesis []byte
}

type fs128World struct {
	networkId sidecar.Id
	memberId  sidecar.Id
	islands   []*fs128Island
}

func newFs128World() *fs128World {
	return &fs128World{networkId: sidecar.NewId(), memberId: sidecar.NewId()}
}

// A device and the store its handle reaches: its own island's service, or shared's where the Pro shape shares one.
func (self *fs128World) device(name string, shared *fs128Island) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := &fs128Island{name: name}
		island.peer = &sidecar.StoragePeer{
			NetworkId: self.networkId, ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), InProcess: true,
		}
		service := (*sidecar.StorageService)(nil)
		if shared != nil {
			service = shared.service
		} else {
			opened, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
				NetworkId: self.networkId,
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
			context.AfterFunc(net.Context(), func() { _ = opened.Close() })
			service = opened
		}
		island.service = service
		holderId := island.peer.SidecarId
		island.handle = sidecar.NewStorageInProcessStoreHandle(
			sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, Name: name}, service, island.peer)
		cluster, err := sidecartest.NewFakeBlobs(net.Clock(), nil, nil, nil).FirstCluster()
		if err != nil {
			return err
		}
		island.world = sidecartest.NewConfigLogSuiteWorldFor(ctx, cluster, self.networkId, self.memberId, island.peer.SidecarId)
		self.islands = append(self.islands, island)
		return nil
	}
}

// The device's first use: its Genesis and base 1 through handle.Log(), never api. want is whether it lands.
func (self *fs128World) firstUse(index int, want bool) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		logClient, err := island.handle.LogClient()
		if err != nil {
			return err
		}
		header, rows, genesis, pushes := island.world.BaseOne()
		pin, err := logClient.PostConfigProjection(ctx, &sidecar.ConfigBasePublish{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes})
		if !want {
			if err == nil {
				return fmt.Errorf("%s's own Genesis landed on a store another device's Genesis holds", island.name)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s's first use: %w", island.name, err)
		}
		if pin.GetVersion() != 1 {
			return fmt.Errorf("%s's base 1 landed at %d", island.name, pin.GetVersion())
		}
		island.world.SetTip(pin)
		island.genesis = genesis
		return nil
	}
}

// Each device's log reads genesisOf's Genesis at position 1.
func (self *fs128World) expectLog(index int, genesisOf int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		logClient, err := island.handle.LogClient()
		if err != nil {
			return err
		}
		projection, err := logClient.ReadConfigProjection(ctx, 0)
		if err != nil {
			return err
		}
		want := self.islands[genesisOf].genesis
		if !bytes.Equal(projection.SignedGenesis, want) {
			return fmt.Errorf("%s's log holds another Genesis", island.name)
		}
		if projection.Tip == nil || projection.Tip.GetVersion() != 1 {
			return fmt.Errorf("%s's log stands at %v", island.name, projection.Tip)
		}
		return nil
	}
}

// Two islands, two Geneses.
func (self *fs128World) expectDistinct(ctx context.Context, net *Net) error {
	if bytes.Equal(self.islands[0].genesis, self.islands[1].genesis) {
		return errors.New("two islands share one Genesis")
	}
	return nil
}

// A statement signed under one island's Genesis is refused by the other's log.
func (self *fs128World) crossRefused(from int, to int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		logClient, err := self.islands[to].handle.LogClient()
		if err != nil {
			return err
		}
		if pin, err := logClient.PostConfigDelta(ctx, self.islands[from].world.MemberAdmit()); err == nil {
			return fmt.Errorf("%s's log took %s's statement at %v", self.islands[to].name, self.islands[from].name, pin)
		}
		return nil
	}
}

// No token on any island endpoint, and api counts and lists nothing of the network.
func (self *fs128World) apiHoldsNothing() Invariant {
	return NewInvariant("FS-128 api holds no island", func(ctx context.Context, oracle *Oracle) error {
		for _, island := range self.islands {
			for name, endpoint := range map[string]sidecar.StorageEndpoint{"evs": island.handle.Evs(), "gkm": island.handle.Gkm(), "log": island.handle.Log()} {
				if !endpoint.PeerAuthenticated || endpoint.Token != nil || endpoint.ForgetToken != nil || endpoint.GrantedToken != nil {
					return fmt.Errorf("%s's %s endpoint carries a token", island.name, name)
				}
			}
		}
		quota := oracle.Net.Fakes().Quota
		network := self.networkId
		if delta := quota.StoredDelta(connect.Id(network)); delta != 0 {
			return fmt.Errorf("api counts %d stored bytes for an island's network", delta)
		}
		overLimit, err := quota.OverLimit(ctx)
		if err != nil {
			return err
		}
		if overLimit.StorageNetworkIdRefusals[connect.Id(network)] != nil {
			return errors.New("api's over-limit list names an island's network")
		}
		return nil
	})
}

// See the file header.
func Fs128IslandsEachTheirOwn(net *Net) *Schedule {
	world := newFs128World()
	steps := []*Step{
		{Actor: "desktopA", Action: world.device("desktop-a", nil)},
		{Actor: "desktopA", Action: world.firstUse(0, true)},
		// a device enrolled later starts an island of its own
		{Actor: "desktopB", Action: world.device("desktop-b", nil)},
		{Actor: "desktopB", Action: world.firstUse(1, true)},
		{Actor: "check", Action: world.expectDistinct},
		{Actor: "desktopA", Action: world.expectLog(0, 0)},
		{Actor: "desktopB", Action: world.expectLog(1, 1)},
		{Actor: "desktopA", Action: world.crossRefused(1, 0)},
		{Actor: "desktopB", Action: world.crossRefused(0, 1)},
	}
	return &Schedule{
		Id: "FS-128", Steps: steps, Check: []Invariant{world.apiHoldsNothing()}, Tiers: []Tier{TierT2},
		Refuses: "a statement signed under one island's Genesis at the other island's log",
	}
}

// See the file header.
func Fs128ProSharesOneStore(net *Net) *Schedule {
	world := newFs128World()
	steps := []*Step{
		{Actor: "desktopA", Action: world.device("desktop-a", nil)},
		{Actor: "desktopA", Action: world.firstUse(0, true)},
		{Actor: "desktopB", Action: func(ctx context.Context, net *Net) error {
			return world.device("desktop-b", world.islands[0])(ctx, net)
		}},
		{Actor: "desktopB", Action: world.firstUse(1, false)},
		{Actor: "desktopA", Action: world.expectLog(0, 0)},
		{Actor: "desktopB", Action: world.expectLog(1, 0)},
	}
	return &Schedule{Id: "FS-128", Steps: steps, Check: []Invariant{world.apiHoldsNothing()}, Tiers: []Tier{TierT2}}
}
