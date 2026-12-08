//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-128 (§7.9's Local stores, island and TOFU rows, §11.13.1, D-EVS-73, D-TEAM-34; owner decision 816; STORAGE-814
// T14) on T2, the desktop case: two devices of one Community network, each holding its own island, a real storage
// service over sidecartest's FakeFs whose log the device reaches in process through its store handle
// (sidecar.NewStorageInProcessStoreHandle, the island's handle.Log(), no token):
//
//   - each island's first use posts its own Genesis and base 1 to its own service, and each log holds its own Genesis,
//     its own config repo and owner device, at position 1: two islands, two logs, two config repos;
//   - each device creates a repo of its own, which lands on its own island's log alone, at position 2: a repo of the
//     same name on each island is two repos with two ids;
//   - a statement signed under the other island's Genesis, a MemberAdmit or the other island's RepoCreate, is refused
//     by an island's log at its tip (403 config_refused), as naming a log, and repos, it does not know;
//   - each island's service refuses what api refuses (§22.8's tier rule): a directory's RepoCreate, which the island's
//     own rules take, is refused at its log outside the team tier (403 config_refused), and no log moves for any
//     refusal;
//   - neither handle carries a token function, and api (the Net's fakes) counts no stored byte and lists no
//     over-limit entry for the network: api holds no log entry, proj/ object or token of an island.
//
// The twin, Fs128ProSharesOneStore: the Pro shape, both devices on one store: the second device's own Genesis is
// refused there, and it reads the first's Genesis and the first's repo in the one log both share.
//
// fs128_test.go also runs §7.9's log suite and §22.7's admission rows with an island's own service in api's seat
// (D-TEST-19's tier rule).
//
// Readings and gaps: groups and generations per island and an evs or gkm call naming another island's repo need each
// island's own evs and gkm (NewLocalEvs and NewLocalGkm over its service's host, as cli/storage_engines.go builds
// them) and a device's call peer-authenticated through its island's handle, whose Principal carries scopes for its own
// island's repos alone (storage_auth.go). evs_world's local tier (storage-conformance, §22.4) runs evs's code over a
// local store but judges every caller by the world's own auth state, so it shows neither. Here the engines are inert,
// and those clauses are checked at the log, which is where an island's repos are named. FI-31's oracle judges the
// Net's own store on the local backend (the evs world's holder) and FI-34's needs its custody witness; an island here
// is a service over a FakeFs of its own, which neither reads, so the schedule checks its own invariants after each
// step. Exhaustive schedules are the review phase's.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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

// An island's service on disk, as a device's first use opens it: inert engines, on clock, the OS clock its wall.
func openFs128Service(networkId sidecar.Id, disk sidecar.StorageFs, clock *sidecartest.FakeClock) (*sidecar.StorageService, error) {
	return sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: networkId,
		Fs:        disk,
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return fs128Engine{}, fs128Engine{}, nil
		},
		Clock:   clock,
		OsClock: fs128OsClock{clock: clock},
	})
}

// Whether err is a log's refusal of an append at its tip, as api answers one: 403 config_refused.
func fs128RefusedAtTheTip(err error) bool {
	apiError := &sidecar.SidecarApiError{}
	return errors.As(err, &apiError) && apiError.Status == http.StatusForbidden && apiError.Code == "config_refused"
}

// One device's island: its service, its handle, the network its first use signs, and the repo its device made.
type fs128Island struct {
	name    string
	peer    *sidecar.StoragePeer
	service *sidecar.StorageService
	handle  *sidecar.StorageStoreHandle
	world   *sidecartest.ConfigLogSuiteWorld
	genesis []byte
	// the device's own repo's RepoCreate, once it lands
	repoCreate []byte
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
			opened, err := openFs128Service(self.networkId, sidecartest.NewFakeFs(net.Faults(), nil), net.Clock())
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

// The device creates a general repo of its own, through handle.Log(): it lands on its own island's log at position 2.
func (self *fs128World) createRepo(index int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		logClient, err := island.handle.LogClient()
		if err != nil {
			return err
		}
		signed := island.world.RepoCreate(protocol.RepoKind_REPO_KIND_GENERAL)
		pin, err := logClient.PostConfigDelta(ctx, signed)
		if err != nil {
			return fmt.Errorf("%s's own repo: %w", island.name, err)
		}
		if pin.GetVersion() != 2 {
			return fmt.Errorf("%s's own repo landed at %d", island.name, pin.GetVersion())
		}
		island.world.SetTip(pin)
		island.repoCreate = signed
		return nil
	}
}

// Each device's log reads genesisOf's Genesis, standing at version.
func (self *fs128World) expectLog(index int, genesisOf int, version uint64) func(context.Context, *Net) error {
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
		if projection.Tip == nil || projection.Tip.GetVersion() != version {
			return fmt.Errorf("%s's log stands at %v, not %d", island.name, projection.Tip, version)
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

// A statement of island from's.
type fs128Statement func(island *fs128Island) []byte

// A MemberAdmit by the island's owner device, signed at its tip.
func fs128MemberAdmit(island *fs128Island) []byte {
	return island.world.MemberAdmit()
}

// The RepoCreate of the repo the island's device made.
func fs128OwnRepo(island *fs128Island) []byte {
	return island.repoCreate
}

// A statement signed under island from's Genesis is refused by island to's log at its tip.
func (self *fs128World) crossRefused(from int, to int, statement fs128Statement) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		logClient, err := self.islands[to].handle.LogClient()
		if err != nil {
			return err
		}
		pin, err := logClient.PostConfigDelta(ctx, statement(self.islands[from]))
		if err == nil {
			return fmt.Errorf("%s's log took %s's statement at %v", self.islands[to].name, self.islands[from].name, pin)
		}
		if !fs128RefusedAtTheTip(err) {
			return fmt.Errorf("%s's log on %s's statement: %w", self.islands[to].name, self.islands[from].name, err)
		}
		return nil
	}
}

// §22.8's tier rule at the island's own service: a directory's RepoCreate, which the island's log's own rules take, is
// refused outside the team tier at its log, as api refuses it.
func (self *fs128World) tierRuleRefuses(index int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		directory := island.world.RepoCreate(protocol.RepoKind_REPO_KIND_DIRECTORY)
		err := island.service.ConfigSequencer().WithNetwork(ctx, self.networkId, func(log *sidecar.ConfigLog) error {
			return log.Check(directory, net.Clock().Now().UnixMilli()).Refusal
		})
		if err != nil {
			return fmt.Errorf("%s's directory fails the log's own rules, so no tier refuses it: %w", island.name, err)
		}
		logClient, err := island.handle.LogClient()
		if err != nil {
			return err
		}
		pin, err := logClient.PostConfigDelta(ctx, directory)
		if err == nil {
			return fmt.Errorf("%s's log took a directory outside the team tier at %v", island.name, pin)
		}
		if !fs128RefusedAtTheTip(err) {
			return fmt.Errorf("%s's log on a directory: %w", island.name, err)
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
		// a repo of the same name on each island: two repos, each on its own log
		{Actor: "desktopA", Action: world.createRepo(0)},
		{Actor: "desktopB", Action: world.createRepo(1)},
		{Actor: "desktopA", Action: world.crossRefused(1, 0, fs128MemberAdmit)},
		{Actor: "desktopB", Action: world.crossRefused(0, 1, fs128MemberAdmit)},
		{Actor: "desktopA", Action: world.crossRefused(1, 0, fs128OwnRepo)},
		{Actor: "desktopB", Action: world.crossRefused(0, 1, fs128OwnRepo)},
		{Actor: "desktopA", Action: world.tierRuleRefuses(0)},
		{Actor: "desktopB", Action: world.tierRuleRefuses(1)},
		// every refusal left each log where its own repo put it
		{Actor: "desktopA", Action: world.expectLog(0, 0, 2)},
		{Actor: "desktopB", Action: world.expectLog(1, 1, 2)},
	}
	return &Schedule{
		Id: "FS-128", Steps: steps, Check: []Invariant{world.apiHoldsNothing()}, Tiers: []Tier{TierT2},
		Refuses: "a statement signed under one island's Genesis at the other island's log, and a directory outside the team tier at an island's own",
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
		{Actor: "desktopA", Action: world.createRepo(0)},
		{Actor: "desktopA", Action: world.expectLog(0, 0, 2)},
		{Actor: "desktopB", Action: world.expectLog(1, 0, 2)},
	}
	return &Schedule{Id: "FS-128", Steps: steps, Check: []Invariant{world.apiHoldsNothing()}, Tiers: []Tier{TierT2}}
}
