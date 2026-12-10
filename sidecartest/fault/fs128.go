//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-128 (§7.9's Local stores, island and TOFU rows, §11.13.1, D-EVS-73, D-TEAM-34; owner decision 816; STORAGE-814
// T14) on T2, the desktop case: two devices of one Community network, each holding its own island, a real storage
// service over sidecartest's FakeFs whose log the device reaches in process through its store handle
// (sidecar.NewStorageInProcessStoreHandle, the island's handle.Log(), no token), and whose evs and gkm are the local
// engines a daemon builds over the service's host (fs128Engines, as cli's urStorageEngines builds them), each call
// judged by the island's own authenticator over the island's own log (storage_auth.go):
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
//   - each island's evs and gkm know its own repos alone: once the island's gate holds its log, its device places its
//     own repo at its island's evs (PUT, 200), whose repo/ object lands on the island's own store, reads it back (GET,
//     200) and reads its forms at its island's gkm (200); a call naming the other island's repo, the same name's other
//     id, is refused at both engines as naming a repo the island does not know (evs 403 SCOPE, gkm 403), since the
//     island's authenticator scopes its own state's repos alone, and the refused placement writes no repo/ object;
//   - the other island's device, reaching an island's service with its own identity key, is refused there at every
//     route, the island's repo's and its own repo's alike (403 storage peer refused): a member device that island's
//     log never admitted, which reaches no engine (§11.13.1's island row);
//   - neither handle carries a token function, and api (the Net's fakes) counts no stored byte and lists no
//     over-limit entry for the network: api holds no log entry, proj/ object or token of an island.
//
// The twin, Fs128ProSharesOneStore: the Pro shape, both devices on one store: the second device's own Genesis is
// refused there, and it reads the first's Genesis and the first's repo in the one log both share.
//
// fs128_test.go also runs §7.9's log suite and §22.7's admission rows with an island's own service in api's seat
// (D-TEST-19's tier rule).
//
// Readings and gaps: an island's gate learns its own log's appends only when asked, by a request that finds it holding
// no state (RequestAclGateSnapshot), or at its poll, every 5 minutes: the storage service builds its sequencer with no
// hooks, so no append tells the gate, where §8.9 has api INCR {acl_}v after each append and §11.13.1's memory row keeps
// the {acl_}e window in the holder's process. So a repo an island makes after its gate has loaded is refused at its
// own evs and gkm (403 SCOPE at evs, its placement among them) until that poll: the island's authenticator scopes the
// state the gate holds. This schedule asks each island's gate once its log is complete, as a first request asks, and
// the gate never polls on the Net's clock. A group and its generations on each island need KF1 at gkm, a GroupForm and
// gen/1 signed with the device's identity key under gkm's purposes (GkmGroupClient over the island's handle); this
// world's devices are the log world's signers (sidecartest's ConfigLogSuiteWorld), which sign config statements alone,
// so no group is formed here: each island's repos are shown at its log, where its RepoCreate names them, and at its
// gkm, which reads its own repo's forms, none yet, and refuses the other island's. FI-31's oracle judges the Net's own
// store on the local backend (the evs world's holder) and FI-34's needs its custody witness; an island here is a
// service over a FakeFs of its own, which neither reads, so the schedule checks its own invariants after each step.
// Exhaustive schedules are the review phase's.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs128 = Register("FS-128", "", []Tier{TierT2}, Twin(Fs128IslandsEachTheirOwn, Fs128ProSharesOneStore))

// The most of an answer's body a call reads: an evs refusal or a service's text, far under it.
const fs128ReplyMaxByteCount = 64 * 1024

// An engine that serves nothing, for a service whose log alone a test reads (fs128_test.go's log suite and admission
// rows).
type fs128Engine struct{}

func (fs128Engine) Ready() bool { return true }
func (fs128Engine) Drain()      {}
func (fs128Engine) Close()      {}
func (fs128Engine) Handler() http.Handler {
	return http.NotFoundHandler()
}

// Inert evs and gkm, for a service whose log alone a test reads.
func fs128InertEngines(*sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
	return fs128Engine{}, fs128Engine{}, nil
}

// The revocation reader both engines take: the store's authenticator (storage_auth.go), which reads the island's log
// alone.
type fs128Revocations interface {
	Check(ctx context.Context, principal *sidecar.Principal) error
}

// An island's evs and gkm, built over the host its service filled as a daemon builds a held store's (cli's
// urStorageEngines): evsservice.NewLocalEvs on the local defaults with a local store's own routes,
// gkmservice.ShredGroup as its group shredding and dropverify.Verify as its format 2 drop verifier, and
// gkmservice.NewLocalGkm over evs's verified gate cache, the store's authenticator the revocation reader of both. On a
// schedule's clock, the Net's fake one, which moves only at a step's Advance, the gate neither polls nor backs off
// after a failed load (gkm's reconciler asks for the island's network at its start, before any Genesis, and that load
// fails), and each load it finishes is marked on loaded.
type fs128Engines struct {
	ctx context.Context
	evs *evsservice.LocalEvs
	// one mark for the loads the gate finished since a wait last read it; the wait then reads the gate's state
	loaded chan struct{}
}

// Engines whose work ends with ctx, built when the service opens.
func newFs128Engines(ctx context.Context) *fs128Engines {
	return &fs128Engines{ctx: ctx, loaded: make(chan struct{}, 1)}
}

// sidecar.SidecarStorageEngines: see fs128Engines.
func (self *fs128Engines) build(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
	networkId, ok := sidecar.StorageHostNetworkId(host)
	if !ok {
		return nil, nil, errors.New("FS-128's engines: the host is no storage service's")
	}
	revocations, ok := host.Authenticator.(fs128Revocations)
	if !ok {
		return nil, nil, errors.New("FS-128's engines: the host's authenticator reads no revocations")
	}
	if host.Budget == nil {
		budget, err := evsservice.NewLocalWriteOrder(host.Clock, nil)
		if err != nil {
			return nil, nil, err
		}
		host.Budget = budget
	}
	settings := evsservice.LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	settings.Engine.LocalStoreRoutes = true
	settings.Gate.PollInterval = 0
	settings.Gate.FailureBackoff = 0
	settings.Gate.OnLoad = func(sidecar.Id, *bridge.AuthPin, error) {
		select {
		case self.loaded <- struct{}{}:
		default:
		}
	}
	evs, err := evsservice.NewLocalEvs(self.ctx, host, settings, evsservice.LocalEvsDeps{
		Revocations: revocations,
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return gkmservice.ShredGroup(ctx, host, cluster, repoId, final, nil)
		},
		DropVerifier: fsDropVerifier{},
	})
	if err != nil {
		return nil, nil, err
	}
	gkm, err := gkmservice.NewLocalGkm(self.ctx, host, nil, gkmservice.LocalGkmDeps{
		NetworkId: networkId, Gate: evs.GateCache(), Revocations: revocations,
	})
	if err != nil {
		evs.Close()
		return nil, nil, err
	}
	self.evs = evs
	return evs, gkm, nil
}

// The OS clock a test's service reads: the Net's fake clock, its wall known.
type fs128OsClock struct {
	clock *sidecartest.FakeClock
}

func (self fs128OsClock) Read() sidecar.StorageOsClockReading {
	now := self.clock.Now()
	return sidecar.StorageOsClockReading{WallKnown: true, Wall: now, Monotonic: now.Sub(sidecartest.DefaultClockStart())}
}

// An island's service on disk, as a device's first use opens it: engines built over its host, on clock, the OS clock
// its wall.
func openFs128Service(networkId sidecar.Id, disk sidecar.StorageFs, clock *sidecartest.FakeClock, engines sidecar.SidecarStorageEngines) (*sidecar.StorageService, error) {
	return sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: networkId,
		Fs:        disk,
		Engines:   engines,
		Clock:     clock,
		OsClock:   fs128OsClock{clock: clock},
	})
}

// Whether err is a log's refusal of an append at its tip, as api answers one: 403 config_refused.
func fs128RefusedAtTheTip(err error) bool {
	apiError := &sidecar.SidecarApiError{}
	return errors.As(err, &apiError) && apiError.Status == http.StatusForbidden && apiError.Code == "config_refused"
}

// One device's island: its service and engines, its handle, the network its first use signs, and the repo its device
// made.
type fs128Island struct {
	name    string
	peer    *sidecar.StoragePeer
	service *sidecar.StorageService
	engines *fs128Engines
	handle  *sidecar.StorageStoreHandle
	world   *sidecartest.ConfigLogSuiteWorld
	genesis []byte
	// the position of the newest append this device landed on its log
	tip uint64
	// the device's own repo's RepoCreate, once it lands
	repoCreate []byte
}

// The id of the repo the island's device made, from its RepoCreate.
func (self *fs128Island) repoId() (sidecar.Id, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.repoCreate, signed); err != nil {
		return sidecar.Id{}, fmt.Errorf("%s's RepoCreate: %w", self.name, err)
	}
	create := &protocol.RepoCreate{}
	if err := proto.Unmarshal(signed.GetBody(), create); err != nil {
		return sidecar.Id{}, fmt.Errorf("%s's RepoCreate body: %w", self.name, err)
	}
	return sidecar.IdFromBytes(create.GetRepoId())
}

// Whether the island's own store holds the object at key, on its first cluster, where evs keeps a repo's repo/.
func (self *fs128Island) holds(ctx context.Context, key string) (bool, error) {
	cluster, err := self.service.Backend().BlobStore().FirstCluster()
	if err != nil {
		return false, err
	}
	_, err = cluster.Head(ctx, key)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// evs's path of a repo, its id in the 32 lowercase hex characters evs's paths take.
func fs128EvsRepoPath(repoId sidecar.Id) string {
	return "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
}

// gkm's path of a repo's GroupForms.
func fs128GkmFormsPath(repoId sidecar.Id) string {
	return "/gkm/repos/" + sidecar.EvsKeyId(repoId) + "/forms"
}

// One call a device makes at an island's service, and the answer it expects: a status, and an evs refusal's code or a
// service's text where one is named.
type fs128Call struct {
	method string
	path   string
	status int
	code   protocol.EvsRefusalCode
	text   string
}

// Makes the call on transport and holds its answer to what it expects.
func (self fs128Call) check(ctx context.Context, transport http.RoundTripper) error {
	request, err := http.NewRequestWithContext(ctx, self.method, sidecar.StorageServiceUrl+self.path, nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return fmt.Errorf("%s %s: %w", self.method, self.path, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, fs128ReplyMaxByteCount))
	if err != nil {
		return fmt.Errorf("%s %s's answer: %w", self.method, self.path, err)
	}
	if response.StatusCode != self.status {
		return fmt.Errorf("%s %s answered %d, not %d: %q", self.method, self.path, response.StatusCode, self.status, body)
	}
	if self.code != 0 {
		reply := &protocol.EvsRefusalReply{}
		if err := proto.Unmarshal(body, reply); err != nil || reply.GetCode() != self.code {
			return fmt.Errorf("%s %s refused %s, not %s", self.method, self.path, reply.GetCode(), self.code)
		}
	}
	if self.text != "" && !strings.Contains(string(body), self.text) {
		return fmt.Errorf("%s %s answered %q, not %q", self.method, self.path, body, self.text)
	}
	return nil
}

// Makes each call on transport in turn.
func fs128CheckCalls(ctx context.Context, transport http.RoundTripper, calls ...fs128Call) error {
	for _, call := range calls {
		if err := call.check(ctx, transport); err != nil {
			return err
		}
	}
	return nil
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
		if shared != nil {
			island.service, island.engines = shared.service, shared.engines
		} else {
			engines := newFs128Engines(net.Context())
			opened, err := openFs128Service(self.networkId, sidecartest.NewFakeFs(net.Faults(), nil), net.Clock(), engines.build)
			if err != nil {
				return err
			}
			context.AfterFunc(net.Context(), func() { _ = opened.Close() })
			island.service, island.engines = opened, engines
		}
		holderId := island.peer.SidecarId
		island.handle = sidecar.NewStorageInProcessStoreHandle(
			sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, Name: name}, island.service, island.peer)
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
		island.tip = pin.GetVersion()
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
		island.tip = pin.GetVersion()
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

// The island's engines load its log: the device asks the island's gate, as a request that finds it holding no state
// asks (RequestAclGateSnapshot), and waits until the gate holds the log's tip, failing after a real-time bound only a
// broken gate reaches, lengthened by the process's time factor (QD-1673).
func (self *fs128World) load(index int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		gate := island.engines.evs.GateCache()
		gate.Changed(self.networkId)
		bound := time.After(sidecartest.Scaled(30 * time.Second))
		for {
			snapshot, status := gate.State(self.networkId)
			if status == sidecar.AclGateLoaded && snapshot != nil && snapshot.Pin.GetVersion() == island.tip {
				return nil
			}
			select {
			case <-island.engines.loaded:
			case <-bound:
				var held *bridge.AuthPin
				if snapshot != nil {
					held = snapshot.Pin
				}
				return fmt.Errorf("%s's gate holds %v (status %d), not its log's tip %d", island.name, held, status, island.tip)
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

// The device's own repo at its island's engines: placed at evs and read back, its repo/ object on the island's own
// store, and its forms read at gkm, none yet.
func (self *fs128World) ownRepo(index int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[index]
		repoId, err := island.repoId()
		if err != nil {
			return err
		}
		err = fs128CheckCalls(ctx, island.handle.Evs().Transport,
			fs128Call{method: http.MethodPut, path: fs128EvsRepoPath(repoId), status: http.StatusOK},
			fs128Call{method: http.MethodGet, path: fs128EvsRepoPath(repoId), status: http.StatusOK},
		)
		if err != nil {
			return fmt.Errorf("%s's own repo at its island's evs: %w", island.name, err)
		}
		err = fs128CheckCalls(ctx, island.handle.Gkm().Transport,
			fs128Call{method: http.MethodGet, path: fs128GkmFormsPath(repoId), status: http.StatusOK},
		)
		if err != nil {
			return fmt.Errorf("%s's own repo at its island's gkm: %w", island.name, err)
		}
		held, err := island.holds(ctx, sidecar.EvsRepoObjectKey(repoId))
		if err != nil {
			return err
		}
		if !held {
			return fmt.Errorf("%s's placement wrote no repo/ object on its island's store", island.name)
		}
		return nil
	}
}

// Island to's device names island from's repo, the same name's other id, at its own island's evs and gkm: each refuses
// it as a repo the island does not know, and the refused placement writes nothing.
func (self *fs128World) crossRepo(from int, to int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		island := self.islands[to]
		repoId, err := self.islands[from].repoId()
		if err != nil {
			return err
		}
		err = fs128CheckCalls(ctx, island.handle.Evs().Transport,
			fs128Call{method: http.MethodPut, path: fs128EvsRepoPath(repoId), status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
			fs128Call{method: http.MethodGet, path: fs128EvsRepoPath(repoId), status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
		)
		if err != nil {
			return fmt.Errorf("%s's evs on %s's repo: %w", island.name, self.islands[from].name, err)
		}
		err = fs128CheckCalls(ctx, island.handle.Gkm().Transport,
			fs128Call{method: http.MethodGet, path: fs128GkmFormsPath(repoId), status: http.StatusForbidden},
		)
		if err != nil {
			return fmt.Errorf("%s's gkm on %s's repo: %w", island.name, self.islands[from].name, err)
		}
		held, err := island.holds(ctx, sidecar.EvsRepoObjectKey(repoId))
		if err != nil {
			return err
		}
		if held {
			return fmt.Errorf("%s's store holds a repo/ object of %s's repo", island.name, self.islands[from].name)
		}
		return nil
	}
}

// Island from's device reaches island to's service as a remote peer, its Hello proving its own identity key: a member
// device to's log never admitted, refused at the service on every route, to's repo's and its own repo's alike.
func (self *fs128World) otherDevice(from int, to int) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		device, island := self.islands[from], self.islands[to]
		islandRepoId, err := island.repoId()
		if err != nil {
			return err
		}
		ownRepoId, err := device.repoId()
		if err != nil {
			return err
		}
		transport := island.service.Transport(&sidecar.StoragePeer{
			NetworkId: self.networkId, ClientId: sidecar.NewId(), SidecarId: device.peer.SidecarId,
			IdentityPublicKey: device.world.OwnerIdentityPublicKey(), MemberId: self.memberId,
		})
		if idle, ok := transport.(interface{ CloseIdleConnections() }); ok {
			defer idle.CloseIdleConnections()
		}
		refused := func(method string, path string) fs128Call {
			return fs128Call{method: method, path: path, status: http.StatusForbidden, text: "storage peer refused"}
		}
		err = fs128CheckCalls(ctx, transport,
			refused(http.MethodGet, fs128EvsRepoPath(islandRepoId)),
			refused(http.MethodGet, fs128GkmFormsPath(islandRepoId)),
			refused(http.MethodGet, fs128EvsRepoPath(ownRepoId)),
		)
		if err != nil {
			return fmt.Errorf("%s at %s's service: %w", device.name, island.name, err)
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
		// each island's evs and gkm, over its own log, know its own repo alone
		{Actor: "desktopA", Action: world.load(0)},
		{Actor: "desktopB", Action: world.load(1)},
		{Actor: "desktopA", Action: world.ownRepo(0)},
		{Actor: "desktopB", Action: world.ownRepo(1)},
		{Actor: "desktopA", Action: world.crossRepo(1, 0)},
		{Actor: "desktopB", Action: world.crossRepo(0, 1)},
		// and each island's service refuses the other island's device
		{Actor: "desktopB", Action: world.otherDevice(1, 0)},
		{Actor: "desktopA", Action: world.otherDevice(0, 1)},
	}
	return &Schedule{
		Id: "FS-128", Steps: steps, Check: []Invariant{world.apiHoldsNothing()}, Tiers: []Tier{TierT2},
		Refuses: "a statement signed under one island's Genesis at the other island's log, a directory outside the team tier at an island's own, the other island's repo at an island's evs and gkm, and the other island's device at an island's service",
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
