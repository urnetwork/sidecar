// FS-131 (§11.13.1's cap and refusal rows, §20.7's local stores row, D-EVS-75; owner decision 816) on T2: a holder's
// store, the real local backend over sidecartest's FakeFs, capped at its exact size by SetCap, its StorageCap read by
// a StorageQuota and evs's own QuotaGate over it, as a held store's service composes them (storage-service's
// OpenStorageService):
//
//   - at the exact cap each maintenance push kind (DELETE, CONSUME, ERASE, BASE, PATH_EPOCH), a CUT, a DROP with no
//     upload, a config or mailcfg push and an erasure's CLOSURE with its ?closure=1 uploads pass, the uploads with no
//     allowance or pacing (more than any hosted eraser's minute);
//   - a 1-byte ordinary push, a segment upload and a maintenance push naming a new segment are refused with
//     QuotaRefusal{store_cap, cap, used, upgrade false}, as at §20.7's limit (FS-47), the code evs records for FS-113's
//     refusals (403 QUOTA_LIMIT, QD-1534);
//   - a cap lowered below the store's size refuses and deletes nothing; none lifts it at the next decision;
//   - an uncapped store filling its disk: the write that fails for space commits nothing, and the store opens intact
//     after a power cut;
//   - neither api's stored-byte count nor its over-limit list (the Net's fake Quota) ever names the network.
//
// The twin, Fs131UnderTheCap: the same store under a cap one byte past its size, where every push passes.
//
// Readings and gaps: the pushes are classified by the gate evs's step 5c and segment route ask (QuotaGate.CheckPush,
// CheckUpload, ChargeClosure) rather than sent through an engine on the held store. OpenStorageService composes the
// same cap and quota on its ServiceHost, and NewLocalEvs builds this gate over them with OverLimitEveryCheck, but a
// push through the real local evs needs a client the held store admits, on its Genesis, which evs_world's local tier
// (storage-conformance's holder H, §22.4) builds. FI-31's oracle is storage-conformance's too and not bound yet
// (fault.FI(31) fails closed), so each schedule checks the row's own invariant, the store's objects never lost to a
// cap, after every step instead; FI-2's ledger holds no operation here, since no engine answers a push.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs131 = Register("FS-131", "", []Tier{TierT2}, Twin(Fs131AtTheCap, Fs131UnderTheCap))

// The store's directory and its network.
const fs131Directory = "network"

var fs131NetworkId = sidecar.Id{0x13, 0x1}

// One held store, its cap, its quota and evs's gate over them.
type fs131World struct {
	disk    *sidecartest.FakeFs
	backend *sidecar.StorageBackend
	cluster sidecar.BlobCluster
	cap     *sidecar.StorageCap
	gate    *evsservice.QuotaGate
	// every key the store has held, and none may go but by a delete the schedule makes
	kept []string
}

func (self *fs131World) open(ctx context.Context, net *Net) error {
	backend, err := sidecar.OpenStorageBackend(self.disk.Process(ctx), fs131Directory, net.Clock(), nil)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = backend.Close() })
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	if _, err := backend.CountBytes(ctx); err != nil {
		return err
	}
	settings := sidecar.DefaultStorageCapSettings()
	// the disk here is the fake's, far under a real reserve: the reserve is the unit tests'
	settings.ReserveByteCount = 0
	var capByteCount int64
	if self.cap != nil {
		capByteCount = self.cap.Cap()
	}
	settings.CapByteCount = capByteCount
	storageCap, err := sidecar.NewStorageCap(&sidecar.StorageCapArgs{Store: backend, Clock: net.Clock(), Settings: settings})
	if err != nil {
		return err
	}
	quota := sidecar.NewStorageQuota(fs131NetworkId, net.Clock(), nil, storageCap, nil)
	gateSettings := evsservice.DefaultQuotaGateSettings()
	gateSettings.OverLimitEveryCheck = true
	gate, err := evsservice.NewQuotaGate(ctx, &sidecar.ServiceHost{Quota: quota, Clock: net.Clock()}, gateSettings)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, gate.Close)
	self.backend, self.cluster, self.cap, self.gate = backend, cluster, storageCap, gate
	return nil
}

func (self *fs131World) setup(ctx context.Context, net *Net) error {
	self.disk = sidecartest.NewFakeFs(net.Faults(), nil)
	if err := self.open(net.Context(), net); err != nil {
		return err
	}
	for i := range 4 {
		if err := self.put(ctx, fmt.Sprintf("seg/%d", i), strings.Repeat("s", 100+i)); err != nil {
			return err
		}
	}
	return nil
}

func (self *fs131World) put(ctx context.Context, key string, body string) error {
	if _, err := self.cluster.PutIfNoneMatch(ctx, key, []byte(body), nil); err != nil {
		return err
	}
	self.kept = append(self.kept, key)
	return nil
}

func (self *fs131World) used() int64 {
	used, _ := self.backend.ByteCount()
	return used
}

// The cap at the store's exact size, plus extra bytes.
func (self *fs131World) capAt(extra int64) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		self.cap.SetCap(self.used() + extra)
		return nil
	}
}

func (self *fs131World) network() connect.Id {
	return connect.Id(fs131NetworkId)
}

// The pushes and uploads that pass at the cap, by name.
func (self *fs131World) passing() map[string]*evsservice.QuotaPush {
	network := self.network()
	pushes := map[string]*evsservice.QuotaPush{
		"cut":            {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CUT), InlineRecordCount: 1},
		"drop":           {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_DROP)},
		"closure":        {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE), InlineRecordCount: 2},
		"config":         {NetworkId: network, Authorization: true, InlineRecordCount: 1},
		"mailcfg":        {NetworkId: network, Authorization: true, NewSegmentCount: 1},
		"repo delete":    {NetworkId: network, Lifecycle: true},
		"versionless rm": {NetworkId: network},
	}
	for _, flag := range []protocol.EvsPushFlag{
		protocol.EvsPushFlag_EVS_PUSH_DELETE, protocol.EvsPushFlag_EVS_PUSH_CONSUME, protocol.EvsPushFlag_EVS_PUSH_ERASE,
		protocol.EvsPushFlag_EVS_PUSH_BASE, protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH,
	} {
		pushes[flag.String()] = &evsservice.QuotaPush{NetworkId: network, Flags: uint32(flag)}
	}
	return pushes
}

// What the cap refuses.
func (self *fs131World) refused() map[string]*evsservice.QuotaPush {
	network := self.network()
	return map[string]*evsservice.QuotaPush{
		"1-byte push":               {NetworkId: network, InlineRecordCount: 1},
		"segment push":              {NetworkId: network, NewSegmentCount: 1},
		"segment-naming CONSUME":    {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME), NewSegmentCount: 1},
		"segment-naming PATH_EPOCH": {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), StagedSegmentCount: 1},
	}
}

func (self *fs131World) expectPassing(ctx context.Context, net *Net) error {
	for name, push := range self.passing() {
		if refusal := self.gate.CheckPush(push); refusal != nil {
			return fmt.Errorf("%s refused at the cap: %+v", name, refusal)
		}
	}
	// an erasure's uploads within the rekey bound: no allowance or pacing, past any hosted eraser's 60 a minute
	for i := range 100 {
		refusal, err := self.gate.ChargeClosure(ctx, self.network(), connect.Id{0x99}, sidecar.QuotaClosureUploadMaxByteCount, connect.NewId())
		if err != nil || refusal != nil {
			return fmt.Errorf("closure upload %d at the cap: %+v, %v", i, refusal, err)
		}
	}
	return nil
}

// Each payload push is refused as at the storage limit when refuse, and passes otherwise.
func (self *fs131World) expectPayload(refuse bool) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		used := self.used()
		capByteCount := self.cap.Cap()
		check := func(name string, refusal *sidecar.QuotaRefusal) error {
			if !refuse {
				if refusal != nil {
					return fmt.Errorf("%s refused under the cap: %+v", name, refusal)
				}
				return nil
			}
			if refusal == nil {
				return fmt.Errorf("%s passed at the cap", name)
			}
			want := sidecar.QuotaRefusal{LimitKey: sidecar.QuotaLimitKeyStoreCap, Limit: capByteCount, Used: used}
			if *refusal != want {
				return fmt.Errorf("%s refused with %+v, not %+v", name, refusal, want)
			}
			return nil
		}
		for name, push := range self.refused() {
			if err := check(name, self.gate.CheckPush(push)); err != nil {
				return err
			}
		}
		return check("segment upload", self.gate.CheckUpload(self.network(), false, false))
	}
}

// Nothing the store held is gone but what the schedule deleted.
func (self *fs131World) intact() Invariant {
	return NewInvariant("FS-131 store intact", func(ctx context.Context, oracle *Oracle) error {
		if self.backend == nil {
			return nil
		}
		for _, key := range self.kept {
			if _, err := self.cluster.Head(ctx, key); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		return nil
	})
}

// api never hears of the held store: no stored bytes and no over-limit entry for its network, a downgrade's grace
// (storage-tiers-server's GraceNetworks, §20.7) included.
func (self *fs131World) apiNamesNothing(ctx context.Context, net *Net) error {
	quota := net.Fakes().Quota
	if delta := quota.StoredDelta(self.network()); delta != 0 {
		return fmt.Errorf("api counts %d stored bytes for the held store's network", delta)
	}
	overLimit, err := quota.OverLimit(ctx)
	if err != nil {
		return err
	}
	if overLimit.StorageNetworkIdRefusals[self.network()] != nil || overLimit.SpentNetworkIdRefusals[self.network()] != nil ||
		overLimit.GraceNetworks[self.network()] != nil {
		return errors.New("api's over-limit list names the held store's network")
	}
	return nil
}

func (self *fs131World) expectKeysUnchanged(before []string) error {
	objects, _, err := self.backend.ListObjects(context.Background(), "", 1000)
	if err != nil {
		return err
	}
	after := []string{}
	for _, object := range objects {
		after = append(after, object.Key)
	}
	if !slices.Equal(before, after) {
		return fmt.Errorf("the store changed from %v to %v", before, after)
	}
	return nil
}

// See the file header.
func Fs131AtTheCap(net *Net) *Schedule {
	world := &fs131World{}
	var keys []string
	steps := []*Step{
		{Actor: "holder", Action: world.setup},
		{Actor: "person", Action: world.capAt(0)},
		{Actor: "evs", Action: world.expectPassing},
		{Actor: "evs", Action: world.expectPayload(true)},
		{Actor: "person", Action: func(ctx context.Context, net *Net) error {
			sorted := slices.Clone(world.kept)
			slices.Sort(sorted)
			keys = sorted
			world.cap.SetCap(world.used() / 2)
			return world.expectKeysUnchanged(keys)
		}},
		{Actor: "evs", Action: world.expectPayload(true)},
		{Actor: "evs", Action: world.expectPassing},
		{Actor: "person", Action: func(ctx context.Context, net *Net) error {
			world.cap.SetCap(0)
			return nil
		}},
		{Actor: "evs", Action: world.expectPayload(false)},
		{Actor: "holder", Action: func(ctx context.Context, net *Net) error {
			// uncapped, the disk fills: the write that fails for space commits nothing
			before := world.used()
			world.disk.SetDiskByteCount(world.disk.ByteCount() + 64)
			if _, err := world.cluster.PutIfNoneMatch(ctx, "seg/huge", []byte(strings.Repeat("h", 4096)), nil); err == nil {
				return errors.New("a write past the disk landed")
			}
			if after := world.used(); after != before {
				return fmt.Errorf("the failed write counted: %d to %d", before, after)
			}
			return nil
		}},
		{Actor: "holder", Action: func(ctx context.Context, net *Net) error {
			if err := world.backend.Close(); err != nil {
				return err
			}
			world.disk.PowerLoss()
			world.disk.SetDiskByteCount(0)
			if err := world.open(net.Context(), net); err != nil {
				return err
			}
			if _, err := world.cluster.Head(ctx, "seg/huge"); !errors.Is(err, sidecar.ErrBlobNotFound) {
				return fmt.Errorf("the failed write is in the reopened store: %v", err)
			}
			return world.expectKeysUnchanged(keys)
		}},
		{Actor: "check", Action: world.apiNamesNothing},
	}
	return &Schedule{
		Id: "FS-131", Steps: steps, Check: []Invariant{world.intact()}, Tiers: []Tier{TierT2},
		Refuses: "a 1-byte push, a segment upload and a segment-naming maintenance push at the store's exact cap, store_cap",
	}
}

// See the file header.
func Fs131UnderTheCap(net *Net) *Schedule {
	world := &fs131World{}
	steps := []*Step{
		{Actor: "holder", Action: world.setup},
		{Actor: "person", Action: world.capAt(1)},
		{Actor: "evs", Action: world.expectPassing},
		{Actor: "evs", Action: world.expectPayload(false)},
		{Actor: "check", Action: world.apiNamesNothing},
	}
	return &Schedule{Id: "FS-131", Steps: steps, Check: []Invariant{world.intact()}, Tiers: []Tier{TierT2}}
}
