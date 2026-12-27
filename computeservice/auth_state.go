// The real ComputeAuthState: the broker's newest verified authorization state is §8.9's one per-process gate cache,
// sidecar.AclGateCache (C-09), which the compute block's host builds over proj/ on the first metadata cluster as
// tlsedge's does, and §7.8's rev/ objects are the root's RevocationChecker, so the broker judges a token by the log
// alone and api stays a carrier:
//
//	CheckRevocation  rev/ for the token's client, sidecar and member, each answer kept at most RevocationSettings' age
//	Caller           the token's ur_sidecar_id an admitted, unrevoked sidecar of the token's network in the newest
//	                 verified state, and in standing as the exchange judges one (not parked or suspended, its
//	                 not_after unpassed), with its member, role, tags and admission flags read from its row through
//	                 the state's view. The token's (ur_sidecar_id, ur_client_id) pair is §5's binding as the exchange
//	                 bound it (QD-717). An agents' enclave's incarnation in standing is a caller too, with its tags and
//	                 no member, for the read of its own row (QD-1808)
//	Features         the newest base's ProjectionSettings.auth_features (field 3, §16.6's reserve row), read by number,
//	                 so a build from before CACL's reservation still sees a bit a newer writer set, as an unknown
//	                 field, and holds the network rather than serve it under rules it does not know
//
// Community (D-CACL-9; owner decision 816): a network the cache holds as a local store (sidecar.AclGateLocalStore),
// which its source says only where the host's own rows say the network keeps its log in one, has no log, rows or base
// here. Caller then answers the token's ur_sidecar_id as the network's client, which the exchange checked active and
// bound to it when it issued the token, counting to the network's one member, its owner, as ComputeNetworkOwners reads
// it from the host's account rows, which hold no policy. Before using those defaults, the state confirms that the
// network is still Community and the owner still matches. A local cache entry can survive a failed hosted reload.
// ComputeOwnerCache keeps the owners in memory over the host's read.
//
// Every doubt answers ComputeAuthUnknown, which the broker answers 503: a network not loaded, no rev/ reader, a
// feature field that does not parse, a Community owner not read yet or with no reader.
//
// Safe for concurrent use. Caller and feature checks use one verified snapshot or confirmed Community defaults.
// The cached authorization must match the current tier in either direction.

package computeservice

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"iter"
	"math"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ProjectionSettings' field that carries the authorization features (§16.6's reserve row; Appendix D).
const computeProjectionAuthFeaturesField protowire.Number = 3

// SidecarRow.capabilities' bit 3, an enclave incarnation's admission (§11.4; CACL-M11-02 declares its name).
const computeSidecarCapabilityEnclave uint32 = 8

// §8.9's gate cache as the real state reads it: sidecar.AclGateCache's methods, or a test's stand-in.
type ComputeAclGate interface {
	// The network's verified state and what the cache says of it, with no I/O.
	State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus)
	// Tells the cache a gate needs the network, which starts its load.
	Changed(networkId sidecar.Id)
}

// The rev/ reader the real state uses: sidecar.RevocationChecker's Check, or a test's stand-in.
type ComputeRevocationReader interface {
	Check(ctx context.Context, principal *sidecar.Principal) error
}

// Who a Community network's one member is, its owner (D-CACL-9), as the host reads it from its own account rows,
// which hold no policy (owner decision 816): ComputeOwnerCache, or a test's stand-in. Safe for concurrent use.
type ComputeNetworkOwners interface {
	// The network's owner, Allowed; Unknown while it is read, or after a read that failed with none held; Denied for a
	// network that names none. From memory.
	Owner(networkId sidecar.Id) (sidecar.Id, ComputeAuthAnswer)
}

// What a host's owner read answers for a network whose rows name no owner, as for one they do not hold.
var ErrComputeNetworkOwnerNone = errors.New("compute: the network names no owner")

// Reads a network's owner from the host's rows: ErrComputeNetworkOwnerNone where they name none, any other error where
// the read failed. Called on a goroutine of ComputeOwnerCache's own, under ctx.
type ComputeNetworkOwnerLoad func(ctx context.Context, networkId sidecar.Id) (sidecar.Id, error)

// Confirms that networkId's current tier matches the cached authorization. A nil communityOwner requires hosted
// policy. Otherwise the network must still be Community and have the named personal owner. A tier mismatch or
// unreadable facts answer Unknown, and Community without the matching personal owner answers Denied.
type ComputeTierCheck func(ctx context.Context, networkId sidecar.Id, communityOwner *sidecar.Id) ComputeAuthAnswer

// The real ComputeAuthState. See the file header.
type AclComputeAuthState struct {
	gate        ComputeAclGate
	revocations ComputeRevocationReader
	owners      ComputeNetworkOwners
	checkTier   ComputeTierCheck
	clock       sidecar.Clock
}

var _ ComputeAuthState = (*AclComputeAuthState)(nil)
var _ computeNetworkCallers = (*AclComputeAuthState)(nil)

// The state over gate, reading rev/ through revocations and judging not_after on clock (nil: real time). A nil gate
// or revocations answers every check that needs it 503, and so is every Community network's caller, since this state
// reads no owner (NewComputeAuthStateWithOwners).
func NewComputeAuthState(gate ComputeAclGate, revocations ComputeRevocationReader, clock sidecar.Clock) *AclComputeAuthState {
	return NewComputeAuthStateWithOwners(gate, revocations, nil, nil, clock)
}

// The state as NewComputeAuthState's, with the owner cache and current facts needed to authorize a Community caller
// (D-CACL-9). A nil owners or checkTier answers every such caller 503. A hosted-only composition may omit both.
func NewComputeAuthStateWithOwners(gate ComputeAclGate, revocations ComputeRevocationReader, owners ComputeNetworkOwners, checkTier ComputeTierCheck, clock sidecar.Clock) *AclComputeAuthState {
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return &AclComputeAuthState{gate: gate, revocations: revocations, owners: owners, checkTier: checkTier, clock: clock}
}

// The network's verified snapshot, or local true where the cache holds the network as a local store, Community's
// (sidecar.AclGateLocalStore), with no snapshot. A miss asks the cache to load the network, as
// sidecar.RequestAclGateSnapshot does, but for a local store, which the cache's poll asks after itself.
func (self *AclComputeAuthState) state(ctx context.Context, networkId sidecar.Id) (snapshot *sidecar.AclGateSnapshot, local bool) {
	if self.gate == nil {
		return nil, false
	}
	snapshot, status := self.gate.State(networkId)
	switch {
	case status == sidecar.AclGateLocalStore:
		return nil, true
	case status == sidecar.AclGateLoaded && snapshot != nil:
		if snapshot.Acl == nil {
			return nil, false
		}
		if self.checkTier != nil && self.checkTier(ctx, networkId, nil) != ComputeAuthAllowed {
			self.gate.Changed(networkId)
			return nil, false
		}
		return snapshot, false
	}
	self.gate.Changed(networkId)
	return nil, false
}

// See ComputeAuthState: ErrComputeTokenRevoked when an object voids a subject, any other error when the broker cannot
// tell.
func (self *AclComputeAuthState) CheckRevocation(ctx context.Context, principal *sidecar.Principal) error {
	if self.revocations == nil {
		return errors.New("this broker reads no revocations")
	}
	err := self.revocations.Check(ctx, principal)
	if errors.Is(err, sidecar.ErrRevocationVoidsToken) {
		return fmt.Errorf("%w: %w", ErrComputeTokenRevoked, err)
	}
	return err
}

// See ComputeAuthState and the file header.
func (self *AclComputeAuthState) Caller(principal *sidecar.Principal) (*ComputeCaller, ComputeAuthAnswer) {
	return self.caller(context.Background(), principal)
}

func (self *AclComputeAuthState) caller(ctx context.Context, principal *sidecar.Principal) (*ComputeCaller, ComputeAuthAnswer) {
	if principal == nil {
		return nil, ComputeAuthUnknown
	}
	snapshot, local := self.state(ctx, sidecar.Id(principal.NetworkId))
	if local {
		return self.communityCaller(ctx, principal)
	}
	if snapshot == nil {
		return nil, ComputeAuthUnknown
	}
	return self.snapshotCaller(snapshot, principal)
}

// The caller a token's sidecar is in snapshot.
func (self *AclComputeAuthState) snapshotCaller(snapshot *sidecar.AclGateSnapshot, principal *sidecar.Principal) (*ComputeCaller, ComputeAuthAnswer) {
	if principal.SidecarId == nil {
		return nil, ComputeAuthDenied
	}
	sidecarId := sidecar.Id(*principal.SidecarId)
	view := snapshot.Acl.View()
	admitted := view.Sidecar(sidecarId)
	if admitted == nil || admitted.Row == nil || view.Parked(sidecarId) || snapshot.Acl.Suspended(sidecarId) {
		return nil, ComputeAuthDenied
	}
	// an agents' enclave names its sponsor and its tags at once, which Admitted answers for no sidecar. Its incarnation
	// is a caller of its own, which the guard lets call the routes marked for it alone (ComputeRoute.EnclaveCalls)
	if !snapshot.Acl.Admitted(sidecarId) && !snapshot.Acl.AgentsEnclaveStanding(sidecarId, self.clock.Now().UnixMilli()) {
		return nil, ComputeAuthDenied
	}
	if snapshot.Acl.IsGoAppSidecar(sidecarId) {
		// it holds its RepoGrants and nothing else, and each start would bring a budget of its own (DESIGN-COMPUTE.md §58.6)
		return nil, ComputeAuthDenied
	}
	row := admitted.Row
	if notAfter := row.GetNotAfter(); notAfter != 0 && notAfter <= self.clock.Now().UnixMilli() {
		return nil, ComputeAuthDenied
	}
	caller := &ComputeCaller{
		Principal:          principal,
		NetworkId:          sidecar.Id(principal.NetworkId),
		ClientId:           sidecar.Id(principal.ClientId),
		SidecarId:          sidecarId,
		TagIds:             append([]sidecar.Id{}, admitted.TagIds...),
		Consented:          snapshot.Acl.Consented(sidecarId),
		ReadOnly:           row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0,
		Ephemeral:          admitted.Ephemeral,
		DelegationAdmitted: 0 < len(row.GetDelegationId()),
		EnclaveIncarnation: row.GetCapabilities()&computeSidecarCapabilityEnclave != 0,
		Snapshot:           snapshot,
	}
	if caller.EnclaveIncarnation {
		sponsorId, sponsored := snapshot.Acl.AgentsEnclaveSponsor(sidecarId, self.clock.Now().UnixMilli())
		if admission, ok := sidecar.ConfigRowEnclaveAdmission(row); ok && sponsored {
			caller.SponsorId = sponsorId
			caller.EnclaveTagId = admission.EnclaveTagId
		}
	}
	if len(admitted.TagIds) == 0 {
		if admitted.MemberId == (sidecar.Id{}) {
			// an untagged admission names its member; one that names neither is no admission
			return nil, ComputeAuthDenied
		}
		caller.MemberId = admitted.MemberId
		member := view.Member(admitted.MemberId)
		if member == nil {
			return nil, ComputeAuthDenied
		}
		caller.Role = member.GetRole()
	}
	return caller, ComputeAuthAllowed
}

// A Community network's caller (the file header): the token's sidecar as the network's client, counting to the
// network's owner, with nothing of a projection, which api holds none of.
func (self *AclComputeAuthState) communityCaller(ctx context.Context, principal *sidecar.Principal) (*ComputeCaller, ComputeAuthAnswer) {
	if principal.SidecarId == nil {
		return nil, ComputeAuthDenied
	}
	ownerId, answer := self.communityOwner(ctx, sidecar.Id(principal.NetworkId))
	if answer != ComputeAuthAllowed {
		return nil, answer
	}
	return newCommunityCaller(principal, ownerId), ComputeAuthAllowed
}

// The caller principal's sidecar is on a Community network that ownerId owns.
func newCommunityCaller(principal *sidecar.Principal, ownerId sidecar.Id) *ComputeCaller {
	return &ComputeCaller{
		Principal: principal,
		NetworkId: sidecar.Id(principal.NetworkId),
		ClientId:  sidecar.Id(principal.ClientId),
		SidecarId: sidecar.Id(*principal.SidecarId),
		MemberId:  ownerId,
		Community: true,
	}
}

func (self *AclComputeAuthState) communityOwner(ctx context.Context, networkId sidecar.Id) (sidecar.Id, ComputeAuthAnswer) {
	if self.owners == nil || self.checkTier == nil {
		return sidecar.Id{}, ComputeAuthUnknown
	}
	ownerId, answer := self.owners.Owner(networkId)
	if answer != ComputeAuthAllowed {
		return sidecar.Id{}, answer
	}
	if ownerId == (sidecar.Id{}) {
		return sidecar.Id{}, ComputeAuthUnknown
	}
	if answer := self.checkTier(ctx, networkId, &ownerId); answer != ComputeAuthAllowed {
		if answer == ComputeAuthUnknown {
			self.gate.Changed(networkId)
		}
		return sidecar.Id{}, answer
	}
	return ownerId, ComputeAuthAllowed
}

// See computeNetworkCallers: each caller is the one its own token would be, but for rev/, which is a token's.
func (self *AclComputeAuthState) Callers(ctx context.Context, networkId sidecar.Id) (iter.Seq[*ComputeCaller], ComputeAuthFeatures, ComputeAuthAnswer) {
	principal := func(sidecarId sidecar.Id) *sidecar.Principal {
		deviceId := connect.Id(sidecarId)
		return &sidecar.Principal{NetworkId: connect.Id(networkId), SidecarId: &deviceId, Audience: ComputeAudience}
	}
	snapshot, local := self.state(ctx, networkId)
	if local && networkId == sidecar.Id(controller.ComputeSalesNewNetworkId) {
		// a network that isn't made yet: as a Community network's caller, with no owner to read
		caller := newCommunityCaller(principal(sidecar.NewId()), sidecar.NewId())
		return func(yield func(*ComputeCaller) bool) { yield(caller) }, 0, ComputeAuthAllowed
	}
	if local {
		caller, answer := self.communityCaller(ctx, principal(sidecar.NewId()))
		if caller == nil || answer != ComputeAuthAllowed {
			return nil, 0, answer
		}
		return func(yield func(*ComputeCaller) bool) { yield(caller) }, 0, ComputeAuthAllowed
	}
	features, answer := computeVerifiedFeatures(snapshot)
	if answer != ComputeAuthAllowed {
		return nil, 0, answer
	}
	return func(yield func(*ComputeCaller) bool) {
		for _, sidecarId := range snapshot.Acl.View().SidecarIds() {
			caller, answer := self.snapshotCaller(snapshot, principal(sidecarId))
			if caller == nil || answer != ComputeAuthAllowed || caller.EnclaveIncarnation {
				continue
			}
			if !yield(caller) {
				return
			}
		}
	}, features, ComputeAuthAllowed
}

// See ComputeAuthState and the file header.
func (self *AclComputeAuthState) Features(networkId sidecar.Id) (ComputeAuthFeatures, ComputeAuthAnswer) {
	ctx := context.Background()
	snapshot, local := self.state(ctx, networkId)
	if local {
		_, answer := self.communityOwner(ctx, networkId)
		return 0, answer
	}
	return computeVerifiedFeatures(snapshot)
}

// The features of the same verified policy that supplied the caller.
func computeVerifiedFeatures(snapshot *sidecar.AclGateSnapshot) (ComputeAuthFeatures, ComputeAuthAnswer) {
	if snapshot == nil || snapshot.Config == nil {
		// a rows-only snapshot holds no base's settings, so it cannot say what the base turns on
		return 0, ComputeAuthUnknown
	}
	features, ok := computeProjectionFeatures(snapshot.Config.Settings())
	if !ok {
		return 0, ComputeAuthUnknown
	}
	return features, ComputeAuthAllowed
}

func computeCallerAndFeatures(ctx context.Context, state ComputeAuthState, principal *sidecar.Principal) (*ComputeCaller, ComputeAuthFeatures, ComputeAuthAnswer) {
	if acl, ok := state.(*AclComputeAuthState); ok {
		caller, answer := acl.caller(ctx, principal)
		if caller == nil || answer != ComputeAuthAllowed || caller.Community {
			return caller, 0, answer
		}
		features, answer := computeVerifiedFeatures(caller.Snapshot)
		return caller, features, answer
	}
	caller, answer := state.Caller(principal)
	if caller == nil || answer != ComputeAuthAllowed {
		return caller, 0, answer
	}
	features, answer := state.Features(caller.NetworkId)
	if answer != ComputeAuthAllowed {
		return nil, 0, ComputeAuthUnknown
	}
	return caller, features, answer
}

// The features a base's ProjectionSettings turns on: field 3 as this build declares it, or, in a build from before
// the reservation, the varint the field's number carries among the unknown fields, the last one standing as proto3
// reads a repeated scalar. false for a value that does not parse or does not fit 32 bits.
func computeProjectionFeatures(settings *bridge.ProjectionSettings) (ComputeAuthFeatures, bool) {
	if settings == nil {
		return 0, true
	}
	message := settings.ProtoReflect()
	if field := message.Descriptor().Fields().ByNumber(computeProjectionAuthFeaturesField); field != nil {
		if field.Kind() != protoreflect.Uint32Kind || field.Cardinality() == protoreflect.Repeated {
			return 0, false
		}
		return ComputeAuthFeatures(message.Get(field).Uint()), true
	}
	features := uint64(0)
	unknown := []byte(message.GetUnknown())
	for 0 < len(unknown) {
		number, wireType, tagLength := protowire.ConsumeTag(unknown)
		if tagLength < 0 {
			return 0, false
		}
		unknown = unknown[tagLength:]
		if number == computeProjectionAuthFeaturesField {
			if wireType != protowire.VarintType {
				return 0, false
			}
			value, valueLength := protowire.ConsumeVarint(unknown)
			if valueLength < 0 {
				return 0, false
			}
			features = value
			unknown = unknown[valueLength:]
			continue
		}
		valueLength := protowire.ConsumeFieldValue(number, wireType, unknown)
		if valueLength < 0 {
			return 0, false
		}
		unknown = unknown[valueLength:]
	}
	if math.MaxUint32 < features {
		return 0, false
	}
	return ComputeAuthFeatures(features), true
}

// The features a network turns on that this release does not implement, 0 for none.
func computeFeaturesLacking(features ComputeAuthFeatures) ComputeAuthFeatures {
	return features &^ ComputeFeaturesImplemented
}

// ComputeOwnerCache's tunables (QD-702), each with its default in DefaultComputeOwnerSettings and nowhere else.
type ComputeOwnerSettings struct {
	// How long an owner read answers before its next ask reads it again in the background, the held owner answering
	// meanwhile: 10 min. An owner changes only when the network's account moves, and a charge held within the interval
	// counts to the owner read, as a projection's member counts until the gate's next load. Non-positive reads again
	// at every ask, still answering the held owner.
	RefreshInterval time.Duration
	// How long after a read that failed, or found no owner, a network waits before an ask reads it again: 5 s, the gate
	// cache's FailureBackoff, so a host that fails costs one read a network a wait. Non-positive reads again at the next
	// ask.
	FailureBackoff time.Duration
	// How long one read may take: 10 s, one store deadline. Non-positive bounds it by the cache's context alone.
	LoadTimeout time.Duration
	// How many reads run at once across the cache: 16, the gate cache's LoadConcurrency. An ask past them starts none
	// and answers what the cache holds. Non-positive is one.
	LoadConcurrency int
	// How many networks the cache holds: 100,000, some 10 MiB; past it the least recently asked is dropped, and read
	// again when next asked. Non-positive holds one.
	MaxNetworkCount int
	// Called after each read on its goroutine, which it must not hold: the network, and nil for an owner read,
	// ErrComputeNetworkOwnerNone for none, or the read's error. What a host counts and a test waits on. Nil calls
	// nothing.
	OnLoad func(networkId sidecar.Id, err error)
}

// The defaults.
func DefaultComputeOwnerSettings() *ComputeOwnerSettings {
	return &ComputeOwnerSettings{
		RefreshInterval: 10 * time.Minute,
		FailureBackoff:  5 * time.Second,
		LoadTimeout:     10 * time.Second,
		LoadConcurrency: 16,
		MaxNetworkCount: 100000,
	}
}

// Community networks' owners in memory over a host's read (ComputeNetworkOwners; D-CACL-9). Owner answers from memory:
// an owner held answers at once; a network not held starts one read on a goroutine of the cache's own and answers
// Unknown until it lands, so the guard answers 503 meanwhile, as it does while the gate cache loads a network. An owner
// held past RefreshInterval is read again at its next ask, the held one answering; a read that fails keeps a held
// owner and otherwise answers Unknown, and one that finds none, or a zero id, answers Denied, each until
// FailureBackoff passes and an ask reads again. One read runs per network at a time and at most LoadConcurrency in all;
// at most MaxNetworkCount networks are held, the least recently asked dropped first. Close ends every read, starts
// none after, and waits for the reads' goroutines.
//
// Safe for concurrent use.
type ComputeOwnerCache struct {
	ctx      context.Context
	cancel   context.CancelFunc
	load     ComputeNetworkOwnerLoad
	clock    sidecar.Clock
	settings *ComputeOwnerSettings
	// one token for each read running
	loadTokens chan struct{}
	loads      sync.WaitGroup

	stateLock sync.Mutex
	// each network's element in asked
	networkElements map[sidecar.Id]*list.Element
	// the networks held, the most recently asked first, each element's value a *computeOwnerEntry
	asked  *list.List
	closed bool
}

// One network's owner as the cache holds it, under the cache's stateLock.
type computeOwnerEntry struct {
	networkId sidecar.Id
	ownerId   sidecar.Id
	// Allowed with ownerId, Denied for none, Unknown before a read lands or after one failed with none held
	answer ComputeAuthAnswer
	// when an ask may read again, zero before the first read
	nextRead time.Time
	loading  bool
}

var _ ComputeNetworkOwners = (*ComputeOwnerCache)(nil)

// The cache over load on clock (nil: real time) and settings (nil: the defaults), each read under ctx. A nil load
// reads nothing, so every network answers Unknown.
func NewComputeOwnerCache(ctx context.Context, load ComputeNetworkOwnerLoad, clock sidecar.Clock, settings *ComputeOwnerSettings) *ComputeOwnerCache {
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	if settings == nil {
		settings = DefaultComputeOwnerSettings()
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	return &ComputeOwnerCache{
		ctx:             cancelCtx,
		cancel:          cancel,
		load:            load,
		clock:           clock,
		settings:        settings,
		loadTokens:      make(chan struct{}, max(1, settings.LoadConcurrency)),
		networkElements: map[sidecar.Id]*list.Element{},
		asked:           list.New(),
	}
}

// See ComputeNetworkOwners and the type header.
func (self *ComputeOwnerCache) Owner(networkId sidecar.Id) (sidecar.Id, ComputeAuthAnswer) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	element := self.networkElements[networkId]
	if element == nil {
		element = self.asked.PushFront(&computeOwnerEntry{networkId: networkId, answer: ComputeAuthUnknown})
		self.networkElements[networkId] = element
		// the network just asked is the front, so it is never the one dropped
		for max(1, self.settings.MaxNetworkCount) < self.asked.Len() {
			oldest := self.asked.Back()
			self.asked.Remove(oldest)
			delete(self.networkElements, oldest.Value.(*computeOwnerEntry).networkId)
		}
	} else {
		self.asked.MoveToFront(element)
	}
	entry := element.Value.(*computeOwnerEntry)
	if !entry.loading && !now.Before(entry.nextRead) {
		self.readWithLock(entry)
	}
	return entry.ownerId, entry.answer
}

// Starts entry's read on a goroutine of its own, unless the cache is closed, reads nothing, or LoadConcurrency reads
// are running.
func (self *ComputeOwnerCache) readWithLock(entry *computeOwnerEntry) {
	if self.closed || self.load == nil {
		return
	}
	select {
	case self.loadTokens <- struct{}{}:
	default:
		return
	}
	entry.loading = true
	self.loads.Add(1)
	go func() {
		defer self.loads.Done()
		ctx := self.ctx
		if 0 < self.settings.LoadTimeout {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, self.settings.LoadTimeout)
			defer cancel()
		}
		ownerId, err := self.load(ctx, entry.networkId)
		if err == nil && ownerId == (sidecar.Id{}) {
			err = ErrComputeNetworkOwnerNone
		}
		self.finish(entry, ownerId, err)
		// the token goes back before OnLoad, so an ask woken by it may read at once
		<-self.loadTokens
		if onLoad := self.settings.OnLoad; onLoad != nil {
			onLoad(entry.networkId, err)
		}
	}()
}

// Keeps a read's answer on entry: an owner until RefreshInterval passes; none, Denied, and a failure, the owner held
// before still answering, each until FailureBackoff passes. An entry the cache dropped meanwhile keeps it to no one.
func (self *ComputeOwnerCache) finish(entry *computeOwnerEntry, ownerId sidecar.Id, err error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry.loading = false
	switch {
	case err == nil:
		entry.ownerId, entry.answer = ownerId, ComputeAuthAllowed
		entry.nextRead = now.Add(self.settings.RefreshInterval)
	case errors.Is(err, ErrComputeNetworkOwnerNone):
		entry.ownerId, entry.answer = sidecar.Id{}, ComputeAuthDenied
		entry.nextRead = now.Add(self.settings.FailureBackoff)
	default:
		if entry.answer != ComputeAuthAllowed {
			entry.answer = ComputeAuthUnknown
		}
		entry.nextRead = now.Add(self.settings.FailureBackoff)
	}
}

// How many networks the cache holds.
func (self *ComputeOwnerCache) NetworkCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked.Len()
}

// Ends every read and starts none after, then waits for the reads' goroutines. Safe more than once; an ask after it
// answers what the cache holds.
func (self *ComputeOwnerCache) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.cancel()
	self.loads.Wait()
}
