//go:build !sidecar_http && !ios_extension

// A held store's ServiceHost.Authenticator and the revocation reader its engines take (§11.13.1's caller row,
// D-EVS-74; §8.12): api mints nothing for a local store, so the holder judges each caller by its stream's binding
// alone, pinned to its SidecarAdmit in the store's newest state, and gives evs and gkm the Principal §7.8's exchange
// would have minted from that state, which their guards then honor as a token's (§11.8's Authorization).
//
//	peer         the jwt is ignored, whatever a caller sends: the caller is the StoragePeer the stream server put in
//	             the request's context (WithStoragePeer), and a request that carries none is refused, as is one whose
//	             peer is another network's or names no client
//	admitted     a sidecar the store admits and that stands (storage_peer.go) gets a Principal naming it, its member
//	             as the exchange names one (none for a tagged sidecar), and as scopes every repo:<id>:<role> that §8's
//	             table grants it over the store's newest state, for every repo the state holds and each of deposit, r,
//	             rw and admin: AclExchangeScopes, the code §7.8's exchange runs, asked in turns of at most its 64
//	             scopes, the config's admin asked only for a config writer from base 1 (QD-894), as server's
//	             ProjectionExchangeScopeSource.Grant asks; proj_v is the state's position n
//	unadmitted   a client of the network the store does not admit, sorted unadmitted by the classifier, gets at gkm
//	             its own member's recovery wraps alone, recovery:<M>, where api says the client is M's and no tagged or
//	             ephemeral one and the state holds M (server's grantUnadmitted): no sidecar, no other scope; at evs
//	             nothing, and the log's routes are the log's own (ConfigLogRoutes), which take no Principal
//	refused      a revoked, parked, suspended or expired sidecar, one admitted under another key, a paired one (bit 5:
//	             reach alone, no evs, gkm or log route) and another island's member device: ErrAuthenticationRefused,
//	             which an engine answers 401; a state not loaded is no answer, an error that is not a refusal, 503
//
// A Principal lives PrincipalLifetime, a service token's 15 minutes, from the request that made it, so an engine's
// stream rechecks it as it would a token, and its IssuedAt is that request's time. Scopes are computed once per
// (sidecar, audience) at each log position n and kept ScopesCacheTimeout, so a grant's time bound reaches them
// within that, the gates rechecking every right at the time of each request anyway (AclHonorScope); what the cache
// keeps is bounded by its bytes, since one sidecar's scopes grow with the store's repos. The scopes a Principal carries
// are shared with the cache and must not be changed.
//
// Check is the revocation reader evs's and gkm's AuthStates take in place of rev/'s (no token exists, so no rev/ is
// read, §11.13.1's layout row): nil while the newest state still lets the Principal's sidecar act, and
// ErrRevocationVoidsToken, wrapped, once it does not, or once the state no longer holds the Principal's member, so
// every write rechecks against the log alone; a state not loaded is an error that voids nothing and allows nothing.
//
// Nothing here creates, derives or unwraps a key. Safe for concurrent use; no method does I/O.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The store authenticator's tunables.
type StorageAuthSettings struct {
	// How long a Principal stays good from the request that made it: a service token's 15 minutes (§7.8), so an
	// engine's long stream rechecks it as a token's. Positive.
	PrincipalLifetime time.Duration
	// How long one sidecar's scopes at one log position are reused: 1 min, so a grant that starts or ends by its time
	// bounds reaches a new Principal within that. Non-positive computes them for each request.
	ScopesCacheTimeout time.Duration
	// What the scope cache holds at most, each (sidecar, audience) entry ScopesOverheadByteCount and each of its scopes
	// its bytes with ScopeOverheadByteCount: 4 MiB on a daemon host, about 50,000 scopes; the storage service sets less
	// on an app host, within its Storage.MemoryByteCount (§5.4). Past it the entries computed longest ago are dropped,
	// and one larger than all of it is computed for each request. Non-positive keeps none.
	ScopesCacheMaxByteCount int64
	// What one entry costs beyond its scopes: its map slot and itself, about 256 B on a 64-bit host, which a
	// child-process measure of the real heap holds the bound to (storage_host_heap_test.go). Positive.
	ScopesOverheadByteCount int64
	// What one scope costs beyond its bytes: its string's header and its allocation's slack, about 32 B on a 64-bit
	// host, measured with the entries'. Positive.
	ScopeOverheadByteCount int64
}

// The defaults.
func DefaultStorageAuthSettings() *StorageAuthSettings {
	return &StorageAuthSettings{
		PrincipalLifetime:       15 * time.Minute,
		ScopesCacheTimeout:      1 * time.Minute,
		ScopesCacheMaxByteCount: 4 * 1024 * 1024,
		ScopesOverheadByteCount: 256,
		ScopeOverheadByteCount:  32,
	}
}

// The audiences a held store serves engines for, as §7.8 names them, with the table's audience for each.
func storageAuthAudience(audience string) (AclTokenAudience, bool) {
	switch audience {
	case "evs":
		return AclTokenAudienceEvs, true
	case "gkm":
		return AclTokenAudienceGkm, true
	}
	return 0, false
}

// One sidecar's scopes at one position, for one audience.
type storageAuthScopes struct {
	position   uint64
	computedAt time.Time
	scopes     []string
	// what the cache counts for it (ScopesCacheMaxByteCount)
	byteCount int64
}

// The scope cache's key: one sidecar at one audience.
type storageAuthScopesKey struct {
	sidecarId Id
	audience  AclTokenAudience
}

// See the file header.
type StorageAuthenticator struct {
	networkId  Id
	classifier *StoragePeerClassifier
	clock      Clock
	settings   *StorageAuthSettings

	// the repos that a peer finds at the hosted store alone (storage_service_moved.go), nil for none
	moved func(peer *StoragePeer) map[Id]bool

	stateLock sync.Mutex
	scopes    map[storageAuthScopesKey]*storageAuthScopes
	// what scopes counts together
	scopesByteCount int64
}

var _ Authenticator = (*StorageAuthenticator)(nil)

// The authenticator of the store of networkId, judging by classifier's view of the store's state and reading time on
// clock, nil being real time. settings may be nil for the defaults.
func NewStorageAuthenticator(networkId Id, classifier *StoragePeerClassifier, clock Clock, settings *StorageAuthSettings) *StorageAuthenticator {
	if settings == nil {
		settings = DefaultStorageAuthSettings()
	}
	return &StorageAuthenticator{
		networkId:  networkId,
		classifier: classifier,
		clock:      clockOrReal(clock),
		settings:   settings,
		scopes:     map[storageAuthScopesKey]*storageAuthScopes{},
	}
}

// See the file header. jwt is not read.
func (self *StorageAuthenticator) Authenticate(ctx context.Context, audience string, jwt string) (*Principal, error) {
	peer, ok := StoragePeerOf(ctx)
	if !ok {
		return nil, fmt.Errorf("%w: no storage peer", ErrAuthenticationRefused)
	}
	aclAudience, ok := storageAuthAudience(audience)
	if !ok {
		return nil, fmt.Errorf("%w: a held store serves evs and gkm alone", ErrAuthenticationRefused)
	}
	if self.classifier == nil {
		return nil, errors.New("this store's authenticator has no classifier")
	}
	snapshot, err := self.classifier.snapshot()
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	class, err := self.classifier.classifyAt(snapshot, peer, now)
	if err != nil {
		if errors.Is(err, ErrStoragePeerRefused) {
			return nil, fmt.Errorf("%w: %w", ErrAuthenticationRefused, err)
		}
		return nil, err
	}
	state := snapshot.Config
	principal := &Principal{
		NetworkId:   connect.Id(self.networkId),
		ClientId:    connect.Id(peer.ClientId),
		Audience:    audience,
		ProjVersion: snapshot.Pin.GetVersion(),
		IssuedAt:    now,
		ExpiresAt:   now.Add(self.settings.PrincipalLifetime),
	}
	switch class {
	case StoragePeerAdmitted, StoragePeerAgentsVault:
		scopes, err := self.admittedScopes(snapshot, peer.SidecarId, aclAudience, now)
		if err != nil {
			return nil, err
		}
		sidecarId := connect.Id(peer.SidecarId)
		principal.SidecarId = &sidecarId
		if memberId := storageSidecarMember(state, peer.SidecarId); memberId != nil {
			member := connect.Id(*memberId)
			principal.MemberId = &member
		}
		if self.moved != nil {
			scopes = storageScopesWithout(scopes, self.moved(peer))
		}
		principal.Scopes = scopes
	case StoragePeerUnadmitted:
		// its own member's recovery wraps at gkm, and nothing else anywhere (§7.9's routes row)
		if aclAudience != AclTokenAudienceGkm || peer.Tagged || peer.MemberId == (Id{}) || state.Member(peer.MemberId) == nil {
			return nil, fmt.Errorf("%w: an unadmitted client reads its own member's recovery wraps at gkm alone", ErrAuthenticationRefused)
		}
		member := connect.Id(peer.MemberId)
		principal.MemberId = &member
		principal.Scopes = []string{gkmRecoveryScopePrefix + peer.MemberId.String()}
	default:
		return nil, fmt.Errorf("%w: a %s peer reaches no evs or gkm route", ErrAuthenticationRefused, class)
	}
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	return principal, nil
}

// The scopes §7.8's exchange would grant sidecarId at audience over snapshot, from the cache while it holds them for
// the snapshot's position.
func (self *StorageAuthenticator) admittedScopes(snapshot *AclGateSnapshot, sidecarId Id, audience AclTokenAudience, now time.Time) ([]string, error) {
	key := storageAuthScopesKey{sidecarId: sidecarId, audience: audience}
	position := snapshot.Pin.GetVersion()
	cached := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry, ok := self.scopes[key]
		if !ok || entry.position != position || self.settings.ScopesCacheTimeout <= 0 {
			return nil
		}
		if age := now.Sub(entry.computedAt); age < 0 || self.settings.ScopesCacheTimeout <= age {
			return nil
		}
		return entry.scopes
	}()
	if cached != nil {
		return cached, nil
	}
	scopes, err := StorageExchangeScopes(snapshot, sidecarId, audience, now)
	if err != nil {
		return nil, err
	}
	self.cacheScopes(key, &storageAuthScopes{position: position, computedAt: now, scopes: scopes})
	return scopes, nil
}

// Keeps entry as key's newest, dropping the entries computed longest ago for its room.
func (self *StorageAuthenticator) cacheScopes(key storageAuthScopesKey, entry *storageAuthScopes) {
	entry.byteCount = self.settings.ScopesOverheadByteCount
	for _, scope := range entry.scopes {
		entry.byteCount += int64(len(scope)) + self.settings.ScopeOverheadByteCount
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropScopesWithLock(key)
	if self.settings.ScopesCacheMaxByteCount < entry.byteCount {
		return
	}
	for self.settings.ScopesCacheMaxByteCount < self.scopesByteCount+entry.byteCount {
		var oldestKey storageAuthScopesKey
		var oldest *storageAuthScopes
		for otherKey, other := range self.scopes {
			if oldest == nil || other.computedAt.Before(oldest.computedAt) {
				oldestKey, oldest = otherKey, other
			}
		}
		self.dropScopesWithLock(oldestKey)
	}
	self.scopes[key] = entry
	self.scopesByteCount += entry.byteCount
}

// Drops key's entry, when the cache holds one.
func (self *StorageAuthenticator) dropScopesWithLock(key storageAuthScopesKey) {
	if entry, ok := self.scopes[key]; ok {
		delete(self.scopes, key)
		self.scopesByteCount -= entry.byteCount
	}
}

// The repo scopes §7.8's exchange grants an admitted sidecar at audience when it asks every one: each of deposit, r,
// rw and admin on every repo the state holds, judged by AclExchangeScopes in turns of at most the exchange's
// RepoScopeMaxCount, with the config's admin asked only for a config writer from base 1 (QD-894), as server's
// ProjectionExchangeScopeSource.Grant asks it. The scopes come in repo order, each repo's roles in that order. The
// caller has judged the sidecar's standing.
func StorageExchangeScopes(snapshot *AclGateSnapshot, sidecarId Id, audience AclTokenAudience, now time.Time) ([]string, error) {
	if snapshot == nil || snapshot.Config == nil || snapshot.Acl == nil {
		return nil, fmt.Errorf("%w: no state", ErrAclExchangeScope)
	}
	state := snapshot.Config
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, fmt.Errorf("the state's genesis names no config repo: %w", err)
	}
	configAdmin := state.Base() != nil && state.IsConfigWriter(sidecarId)
	asked := []string{}
	for _, repoId := range snapshot.Acl.RepoIds() {
		for _, role := range [...]string{"deposit", "r", "rw", "admin"} {
			if repoId == configRepoId && role == "admin" && !configAdmin {
				continue
			}
			asked = append(asked, aclExchangeRepoScopePrefix+repoId.String()+":"+role)
		}
	}
	turnCount := DefaultAclExchangeSettings().RepoScopeMaxCount
	granted := []string{}
	for start := 0; start < len(asked); start += turnCount {
		grant, err := AclExchangeScopes(state, &AclExchangeRequest{
			SidecarId: sidecarId,
			Audience:  audience,
			Scopes:    asked[start:min(start+turnCount, len(asked))],
			Now:       now,
		})
		if err != nil {
			return nil, err
		}
		granted = append(granted, grant.Scopes...)
	}
	return slices.Clip(granted), nil
}

// The revocation reader: see the file header. A Principal Principal.Validate refuses is that refusal.
func (self *StorageAuthenticator) Check(ctx context.Context, principal *Principal) error {
	if err := principal.Validate(); err != nil {
		return err
	}
	if Id(principal.NetworkId) != self.networkId {
		return fmt.Errorf("%w: another network's principal", ErrRevocationVoidsToken)
	}
	if self.classifier == nil {
		return errors.New("this store's revocation reader has no classifier")
	}
	snapshot, err := self.classifier.snapshot()
	if err != nil {
		return fmt.Errorf("revocation unknown: %w", err)
	}
	state := snapshot.Config
	if principal.SidecarId != nil {
		sidecarId := Id(*principal.SidecarId)
		now := self.clock.Now()
		if !storageSidecarStanding(state, snapshot.Acl, sidecarId, now) && !snapshot.Acl.HoldsSponsorVault(sidecarId, now) {
			return fmt.Errorf("%w: its sidecar", ErrRevocationVoidsToken)
		}
		if row := state.SidecarRow(sidecarId); row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0 {
			return fmt.Errorf("%w: its sidecar's admission is a pairing's", ErrRevocationVoidsToken)
		}
	}
	if principal.MemberId != nil && state.Member(Id(*principal.MemberId)) == nil {
		return fmt.Errorf("%w: its member", ErrRevocationVoidsToken)
	}
	return nil
}
