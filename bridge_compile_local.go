// What the bridge compile reads of the host beside the config (DESIGN-DETAILS 12.2.4): BridgeCompileLocal, and the
// binding cache that fills its Bindings off the compile path (QD-161, plan-BRIDGE-subject-resolution).
//
//	current      for each sidecar a compile named in its waits, or reaches: GET /sidecar/identity/<sidecar_id>,
//	             verified under the SidecarRow's identity key, again each BindingRefreshInterval and when a link's
//	             destination check fails (the component's fetcher, bridge_component.go, and a VPN component's own,
//	             bridge_forward_compile.go)
//	kept         each (sidecar, client id) for BindingRetainTimeout, the longest a window client lives, after it stopped
//	             being current; at most BindingMaxCount a sidecar, the newest kept
//	client_ids   a subject's current and kept ids, which the hook resolves C13's sealed subject through
//
// The compile reads no clock, no network and no random source, so the cache keeps its own times and hands the compile
// an immutable snapshot: equal snapshots give equal bytes. What it persists is each current binding as api signed it,
// which a load verifies again, with the time api last answered for it, so a restart neither forgets its refresh nor reads
// every binding again at once, and each kept client id with the time it may be dropped, in the component's sealed store.
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret. On every leg, with no connect
// import: the forwarding role compiles with these types (DESIGN-DETAILS 4.7).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The binding cache's file in the component's store.
const bridgeBindingCacheName = "bindings.json"

// The binding cache file's format: a reader refuses a higher one rather than misread it.
const bridgeBindingCacheFormat = 1

// The zones a network's private names answer under (§12.9), the label's own first, and the labels its zone publishes: what
// a running member follows (bridge_name_zones.go) and an app hands to its VPN component's Forwarder.
type BridgeNameZones struct {
	Zones []string
	// Nil while the zone was not read yet, so nobody takes it for a zone that publishes nothing.
	PublishedNames []string
}

// Whether the two hold the same zones and names in the same order. Nil holds none.
func (self *BridgeNameZones) equal(other *BridgeNameZones) bool {
	if self == nil || other == nil {
		return self == other
	}
	return slices.Equal(self.Zones, other.Zones) && slices.Equal(self.PublishedNames, other.PublishedNames)
}

// A digest of what the two lists hold, which a stored compile is compared by; empty where both are empty, and for nil.
func (self *BridgeNameZones) digest() []byte {
	if self == nil || len(self.Zones) == 0 && len(self.PublishedNames) == 0 {
		return nil
	}
	hash := sha256.New()
	for _, names := range [][]string{self.Zones, self.PublishedNames} {
		fmt.Fprintf(hash, "%d\n", len(names))
		for _, name := range names {
			fmt.Fprintf(hash, "%d %s\n", len(name), name)
		}
	}
	return hash.Sum(nil)
}

// What the host knows of itself, the compile's inputs beside the config: equal inputs give equal bytes
// (DESIGN-DETAILS 12.2.4's local row).
type BridgeCompileLocal struct {
	// S, the host the state is compiled for.
	SidecarId Id
	// Rule 0: DaemonLocalListen's binds, host:port; none in a VPN component.
	DaemonListeners []string
	// Verified identity bindings by sidecar_id. Nil holds none, so every link and subject waits.
	Bindings BridgeBindingView
	// The block last compiled, nil for none: D-BRIDGE-16's "keeps the previous block".
	PreviousBlock *bridge.BridgeBlock
	// The Signed record PreviousBlock came from, which a head carrying it byte for byte keeps without its signer judged
	// again (QD-1205); nil judges every head's record.
	PreviousBlockRecord []byte
	// <net>.<root> and the alias zone where one is chosen (§12.9): the network's label is the host's label table's
	// (dns_resolve.go), not the config's, so the host hands it in. Empty while labels are not served.
	NameZones []string
	// The labels the network's zone publishes, hosts and record owners, which no client name may shadow (§12.9). The
	// zone is the record API's, not the config's, so the host hands them in; empty before M5's records.
	PublishedNames []string
	// The rows of the shares this host's grant files name, as api last answered them (BridgeShareTableView), fetched
	// off the compile path: ciphertext the compile holds to each file's pins (DESIGN-DETAILS 12.2.7's
	// local.ShareTables). A share with no row waits for one and compiles nothing.
	ShareTables []*BridgeShareRow
	// The share seal's limits a share's tables are opened to; nil is DefaultBridgeShareSettings.
	ShareSettings *BridgeShareSettings
	// The network's acknowledgment of listeners:publish (DESIGN-COMPUTE §26.6; ComputeNetworkDisclosures.Stands),
	// which the implicit document's listeners rule admits under alone (bridge_compile_listeners.go): nil while none stands, so
	// that rule gives no row.
	ListenersNetworkAck *BridgeListenersNetworkAck
	// Whether the compile also answers every advertiser's subnet routes in force (BridgeCompiled.ServedRoutes), which
	// a host hands its AclEngine for ur bridge's previews (owner decision 575). No part of the state, so it changes no
	// byte of it; a VPN component, which links no engine, leaves it false and holds none.
	AnswerServedRoutes bool
	// Whether the rules also link the exits the network's compute block names (BridgeRules.compute_exits; QD-1478),
	// which this host's own egress opens windows to under exits (DESIGN-COMPUTE §22.4's Path row), so they join the
	// targets Sidecar.SignWindowDelegation signs for. A daemon's component sets it; a VPN component runs no egress
	// (owner decision 197), leaves it false, and so signs for none of them.
	LinkComputeExits bool
	// Named devices the person selected for model calls. The compile still requires
	// an internet route permission and a current exit advertisement for each one.
	ModelExitIds []Id
	// The app compiles a single dedicated link. No device role may enforce this result.
	modelExitOnly bool
	// The consuming device proves it handles the separate restricted SSH policy (QD-2105).
	DedicatedHarness bool
	// The sources whose reach the compile answers, nil for every sidecar's: a listeners viewer's badge compiles a host's
	// state with its own subject's rows alone (DESIGN-COMPUTE §26.7, §26.8; LSTN-M13-11), a state no host enforces, so
	// the viewer's compile of a network's every host is one subject's work each.
	Sources []Id
	// Whether this device is on Community, its storage mode an island or the network store (Sidecar.StorageMode):
	// PairedPeers are read under it alone, so on Pro and Team, false, the compile is as before whatever is handed.
	Community bool
	// The daemon has no tier evidence. Paired rows remain closed until the storage mode is established.
	StorageModeUnverified bool
	// On Community, each device this island is paired with, by its reach answer as the pairing route verified it
	// (Sidecar.IslandPairReach), fetched off the compile path: the compile routes each at its derived address once
	// that checks as a derivation of its bit-5-admitted id, and through the subnet routes it names
	// (bridge_community_paired.go). A paired address or subnet requires a checked answer.
	PairedPeers []*BridgePairedPeer
	// On Community, paired admissions refused locally before the person's revocation, or retired by a network store.
	RefusedPairedPeers []Id
	// Nil is DefaultBridgeCompileSettings.
	Settings *BridgeCompileSettings
}

// Tunables of the compile that are no ledger's.
type BridgeCompileSettings struct {
	// §17.8's disposition: a withdrawn route or map, or an address of a block a change replaced, stays compiled and
	// draining for max(drain_seconds, this) from its withdrawal: 600 s, §17.5's TCP idle, which is the longest of the
	// device role's idles.
	DrainMinimum time.Duration
	// How many of a paired device's subnet routes the compile takes from its reach answer, in the answer's order: 256.
	// One past it is dropped and reported, so no paired device's answer grows this host's rules past what the device
	// role parses. Non-positive takes none.
	PairedRouteMaxCount int
}

// §17.5's and §17.8's values.
func DefaultBridgeCompileSettings() *BridgeCompileSettings {
	return &BridgeCompileSettings{
		DrainMinimum:        600 * time.Second,
		PairedRouteMaxCount: 256,
	}
}

// One sidecar's binding as a verifier accepted it: its signatures over the body api stored, the network and sidecar
// the caller asked about, and an identity key the caller compares with the config's.
type BridgeBinding struct {
	// The network it was verified for: this device's own, or the sharing network of a share's host.
	NetworkId         Id
	SidecarId         Id
	ClientId          Id
	ClientPublicKey   []byte
	IdentityPublicKey []byte
	Generation        int64
	// The marshalled SignedSidecarIdentityBinding as api answered it, kept so a load verifies it again.
	Signed []byte
}

// The bindings a compile reads. Implementations are immutable snapshots, safe for concurrent use.
type BridgeBindingView interface {
	// The sidecar's current binding, nil for none held.
	Current(sidecarId Id) *BridgeBinding
	// Its current client and every one still kept, ascending, none for none.
	ClientIds(sidecarId Id) []Id
}

// A binding answer verified against what the caller asked: both signatures over the received body
// (VerifySidecarIdentityBinding), the network and the sidecar it names, and its identity key the one the config admits.
// The answer is api's and so untrusted until this passes.
func VerifyBridgeBinding(signedBinding []byte, networkId Id, sidecarId Id, identityPublicKey []byte) (*BridgeBinding, error) {
	return verifyBridgeBinding(signedBinding, networkId, sidecarId, func(_ Id, namedKey []byte) bool {
		return len(identityPublicKey) != 0 && bytes.Equal(namedKey, identityPublicKey)
	})
}

// VerifyBridgeBinding, with admitted judging the identity key the binding names for its sidecar.
func verifyBridgeBinding(signedBinding []byte, networkId Id, sidecarId Id, admitted func(sidecarId Id, identityPublicKey []byte) bool) (*BridgeBinding, error) {
	binding, err := VerifySidecarIdentityBinding(signedBinding)
	if err != nil {
		return nil, err
	}
	switch {
	case binding.NetworkId != networkId:
		return nil, fmt.Errorf("%w: a binding of another network", ErrSidecarBindingInvalid)
	case binding.SidecarId != sidecarId:
		return nil, fmt.Errorf("%w: a binding of another sidecar", ErrSidecarBindingInvalid)
	case !admitted(sidecarId, binding.IdentityPublicKey):
		return nil, fmt.Errorf("%w: a binding under another identity key than the config admits", ErrSidecarBindingInvalid)
	}
	return &BridgeBinding{
		NetworkId:         networkId,
		SidecarId:         sidecarId,
		ClientId:          binding.ClientId,
		ClientPublicKey:   bytes.Clone(binding.ClientPublicKey),
		IdentityPublicKey: bytes.Clone(binding.IdentityPublicKey),
		Generation:        binding.Generation,
		Signed:            bytes.Clone(signedBinding),
	}, nil
}

// One client id kept past its being current.
type bridgeKeptClient struct {
	clientId Id
	// when the cache may drop it, ms since the epoch on the cache's clock
	untilMs int64
}

// One sidecar's bindings in the cache.
type bridgeBindingEntry struct {
	current *BridgeBinding
	// when api last answered for the sidecar, ms since the epoch on the cache's clock; 0 for a time not known
	readMs int64
	// newest first
	kept []bridgeKeptClient
}

// The bindings the bridge component fetched, verified and keeps (the file's comment). Safe for concurrent use.
type BridgeBindingCache struct {
	retainTimeout time.Duration
	maxCount      int

	stateLock sync.Mutex
	entries   map[Id]*bridgeBindingEntry
	// moves at each change, so a component knows to compile again
	version uint64
}

// A cache keeping each client id retainTimeout past its being current, at most maxCount a sidecar: the component's
// BindingRetainTimeout and BindingMaxCount.
func NewBridgeBindingCache(retainTimeout time.Duration, maxCount int) *BridgeBindingCache {
	return &BridgeBindingCache{retainTimeout: retainTimeout, maxCount: max(1, maxCount), entries: map[Id]*bridgeBindingEntry{}}
}

// Takes a verified binding api answered at now as its sidecar's current one: a current one of another client is kept for
// the retain timeout. Whether anything a compile reads changed; the time of the answer is kept either way (Due).
func (self *BridgeBindingCache) Record(binding *BridgeBinding, now time.Time) bool {
	if binding == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.entries[binding.SidecarId]
	if entry == nil {
		entry = &bridgeBindingEntry{}
		self.entries[binding.SidecarId] = entry
	}
	entry.readMs = now.UnixMilli()
	if entry.current != nil && entry.current.ClientId == binding.ClientId && bytes.Equal(entry.current.Signed, binding.Signed) {
		return false
	}
	// a newer generation is current; an older answer than the one held is kept, never current again
	if entry.current != nil && binding.Generation < entry.current.Generation {
		changed := self.keepWithLock(entry, binding.ClientId, now)
		if changed {
			self.version += 1
		}
		return changed
	}
	if entry.current != nil && entry.current.ClientId != binding.ClientId {
		self.keepWithLock(entry, entry.current.ClientId, now)
	}
	entry.kept = slices.DeleteFunc(entry.kept, func(kept bridgeKeptClient) bool { return kept.clientId == binding.ClientId })
	entry.current = binding
	self.version += 1
	return true
}

// Keeps clientId for the retain timeout from now, newest first, at most maxCount ids with the current one. Whether
// anything changed.
func (self *BridgeBindingCache) keepWithLock(entry *bridgeBindingEntry, clientId Id, now time.Time) bool {
	untilMs := now.Add(self.retainTimeout).UnixMilli()
	index := slices.IndexFunc(entry.kept, func(kept bridgeKeptClient) bool { return kept.clientId == clientId })
	if index != -1 {
		if untilMs <= entry.kept[index].untilMs {
			return false
		}
		entry.kept = slices.Delete(entry.kept, index, index+1)
	}
	entry.kept = slices.Insert(entry.kept, 0, bridgeKeptClient{clientId: clientId, untilMs: untilMs})
	if limit := self.maxCount - 1; limit < len(entry.kept) {
		entry.kept = entry.kept[:max(0, limit)]
	}
	return true
}

// The sidecars whose current binding is to be read again at now, ascending: api last answered for each interval ago or
// longer, a cache that was loaded from its store included. One read at no known time, or past now, as after the clock was
// set back, is due.
func (self *BridgeBindingCache) Due(now time.Time, interval time.Duration) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(self.sidecarIdsWithLock(), func(sidecarId Id) bool {
		entry := self.entries[sidecarId]
		elapsedMs := now.UnixMilli() - entry.readMs
		return entry.current == nil || 0 <= elapsedMs && elapsedMs < interval.Milliseconds()
	})
}

// When the first of the current bindings is to be read again (Due), zero for none held.
func (self *BridgeBindingCache) RefreshAt(interval time.Duration) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refreshAt := time.Time{}
	for _, entry := range self.entries {
		if entry.current != nil {
			refreshAt = bridgeBindingEarlierRefresh(refreshAt, entry.readMs, interval)
		}
	}
	return refreshAt
}

// The earlier of refreshAt, zero for none, and interval after readMs.
func bridgeBindingEarlierRefresh(refreshAt time.Time, readMs int64, interval time.Duration) time.Time {
	if at := time.UnixMilli(readMs + interval.Milliseconds()); refreshAt.IsZero() || at.Before(refreshAt) {
		return at
	}
	return refreshAt
}

// Takes api's answer at now that held no binding of sidecarId that verifies: the current one stands as it is, and is due
// again an interval after this answer (Due). A sidecar with no current one is left as it is.
func (self *BridgeBindingCache) Answered(sidecarId Id, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.entries[sidecarId]; entry != nil && entry.current != nil {
		entry.readMs = now.UnixMilli()
	}
}

// Drops every kept id whose time has passed at now, and every sidecar with nothing left. Whether anything changed.
func (self *BridgeBindingCache) Expire(now time.Time) bool {
	nowMs := now.UnixMilli()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := false
	for _, sidecarId := range self.sidecarIdsWithLock() {
		entry := self.entries[sidecarId]
		kept := len(entry.kept)
		entry.kept = slices.DeleteFunc(entry.kept, func(kept bridgeKeptClient) bool { return kept.untilMs <= nowMs })
		changed = changed || kept != len(entry.kept)
		if entry.current == nil && len(entry.kept) == 0 {
			delete(self.entries, sidecarId)
			changed = true
		}
	}
	if changed {
		self.version += 1
	}
	return changed
}

// Forgets a sidecar's bindings, as for one the config no longer holds. Whether anything changed.
func (self *BridgeBindingCache) Forget(sidecarId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.entries[sidecarId] == nil {
		return false
	}
	delete(self.entries, sidecarId)
	self.version += 1
	return true
}

// A number that moves at each change.
func (self *BridgeBindingCache) Version() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.version
}

// The sidecars the cache holds, ascending.
func (self *BridgeBindingCache) sidecarIdsWithLock() []Id {
	sidecarIds := make([]Id, 0, len(self.entries))
	for sidecarId := range self.entries {
		sidecarIds = append(sidecarIds, sidecarId)
	}
	slices.SortFunc(sidecarIds, Id.Cmp)
	return sidecarIds
}

// The current binding held for a sidecar, nil for none. The caller must not change it.
func (self *BridgeBindingCache) Current(sidecarId Id) *BridgeBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.entries[sidecarId]; entry != nil {
		return entry.current
	}
	return nil
}

// An immutable copy of what the cache holds now, for one compile.
func (self *BridgeBindingCache) Snapshot() BridgeBindingView {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	snapshot := &bridgeBindingSnapshot{current: map[Id]*BridgeBinding{}, clientIds: map[Id][]Id{}}
	for _, sidecarId := range self.sidecarIdsWithLock() {
		entry := self.entries[sidecarId]
		clientIds := []Id{}
		if entry.current != nil {
			snapshot.current[sidecarId] = entry.current
			clientIds = append(clientIds, entry.current.ClientId)
		}
		for _, kept := range entry.kept {
			if !slices.Contains(clientIds, kept.clientId) {
				clientIds = append(clientIds, kept.clientId)
			}
		}
		slices.SortFunc(clientIds, Id.Cmp)
		snapshot.clientIds[sidecarId] = clientIds
	}
	return snapshot
}

// One compile's bindings.
type bridgeBindingSnapshot struct {
	current   map[Id]*BridgeBinding
	clientIds map[Id][]Id
}

// The sidecar's current binding in the snapshot, nil for none.
func (self *bridgeBindingSnapshot) Current(sidecarId Id) *BridgeBinding {
	return self.current[sidecarId]
}

// The sidecar's current and kept client ids in the snapshot, ascending.
func (self *bridgeBindingSnapshot) ClientIds(sidecarId Id) []Id {
	return self.clientIds[sidecarId]
}

// The cache file: each sidecar's current binding as signed, when api last answered for it, and its kept ids.
type bridgeBindingCacheFile struct {
	Format   int                         `json:"format"`
	Sidecars []*bridgeBindingCacheRecord `json:"sidecars"`
}

// One sidecar in the cache file: its current binding as api signed it, when api last answered for it, 0 in a file from
// before the time was kept, and its kept ids.
type bridgeBindingCacheRecord struct {
	SidecarId Id                        `json:"sidecar_id"`
	Current   []byte                    `json:"current,omitempty"`
	ReadMs    int64                     `json:"read_ms,omitempty"`
	Kept      []*bridgeBindingCacheKept `json:"kept,omitempty"`
}

// One kept client id in the cache file, with the time the cache may drop it.
type bridgeBindingCacheKept struct {
	ClientId Id    `json:"client_id"`
	UntilMs  int64 `json:"until_ms"`
}

// Writes what the cache holds to store, replacing what was there.
func (self *BridgeBindingCache) Save(store SidecarStore) error {
	file := &bridgeBindingCacheFile{Format: bridgeBindingCacheFormat}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, sidecarId := range self.sidecarIdsWithLock() {
			entry := self.entries[sidecarId]
			record := &bridgeBindingCacheRecord{SidecarId: sidecarId}
			if entry.current != nil {
				record.Current = bytes.Clone(entry.current.Signed)
				record.ReadMs = entry.readMs
			}
			for _, kept := range entry.kept {
				record.Kept = append(record.Kept, &bridgeBindingCacheKept{ClientId: kept.clientId, UntilMs: kept.untilMs})
			}
			file.Sidecars = append(file.Sidecars, record)
		}
	}()
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	writer, err := store.Create(bridgeBindingCacheName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// When the first of the current bindings store holds is to be read again, as RefreshAt answers once they are loaded, zero
// for none. It takes nothing from the store but that time, one record in memory at a time, so a caller with no state yet
// to verify the bindings under knows when it needs one. Nothing stored is no error.
func bridgeBindingStoredRefreshAt(store SidecarStore, interval time.Duration) (time.Time, error) {
	refreshAt := time.Time{}
	reader, err := store.Open(bridgeBindingCacheName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return refreshAt, nil
	}
	if err != nil {
		return refreshAt, err
	}
	defer reader.Close()
	decoder := json.NewDecoder(reader)
	// the file's one list is its sidecars
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return refreshAt, nil
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("bridge binding cache: %w", err)
		}
		if token == json.Delim('[') {
			break
		}
	}
	for decoder.More() {
		record := &bridgeBindingCacheRecord{}
		if err := decoder.Decode(record); err != nil {
			return time.Time{}, fmt.Errorf("bridge binding cache: %w", err)
		}
		if 0 < len(record.Current) {
			refreshAt = bridgeBindingEarlierRefresh(refreshAt, record.ReadMs, interval)
		}
	}
	return refreshAt, nil
}

// Reads what store holds into the cache, which must be empty, verifying each current binding again for networkId and
// dropping one that no longer verifies or whose identity key admitted refuses for its sidecar. A judged state's
// IdentityKeyMatches answers it by the hash its row holds, so a key that no source answers for, as at a restart while api
// is away, drops nothing. Nothing stored is no error.
func (self *BridgeBindingCache) Load(store SidecarStore, networkId Id, admitted func(sidecarId Id, identityPublicKey []byte) bool) error {
	reader, err := store.Open(bridgeBindingCacheName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	file := &bridgeBindingCacheFile{}
	if err := json.Unmarshal(data, file); err != nil {
		return fmt.Errorf("bridge binding cache: %w", err)
	}
	if file.Format != bridgeBindingCacheFormat {
		return fmt.Errorf("bridge binding cache: format %d", file.Format)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, record := range file.Sidecars {
		entry := &bridgeBindingEntry{}
		if 0 < len(record.Current) {
			if binding, err := verifyBridgeBinding(record.Current, networkId, record.SidecarId, admitted); err == nil {
				entry.current = binding
				entry.readMs = record.ReadMs
			}
		}
		for _, kept := range record.Kept {
			if len(entry.kept) < self.maxCount-1 && !slices.ContainsFunc(entry.kept, func(held bridgeKeptClient) bool { return held.clientId == kept.ClientId }) {
				entry.kept = append(entry.kept, bridgeKeptClient{clientId: kept.ClientId, untilMs: kept.UntilMs})
			}
		}
		if entry.current != nil || 0 < len(entry.kept) {
			self.entries[record.SidecarId] = entry
		}
	}
	self.version += 1
	return nil
}
