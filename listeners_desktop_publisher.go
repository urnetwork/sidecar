//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A member desktop's inventory publisher (DESIGN-COMPUTE §26.6). Discovery and user/settings events wake it. Only the
// native dedicated EVS repository writes the versionless inventory. This component registers no public entry point.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

const listenersPublishDisclosureId = "listeners:publish"

var errListenersDesktopHookState = errors.New("listeners: the desktop reach sink did not reconcile its listed state")

// A restarted publisher cannot infer the real host set from its empty local state. The sink reads its actual
// installed ports (sorted as ListenersListedSet.Ports) and their generation together, under the sink's lock.
// The desktop composer stops and joins any previous publisher before giving this one the same sink.
type listenersDesktopHookSink interface {
	ListenersHookSink
	ListedPorts() ([]ListenersListedPort, uint64)
}

// The trusted inputs to one admitted member desktop's publisher. No caller can choose an EVS path or signing key.
type listenersDesktopPublisherArgs struct {
	repo  *EvsRepo
	store SidecarStore
	// The ordinary device's ComputeDisclosureCheck; the concrete type can't substitute a network-only acknowledgment.
	disclosures *ComputeDisclosureCheck
	// The signed config's publication policy for that same view and desktop. Nil does not permit publication.
	policy func(GkmAuthView, Id) (bool, error)
	hook   listenersDesktopHookSink
	clock  Clock
	config *ListenersSettings
}

// A successful local discovery, including a real empty dump. The digest is the first-list preview's visible content,
// not its sampling time.
type listenersDesktopDraft struct {
	list   *ListenersList
	digest [sha256.Size]byte
}

// A comparable planned publication. A withheld state deliberately forgets the draft and exposes none of its timing
// or content changes.
type listenersDesktopFile struct {
	draft    *listenersDesktopDraft
	withheld protocol.ListenersWithheld
}

// The published set may only gain ports after a signed write. A fresher observation can take ports away independently
// of an in-flight write. All hook calls are serialized and do not call back into the publisher.
type listenersDesktopPublisher struct {
	args         listenersDesktopPublisherArgs
	scope        listenersDesktopScope
	confirmation *listenersDesktopConfirmation
	wake         chan struct{}

	stateLock     sync.Mutex
	draft         *listenersDesktopDraft
	lastDumpAt    time.Time
	authority     uint64
	urgent        bool
	hidePending   bool
	writing       context.CancelFunc
	next          listenersDesktopFile
	nextSince     time.Time
	written       listenersDesktopFile
	writtenAt     time.Time
	writtenTime   time.Time
	writtenDumpAt time.Time
	writeKnown    bool
	// active feeds DNS. hooked is what the sink still needs to remove if removal has failed.
	active     *ListenersListedSet
	hooked     *ListenersListedSet
	generation uint64
	hookReady  bool
}

// One writer for this member desktop. The current signed repo and admission are checked again during operation.
func newListenersDesktopPublisher(args listenersDesktopPublisherArgs) (*listenersDesktopPublisher, error) {
	if args.disclosures == nil || args.disclosures.acks == nil || args.policy == nil || args.hook == nil {
		return nil, errors.New("listeners: desktop publisher needs disclosure, signed policy and hook inputs")
	}
	if args.clock == nil {
		args.clock = RealClock{}
	}
	if args.config == nil {
		args.config = DefaultListenersSettings()
	}
	if err := args.config.validate(); err != nil {
		return nil, err
	}
	scope, _, err := listenersDesktopRepoScope(args.repo, args.clock.Now())
	if err != nil {
		return nil, err
	}
	confirmation, err := openListenersDesktopConfirmation(args.store, scope)
	if err != nil {
		return nil, err
	}
	return &listenersDesktopPublisher{
		args: args, scope: scope, confirmation: confirmation, wake: make(chan struct{}, 1),
		active: &ListenersListedSet{}, hooked: &ListenersListedSet{},
	}, nil
}

// No general-repo fallback, no tagged host and no caller named identity. The foundation's Write checks the same
// signed inventory kind, writer eligibility and exact own-slot again, before signing the native EVS push.
func listenersDesktopRepoScope(repo *EvsRepo, now time.Time) (listenersDesktopScope, GkmAuthView, error) {
	var scope listenersDesktopScope
	if repo == nil || repo.client == nil || repo.client.args.Identity == nil {
		return scope, nil, ErrEvsNoConfig
	}
	view, err := repo.listenersRepoState()
	if err != nil {
		return scope, nil, err
	}
	identity := repo.client.args.Identity()
	if view == nil || identity == nil || identity.NetworkId != repo.client.NetworkId() ||
		!listenersRepoWriter(view, repo.repoId, identity.SidecarId, now) {
		return scope, nil, ErrEvsWriteInvalid
	}
	row := view.SidecarRow(identity.SidecarId)
	memberId, err := IdFromBytes(row.GetMemberId())
	if err != nil || memberId == (Id{}) || !gkmRowMemberDevice(row) {
		return scope, nil, ErrEvsWriteInvalid
	}
	return listenersDesktopScope{networkId: identity.NetworkId, sidecarId: identity.SidecarId, memberId: memberId}, view, nil
}

// A snapshot's file and Bonjour labels, with the observation timestamp omitted. The file's encoded schema is the
// same one the native writer will use.
func listenersDesktopDigest(list *ListenersList) ([sha256.Size]byte, error) {
	preview := proto.Clone(list.File).(*protocol.ListenersFile)
	preview.Updated = 1
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(preview)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	types, err := json.Marshal(list.Listed.Entries)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	hash := sha256.New()
	hash.Write(body)
	hash.Write([]byte{0})
	hash.Write(types)
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}

// Queues a successful poller dump and the desktop's own bridge inputs. A failed dump does not call this. A hide is
// urgent even if an ordinary addition would wait for the publishing cadence. Removal never waits for a write.
func (self *listenersDesktopPublisher) observe(inputs *ListenersInputs, hide bool) error {
	if inputs == nil || inputs.Dump == nil || inputs.Dump.At.IsZero() {
		return ErrListenersNoDiscovery
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// A settings change may share the last successful dump, but an older
	// poll callback must not put back ports that a later dump withdrew.
	if inputs.Dump.At.Before(self.lastDumpAt) {
		return nil
	}
	hold := *inputs
	hold.SidecarId, hold.Now = self.scope.sidecarId, self.args.clock.Now()
	list := BuildListenersList(&hold, self.args.config)
	digest, err := listenersDesktopDigest(list)
	if err != nil {
		return err
	}
	self.lastDumpAt = inputs.Dump.At
	if self.draft == nil || self.draft.digest != digest {
		self.draft = &listenersDesktopDraft{list: list, digest: digest}
		self.urgent = self.urgent || hide
		self.hidePending = self.hidePending || hide
		if self.writing != nil && self.next.draft != nil {
			self.writing()
		}
	}
	self.signal()
	return self.removeLocked(list.Listed)
}

// A verified policy, identity or disclosure change invalidates any in-flight decision, including grace expiration
// notifications from the composer. Re-addition waits for a fresh check.
func (self *listenersDesktopPublisher) authorityChanged() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.authority++
	if self.writing != nil {
		self.writing()
	}
	self.signal()
	return self.removeLocked(&ListenersListedSet{})
}

// The exact first list shown by the desktop, never a remote inventory. An app integration must keep it local.
func (self *listenersDesktopPublisher) preview() (*protocol.ListenersFile, [sha256.Size]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.draft == nil {
		return nil, [sha256.Size]byte{}, ErrListenersNoDiscovery
	}
	return proto.Clone(self.draft.list.File).(*protocol.ListenersFile), self.draft.digest, nil
}

// Takes only the originating desktop's ordinary personal act, with the preview bytes still current. The durable
// confirmation is distinct from consent and does not authorize any write by itself.
func (self *listenersDesktopPublisher) confirm(
	ctx context.Context, digest [sha256.Size]byte, origin SidecarActOrigin, harnessAncestor bool,
) error {
	if origin != SidecarActConfirmed || harnessAncestor {
		return ErrSidecarActMode
	}
	self.stateLock.Lock()
	authority := self.authority
	self.stateLock.Unlock()
	_, covered, _, err := self.permit(ctx)
	if err != nil || !covered {
		return errors.Join(ErrDisclosureRequired, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.draft == nil || self.authority != authority {
		return errListenersDesktopConfirmation
	}
	if err := self.confirmation.confirm(digest, self.draft.digest, origin, harnessAncestor); err != nil {
		return err
	}
	self.signal()
	return nil
}

// Rechecks ordinary member consent with the registry's current-version and grace rules, never the network's ACK.
// The policy is evaluated over the same verified view used to identify the writer.
func (self *listenersDesktopPublisher) permit(ctx context.Context) (allowed, covered bool, graceEnd time.Time, err error) {
	scope, view, err := listenersDesktopRepoScope(self.args.repo, self.args.clock.Now())
	if err != nil {
		return false, false, time.Time{}, err
	}
	if scope != self.scope {
		return false, false, time.Time{}, ErrEvsWriteInvalid
	}
	verdict, disclosureErr := self.args.disclosures.checkCoveredBy(ctx, listenersPublishDisclosureId, self.covering)
	covered = disclosureErr == nil && verdict != nil && verdict.Id == listenersPublishDisclosureId &&
		verdict.Scope == ComputeDisclosureScopePerson && verdict.Asks && verdict.Covered && verdict.Acknowledged != 0
	if !covered {
		// An unreadable or missing consent publishes at most a withheld status, not an inventory.
		return false, false, time.Time{}, nil
	}
	allowed, policyErr := self.args.policy(view, scope.sidecarId)
	return policyErr == nil && allowed, true, verdict.GraceEnd, nil
}

// Identifies the native member-config authority's verified network. The desktop's scope must match the actual vault
// read, not an identity supplied alongside an independently constructed checker.
func (self *memberHarnessConfigStateAuthority) listenersDisclosureNetworkId() Id {
	return self.state.NetworkId()
}

// An ordinary personal acknowledgment read from a single resolved member config place. Its known network, member,
// reading sidecar and native vault identity must agree with the publishing scope.
func (self *listenersDesktopPublisher) covering(ctx context.Context) (ComputeDisclosureScope, map[string]uint32, error) {
	store, err := self.args.disclosures.acks.store()
	if err != nil {
		return "", nil, err
	}
	if store == nil {
		return "", nil, ErrHarnessConfigUnavailable
	}
	place, _, err := store.place()
	if err != nil {
		return "", nil, err
	}
	if place == nil || place.sidecarId != self.scope.sidecarId || place.memberId != self.scope.memberId {
		return "", nil, ErrDisclosureRequired
	}
	authority, ok := place.authority.(interface{ listenersDisclosureNetworkId() Id })
	if !ok || authority.listenersDisclosureNetworkId() != self.scope.networkId {
		return "", nil, ErrDisclosureRequired
	}
	if repo, ok := place.vault.(*EvsRepo); ok {
		if repo.client == nil || repo.client.NetworkId() != self.scope.networkId || repo.RepoId() != place.vaultId ||
			repo.client != self.args.repo.client {
			return "", nil, ErrDisclosureRequired
		}
	}
	config, err := store.readAt(ctx, place)
	if err != nil {
		return "", nil, err
	}
	read := readComputeDisclosureAcks(config)
	if read.Source != MemberHarnessConfigSourceFile {
		return "", nil, ErrDisclosureRequired
	}
	return ComputeDisclosureScopePerson, read.Versions, nil
}

// Keeps only reach ports common to current and next, including ports opted out of Bonjour.
func listenersDesktopKeepListed(current, next *ListenersListedSet) *ListenersListedSet {
	if len(current.Removed(next)) == 0 {
		return current
	}
	keep := &ListenersListedSet{}
	for _, entry := range current.Entries {
		if next.Holds(entry.Protocol, entry.Port) {
			keep.Entries = append(keep.Entries, entry)
		}
	}
	return keep
}

// The metadata for a port in a sorted native listed set.
func listenersDesktopListedAt(set *ListenersListedSet, port ListenersListedPort) *ListenersListedEntry {
	at, found := slices.BinarySearchFunc(set.Entries, port, func(entry *ListenersListedEntry, target ListenersListedPort) int {
		return listenersListedPortCompare(entry.ListenersListedPort, target)
	})
	if !found {
		return nil
	}
	return set.Entries[at]
}

// A DNS contribution may retain only metadata still selected by the current local view. Changes never add here.
// In particular a same-port type-none action withdraws the previous name even if the wire inventory is unchanged.
func listenersDesktopKeepDns(current, next *ListenersListedSet) *ListenersListedSet {
	keep := &ListenersListedSet{}
	for _, entry := range current.Entries {
		desired := listenersDesktopListedAt(next, entry.ListenersListedPort)
		if entry.ServiceType != BridgeDiscoveryListedTypeNone && desired != nil && *entry == *desired {
			keep.Entries = append(keep.Entries, entry)
		}
	}
	if len(keep.Entries) == len(current.Entries) {
		return current
	}
	return keep
}

// Withdraws any state held by a previous worker, even when the new worker has no dump or no consent. Do not
// inherit a prior worker's DNS entries or authorize its reach. Only its sink's generation is carried forward.
func (self *listenersDesktopPublisher) reconcileHookLocked() error {
	if self.hookReady {
		return nil
	}
	held, generation := self.args.hook.ListedPorts()
	self.generation = max(self.generation, generation)
	if len(held) != 0 {
		if err := self.args.hook.Remove(held); err != nil {
			return err
		}
		held, generation = self.args.hook.ListedPorts()
		self.generation = max(self.generation, generation)
		if len(held) != 0 {
			return errListenersDesktopHookState
		}
	}
	self.hookReady = true
	self.hooked = &ListenersListedSet{}
	return nil
}

// Removes from the live hook and DNS set before any storage action. No caller gains a new port here.
func (self *listenersDesktopPublisher) removeLocked(next *ListenersListedSet) error {
	self.active = listenersDesktopKeepDns(self.active, next)
	if err := self.reconcileHookLocked(); err != nil {
		return err
	}
	removed := self.hooked.Removed(next)
	if len(removed) == 0 {
		return nil
	}
	if err := self.args.hook.Remove(removed); err != nil {
		return err
	}
	self.hooked = listenersDesktopKeepListed(self.hooked, next)
	return nil
}

// Publishes only the verified successful snapshot to the hook and DNS consumer.
func (self *listenersDesktopPublisher) activateLocked(listed *ListenersListedSet) error {
	if !self.hookReady {
		return errListenersDesktopHookState
	}
	if self.hooked != listed {
		if self.generation == ^uint64(0) {
			return errListenersDesktopHookState
		}
		self.generation++
		err := self.args.hook.SetListed(listed, self.generation)
		held, generation := self.args.hook.ListedPorts()
		if err != nil || generation != self.generation || !slices.Equal(held, listed.Ports()) {
			// A failed or silently stale Set must not authorize DNS. Reconcile
			// the real sink again before allowing any new activation.
			self.active = &ListenersListedSet{}
			self.hookReady = false
			return errors.Join(errListenersDesktopHookState, err)
		}
		self.hooked = listed
	}
	self.active = listenersDesktopKeepDns(listed, listed)
	return nil
}

// The public discovery contribution is a metadata-restricted subset of signed reach, never the local preview.
func (self *listenersDesktopPublisher) discoveryEntries() []*BridgeDiscoveryListedEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.active.DiscoveryEntries()
}

// One coalesced wake. Sources are the poller, the host's own changes and the local confirmation action.
func (self *listenersDesktopPublisher) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// The desired wire file and live set, gated by distinct causes. A withheld file contains no inventory.
func (self *listenersDesktopPublisher) desiredLocked(allowed, covered bool) listenersDesktopFile {
	held, err := self.confirmation.held()
	switch {
	case !covered:
		return listenersDesktopFile{withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE}
	case !held || err != nil:
		return listenersDesktopFile{withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE}
	case !allowed:
		return listenersDesktopFile{withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK}
	case self.draft == nil:
		return listenersDesktopFile{}
	case self.draft.list.File.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED:
		return listenersDesktopFile{withheld: self.draft.list.File.GetWithheld()}
	default:
		return listenersDesktopFile{draft: self.draft}
	}
}

// The ports the file permits the hook to take. The caller never installs a withheld file's empty set over a removal.
func (self listenersDesktopFile) listed() *ListenersListedSet {
	if self.draft == nil {
		return &ListenersListedSet{}
	}
	return self.draft.list.Listed
}

// A hide or known empty replacement must not wait out discovery failure. With stale tables keep only unchanged
// entries from the last known signed file and keep their age. If that file is unknown, write no inventory.
func (self *listenersDesktopPublisher) restrictForStaleWithdrawal(desired listenersDesktopFile, now time.Time) (listenersDesktopFile, time.Time) {
	document := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: self.scope.sidecarId.Bytes()}
	list := &ListenersList{File: document, Listed: &ListenersListedSet{}}
	at := now
	if self.writeKnown && self.written.draft != nil {
		old := self.written.draft.list
		at = self.writtenTime
		for _, entry := range old.File.GetEntries() {
			if slices.ContainsFunc(desired.draft.list.File.GetEntries(), func(next *protocol.ListenersEntry) bool {
				return proto.Equal(entry, next)
			}) {
				document.Entries = append(document.Entries, entry)
			}
		}
		types := map[ListenersListedPort]string{}
		for _, entry := range old.Listed.Entries {
			types[entry.ListenersListedPort] = entry.ServiceType
			current := listenersDesktopListedAt(desired.draft.list.Listed, entry.ListenersListedPort)
			if current != nil && current.ServiceType == BridgeDiscoveryListedTypeNone {
				types[entry.ListenersListedPort] = BridgeDiscoveryListedTypeNone
			}
		}
		list.Listed = ListenersListedSetOf(document, types)
	}
	return listenersDesktopFile{draft: &listenersDesktopDraft{list: list}}, at
}

// Dedicated EVS Write signs the versionless regular file in this admitted sidecar's own slot. Withdrawal is a signed
// empty replacement, never a config-writer-only delete.
func (self *listenersDesktopPublisher) write(ctx context.Context, file listenersDesktopFile, updatedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	at := self.args.clock.Now()
	scope, _, err := listenersDesktopRepoScope(self.args.repo, at)
	if err != nil {
		return err
	}
	if scope != self.scope {
		return ErrEvsWriteInvalid
	}
	if file.draft != nil {
		allowed, covered, _, err := self.permit(ctx)
		if err != nil || !allowed || !covered {
			return errors.Join(ErrDisclosureRequired, err)
		}
		held, err := self.confirmation.held()
		if err != nil || !held {
			return errors.Join(errListenersDesktopConfirmation, err)
		}
	}
	document := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: scope.sidecarId.Bytes(), Withheld: file.withheld}
	if file.draft != nil {
		document = proto.Clone(file.draft.list.File).(*protocol.ListenersFile)
	}
	document.Updated = updatedAt.UnixMilli()
	wire, err := MarshalListenersFile(document, self.args.config)
	if err != nil {
		return err
	}
	result, err := self.args.repo.Write(ctx, &EvsWriteArgs{
		Path: ListenersFilePath(scope.sidecarId), Content: bytes.NewReader(wire), Size: int64(len(wire)),
		Versioning: EvsVersioningOff,
	})
	if err != nil {
		return err
	}
	if result == nil || result.Version == 0 || result.PushId == (Id{}) {
		return ErrEvsWriteInvalid
	}
	return nil
}

// One reconciliation, serialized by run. A moved snapshot cancels a write and cannot re-add a removed port even if
// the storage commit crossed the cancellation. In that case the next write replaces the old signed snapshot.
func (self *listenersDesktopPublisher) step(ctx context.Context) (time.Time, error) {
	self.stateLock.Lock()
	// Remove any inherited reach before even consulting the vault. A stalled
	// consent read cannot be what keeps an old hook open on startup.
	startErr := self.reconcileHookLocked()
	authority := self.authority
	self.stateLock.Unlock()
	allowed, covered, graceEnd, permitErr := self.permit(ctx)
	now := self.args.clock.Now()
	again := now.Add(self.args.config.PollInterval)
	if graceEnd.After(now) && graceEnd.Before(again) {
		again = graceEnd
	}

	self.stateLock.Lock()
	if self.authority != authority {
		self.stateLock.Unlock()
		return now, nil
	}
	if permitErr != nil {
		removeErr := startErr
		if removeErr == nil {
			removeErr = self.removeLocked(&ListenersListedSet{})
		}
		self.stateLock.Unlock()
		return again, errors.Join(permitErr, removeErr)
	}
	desired := self.desiredLocked(allowed, covered)
	removeErr := startErr
	if removeErr == nil {
		removeErr = self.removeLocked(desired.listed())
	}
	if desired == (listenersDesktopFile{}) {
		// We have permission but no successful discovery. Preserve a stored
		// inventory's age rather than publishing a speculative new list.
		self.stateLock.Unlock()
		return again, removeErr
	}
	if self.next != desired {
		self.next, self.nextSince = desired, now
	}
	due := self.nextSince.Add(self.args.config.PublishDelay)
	unchanged := self.writeKnown && desired == self.written
	if unchanged {
		due = self.writtenAt.Add(self.args.config.PublishRefreshInterval)
		if desired.draft != nil && removeErr == nil {
			if err := self.activateLocked(desired.listed()); err != nil {
				self.stateLock.Unlock()
				return again, err
			}
		}
	} else if self.urgent || (desired.draft == nil && (!self.writeKnown || self.written.draft != nil)) {
		// A restricted replacement does not need a dump, even on restart when
		// a previously signed inventory may still be in the singleton.
		due = now
	} else if earliest := self.writtenAt.Add(self.args.config.PublishMinInterval); earliest.After(due) {
		due = earliest
	}
	if due.After(now) {
		self.stateLock.Unlock()
		if due.Before(again) {
			again = due
		}
		return again, removeErr
	}
	observationAt := self.lastDumpAt
	writeFile, writeTime := desired, now
	if desired.draft != nil {
		freshFor := self.args.config.PollInterval + self.args.config.DumpTimeout
		if observationAt.IsZero() || observationAt.After(now) || now.Sub(observationAt) > freshFor ||
			(unchanged && !observationAt.After(self.writtenDumpAt)) {
			stopped := !unchanged && self.written.draft != nil && len(self.written.draft.list.File.GetEntries()) != 0 &&
				len(desired.draft.list.File.GetEntries()) == 0
			if !self.hidePending && !stopped {
				self.stateLock.Unlock()
				return again, removeErr
			}
			writeFile, writeTime = self.restrictForStaleWithdrawal(desired, now)
			if startErr == nil {
				removeErr = errors.Join(removeErr, self.removeLocked(writeFile.listed()))
			}
		}
	}
	writeCtx, cancel := context.WithCancel(ctx)
	self.writing = cancel
	observed := self.draft
	self.stateLock.Unlock()

	err := self.write(writeCtx, writeFile, writeTime)
	cancel()
	self.stateLock.Lock()
	self.writing = nil
	self.writeKnown = err == nil
	if self.writeKnown {
		self.written, self.writtenAt = writeFile, self.args.clock.Now()
		self.writtenTime, self.writtenDumpAt = writeTime, observationAt
	} else {
		// A cancelled transport could have committed. Do not reactivate against a presumed old file.
		self.urgent = true
	}
	if self.authority == authority && self.draft == observed {
		if err == nil {
			self.urgent = false
			self.hidePending = false
		}
	} else {
		self.urgent = true
	}
	self.stateLock.Unlock()
	if err != nil || removeErr != nil {
		// A hook failure is observable and retried, but cannot block the
		// signed withdrawal or put the removed ports back into DNS.
		return again, errors.Join(err, removeErr)
	}
	// Recheck eligibility before installing any new hook or Bonjour entry.
	return self.args.clock.Now(), nil
}

// The one automatic writer for this desktop. A cancelled worker withdraws local reach. Its last signed file remains
// for the viewer's age/offline display. Storage failures wait for a new event or the next positive poll interval.
func (self *listenersDesktopPublisher) run(ctx context.Context, onError func(error)) {
	defer func() {
		self.stateLock.Lock()
		err := self.removeLocked(&ListenersListedSet{})
		self.stateLock.Unlock()
		if err != nil && onError != nil {
			onError(err)
		}
	}()
	for ctx.Err() == nil {
		// This step already observes preexisting changes. Do not re-arm its timer just to consume an older wake.
		select {
		case <-self.wake:
		default:
		}
		next, err := self.step(ctx)
		if err != nil && onError != nil && ctx.Err() == nil {
			onError(err)
		}
		fired := make(chan struct{})
		stop := ClockAfterFuncAt(self.args.clock, next, func() { close(fired) })
		select {
		case <-ctx.Done():
		case <-self.wake:
		case <-fired:
		}
		stop()
	}
}
