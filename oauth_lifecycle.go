//go:build !ios_extension && !sidecar_http

// What a connection's devices do as the network's log changes under it (DESIGN-COMPUTE §25.7's Disconnect, A lost device, An
// enclave's incarnation and A member who leaves rows; §23.6's A lost device; DESIGN §7.10, F9; R-CONN-10, R-CONN-12, D-CONN-8,
// D-CONN-13; Q-CONN-15 as QD-1269 answers it; CONN-M13-09): connectionLifecycle, one a Sidecar on a compute leg, holds the
// person's acts, Disconnect and Replace (oauth_disconnect.go) and Leave (oauth_leave.go), and does, one step at a time, what
// each leaves to a device:
//
//	own copies    of each connection the seal's keeper reads (oauth_seal_ask.go, every sync and after each write) this device
//	              keeps a copy of the record in its own sealed state, its credentials' entries stripped to the ones sealed to
//	              this device, so nothing in it opens for anyone else and none of it is in the clear: what it opens once it
//	              can no longer read the repo. Of each calendar link that holds a credential it keeps the link's view, which
//	              names where it is revoked and holds none of it
//	disconnected  a copy whose repo the verified state holds deleted: the person disconnected it on another device, which could
//	              end only its own platform's token. This device ends the one its platform uses, from its own copy, an Android
//	              phone AuthorizationClient's grant, unless another of the member's connections now holds a grant of the same
//	              client for the same account, which ending the old token could end; then the copy goes. A record that reads
//	              removed while its repo stands is a Disconnect that has not finished, which its device or the person's next
//	              try finishes: nothing is ended for it here, so no two devices race to end one token
//	replace       the member's other devices the verified state holds revoked at a position past the last this device
//	              listed, or past its own admission: on an approval-capable device each connection one could read is offered
//	              (ConnectionReplace.offer), connection_replace raised for each, and the calendar links are listed as §23.6
//	              says (calendar_link_replace). None for a tagged or ephemeral sidecar, which holds no entry, nor for an
//	              enclave's incarnation but a compromised one, its stop and its loss having ended what it held
//	removed       this device's member is no member of the newest verified state: the leaving's work (oauth_leave.go), at once
//	refused       its client's token was refused (Unenrolled, refused) and no signed entry says why. A server originates only
//	              denials (I-4), so a refusal alone ends nothing at once: it is a removal learned once it has stood for
//	              LeaveRefusedHold with nothing contradicting it, or once the person says so (Leave). A reading of "its
//	              tokens refused" (conn-m13-08-refused-is-removal)
//	alone         this device alone revoked, its member standing, or no longer the member's consented device: its copies and
//	              offers go, its tokens being the member's other devices' to replace
//
// A step waits for a wake (an entry the log applied that revokes, removes or deletes, an authority's installation, a state
// change, a record the keeper found changed) or for a time work of its own waits for, and arms a timer only then, so a device
// that keeps no connection arms none; while the store is locked it does nothing. A try that did not end a token is tried again
// every LifecycleRetryInterval, until RemovedCopyKeepTimeout since its end was due, past which the copy goes and the token
// lapses unused; a listing that failed goes again at the keeper's next sync. Nothing here signs or writes evs.
//
// Safe for concurrent use: stepLock makes one step or leaving act at a time, held across its I/O; stateLock guards what the
// wakes hand over, never across I/O. Order: stepLock, then ConnectionReplace's changeLock, then stateLock.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The component's name, and its notes' names and format: identifiers, which change only with the format.
const (
	connectionLifecycleComponentName = "connection-lifecycle"

	connectionNoteFormat  uint32 = 1
	connectionCopyPrefix         = "copy-"
	connectionLinkPrefix         = "link-"
	connectionOfferPrefix        = "replace-"
	connectionListedName         = "revocations-listed"
	connectionRefusedName        = "refused"
	connectionLeavingName        = "leaving"
)

// A connection a revoked device could read: replace it (§25.7's A lost device); RepoId the connection's.
const SidecarEventConnectionReplace SidecarEventKind = "connection_replace"

// This device's own notes about connections: JSON files in its sealed state, each written whole.
type connectionNotes struct {
	store func() (SidecarStore, error)
}

// The names of the notes under prefix, sorted.
func (self *connectionNotes) names(prefix string) ([]string, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	listed, err := store.List(prefix)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, file := range listed {
		names = append(names, file.Name)
	}
	return names, nil
}

// Reads the note of name into into: false where none stands.
func (self *connectionNotes) read(name string, into any) (bool, error) {
	content, err := self.content(name)
	if err != nil || content == nil {
		return false, err
	}
	if err := json.Unmarshal(content, into); err != nil {
		return false, fmt.Errorf("%w: a note about a connection that does not read", ErrSidecarStoreFailed)
	}
	return true, nil
}

// The bytes of the note of name, nil where none stands.
func (self *connectionNotes) content(name string) ([]byte, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Writes the note of name whole.
func (self *connectionNotes) write(name string, note any) error {
	content, err := json.Marshal(note)
	if err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// Takes the note of name away; none is no error.
func (self *connectionNotes) remove(name string) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	return store.Remove(name)
}

// Takes every note under prefix away.
func (self *connectionNotes) removeAll(prefix string) error {
	names, err := self.names(prefix)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := self.remove(name); err != nil {
			return err
		}
	}
	return nil
}

// This device's own copy of a connection (see the file header).
type connectionCopy struct {
	Format uint32 `json:"format"`
	RepoId Id     `json:"repo_id"`
	// The device whose entries the copy holds: this one.
	SidecarId Id `json:"sidecar_id"`
	// What a person knows the connection by.
	Label   string `json:"label"`
	Service string `json:"service"`
	Account string `json:"account"`
	// The record, its credentials' entries stripped to this device's; gone once nothing of it is left to end.
	Record json.RawMessage `json:"record,omitempty"`
	// Since when its tokens are to end, and when that was last tried, by this device's clock; 0 while it stands.
	DueMs   int64 `json:"due_ms,omitempty"`
	TriedMs int64 `json:"tried_ms,omitempty"`
	// What the tries came to, and the pages where the person removes the app.
	Tokens []*ConnectionTokenRevocation `json:"tokens,omitempty"`
	Pages  []*ServiceRevocationPage     `json:"pages,omitempty"`
}

// The name a connection's copy is kept under.
func connectionCopyName(repoId Id) string {
	return connectionCopyPrefix + repoId.String()
}

// The record as the copy holds it.
func (self *connectionCopy) connection() (*Connection, error) {
	return parseConnectionRecord(self.Record)
}

// A copy of connection for the device sidecarId, its credentials' entries stripped to that device's, and any refresh in
// flight left out, which belongs to the standing record.
func newConnectionCopy(repoId Id, connection *Connection, sidecarId Id) (*connectionCopy, error) {
	own := connection.Clone()
	own.Refresh = nil
	for _, secret := range own.SealedSecrets() {
		entry := secret.Entry(sidecarId)
		secret.Entries = []*DeviceSealEntry{}
		if entry != nil {
			secret.Entries = append(secret.Entries, entry)
		}
	}
	record, err := own.Marshal()
	if err != nil {
		return nil, err
	}
	copied := &connectionCopy{Format: connectionNoteFormat, RepoId: repoId, SidecarId: sidecarId, Label: own.Label, Record: record}
	if own.Service != nil {
		copied.Service = own.Service.Id
	}
	if own.Account != nil {
		copied.Account = own.Account.Name
	}
	return copied, nil
}

// A calendar link whose credential its member's leaving lists, as this device keeps it: no credential (§23.6).
type connectionLinkCopy struct {
	Format uint32                 `json:"format"`
	Link   *CalendarLinkToReplace `json:"link"`
}

// How far through the log this device has listed its member's revoked devices.
type connectionListedNote struct {
	Format  uint32 `json:"format"`
	Through uint64 `json:"through"`
}

// Since when this device's client has been refused, by its clock.
type connectionRefusedNote struct {
	Format uint32 `json:"format"`
	AtMs   int64  `json:"at_ms"`
}

// This device in the newest verified state.
type connectionStanding struct {
	SidecarId Id
	MemberId  Id
	Platform  DeviceSealPlatform
	// The position it was admitted at.
	AdmittedAt uint64
	// Whether it is the member's consented device, and whether its own admission is revoked.
	Consented bool
	Revoked   bool
	// Whether its member is no member any more.
	MemberRemoved bool
	// Whether its client's token was refused (Unenrolled, refused).
	Refused bool
}

// A device of the member the newest verified state holds revoked.
type connectionRevokedDevice struct {
	SidecarId Id
	// The position of its revocation, or of a compromise revocation's cascade that took it since.
	Position uint64
	ReadOnly bool
	// An enclave's incarnation (§11.4).
	Enclave bool
	// A compromise revocation's cascade took it.
	Compromise bool
}

// What the lifecycle reads of this device's network, each at use. A test fakes it. Safe for concurrent use.
type connectionLifecycleHost interface {
	// This device's standing; an error before it holds an identity and a verified state.
	standing() (*connectionStanding, error)
	// Its member's other devices whose position is past after, in position order: tagged and ephemeral ones left out, but
	// the member's enclaves.
	revokedDevices(after uint64) ([]*connectionRevokedDevice, error)
}

// What a connectionLifecycle is built on, each read at use.
type connectionLifecycleArgs struct {
	// Required.
	Client func() (*ConnectionClient, error)
	Links  func() (ConnectionCalendarLinks, error)
	Host   connectionLifecycleHost
	// This device's own sealed state for its notes. Required.
	Notes func() (SidecarStore, error)
	// Nil reads the defaults.
	Settings *OauthSettings
	Clock    Clock
	Log      Logger
	// Raises an event of this device; nil for none.
	Emit func(event SidecarEvent)
	// Lists the calendar links a revoked device could read (Sidecar.NoteCalendarRevocation); nil for none.
	CalendarRevoked func(ctx context.Context, args *CalendarReplaceArgs) error
	// The loop's lifetime; nil runs none, and a test calls step.
	Ctx context.Context
}

// See the file header.
type connectionLifecycle struct {
	client          func() (*ConnectionClient, error)
	host            connectionLifecycleHost
	notes           *connectionNotes
	settings        *OauthSettings
	clock           Clock
	log             Logger
	emit            func(event SidecarEvent)
	calendarRevoked func(ctx context.Context, args *CalendarReplaceArgs) error
	disconnect      *ConnectionDisconnect
	replace         *ConnectionReplace
	leave           *ConnectionLeave

	ctx    context.Context
	cancel context.CancelFunc
	// closed once the loop has returned; nil where none runs
	done chan struct{}
	// a step asked for; holds one at most
	wakes chan struct{}
	// removes the lifecycle's subscriptions to its Sidecar's events; nil for none
	unsubscribe func()

	// one step or leaving act at a time, held across its I/O
	stepLock sync.Mutex

	stateLock sync.Mutex
	// the copies the keeper handed over and no step has kept yet, by note name, and the digest of each last handed over
	pending map[string]any
	noted   map[string][sha256.Size]byte
	// when api sequenced each revocation this process saw applied
	revokedTimes map[Id]time.Time
	// a listing of revoked devices failed, and goes again at the keeper's next sync
	relist bool
}

// A lifecycle over args, its loop started where args.Ctx is set.
func newConnectionLifecycle(args *connectionLifecycleArgs) (*connectionLifecycle, error) {
	if args == nil || args.Client == nil || args.Links == nil || args.Host == nil || args.Notes == nil {
		return nil, errors.New("connection lifecycle: a client, the calendar links, a host and this device's notes")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	emit := args.Emit
	if emit == nil {
		emit = func(event SidecarEvent) {}
	}
	calendarRevoked := args.CalendarRevoked
	if calendarRevoked == nil {
		calendarRevoked = func(ctx context.Context, args *CalendarReplaceArgs) error { return nil }
	}
	lifecycle := &connectionLifecycle{
		client:          args.Client,
		host:            args.Host,
		notes:           &connectionNotes{store: args.Notes},
		settings:        settings,
		clock:           clockOrReal(args.Clock),
		log:             log,
		emit:            emit,
		calendarRevoked: calendarRevoked,
		wakes:           make(chan struct{}, 1),
		pending:         map[string]any{},
		noted:           map[string][sha256.Size]byte{},
		revokedTimes:    map[Id]time.Time{},
	}
	var err error
	lifecycle.disconnect, err = NewConnectionDisconnect(&ConnectionDisconnectArgs{Client: args.Client, Links: args.Links, Deleted: lifecycle.deleted})
	if err != nil {
		return nil, err
	}
	lifecycle.replace, err = newConnectionReplace(&connectionReplaceArgs{
		Client:   args.Client,
		Notes:    lifecycle.notes,
		Settings: settings,
		Clock:    lifecycle.clock,
		Log:      log,
	})
	if err != nil {
		return nil, err
	}
	lifecycle.leave = &ConnectionLeave{lifecycle: lifecycle, links: args.Links}
	if args.Ctx != nil {
		lifecycle.ctx, lifecycle.cancel = context.WithCancel(args.Ctx)
		lifecycle.done = make(chan struct{})
		go lifecycle.run()
	}
	return lifecycle, nil
}

// Asks for a step soon. Never blocks.
func (self *connectionLifecycle) wake() {
	select {
	case self.wakes <- struct{}{}:
	default:
	}
}

// Ends the subscriptions and the loop, and waits for it.
func (self *connectionLifecycle) close() {
	if self.unsubscribe != nil {
		self.unsubscribe()
	}
	if self.cancel == nil {
		return
	}
	self.cancel()
	<-self.done
}

// A step at each wake, and one at the time the last left work waiting for, until the lifecycle's ctx ends.
func (self *connectionLifecycle) run() {
	defer close(self.done)
	var due <-chan time.Time
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-self.wakes:
		case <-due:
		}
		due = nil
		if wait := self.step(self.ctx); 0 < wait {
			due = self.clock.After(wait)
		}
	}
}

// Takes note of an entry the authority applied, on the follower's goroutine: a step for one that revokes, removes or
// deletes, and for an authority's installation (a nil entry).
func (self *connectionLifecycle) entryApplied(entry *SidecarAuthorityEntry) {
	if entry == nil {
		self.wake()
		return
	}
	wake := false
	for _, effect := range entry.Effects {
		switch effect.Type {
		case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
			wake = true
			revoke := &bridge.SidecarRevoke{}
			if proto.Unmarshal(effect.Body, revoke) != nil {
				continue
			}
			if sidecarId, err := IdFromBytes(revoke.GetSidecarId()); err == nil && 0 < entry.TimeMs {
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.revokedTimes[sidecarId] = time.UnixMilli(entry.TimeMs)
				}()
			}
		case bridge.SignedType_SIGNED_MEMBER_REVOKE, bridge.SignedType_SIGNED_REPO_DELETE:
			wake = true
		}
	}
	if wake {
		self.wake()
	}
}

// Takes note of a record of the member's as the keeper left it standing (see the file header's own copies row), for the
// device sidecarId. Never blocks; a record as last handed over asks for nothing.
func (self *connectionLifecycle) recordRead(repoId Id, record DeviceSealRecord, sidecarId Id) {
	var name string
	var note any
	switch record := record.(type) {
	case *Connection:
		copied, err := newConnectionCopy(repoId, record, sidecarId)
		if err != nil {
			return
		}
		name, note = connectionCopyName(repoId), copied
	case *CalendarLink:
		listed := CalendarLinksToReplace([]*CalendarLinkEntry{{RepoId: repoId, Link: record}}, &CalendarReplaceArgs{LeavingMember: true})
		if len(listed) != 1 {
			return
		}
		name, note = connectionLinkPrefix+repoId.String(), &connectionLinkCopy{Format: connectionNoteFormat, Link: listed[0]}
	default:
		return
	}
	content, err := json.Marshal(note)
	if err != nil {
		return
	}
	digest := sha256.Sum256(content)
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		relist := self.relist
		self.relist = false
		if self.noted[name] == digest {
			return relist
		}
		self.noted[name] = digest
		self.pending[name] = note
		return true
	}()
	if changed {
		self.wake()
	}
}

// Takes note that this device deleted repoId's connection, whose own copy goes and whose offers do.
func (self *connectionLifecycle) deleted(repoId Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.pending, connectionCopyName(repoId))
	}()
	if err := errors.Join(self.dropCopy(repoId), self.replace.drop(repoId)); err != nil {
		self.log.Warningf("[connections]a disconnected connection's notes stay on this device: %s", err)
	}
	// a step that was ending the copy meanwhile keeps it again: the next finds its repo deleted
	self.wake()
}

// Takes repoId's copy away, and what the keeper last handed over with it, so a connection that stands again is copied anew.
func (self *connectionLifecycle) dropCopy(repoId Id) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.noted, connectionCopyName(repoId))
	}()
	return self.notes.remove(connectionCopyName(repoId))
}

// Keeps the copies the keeper handed over, each written only where it changed. A copy whose end is due stays as it is.
func (self *connectionLifecycle) keepCopies() error {
	pending := func() map[string]any {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		pending := self.pending
		self.pending = map[string]any{}
		return pending
	}()
	for _, name := range slices.Sorted(maps.Keys(pending)) {
		note := pending[name]
		err := func() error {
			standing, err := self.notes.content(name)
			if err != nil {
				return err
			}
			if copied, ok := note.(*connectionCopy); ok && standing != nil {
				kept := &connectionCopy{}
				if json.Unmarshal(standing, kept) == nil && kept.SidecarId == copied.SidecarId && kept.DueMs != 0 {
					return nil
				}
			}
			content, err := json.Marshal(note)
			if err != nil || bytes.Equal(content, standing) {
				return err
			}
			return self.notes.write(name, note)
		}()
		if err != nil {
			// this one and those not reached are handed over again at the keeper's next reading
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				for name := range pending {
					delete(self.noted, name)
				}
			}()
			return err
		}
		delete(pending, name)
	}
	return nil
}

// The copies kept, by name order.
func (self *connectionLifecycle) copies() ([]*connectionCopy, error) {
	names, err := self.notes.names(connectionCopyPrefix)
	if err != nil {
		return nil, err
	}
	copies := []*connectionCopy{}
	for _, name := range names {
		copied := &connectionCopy{}
		found, err := self.notes.read(name, copied)
		if err != nil {
			return nil, err
		}
		if found && copied.Format == connectionNoteFormat {
			copies = append(copies, copied)
		}
	}
	return copies, nil
}

// One step (see the file header): how long until the next work that waits for a time, 0 for none.
func (self *connectionLifecycle) step(ctx context.Context) time.Duration {
	self.stepLock.Lock()
	defer self.stepLock.Unlock()
	standing, err := self.host.standing()
	if err != nil {
		// nothing verified to act on: the next wake tries again
		return 0
	}
	wait, err := self.stepWithLock(ctx, standing)
	if err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
		self.log.Infof("[connections]this device's work on its connections waits: %s", err)
	}
	return wait
}

// step's body, stepLock held.
func (self *connectionLifecycle) stepWithLock(ctx context.Context, standing *connectionStanding) (time.Duration, error) {
	if err := self.keepCopies(); err != nil {
		return 0, err
	}
	names, err := self.notes.names("")
	if err != nil {
		return 0, err
	}
	kept := slices.ContainsFunc(names, func(name string) bool {
		return strings.HasPrefix(name, connectionCopyPrefix) || strings.HasPrefix(name, connectionLinkPrefix)
	})
	if slices.Contains(names, connectionLeavingName) {
		leaving, err := self.leave.note()
		if err != nil {
			return 0, err
		}
		mistaken := leaving != nil && leaving.Reason == ConnectionLeaveRefused && standing.Consented && !standing.Refused
		if leaving != nil && leaving.SidecarId == standing.SidecarId && !mistaken {
			return self.waits(self.leave.goOn(ctx, standing, leaving))
		}
		// another enrollment's, or a refusal the network took back: this device keeps its connections again
		if err := errors.Join(self.forget(), self.notes.remove(connectionLeavingName)); err != nil {
			return 0, err
		}
		kept = false
	}
	switch {
	case standing.MemberRemoved:
		if !kept {
			return 0, nil
		}
		leaving, err := self.leave.begin(standing, ConnectionLeaveRemoved, false)
		if err != nil || leaving == nil {
			return 0, err
		}
		return self.waits(self.leave.goOn(ctx, standing, leaving))
	case standing.Refused && !standing.Revoked:
		if !kept {
			return 0, nil
		}
		return self.refused(ctx, standing)
	case standing.Revoked || !standing.Consented:
		if len(names) == 0 {
			return 0, nil
		}
		return 0, self.forget()
	}
	if slices.Contains(names, connectionRefusedName) {
		if err := self.notes.remove(connectionRefusedName); err != nil {
			return 0, err
		}
	}
	wait := time.Duration(0)
	if kept {
		if err := self.pruneLinks(standing, names); err != nil {
			return 0, err
		}
		if wait, err = self.waits(self.disconnected(ctx, standing)); err != nil {
			return wait, err
		}
	}
	if err := self.listRevoked(ctx, standing); err != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.relist = true
		}()
		return wait, err
	}
	return wait, nil
}

// wait, or the retry's where the work failed.
func (self *connectionLifecycle) waits(wait time.Duration, err error) (time.Duration, error) {
	if err != nil {
		wait = connectionEarliest(wait, self.settings.LifecycleRetryInterval)
	}
	return wait, err
}

// A refused client's hold (see the file header's refused row), for a device that keeps something to end or to list.
func (self *connectionLifecycle) refused(ctx context.Context, standing *connectionStanding) (time.Duration, error) {
	now := self.clock.Now()
	refused := &connectionRefusedNote{}
	found, err := self.notes.read(connectionRefusedName, refused)
	if err != nil {
		return 0, err
	}
	if !found || refused.Format != connectionNoteFormat {
		refused = &connectionRefusedNote{Format: connectionNoteFormat, AtMs: now.UnixMilli()}
		if err := self.notes.write(connectionRefusedName, refused); err != nil {
			return 0, err
		}
	}
	if hold := time.UnixMilli(refused.AtMs).Add(self.settings.LeaveRefusedHold).Sub(now); 0 < hold {
		return hold, nil
	}
	leaving, err := self.leave.begin(standing, ConnectionLeaveRefused, false)
	if err != nil || leaving == nil {
		return 0, err
	}
	return self.waits(self.leave.goOn(ctx, standing, leaving))
}

// Takes away everything this device kept of its member's connections.
func (self *connectionLifecycle) forget() error {
	errs := []error{}
	for _, prefix := range []string{connectionCopyPrefix, connectionLinkPrefix, connectionOfferPrefix} {
		errs = append(errs, self.notes.removeAll(prefix))
	}
	errs = append(errs, self.notes.remove(connectionRefusedName))
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.noted = map[string][sha256.Size]byte{}
	}()
	return errors.Join(errs...)
}

// Whether repoId stands in the verified state as a repo of the member's.
func (self *connectionLifecycle) stands(store *ConnectionStore, repoId Id, memberId Id) (bool, error) {
	repo, err := store.sealer.host.repo(repoId)
	if err != nil {
		return false, err
	}
	return repo != nil && !repo.Deleted && repo.OwnerMemberId != nil && *repo.OwnerMemberId == memberId, nil
}

// Takes away the views of calendar links that were removed, of those names holds.
func (self *connectionLifecycle) pruneLinks(standing *connectionStanding, names []string) error {
	client, err := self.client()
	if err != nil {
		return err
	}
	store, err := client.connector.store()
	if err != nil {
		return err
	}
	for _, name := range names {
		text, isLink := strings.CutPrefix(name, connectionLinkPrefix)
		if !isLink {
			continue
		}
		if repoId, err := ParseId(text); err == nil {
			if stands, err := self.stands(store, repoId, standing.MemberId); err != nil || stands {
				if err != nil {
					return err
				}
				continue
			}
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.noted, name)
		}()
		if err := self.notes.remove(name); err != nil {
			return err
		}
	}
	return nil
}

// Ends, from this device's own copies, the tokens of connections another device disconnected (see the file header).
func (self *connectionLifecycle) disconnected(ctx context.Context, standing *connectionStanding) (time.Duration, error) {
	copies, err := self.copies()
	if err != nil || len(copies) == 0 {
		return 0, err
	}
	client, err := self.client()
	if err != nil {
		return 0, err
	}
	store, err := client.connector.store()
	if err != nil {
		return 0, err
	}
	var entries []*ConnectionEntry
	var wait time.Duration
	for _, copied := range copies {
		connection, err := copied.connection()
		if err != nil || copied.SidecarId != standing.SidecarId {
			// a copy this build cannot read, or another enrollment's, ends nothing
			if err := self.dropCopy(copied.RepoId); err != nil {
				return wait, err
			}
			continue
		}
		stands, err := self.stands(store, copied.RepoId, standing.MemberId)
		if err != nil {
			return wait, err
		}
		if stands {
			if copied.DueMs != 0 {
				// deleted and restored: it stands again, its copy the keeper's to make anew
				if err := self.dropCopy(copied.RepoId); err != nil {
					return wait, err
				}
			}
			continue
		}
		if entries == nil {
			if entries, err = store.List(ctx); err != nil {
				return wait, err
			}
		}
		if err := self.endOne(ctx, client, store, copied, connection, &connectionEndArgs{
			Platform: standing.Platform,
			Keep: func(token *ConnectionTokenEntry) bool {
				return connectionGrantStands(entries, copied.RepoId, connection, token)
			},
		}); err != nil {
			return wait, err
		}
		if copied.Record == nil {
			// noted stays, so the record read again, removed still, is not copied again
			if err := self.notes.remove(connectionCopyName(copied.RepoId)); err != nil {
				return wait, err
			}
			continue
		}
		wait = connectionEarliest(wait, self.settings.LifecycleRetryInterval)
	}
	return wait, nil
}

// Whether another of the member's standing connections holds a grant connection's token's end could end: the same service
// and account, and the token's client, or for token nil, AuthorizationClient's, any.
func connectionGrantStands(entries []*ConnectionEntry, repoId Id, connection *Connection, token *ConnectionTokenEntry) bool {
	return slices.ContainsFunc(entries, func(entry *ConnectionEntry) bool {
		other := entry.Connection
		if entry.RepoId == repoId || other.State == ConnectionStateRemoved || other.Service.Id != connection.Service.Id ||
			other.Issuer.Iss != connection.Issuer.Iss || other.Subject != connection.Subject {
			return false
		}
		return token == nil || other.Token(token.ClientId) != nil
	})
}

// The earlier of two waits, 0 being none.
func connectionEarliest(a time.Duration, b time.Duration) time.Duration {
	if a <= 0 || (0 < b && b < a) {
		return b
	}
	return a
}

// What ending one copy's tokens takes.
type connectionEndArgs struct {
	Platform DeviceSealPlatform
	// The network's route and the record's own; nil takes each as it stands.
	Policy *ComputeRoutePolicy
	Route  *ServiceRoute
	// Whether a token is left alone (nil for AuthorizationClient's grant); nil ends each.
	Keep func(token *ConnectionTokenEntry) bool
}

// Ends what this device can of copied's tokens, once LifecycleRetryInterval has passed since the last try, and keeps the
// outcome: the copy's Record goes once nothing is left to try, or RemovedCopyKeepTimeout has passed since its end was due.
func (self *connectionLifecycle) endOne(ctx context.Context, client *ConnectionClient, store *ConnectionStore, copied *connectionCopy, connection *Connection, args *connectionEndArgs) error {
	now := self.clock.Now()
	if copied.Record == nil {
		return nil
	}
	if copied.DueMs == 0 {
		copied.DueMs = now.UnixMilli()
	}
	if copied.TriedMs != 0 && now.Before(time.UnixMilli(copied.TriedMs).Add(self.settings.LifecycleRetryInterval)) {
		return nil
	}
	if args.Keep != nil {
		connection = connection.Clone()
		connection.Tokens = slices.DeleteFunc(connection.Tokens, args.Keep)
	}
	client.drop(copied.RepoId)
	revocations, err := client.revokeOwn(ctx, store, &connectionRevokeArgs{
		RepoId:     copied.RepoId,
		Connection: connection,
		SidecarId:  copied.SidecarId,
		Platform:   args.Platform,
		Policy:     args.Policy,
		Route:      args.Route,
		Android:    args.Keep == nil || !args.Keep(nil),
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	failed := err != nil || connectionRevokeFailed(revocations)
	copied.TriedMs = now.UnixMilli()
	copied.Tokens = revocations
	if definition, err := store.Definition(connection); err == nil {
		copied.Pages = connectionRevokePages(definition)
	}
	if !failed || !now.Before(time.UnixMilli(copied.DueMs).Add(self.settings.RemovedCopyKeepTimeout)) {
		copied.Record = nil
	}
	return self.notes.write(connectionCopyName(copied.RepoId), copied)
}

// Offers, once, what each newly revoked device of the member could read (see the file header's replace row).
func (self *connectionLifecycle) listRevoked(ctx context.Context, standing *connectionStanding) error {
	// read before the notes, so a log that revoked none of the member's devices since this device's admission costs no I/O
	revoked, err := self.host.revokedDevices(standing.AdmittedAt)
	if err != nil || len(revoked) == 0 {
		return err
	}
	listed := &connectionListedNote{}
	found, err := self.notes.read(connectionListedName, listed)
	if err != nil {
		return err
	}
	if found && listed.Format == connectionNoteFormat {
		revoked = slices.DeleteFunc(revoked, func(device *connectionRevokedDevice) bool { return device.Position <= listed.Through })
	}
	if len(revoked) == 0 {
		return nil
	}
	client, err := self.client()
	if err != nil {
		return err
	}
	capable, err := client.connector.approvalCapable()
	if err != nil {
		return err
	}
	through := listed.Through
	for _, device := range revoked {
		through = max(through, device.Position)
		if device.SidecarId == standing.SidecarId || !capable {
			continue
		}
		// api's time of the revocation, where this process saw its entry applied; else zero, every connection standing then
		revokedAt := func() time.Time {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.revokedTimes[device.SidecarId]
		}()
		args := &ConnectionReplaceListArgs{
			RevokedSidecarId:        device.SidecarId,
			RevokedAt:               revokedAt,
			ClockMargin:             self.settings.ReplaceClockMargin,
			EnclaveIncarnationEnded: device.Enclave && !device.Compromise,
			ReadOnly:                device.ReadOnly,
		}
		if device.Enclave {
			args.Platform = DeviceSealPlatformDesktop
		}
		offers, err := self.replace.offer(ctx, args, device.Compromise)
		if err != nil {
			return err
		}
		sidecarId := device.SidecarId
		for _, offer := range offers {
			repoId := offer.RepoId
			self.emit(SidecarEvent{Kind: SidecarEventConnectionReplace, RepoId: &repoId, SidecarId: &sidecarId})
		}
		if err := self.calendarRevoked(ctx, &CalendarReplaceArgs{
			RevokedSidecarId:        &sidecarId,
			RevokedAt:               revokedAt,
			EnclaveIncarnationEnded: args.EnclaveIncarnationEnded,
		}); err != nil {
			return err
		}
	}
	if err := self.notes.write(connectionListedName, &connectionListedNote{Format: connectionNoteFormat, Through: through}); err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, device := range revoked {
			delete(self.revokedTimes, device.SidecarId)
		}
	}()
	return nil
}

// Registers the lifecycle, which every Sidecar on a compute leg then constructs, and its listener on every authority's
// entries.
func init() {
	registerComputeComponent(connectionLifecycleComponentName, newSidecarConnectionLifecycle, (*connectionLifecycle).close)
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if lifecycle, err := sidecar.connectionLifecycle(); err == nil {
			lifecycle.entryApplied(entry)
		}
	})
}

// The lifecycle over sidecar's other components, its verified state and its sealed store, each read at use, its loop on the
// Sidecar's lifetime.
func newSidecarConnectionLifecycle(sidecar *Sidecar) (*connectionLifecycle, error) {
	var settings *OauthSettings
	if sidecar.settings != nil {
		settings = sidecar.settings.Oauth
	}
	ctx := sidecar.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	lifecycle, err := newConnectionLifecycle(&connectionLifecycleArgs{
		Client: sidecar.ConnectionClient,
		Links: func() (ConnectionCalendarLinks, error) {
			store, err := sidecar.CalendarLinkStore()
			if err != nil {
				return nil, err
			}
			return store, nil
		},
		Host: &connectionLifecycleSidecarHost{sidecar: sidecar},
		Notes: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(connectionNotesDirectory, connectionNotesClass)
		},
		Settings: settings,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
		Emit:     sidecar.emitEvent,
		CalendarRevoked: func(ctx context.Context, args *CalendarReplaceArgs) error {
			_, err := sidecar.NoteCalendarRevocation(ctx, args)
			return err
		},
		Ctx: ctx,
	})
	if err != nil {
		return nil, err
	}
	lifecycle.unsubscribe = sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState {
			lifecycle.wake()
		}
	})
	return lifecycle, nil
}

// This Sidecar's lifecycle, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) connectionLifecycle() (*connectionLifecycle, error) {
	return sidecarComputeComponent[connectionLifecycle](self, connectionLifecycleComponentName)
}

// This Sidecar's Disconnect (§25.7), or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) ConnectionDisconnect() (*ConnectionDisconnect, error) {
	lifecycle, err := self.connectionLifecycle()
	if err != nil {
		return nil, err
	}
	return lifecycle.disconnect, nil
}

// This Sidecar's Replace (§25.7's A lost device), or an error wrapping ErrComputeComponentUnavailable that says why there
// is none.
func (self *Sidecar) ConnectionReplace() (*ConnectionReplace, error) {
	lifecycle, err := self.connectionLifecycle()
	if err != nil {
		return nil, err
	}
	return lifecycle.replace, nil
}

// This Sidecar's leaving of its member (§25.7's A member who leaves), or an error wrapping ErrComputeComponentUnavailable
// that says why there is none.
func (self *Sidecar) ConnectionLeave() (*ConnectionLeave, error) {
	lifecycle, err := self.connectionLifecycle()
	if err != nil {
		return nil, err
	}
	return lifecycle.leave, nil
}

// The lifecycle's host over a Sidecar: its verified state and its client's state, each looked up at use.
type connectionLifecycleSidecarHost struct {
	sidecar *Sidecar
}

// See connectionLifecycleHost.
func (self *connectionLifecycleSidecarHost) standing() (*connectionStanding, error) {
	host := &deviceSealSidecarHost{sidecar: self.sidecar}
	me, err := host.self()
	if err != nil {
		return nil, err
	}
	if me.MemberId == nil {
		return nil, ErrConnectionRefused
	}
	state, err := host.state()
	if err != nil {
		return nil, err
	}
	consented, err := host.consented(me.SidecarId, *me.MemberId)
	if err != nil {
		return nil, err
	}
	admission := state.Sidecar(me.SidecarId)
	status := self.sidecar.Status()
	return &connectionStanding{
		SidecarId:     me.SidecarId,
		MemberId:      *me.MemberId,
		Platform:      me.Platform,
		AdmittedAt:    admission.Row.GetAdmittedAt(),
		Consented:     consented,
		Revoked:       admission.Row.GetRevokedAt() != 0,
		MemberRemoved: state.Member(*me.MemberId) == nil,
		Refused:       status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonRefused,
	}, nil
}

// See connectionLifecycleHost.
func (self *connectionLifecycleSidecarHost) revokedDevices(after uint64) ([]*connectionRevokedDevice, error) {
	host := &deviceSealSidecarHost{sidecar: self.sidecar}
	me, err := host.self()
	if err != nil {
		return nil, err
	}
	if me.MemberId == nil {
		return nil, ErrConnectionRefused
	}
	state, err := host.state()
	if err != nil {
		return nil, err
	}
	revoked := []*connectionRevokedDevice{}
	for _, sidecarId := range state.SidecarIds() {
		admission := state.Sidecar(sidecarId)
		if admission == nil || admission.Row == nil || admission.Row.GetRevokedAt() == 0 || sidecarId == me.SidecarId || admission.Ephemeral {
			continue
		}
		position := admission.Row.GetRevokedAt()
		for _, span := range admission.Row.GetCascades() {
			position = max(position, span.GetUntil())
		}
		if position <= after {
			continue
		}
		enclave := configRowEnclave(admission.Row)
		sponsorId, err := IdFromBytes(admission.Row.GetSponsor())
		sponsored := err == nil && sponsorId == *me.MemberId
		if !(admission.MemberId == *me.MemberId && len(admission.TagIds) == 0) && !(enclave && sponsored) {
			continue
		}
		revoked = append(revoked, &connectionRevokedDevice{
			SidecarId:  sidecarId,
			Position:   position,
			ReadOnly:   configRowReadOnly(admission.Row),
			Enclave:    enclave,
			Compromise: 0 < len(admission.Row.GetCascades()),
		})
	}
	slices.SortFunc(revoked, func(a *connectionRevokedDevice, b *connectionRevokedDevice) int {
		return cmp.Or(cmp.Compare(a.Position, b.Position), a.SidecarId.Cmp(b.SidecarId))
	})
	return revoked, nil
}
