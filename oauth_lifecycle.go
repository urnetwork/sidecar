//go:build !ios_extension && !sidecar_http

// What a connection's devices do as the network's log changes under them (DESIGN-COMPUTE §25.7's Disconnect, A lost device,
// An enclave's incarnation and A member who leaves rows, the last as the owner's simplification QD-1629 amends it; §23.6's A
// lost device; DESIGN §7.10, F9; R-CONN-10, R-CONN-12, D-CONN-8, D-CONN-13; Q-CONN-15 as QD-1269 answers it; CONN-M13-09):
// connectionLifecycle, one a Sidecar on a compute leg, holds the person's acts, Disconnect and Replace (oauth_disconnect.go)
// and Leave (oauth_leave.go), and offers, one step at a time, what a revocation leaves to the person:
//
//	replace  the member's other devices the verified state holds revoked at a position past the last this device listed,
//	         or past its own admission: on an approval-capable device each connection one could read is offered
//	         (ConnectionReplace.offer), connection_replace raised for each, and the calendar links are listed as §23.6 says
//	         (calendar_link_replace). None for a tagged or ephemeral sidecar, which holds no entry, nor for an enclave's
//	         incarnation but a compromised one, its stop and its loss having ended what it held
//	nothing  else: a connection ends only by the person's own acts (QD-1629). A device whose member others removed, whose
//	         client is refused or which is itself revoked does nothing to a token and offers nothing, keeping no copy of a
//	         connection to end it from later, and the tokens lapse unused at their providers (Google's after six months
//	         unused, Microsoft's after 90 days); a connection another device disconnected is gone with its repo
//
// A step waits for a wake: an entry the log applied that revokes a device, an authority's installation, or a change of the
// Sidecar's state. A listing that failed, evs out of reach among its reasons, goes again by itself after
// OauthSettings.ReplaceListRetryWait, the wait doubled up to ReplaceListRetryMaxWait while it fails, and at any wake before:
// the person is not left without the offer until something else happens. A try raises again none of what the ones before it
// raised. Nothing here signs or writes evs.
//
// Safe for concurrent use: stepLock makes one step at a time, held across its I/O; stateLock guards what the wakes hand
// over, never across I/O. Order: stepLock, then ConnectionReplace's changeLock, then stateLock.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The component's name, and its notes' names and format: identifiers, which change only with the format.
const (
	connectionLifecycleComponentName = "connection-lifecycle"

	connectionNoteFormat  uint32 = 1
	connectionOfferPrefix        = "replace-"
	connectionListedName         = "revocations-listed"
)

// A connection a revoked device could read: replace it (§25.7's A lost device); RepoId the connection's.
const SidecarEventConnectionReplace SidecarEventKind = "connection_replace"

// A revoked device could read this plan. Offer replacing the login on all devices.
const SidecarEventPlanReplace SidecarEventKind = "plan_replace"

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
	store, err := self.store()
	if err != nil {
		return false, err
	}
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(content, into); err != nil {
		return false, fmt.Errorf("%w: a note about a connection that does not read", ErrSidecarStoreFailed)
	}
	return true, nil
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

// How far through the log this device has listed its member's revoked devices.
type connectionListedNote struct {
	Format  uint32 `json:"format"`
	Through uint64 `json:"through"`
}

// This device in the newest verified state.
type connectionStanding struct {
	SidecarId Id
	// The position it was admitted at.
	AdmittedAt uint64
	// Whether it is the member's consented device, and whether its own admission is revoked.
	Consented bool
	Revoked   bool
	// Whether its member is no member any more.
	MemberRemoved bool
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
	Plans func() (*PlanEnd, error)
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
	host            connectionLifecycleHost
	notes           *connectionNotes
	settings        *OauthSettings
	clock           Clock
	log             Logger
	emit            func(event SidecarEvent)
	calendarRevoked func(ctx context.Context, args *CalendarReplaceArgs) error
	client          func() (*ConnectionClient, error)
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

	// one step at a time, held across its I/O
	stepLock sync.Mutex
	// each revoked device whose offers were all raised while the listing's note is not written, to the position it was listed
	// at: the listing goes again where another device's, or the note itself, failed. Guarded by stepLock
	raised map[Id]uint64

	stateLock sync.Mutex
	// when api sequenced each revocation this process saw applied
	revokedTimes map[Id]time.Time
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
		host:            args.Host,
		notes:           &connectionNotes{store: args.Notes},
		settings:        settings,
		clock:           clockOrReal(args.Clock),
		log:             log,
		emit:            emit,
		calendarRevoked: calendarRevoked,
		client:          args.Client,
		wakes:           make(chan struct{}, 1),
		raised:          map[Id]uint64{},
		revokedTimes:    map[Id]time.Time{},
	}
	var err error
	lifecycle.disconnect, err = NewConnectionDisconnect(&ConnectionDisconnectArgs{Client: args.Client, Links: args.Links, Deleted: lifecycle.deleted})
	if err != nil {
		return nil, err
	}
	lifecycle.replace, err = newConnectionReplace(&connectionReplaceArgs{
		Client:   args.Client,
		Links:    args.Links,
		Notes:    lifecycle.notes,
		Settings: settings,
		Clock:    args.Clock,
		Log:      log,
	})
	if err != nil {
		return nil, err
	}
	lifecycle.leave = &ConnectionLeave{disconnect: lifecycle.disconnect, plans: args.Plans}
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

// A step at each wake, and after one that failed at the wait's end too, until the lifecycle's ctx ends.
func (self *connectionLifecycle) run() {
	defer close(self.done)
	wait := time.Duration(0)
	for {
		stop := func() bool { return false }
		// nil, which no select takes, where nothing is left to try again
		var due chan struct{}
		if 0 < wait {
			fired := make(chan struct{})
			due = fired
			stop = self.clock.AfterFunc(wait, func() { close(fired) })
		}
		select {
		case <-self.ctx.Done():
		case <-self.wakes:
		case <-due:
		}
		stop()
		if self.ctx.Err() != nil {
			return
		}
		if self.step(self.ctx) == nil {
			wait = 0
			continue
		}
		wait = min(max(2*wait, self.settings.ReplaceListRetryWait), max(self.settings.ReplaceListRetryMaxWait, self.settings.ReplaceListRetryWait))
	}
}

// Takes note of an entry the authority applied, on the follower's goroutine: a step for one that revokes a device, and for
// an authority's installation (a nil entry).
func (self *connectionLifecycle) entryApplied(entry *SidecarAuthorityEntry) {
	if entry == nil || entry.Landed {
		self.wake()
		return
	}
	wake := false
	for _, effect := range entry.Effects {
		if effect.Type != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
			continue
		}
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
	}
	if wake {
		self.wake()
	}
}

// Takes note that this device deleted repoId's connection, whose offers go.
func (self *connectionLifecycle) deleted(repoId Id) {
	if err := self.replace.drop(repoId); err != nil {
		self.log.Warningf("[connections]a disconnected connection's offers stay on this device: %s", err)
	}
}

// One step (see the file header): the offers the revocations since the last listing ask for, on a device that is its
// member's. A device that is no longer one does nothing. The error is a listing's that is to go again.
func (self *connectionLifecycle) step(ctx context.Context) error {
	self.stepLock.Lock()
	defer self.stepLock.Unlock()
	standing, err := self.host.standing()
	if err != nil || !standing.Consented || standing.Revoked || standing.MemberRemoved {
		// nothing verified to act on yet, whose arrival wakes the lifecycle, or a device whose member others removed, or which
		// is itself revoked (QD-1629)
		return nil
	}
	err = self.listRevoked(ctx, standing)
	if err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
		self.log.Infof("[connections]this device's offers to replace a revoked device wait for its next try: %s", err)
	}
	return err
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
		if device.SidecarId == standing.SidecarId || !capable || device.Position <= self.raised[device.SidecarId] {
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
			Enclave:                 device.Enclave,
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
		// the offers above are noted as they are made, and no other: whatever may fail goes before the rest is raised
		plans := []*ConnectionToReplace{}
		if self.leave.plans != nil {
			end, err := self.leave.plans()
			if err != nil {
				return err
			}
			entries, err := end.ender.store.List(ctx)
			if err != nil {
				return err
			}
			plans = PlansToReplace(entries, args)
		}
		calendarArgs := &CalendarReplaceArgs{
			RevokedSidecarId:        &sidecarId,
			RevokedAt:               revokedAt,
			EnclaveIncarnationEnded: args.EnclaveIncarnationEnded,
		}
		if !revokedAt.IsZero() {
			// the saving device's clock dates a link, as the connecting one's dates a connection
			calendarArgs.RevokedAt = revokedAt.Add(max(0, self.settings.ReplaceClockMargin))
		}
		// kept before the event, whose hearer reads them
		if err := self.replace.offerLinks(ctx, calendarArgs, device.Compromise); err != nil {
			return err
		}
		if err := self.calendarRevoked(ctx, calendarArgs); err != nil {
			return err
		}
		for _, plan := range plans {
			repoId := plan.RepoId
			self.emit(SidecarEvent{Kind: SidecarEventPlanReplace, RepoId: &repoId, SidecarId: &sidecarId})
		}
		self.raised[device.SidecarId] = device.Position
	}
	if err := self.notes.write(connectionListedName, &connectionListedNote{Format: connectionNoteFormat, Through: through}); err != nil {
		return err
	}
	clear(self.raised)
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
		Plans:  sidecar.PlanEnd,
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

// This Sidecar's Leave, the person's own as they leave the network (§25.7's A member who leaves as QD-1629 amends it), or
// an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) ConnectionLeave() (*ConnectionLeave, error) {
	lifecycle, err := self.connectionLifecycle()
	if err != nil {
		return nil, err
	}
	return lifecycle.leave, nil
}

// The lifecycle's host over a Sidecar: its verified state, looked up at use.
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
	if admission == nil || admission.Row == nil {
		return nil, ErrConnectionRefused
	}
	return &connectionStanding{
		SidecarId:     me.SidecarId,
		AdmittedAt:    admission.Row.GetAdmittedAt(),
		Consented:     consented,
		Revoked:       admission.Row.GetRevokedAt() != 0,
		MemberRemoved: state.Member(*me.MemberId) == nil,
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
