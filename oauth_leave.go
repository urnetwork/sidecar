//go:build !ios_extension && !sidecar_http

// A member who leaves the network or is removed from it (DESIGN-COMPUTE §25.7's A member who leaves row; DESIGN F9, §7.10;
// R-CONN-12, D-CONN-8, D-CONN-13; Q-CONN-15 as QD-1269 answers it; CONN-M13-09): each of the member's devices that can still
// open a connection's token ends it at the provider, as Disconnect does, from its own copy (oauth_lifecycle.go), since the
// tokens are sealed to the member's devices alone and no one else can.
//
//	leaving  the person's act, before the network is told: Leave reads the member's connections and links as they stand and
//	         ends what this device can at once. The member's other devices learn of it as they would of a removal
//	removed  learned: the verified log holds the member removed, at once, whoever signed it; or this device's client has been
//	         refused for LeaveRefusedHold (oauth_lifecycle.go's refused row). connection_leave is raised, so the apps and ur
//	         status show the person what is left to them
//	tokens   each of this device's platform, and on an Android phone AuthorizationClient's grant (oauth_revoke.go); tried again
//	         every LifecycleRetryInterval until it ends, RemovedCopyKeepTimeout passes or the person dismisses the list, past
//	         which it lapses unused, as a member's whose devices are all unreachable do
//	route    the connection's own: its exit, or direct where its record says so. A removed member's client is refused, so no
//	         exit serves it; the provider is then reached from the device's own address only where the person says so
//	         (ConnectionLeaveArgs.Direct) or LeaveRevokeDirect is set, which waits for the owner (conn-m13-08-removed-device-route)
//	pages    where the provider ends no single token (Microsoft), the page where the person removes the app, and the app
//	         passwords and addresses the member's calendar links hold, to be revoked at their providers
//	         (CalendarLinksToReplace): listed until the person dismisses the list, with no credential in it
//
// Safe for concurrent use: an act holds the lifecycle's stepLock across its I/O.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// A member's connections are to be ended, or were: what is left to the person is listed (Leaving).
const SidecarEventConnectionLeave SidecarEventKind = "connection_leave"

// Why a member's connections are ended: identifiers.
type ConnectionLeaveReason string

const (
	// The person said they are leaving.
	ConnectionLeaveLeft ConnectionLeaveReason = "left"
	// The verified log holds the member removed.
	ConnectionLeaveRemoved ConnectionLeaveReason = "removed"
	// This device's client was refused for LeaveRefusedHold, no signed entry saying why.
	ConnectionLeaveRefused ConnectionLeaveReason = "refused"
)

// A leaving as this device keeps it.
type connectionLeavingNote struct {
	Format    uint32                `json:"format"`
	SidecarId Id                    `json:"sidecar_id"`
	Reason    ConnectionLeaveReason `json:"reason"`
	AtMs      int64                 `json:"at_ms"`
	// The person's choice of the device's own address.
	Direct bool `json:"direct,omitempty"`
	// The member's calendar links whose credentials are to be revoked at their providers.
	Links []*CalendarLinkToReplace `json:"links,omitempty"`
}

// What became of one connection of a leaving member on this device.
type ConnectionLeavingConnection struct {
	RepoId  Id     `json:"repo_id"`
	Label   string `json:"label"`
	Service string `json:"service"`
	Account string `json:"account"`
	// Each token's outcome as last tried; none before the first try.
	Tokens []*ConnectionTokenRevocation `json:"tokens"`
	// Where the person removes the app at a provider that ends no single token.
	Pages []*ServiceRevocationPage `json:"pages,omitempty"`
	// A token of it is still to be ended here.
	Pending bool `json:"pending"`
}

// A leaving as the person is shown it: never a credential.
type ConnectionLeaving struct {
	Reason      ConnectionLeaveReason          `json:"reason"`
	AtMs        int64                          `json:"at_ms"`
	Connections []*ConnectionLeavingConnection `json:"connections"`
	// The calendar links whose app passwords or addresses the person revokes at their providers.
	Links []*CalendarLinkToReplace `json:"links"`
	// A token is still to be ended here, which is tried again.
	Pending bool `json:"pending"`
}

// The leaving member's acts on one device: see the file header.
type ConnectionLeave struct {
	lifecycle *connectionLifecycle
	links     func() (ConnectionCalendarLinks, error)
}

// The leaving that stands, nil for none.
func (self *ConnectionLeave) note() (*connectionLeavingNote, error) {
	leaving := &connectionLeavingNote{}
	found, err := self.lifecycle.notes.read(connectionLeavingName, leaving)
	if err != nil || !found || leaving.Format != connectionNoteFormat {
		return nil, err
	}
	return leaving, nil
}

// Begins a leaving of standing's member with what this device kept, its event raised where it was learned: nil where
// nothing was kept, so there is nothing to end or list.
func (self *ConnectionLeave) begin(standing *connectionStanding, reason ConnectionLeaveReason, direct bool) (*connectionLeavingNote, error) {
	notes := self.lifecycle.notes
	copies, err := notes.names(connectionCopyPrefix)
	if err != nil {
		return nil, err
	}
	names, err := notes.names(connectionLinkPrefix)
	if err != nil {
		return nil, err
	}
	links := []*CalendarLinkToReplace{}
	for _, name := range names {
		kept := &connectionLinkCopy{}
		found, err := notes.read(name, kept)
		if err != nil {
			return nil, err
		}
		if found && kept.Format == connectionNoteFormat && kept.Link != nil {
			links = append(links, kept.Link)
		}
	}
	if len(copies) == 0 && len(links) == 0 {
		return nil, nil
	}
	leaving := &connectionLeavingNote{
		Format:    connectionNoteFormat,
		SidecarId: standing.SidecarId,
		Reason:    reason,
		AtMs:      self.lifecycle.clock.Now().UnixMilli(),
		Direct:    direct,
		Links:     links,
	}
	if err := notes.write(connectionLeavingName, leaving); err != nil {
		return nil, err
	}
	if reason != ConnectionLeaveLeft {
		self.lifecycle.emit(SidecarEvent{Kind: SidecarEventConnectionLeave})
	}
	return leaving, nil
}

// Ends, with the lifecycle's stepLock held, each token of leaving that is due a try: how long until the next, 0 once none
// is left.
func (self *ConnectionLeave) goOn(ctx context.Context, standing *connectionStanding, leaving *connectionLeavingNote) (time.Duration, error) {
	lifecycle := self.lifecycle
	copies, err := lifecycle.copies()
	if err != nil {
		return 0, err
	}
	var client *ConnectionClient
	var store *ConnectionStore
	var wait time.Duration
	for _, copied := range copies {
		if copied.Record == nil {
			continue
		}
		if client == nil {
			if client, err = lifecycle.client(); err != nil {
				return lifecycle.settings.LifecycleRetryInterval, err
			}
			if store, err = client.connector.store(); err != nil {
				return lifecycle.settings.LifecycleRetryInterval, err
			}
		}
		connection, err := copied.connection()
		if err != nil || copied.SidecarId != standing.SidecarId {
			// a copy this build cannot read, or another enrollment's, ends nothing
			if err := lifecycle.dropCopy(copied.RepoId); err != nil {
				return wait, err
			}
			continue
		}
		args := &connectionEndArgs{Platform: standing.Platform}
		if out := standing.MemberRemoved || standing.Revoked || standing.Refused; leaving.Direct || (out && lifecycle.settings.LeaveRevokeDirect) {
			args.Route = &ServiceRoute{Egress: AclComputeEgressDirect}
			if out {
				// the network's policy routes its members' calls; this device is none's any more
				args.Policy = &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}
			}
		}
		if err := lifecycle.endOne(ctx, client, store, copied, connection, args); err != nil {
			return wait, err
		}
		if copied.Record != nil {
			next := time.UnixMilli(copied.TriedMs).Add(lifecycle.settings.LifecycleRetryInterval).Sub(lifecycle.clock.Now())
			wait = connectionEarliest(wait, max(next, time.Millisecond))
		}
	}
	return wait, nil
}

// What Leave is asked.
type ConnectionLeaveArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	// Reach the providers from this device's own address where no exit serves it (see the file header's route row).
	Direct bool
}

// Ends the member's connections now, the person's act: as they leave the network, or once removed, to try again what is
// left or to go direct. What came of it, which Leaving answers after.
func (self *ConnectionLeave) Leave(ctx context.Context, args *ConnectionLeaveArgs) (*ConnectionLeaving, error) {
	if args == nil || args.Origin != SidecarActConfirmed {
		return nil, ErrConnectRefused
	}
	lifecycle := self.lifecycle
	lifecycle.stepLock.Lock()
	defer lifecycle.stepLock.Unlock()
	// the loop arms the next try's wait
	defer lifecycle.wake()
	standing, err := lifecycle.host.standing()
	if err != nil {
		return nil, err
	}
	if err := lifecycle.keepCopies(); err != nil {
		return nil, err
	}
	leaving, err := self.note()
	if err != nil {
		return nil, err
	}
	if leaving == nil {
		if standing.Consented && !standing.Revoked && !standing.MemberRemoved {
			// the newest of each, while this device still reads them
			if err := self.refresh(ctx, standing); err != nil {
				return nil, err
			}
		}
		reason := ConnectionLeaveLeft
		if standing.MemberRemoved {
			reason = ConnectionLeaveRemoved
		}
		if leaving, err = self.begin(standing, reason, args.Direct); err != nil {
			return nil, err
		}
		if leaving == nil {
			return &ConnectionLeaving{Reason: reason, AtMs: lifecycle.clock.Now().UnixMilli(),
				Connections: []*ConnectionLeavingConnection{}, Links: []*CalendarLinkToReplace{}}, nil
		}
	} else if args.Direct && !leaving.Direct {
		leaving.Direct = true
		if err := lifecycle.notes.write(connectionLeavingName, leaving); err != nil {
			return nil, err
		}
	}
	copies, err := lifecycle.copies()
	if err != nil {
		return nil, err
	}
	for _, copied := range copies {
		if copied.Record == nil || copied.TriedMs == 0 {
			continue
		}
		// the person asks now
		copied.TriedMs = 0
		if err := lifecycle.notes.write(connectionCopyName(copied.RepoId), copied); err != nil {
			return nil, err
		}
	}
	if _, err := self.goOn(ctx, standing, leaving); err != nil {
		return nil, err
	}
	return self.view(leaving)
}

// Copies each of the member's connections and links as this device reads them now.
func (self *ConnectionLeave) refresh(ctx context.Context, standing *connectionStanding) error {
	client, err := self.lifecycle.client()
	if err != nil {
		return err
	}
	store, err := client.connector.store()
	if err != nil {
		return err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		copied, err := newConnectionCopy(entry.RepoId, entry.Connection, standing.SidecarId)
		if err != nil {
			return err
		}
		if err := self.lifecycle.notes.write(connectionCopyName(entry.RepoId), copied); err != nil {
			return err
		}
	}
	links, err := self.links()
	if err != nil {
		return err
	}
	linkEntries, err := links.List(ctx)
	if err != nil {
		return err
	}
	for _, link := range CalendarLinksToReplace(linkEntries, &CalendarReplaceArgs{LeavingMember: true}) {
		if err := self.lifecycle.notes.write(connectionLinkPrefix+link.Link.RepoId.String(), &connectionLinkCopy{Format: connectionNoteFormat, Link: link}); err != nil {
			return err
		}
	}
	return nil
}

// leaving as the person is shown it.
func (self *ConnectionLeave) view(leaving *connectionLeavingNote) (*ConnectionLeaving, error) {
	copies, err := self.lifecycle.copies()
	if err != nil {
		return nil, err
	}
	view := &ConnectionLeaving{Reason: leaving.Reason, AtMs: leaving.AtMs, Connections: []*ConnectionLeavingConnection{}, Links: leaving.Links}
	if view.Links == nil {
		view.Links = []*CalendarLinkToReplace{}
	}
	for _, copied := range copies {
		connection := &ConnectionLeavingConnection{
			RepoId:  copied.RepoId,
			Label:   copied.Label,
			Service: copied.Service,
			Account: copied.Account,
			Tokens:  copied.Tokens,
			Pages:   copied.Pages,
			Pending: copied.Record != nil,
		}
		if connection.Tokens == nil {
			connection.Tokens = []*ConnectionTokenRevocation{}
		}
		view.Connections = append(view.Connections, connection)
		view.Pending = view.Pending || connection.Pending
	}
	return view, nil
}

// The leaving that stands, for the apps and ur status; nil for none.
func (self *ConnectionLeave) Leaving(ctx context.Context) (*ConnectionLeaving, error) {
	self.lifecycle.stepLock.Lock()
	defer self.lifecycle.stepLock.Unlock()
	leaving, err := self.note()
	if err != nil || leaving == nil {
		return nil, err
	}
	return self.view(leaving)
}

// The person's answer that they are done with the list: it goes, with whatever was still to be tried. Refused while the
// list stands because the person said they are leaving and a token is still to be ended, unless anyway.
func (self *ConnectionLeave) Dismiss(ctx context.Context, origin SidecarActOrigin, anyway bool) error {
	if origin != SidecarActConfirmed {
		return ErrConnectRefused
	}
	self.lifecycle.stepLock.Lock()
	defer self.lifecycle.stepLock.Unlock()
	leaving, err := self.note()
	if err != nil || leaving == nil {
		return err
	}
	view, err := self.view(leaving)
	if err != nil {
		return err
	}
	if view.Pending && !anyway {
		return ErrConnectionNotRevoked
	}
	return errors.Join(self.lifecycle.forget(), self.lifecycle.notes.remove(connectionLeavingName))
}
