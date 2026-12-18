//go:build !ios_extension && !sidecar_http

// A member who leaves the network, by their own act (DESIGN-COMPUTE §25.7's A member who leaves row, as the owner's
// simplification QD-1629 amends it; DESIGN F9; R-CONN-12, D-CONN-8; CONN-M13-09): before the network is told, while its
// exits still serve this device, the person's Leave runs Disconnect for each of the member's connections
// (oauth_disconnect.go), the calendar links that name one going with it, and lists the app passwords and addresses the
// member's calendar links hold, for the person to revoke at their providers (CalendarLinksToReplace, §23.6).
//
// Every token of a connection is ended from the device the person leaves on, whatever platform uses it, since every device
// of the member holds every token (QD-1659). Nothing else ends a connection as its member goes: a removal by others, a
// refused client and a device's revocation end nothing at a provider, no device keeping a copy of a connection to end it
// from later, and the tokens lapse unused there (Google's after six months unused, Microsoft's after 90 days).
//
// Safe for concurrent use: each Disconnect holds its writes to the versions it read.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// What leaving would do, for the person's confirmation: never a credential.
type ConnectionLeavePlan struct {
	Plans []*PlanEndPlan `json:"plans,omitempty"`
	// Each of the member's connections as its Disconnect would go, the calendar links that name it first.
	Connections []*ConnectionDisconnectPlan `json:"connections"`
	// The calendar links whose app passwords or addresses the person revokes at their providers.
	Links []*CalendarLinkToReplace `json:"links"`
}

// What leaving came to.
type ConnectionLeaving struct {
	Plans []*PlanEnded `json:"plans,omitempty"`
	// Each connection's Disconnect, in the plan's order: one whose token was not ended keeps its repo and its links, its
	// record removed, unless the person went on anyway.
	Connections []*ConnectionDisconnected `json:"connections"`
	// See ConnectionLeavePlan.Links.
	Links []*CalendarLinkToReplace `json:"links"`
}

// What Leave is asked.
type ConnectionLeaveArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	// The calendar links naming a connection that the confirmation listed (the plan's): one it did not list refuses the
	// act before anything ends.
	LinkRepoIds []Id
	// The person goes on though a token could not be ended at its provider, which then lapses unused.
	Anyway bool
}

// The person's Leave on one device: see the file header.
type ConnectionLeave struct {
	disconnect *ConnectionDisconnect
	plans      func() (*PlanEnd, error)
}

// The member's connections, in the store's order, and the calendar links as they stand.
func (self *ConnectionLeave) read(ctx context.Context) ([]*ConnectionEntry, []*CalendarLinkEntry, error) {
	client, err := self.disconnect.client()
	if err != nil {
		return nil, nil, err
	}
	store, err := client.connector.store()
	if err != nil {
		return nil, nil, err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	links, err := self.disconnect.links()
	if err != nil {
		return nil, nil, err
	}
	linkEntries, err := links.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	return entries, linkEntries, nil
}

// What leaving would do now (see the file header), for the person's confirmation.
func (self *ConnectionLeave) Plan(ctx context.Context) (*ConnectionLeavePlan, error) {
	entries, linkEntries, err := self.read(ctx)
	if err != nil {
		return nil, err
	}
	plan := &ConnectionLeavePlan{
		Connections: []*ConnectionDisconnectPlan{},
		Links:       CalendarLinksToReplace(linkEntries, &CalendarReplaceArgs{LeavingMember: true}),
	}
	for _, entry := range entries {
		connection, err := self.disconnect.Plan(ctx, entry.RepoId)
		if err != nil {
			return nil, err
		}
		plan.Connections = append(plan.Connections, connection)
	}
	if self.plans != nil {
		end, err := self.plans()
		if err != nil {
			return nil, err
		}
		plan.Plans, err = end.LeavePlan(ctx)
		if err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// Leaves, the person's act on their own approval-capable device (see the file header): each connection's Disconnect, in
// the plan's order. ErrConnectionDisconnectChanged, with nothing done, where a calendar link names a connection the
// confirmation did not list it for; ErrConnectionNotRevoked, beside what came of each, where a token was not ended and the
// person did not go on anyway, every other connection gone on with.
func (self *ConnectionLeave) Leave(ctx context.Context, args *ConnectionLeaveArgs) (*ConnectionLeaving, error) {
	if args == nil {
		return nil, ErrConnectRefused
	}
	client, err := self.disconnect.client()
	if err != nil {
		return nil, err
	}
	store, err := client.connector.store()
	if err != nil {
		return nil, err
	}
	if _, _, err := client.connector.who(args.Origin, store); err != nil {
		return nil, err
	}
	entries, linkEntries, err := self.read(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		for _, link := range connectionNamingLinks(linkEntries, entry.RepoId) {
			if !slices.Contains(args.LinkRepoIds, link.RepoId) {
				return nil, ErrConnectionDisconnectChanged
			}
		}
	}
	leaving := &ConnectionLeaving{
		Connections: []*ConnectionDisconnected{},
		Links:       CalendarLinksToReplace(linkEntries, &CalendarReplaceArgs{LeavingMember: true}),
	}
	notRevoked := []error{}
	for _, entry := range entries {
		disconnected, err := self.disconnect.Disconnect(ctx, &ConnectionDisconnectRunArgs{
			Origin:      args.Origin,
			RepoId:      entry.RepoId,
			LinkRepoIds: args.LinkRepoIds,
			Anyway:      args.Anyway,
		})
		if disconnected != nil {
			leaving.Connections = append(leaving.Connections, disconnected)
		}
		if err != nil {
			if !errors.Is(err, ErrConnectionNotRevoked) {
				return leaving, err
			}
			notRevoked = append(notRevoked, err)
		}
	}
	if self.plans != nil {
		end, err := self.plans()
		if err == nil {
			leaving.Plans, err = end.Leave(ctx, args.Origin, args.Anyway)
		}
		if err != nil {
			notRevoked = append(notRevoked, err)
		}
	}
	return leaving, errors.Join(notRevoked...)
}
