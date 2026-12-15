//go:build !ios_extension && !sidecar_http

// The approving device's own read of a kind-25 request's link (DESIGN-COMPUTE §23.9: "the approving device, being one
// of the member's, reads the link too, shows its account, and signs nothing where the target it computes from its own
// copy is not field 55's"; MAILCAL-M13-06): ApprovalCalendarTargets over the Sidecar's CalendarLinkStore, which the
// approver reads at each render, so a link repointed or removed while a request waits is seen when it is shown and
// again when it is signed.
//
// It reads the member's links as the calendar tools do (CalendarLinkStore.List: the member's own secret repos on one
// of the member's consented devices), never a repo of another member's, and never opens a secret: the target and the
// account are clear fields. A google or microsoft link's target binds its connection's issuer and subject
// (MAILCAL-M13-12), read from the member's connection record on this device (CalendarOauthConnections.Account), its
// account the connection's account name; where this device reads no connections, such a link reads as unread and its
// request lists deny alone. Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
)

// Registers the approver's read of the Sidecar's calendar links.
func init() {
	registerApprovalCalendarTargets(func(sidecar *Sidecar) ApprovalCalendarTargets {
		return &calendarApprovalLinks{
			links: func() (CalendarToolLinks, error) {
				return sidecar.CalendarLinkStore()
			},
			connections: func() (CalendarOauthConnections, error) {
				return NewCalendarOauthConnections(sidecar.ConnectionClient, sidecar.ConnectionStore), nil
			},
		}
	})
}

// ApprovalCalendarTargets over the member's links, read at each call.
type calendarApprovalLinks struct {
	links func() (CalendarToolLinks, error)
	// the OAuth forms' connections; nil reads none
	connections func() (CalendarOauthConnections, error)
}

// An approver's read of links, which a test hands its own store.
func newCalendarApprovalLinks(links CalendarToolLinks) ApprovalCalendarTargets {
	return &calendarApprovalLinks{links: func() (CalendarToolLinks, error) {
		return links, nil
	}}
}

// See ApprovalCalendarTargets.
func (self *calendarApprovalLinks) ApprovalCalendarLink(ctx context.Context, repoId Id) (*ApprovalCalendarLink, error) {
	links, err := self.links()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCalendarApproveLinkGone, err)
	}
	entries, err := links.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.RepoId != repoId {
			continue
		}
		if entry.Link.Form.Oauth() {
			if self.connections == nil || entry.Link.Connection == nil {
				return nil, fmt.Errorf("%w: this device reads no connections", ErrCalendarApproveLinkGone)
			}
			connections, err := self.connections()
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrCalendarApproveLinkGone, err)
			}
			account, name, err := connections.Account(ctx, *entry.Link.Connection)
			if err != nil {
				return nil, err
			}
			target, err := CalendarLinkTarget(entry.Link, account)
			if err != nil {
				return nil, err
			}
			return &ApprovalCalendarLink{Target: target, Account: name}, nil
		}
		target, err := CalendarLinkTarget(entry.Link, nil)
		if err != nil {
			return nil, err
		}
		return &ApprovalCalendarLink{Target: target, Account: entry.Link.Account}, nil
	}
	return nil, ErrCalendarApproveLinkGone
}
