//go:build !ios_extension && !sidecar_http

// A lost device's calendar links (DESIGN-COMPUTE §23.6's A lost device; Appendix D's DESIGN §15.8 row; MAILCAL-M13-04):
// a revocation moves a link's repo to a generation the revoked device cannot read (DESIGN §7.10), but the credential
// it held still works at the provider. So after any revocation of a device that could read a link, compromise or not,
// the member's devices list those links and ask the person to replace each, as DESIGN §15.8 lists a compromised
// device's addresses.
//
//	which    a caldav or ics link whose secret holds an entry sealed to the device, or one saved before its revocation,
//	         since the keeper may already have dropped the revoked device's entry (oauth_seal_ask.go) and a device
//	         admitted while a link stood may have held its copy: a link can be listed that the device never held,
//	         which costs the person one replacement, never one left working that it did. A link saved after the
//	         revocation is not. The OAuth forms' credentials are their connections', which §25.7's rule lists
//	not      an enclave incarnation's stop or loss (§25.7): its copies ended with its VM's memory
//	leaving  a member who leaves: every app password and ics address their links hold, which CONN-M13-09's leaving
//	         member's list takes (LeavingMember)
//	kept     each link listed is an offer in the device's own state until the person answers it (oauth_replace.go), which
//	         the apps and ur connections show
//	event    NoteCalendarRevocation raises calendar_link_replace for each link listed, its RepoId the link's, so an open
//	         page reads the offers; connectionLifecycle calls it once it has seen the revocation and kept them
//
// Nothing here opens a secret: the entries' sidecar ids are in the clear part of the seal. Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
	"time"
)

// A link a lost device or a leaving member could still use at its provider: replace it (see the file header).
const SidecarEventCalendarLinkReplace SidecarEventKind = "calendar_link_replace"

// Why a link is listed: identifiers.
type CalendarReplaceReason string

const (
	// Its secret held an entry sealed to the revoked device.
	CalendarReplaceReasonHeld CalendarReplaceReason = "held"
	// It stood while the revoked device was admitted, which may have held its copy.
	CalendarReplaceReasonStood CalendarReplaceReason = "stood"
	// Its member is leaving the network.
	CalendarReplaceReasonLeaving CalendarReplaceReason = "leaving"
)

// What a listing takes.
type CalendarReplaceArgs struct {
	// The revoked device; nil for a leaving member's listing.
	RevokedSidecarId *Id
	// When its revocation took effect; zero takes every link of the member as standing then.
	RevokedAt time.Time
	// The revocation ended an enclave incarnation (its stop or loss, §25.7), whose copies ended with it: nothing is
	// listed.
	EnclaveIncarnationEnded bool
	// The member is leaving: every link holding a secret is listed.
	LeavingMember bool
}

// One link to replace.
type CalendarLinkToReplace struct {
	Link   *CalendarLinkView     `json:"link"`
	Reason CalendarReplaceReason `json:"reason"`
	// Where its provider revokes the credential: a caldav app password's page; empty for an ics address, which its
	// provider resets.
	Revoke string `json:"revoke,omitempty"`
}

// The links to replace for args (see the file header), sorted by label.
func CalendarLinksToReplace(entries []*CalendarLinkEntry, args *CalendarReplaceArgs) []*CalendarLinkToReplace {
	listed := []*CalendarLinkToReplace{}
	if args == nil || args.EnclaveIncarnationEnded {
		return listed
	}
	for _, entry := range entries {
		link := entry.Link
		if link == nil || link.Secret == nil {
			continue
		}
		reason := CalendarReplaceReason("")
		switch {
		case args.LeavingMember:
			reason = CalendarReplaceReasonLeaving
		case args.RevokedSidecarId != nil && slices.Contains(link.Secret.Holders(), *args.RevokedSidecarId):
			reason = CalendarReplaceReasonHeld
		case args.RevokedSidecarId != nil && (args.RevokedAt.IsZero() || link.Saved == nil || link.Saved.AtMs < args.RevokedAt.UnixMilli()):
			reason = CalendarReplaceReasonStood
		default:
			continue
		}
		toReplace := &CalendarLinkToReplace{Link: calendarLinkViewOf(entry), Reason: reason}
		if link.Form == CalendarLinkFormCaldav {
			toReplace.Revoke = calendarLinkProviderOf(calendarLinkUrlHost(link.Url), false).Revoke
		}
		listed = append(listed, toReplace)
	}
	slices.SortStableFunc(listed, func(a *CalendarLinkToReplace, b *CalendarLinkToReplace) int {
		switch {
		case a.Link.Label < b.Link.Label:
			return -1
		case b.Link.Label < a.Link.Label:
			return 1
		}
		return 0
	})
	return listed
}

// The member's links to replace for args, read from the store.
func (self *Sidecar) CalendarLinksToReplace(ctx context.Context, args *CalendarReplaceArgs) ([]*CalendarLinkToReplace, error) {
	store, err := self.CalendarLinkStore()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	return CalendarLinksToReplace(entries, args), nil
}

// Raises calendar_link_replace for each link a revocation leaves to replace (see the file header), and answers them.
func (self *Sidecar) NoteCalendarRevocation(ctx context.Context, args *CalendarReplaceArgs) ([]*CalendarLinkToReplace, error) {
	listed, err := self.CalendarLinksToReplace(ctx, args)
	if err != nil {
		return nil, err
	}
	for _, toReplace := range listed {
		repoId := toReplace.Link.RepoId
		self.emitEvent(SidecarEvent{Kind: SidecarEventCalendarLinkReplace, RepoId: &repoId})
	}
	return listed, nil
}
