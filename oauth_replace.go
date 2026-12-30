//go:build !ios_extension && !sidecar_http

// What a removed device could still sign in to, as the person's apps list it (DESIGN-COMPUTE §25.7's and §23.6's A lost
// device): the connections offered for Replace (oauth_disconnect.go), and beside them the calendars of a link, whose app
// password or address the device may have kept.
//
//	connection  a sign-in at its service. Replace ends it there and signs in anew, and that ends the offer
//	calendar    a calendar's own password or address, which no provider lets URnetwork end. Nothing here says whether the
//	            old one still works: a link saved again holds a new one and leaves the old, and one removed here leaves it
//	            too. So its offer stands, though the link is gone, until the person says that they ended it, or
//	            ReplaceOfferKeepTimeout passes
//
// Both are kept in this device's own state, under the lifecycle's notes. No secret is in an offer or a view of one. Safe for
// concurrent use, as ConnectionReplace is.

package sidecar

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

// The prefix of the note of a calendar's offer: an identifier, which changes only with the format.
const calendarOfferPrefix = "calendar-replace-"

// What an offer is of: identifiers.
type ReplaceKind string

const (
	ReplaceKindConnection ReplaceKind = "connection"
	ReplaceKindCalendar   ReplaceKind = "calendar"
)

// One calendar's offer as this device keeps it: what CalendarLinksToReplace listed for one revoked device.
type CalendarLinkReplaceOffer struct {
	// connectionNoteFormat.
	Format uint32                `json:"format"`
	RepoId Id                    `json:"repo_id"`
	Label  string                `json:"label"`
	Form   CalendarLinkForm      `json:"form"`
	Host   string                `json:"host,omitempty"`
	Revoke string                `json:"revoke,omitempty"`
	Reason CalendarReplaceReason `json:"reason"`
	// The revoked device, and whether its revocation was for a compromise.
	SidecarId  Id    `json:"sidecar_id"`
	Compromise bool  `json:"compromise"`
	AtMs       int64 `json:"at_ms"`
	// Whether the link is no more; read as the offers are listed, and kept false.
	Gone bool `json:"gone"`
}

// One offer as an app or ur shows it: names and states, never a token, a password or a calendar's address.
type ConnectionReplaceView struct {
	Kind   ReplaceKind `json:"kind"`
	RepoId Id          `json:"repo_id"`
	Label  string      `json:"label"`
	// A connection's service, by its id and its name, and the account.
	Service     string `json:"service,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Account     string `json:"account,omitempty"`
	// A calendar's form, its provider's host, and the provider where its app passwords are known: icloud, fastmail or
	// nextcloud.
	Form     CalendarLinkForm `json:"form,omitempty"`
	Host     string           `json:"host,omitempty"`
	Provider string           `json:"provider,omitempty"`
	// The device held it (held), or may have (stood).
	Reason string `json:"reason"`
	// The removed device, its name where the config has one, and whether it was removed as lost or stolen.
	SidecarId  Id     `json:"sidecar_id"`
	Device     string `json:"device,omitempty"`
	Compromise bool   `json:"compromise"`
	AtMs       int64  `json:"at_ms"`
	// A connection signed in to again since, which may have left the old sign-in working.
	Renewed bool `json:"renewed,omitempty"`
	// Replace can begin on this device.
	Here bool `json:"here,omitempty"`
	// A calendar that was removed here since: its password may still work at the provider.
	Gone bool `json:"gone,omitempty"`
	// The service ends no single sign-in, so the person removes the app in their account there before they sign in again: at
	// Page, empty where it is not known. A Replace ends the old sign-ins of any other service itself.
	KeepsOld bool   `json:"keeps_old,omitempty"`
	Page     string `json:"page,omitempty"`
	// Where a calendar's provider revokes its app password, in ur's words; empty for an address, which the provider resets.
	Revoke string `json:"revoke,omitempty"`
}

// The name a calendar's offer is kept under.
func calendarOfferName(repoId Id, sidecarId Id) string {
	return calendarOfferPrefix + repoId.String() + "-" + sidecarId.String()
}

// Keeps an offer for each calendar link that args' revoked device could read. Those kept already are left as they are, and
// past ReplaceOfferMaxCount none is added.
func (self *ConnectionReplace) offerLinks(ctx context.Context, args *CalendarReplaceArgs, compromise bool) error {
	if self.links == nil || args.RevokedSidecarId == nil || args.EnclaveIncarnationEnded {
		return nil
	}
	links, err := self.links()
	if err != nil {
		return err
	}
	entries, err := links.List(ctx)
	if err != nil {
		return err
	}
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	names, err := self.notes.names(calendarOfferPrefix)
	if err != nil {
		return err
	}
	for _, toReplace := range CalendarLinksToReplace(entries, args) {
		name := calendarOfferName(toReplace.Link.RepoId, *args.RevokedSidecarId)
		if slices.Contains(names, name) {
			// as a connection's (offer): one of a removed device that is found compromised since says so
			if !compromise {
				continue
			}
			kept := &CalendarLinkReplaceOffer{}
			found, err := self.notes.read(name, kept)
			if err != nil {
				return err
			}
			if !found || kept.Compromise {
				continue
			}
			kept.Compromise, kept.AtMs = true, self.clock.Now().UnixMilli()
			if err := self.notes.write(name, kept); err != nil {
				return err
			}
			continue
		}
		if self.settings.ReplaceOfferMaxCount <= len(names) {
			self.log.Warningf("[connections]this device keeps as many calendars to replace as it may: one is not offered")
			break
		}
		if err := self.notes.write(name, &CalendarLinkReplaceOffer{
			Format:     connectionNoteFormat,
			RepoId:     toReplace.Link.RepoId,
			Label:      toReplace.Link.Label,
			Form:       toReplace.Link.Form,
			Host:       toReplace.Link.Host,
			Revoke:     toReplace.Revoke,
			Reason:     toReplace.Reason,
			SidecarId:  *args.RevokedSidecarId,
			Compromise: compromise,
			AtMs:       self.clock.Now().UnixMilli(),
		}); err != nil {
			return err
		}
		names = append(names, name)
	}
	return nil
}

// The calendars' offers that stand, sorted by label, then by when each was made: those past ReplaceOfferKeepTimeout dropped.
func (self *ConnectionReplace) LinkOffers(ctx context.Context) ([]*CalendarLinkReplaceOffer, error) {
	offers := []*CalendarLinkReplaceOffer{}
	if self.links == nil {
		return offers, nil
	}
	links, err := self.links()
	if err != nil {
		return nil, err
	}
	// refused on a device that is no consented device of its member any more
	entries, err := links.List(ctx)
	if err != nil {
		return nil, err
	}
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	names, err := self.notes.names(calendarOfferPrefix)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	for _, name := range names {
		offer := &CalendarLinkReplaceOffer{}
		found, err := self.notes.read(name, offer)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if !now.Before(time.UnixMilli(offer.AtMs).Add(self.settings.ReplaceOfferKeepTimeout)) {
			if err := self.notes.remove(name); err != nil {
				return nil, err
			}
			continue
		}
		index := slices.IndexFunc(entries, func(entry *CalendarLinkEntry) bool { return entry.RepoId == offer.RepoId && entry.Link != nil })
		if offer.Gone = index < 0; !offer.Gone {
			offer.Label = entries[index].Link.Label
		}
		offers = append(offers, offer)
	}
	slices.SortStableFunc(offers, func(a *CalendarLinkReplaceOffer, b *CalendarLinkReplaceOffer) int {
		return cmp.Or(cmp.Compare(a.Label, b.Label), cmp.Compare(a.AtMs, b.AtMs))
	})
	return offers, nil
}

// Whether Begin can sign connection in again on a device of platform: the service has a client for it, whichever
// platforms' tokens the connection holds (D-CONN-12), or an Android phone asks its account picker.
func connectionReplacedHere(connection *Connection, definition *ServiceDefinition, platform DeviceSealPlatform) bool {
	switch {
	case definition == nil:
		return false
	case platform == DeviceSealPlatformAndroid && connectionAndroidClient(definition) != nil:
		return connectionUsable(connection) == nil
	}
	return connectionClientFor(definition, platform) != nil
}

// Every offer that stands, the connections' first.
func (self *ConnectionReplace) Views(ctx context.Context) ([]*ConnectionReplaceView, error) {
	offers, err := self.Offers(ctx)
	if err != nil {
		return nil, err
	}
	linkOffers, err := self.LinkOffers(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]*ConnectionReplaceView, 0, len(offers)+len(linkOffers))
	for _, offer := range offers {
		view := &ConnectionReplaceView{
			Kind:        ReplaceKindConnection,
			RepoId:      offer.RepoId,
			Label:       offer.Label,
			Service:     offer.Service,
			ServiceName: offer.ServiceName,
			Account:     offer.Account,
			Reason:      string(offer.Reason),
			SidecarId:   offer.SidecarId,
			Compromise:  offer.Compromise,
			AtMs:        offer.AtMs,
			Renewed:     offer.Renewed,
			Here:        offer.Here,
			KeepsOld:    offer.KeepsOld,
		}
		if 0 < len(offer.Pages) {
			view.Page = offer.Pages[0].Url
		}
		views = append(views, view)
	}
	for _, offer := range linkOffers {
		views = append(views, &ConnectionReplaceView{
			Kind:       ReplaceKindCalendar,
			RepoId:     offer.RepoId,
			Label:      offer.Label,
			Form:       offer.Form,
			Host:       offer.Host,
			Provider:   strings.ToLower(calendarLinkProviderOf(offer.Host, false).Name),
			Reason:     string(offer.Reason),
			SidecarId:  offer.SidecarId,
			Compromise: offer.Compromise,
			AtMs:       offer.AtMs,
			Gone:       offer.Gone,
			Revoke:     offer.Revoke,
		})
	}
	return views, nil
}

// What the member's removed devices could still sign in to, for the person to replace: each offer that stands on this
// device, with the removed device's name.
func (self *Sidecar) ConnectionReplaceViews(ctx context.Context) ([]*ConnectionReplaceView, error) {
	replace, err := self.ConnectionReplace()
	if err != nil {
		return nil, err
	}
	views, err := replace.Views(ctx)
	if err != nil || len(views) == 0 {
		return views, err
	}
	names := self.deviceNames()
	for _, view := range views {
		view.Device = names[view.SidecarId]
	}
	return views, nil
}

// The person's word that repoId's connection or calendar need not be replaced, or that they ended the old one themselves:
// its offers go from this device. Refused but for their confirmed act.
func (self *Sidecar) DismissConnectionReplace(ctx context.Context, origin SidecarActOrigin, repoId Id) error {
	replace, err := self.ConnectionReplace()
	if err != nil {
		return err
	}
	return replace.Dismiss(ctx, origin, repoId)
}
