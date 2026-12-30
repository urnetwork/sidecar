//go:build !ios_extension && !sidecar_http

// Disconnect and Replace (DESIGN-COMPUTE §25.7's Disconnect and A lost device rows, §25.13's Removal row, §23.6; R-CONN-10,
// D-CONN-8, D-CONN-13, as the owner's simplification QD-1659 amends them: every device of the member holds every token;
// CONN-M13-09): the two acts that end what a connection's devices hold at its provider. Both are the person's, confirmed
// on /dev/tty or in an app's UI on an approval-capable device that is not read_only (§25.5's Who), never an agent's, an MCP
// session's or an enclave's.
//
//	Disconnect  Plan shows what goes: the connection, how each of its tokens ends (here, on the provider's page) and first
//	            the calendar links that name the connection. Disconnect refuses a link the person was not shown, marks the
//	            record removed, so every device's tools stop at once, ends every token the record holds, whatever platform
//	            uses it (oauth_revoke.go), removes the links, deletes the repo now (DESIGN §11.12) and emits removed. A token
//	            that could not be ended, one not sealed to this device yet among them, keeps the repo, the record staying
//	            removed, for the person to try again, or to go on anyway, told that it lapses unused; a Microsoft one is valid
//	            until the person removes the app on its page. Started again on a removed record, it takes up where it stopped.
//	            An Android phone's AuthorizationClient grant, which no record holds, ends by revokeAccess() on the phone that
//	            disconnects; one of a connection only a phone made, disconnected elsewhere, lapses unused
//	Replace     offered for each connection a revoked device could read (ConnectionsToReplace): as a device of the member
//	            applies the SidecarRevoke, for compromise or not, but an enclave incarnation's stop or loss, whose tokens
//	            ended with its VM (§25.7). Where the record's sealed entries name the device, it held every token (held);
//	            where they do not, the keeper having dropped its entries already, any token that stood may have been (stood),
//	            which costs the person one replacement, never one left working. Begin begins the sign-in first, so whatever
//	            refuses it leaves the tokens standing; then ends every token the record holds at the provider, the lost
//	            device having held them all, and takes each but this platform's out of the record (DropTokens), so their
//	            platforms' devices make the connection usable again (Use on this device) rather than find a token ended. A
//	            platform the record holds no token of replaces it all the same, its sign-in's token its entry's first; at
//	            Microsoft, which ends no single token, answers the pages where the person removes the app first; and hands
//	            back the sign-in as the same account, whose token is written as its entry's next generation once its iss and
//	            sub are the record's, else account_mismatch with nothing written. A token that could not be ended ends
//	            nothing after it: the sign-in is closed, for the person to try again, the tokens ended before it taken out.
//	            On an Android phone's Google connection, every token the record holds ended and taken out, then
//	            revokeAccess() and AuthorizationClient again, the account's sub checked. A sign-in that fails or is left once
//	            the old ones ended says so with its reason (ErrConnectionReplaceEnded), since the connection works nowhere
//	            until the person signs in again
//	offers      kept in this device's own state until the person replaces, disconnects or dismisses here, or
//	            ReplaceOfferKeepTimeout passes. One for a removed device that is found compromised later says so and is
//	            raised once more. Under a strict rotation a token written anew has spent the one the lost device
//	            held, which ends the offer; under any other a token written anew leaves the old one working, as adding a
//	            feature does, so the offer stands and says only that a token was written since (Renewed), which may have been
//	            a Replace on another device
//
// No token reaches a plan, a result, an event, an error or a log line. Safe for concurrent use: an act's own state is its
// record's, each write held to the version it read; the offers are the notes', one change at a time under changeLock, held
// across its I/O.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// A calendar link the person was not shown names the connection, or, for a Leave, a connection or a login stands that they
	// were not shown: show what goes again (Plan).
	ErrConnectionDisconnectChanged = errors.New("a calendar link or a login that was not shown would go too")
	// A token of the connection was not ended at its provider.
	ErrConnectionNotRevoked = errors.New("a token of the connection was not ended at its provider")
	// A Replace ended every old sign-in at the provider, and the new one did not come about: joined with why it did not.
	ErrConnectionReplaceEnded = errors.New("the connection's old sign-ins have ended, and nobody signed in again")
)

// How one of a connection's tokens ends, as a plan shows it: identifiers.
type ConnectionEndHow string

const (
	// Ended at the provider by this device.
	ConnectionEndHere ConnectionEndHow = "here"
	// AuthorizationClient's grant on this phone, ended by revokeAccess().
	ConnectionEndRevokeAccess ConnectionEndHow = "revoke_access"
	// The provider ends no single token: the person removes the app on its page.
	ConnectionEndPage ConnectionEndHow = "page"
	// Not ended from here, so it lapses unused: the policy lists the service no more, so nothing says where it ends; or an
	// Android phone's AuthorizationClient grant, which only revokeAccess() on that phone ends.
	ConnectionEndNowhere ConnectionEndHow = "nowhere"
)

// One of a connection's tokens as a plan shows it.
type ConnectionPlannedToken struct {
	Platform DeviceSealPlatform `json:"platform"`
	How      ConnectionEndHow   `json:"how"`
}

// What disconnecting a connection does, for the person's confirmation: never a token.
type ConnectionDisconnectPlan struct {
	RepoId  Id     `json:"repo_id"`
	Label   string `json:"label"`
	Service string `json:"service"`
	Account string `json:"account"`
	// The calendar links that name the connection, removed with it: shown first.
	Links  []*CalendarLinkView       `json:"links"`
	Tokens []*ConnectionPlannedToken `json:"tokens"`
	// Where the person removes the app at a provider that ends no single token.
	Pages []*ServiceRevocationPage `json:"pages,omitempty"`
}

// What disconnecting came to.
type ConnectionDisconnected struct {
	RepoId  Id                           `json:"repo_id"`
	Label   string                       `json:"label"`
	Service string                       `json:"service"`
	Account string                       `json:"account"`
	Tokens  []*ConnectionTokenRevocation `json:"tokens"`
	Pages   []*ServiceRevocationPage     `json:"pages,omitempty"`
	// The links removed, and whether the repo was deleted.
	Links   []*CalendarLinkView `json:"links"`
	Deleted bool                `json:"deleted"`
}

// The member's calendar links as a connection's end reads and removes them: CalendarLinkStore, or a test's.
type ConnectionCalendarLinks interface {
	List(ctx context.Context) ([]*CalendarLinkEntry, error)
	Remove(ctx context.Context, repoId Id, confirmed bool) error
}

// What a ConnectionDisconnect is built on, each read at use.
type ConnectionDisconnectArgs struct {
	// Required.
	Client func() (*ConnectionClient, error)
	// Required: with no links read, nothing could say which go.
	Links func() (ConnectionCalendarLinks, error)
	// Called once the connection's repo is deleted; nil for none.
	Deleted func(repoId Id)
}

// The person's Disconnect on one device: see the file header.
type ConnectionDisconnect struct {
	client  func() (*ConnectionClient, error)
	links   func() (ConnectionCalendarLinks, error)
	deleted func(repoId Id)
}

// A Disconnect over args.
func NewConnectionDisconnect(args *ConnectionDisconnectArgs) (*ConnectionDisconnect, error) {
	if args == nil || args.Client == nil || args.Links == nil {
		return nil, errors.New("connection disconnect: a client and the calendar links")
	}
	deleted := args.Deleted
	if deleted == nil {
		deleted = func(repoId Id) {}
	}
	return &ConnectionDisconnect{client: args.Client, links: args.Links, deleted: deleted}, nil
}

// What a Disconnect is asked.
type ConnectionDisconnectRunArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	RepoId Id
	// The calendar links the confirmation listed, by repo id: one that names the connection and was not listed refuses.
	LinkRepoIds []Id
	// The person goes on though a token could not be ended at its provider, which then lapses unused.
	Anyway bool
}

// The links of entries that name repoId's connection, in their order.
func connectionNamingLinks(entries []*CalendarLinkEntry, repoId Id) []*CalendarLinkEntry {
	naming := []*CalendarLinkEntry{}
	for _, entry := range entries {
		if entry.Link != nil && entry.Link.Connection != nil && *entry.Link.Connection == repoId {
			naming = append(naming, entry)
		}
	}
	return naming
}

// The pages a definition whose provider ends no single token names; none for any other.
func connectionRevokePages(definition *ServiceDefinition) []*ServiceRevocationPage {
	if definition == nil || definition.Revocation.Kind != ServiceRevocationNone {
		return nil
	}
	pages := []*ServiceRevocationPage{}
	for _, page := range definition.Revocation.Pages {
		pages = append(pages, &ServiceRevocationPage{Accounts: page.Accounts, Url: page.Url})
	}
	return pages
}

// Whether definition's provider ends no single token, which works until the person removes the app there: one with a page
// for that, or a person's own service that names no revocation.
func connectionKeepsOld(definition *ServiceDefinition) bool {
	return definition != nil && definition.Revocation.Kind == ServiceRevocationNone
}

// The definition's android client where its sign-in is AuthorizationClient's; nil for any other.
func connectionAndroidClient(definition *ServiceDefinition) *ServiceDefinitionClient {
	if definition == nil {
		return nil
	}
	client := definition.Client(ServicePlatformAndroid)
	if client == nil || client.Redirect.Kind != ServiceRedirectAndroidAuthorization {
		return nil
	}
	return client
}

// How each of connection's tokens would end, from a device of platform: here for every token the definition revokes,
// whatever platform uses it, since every device of the member holds every token (QD-1659).
func connectionPlannedTokens(connection *Connection, definition *ServiceDefinition, platform DeviceSealPlatform) []*ConnectionPlannedToken {
	planned := []*ConnectionPlannedToken{}
	for _, entry := range connection.Tokens {
		how := ConnectionEndHere
		switch {
		case definition == nil:
			how = ConnectionEndNowhere
		case definition.Revocation.Kind == ServiceRevocationNone:
			how = ConnectionEndPage
		}
		planned = append(planned, &ConnectionPlannedToken{Platform: entry.Platform, How: how})
	}
	if connectionAndroidClient(definition) != nil {
		switch {
		case platform == DeviceSealPlatformAndroid:
			planned = append(planned, &ConnectionPlannedToken{Platform: DeviceSealPlatformAndroid, How: ConnectionEndRevokeAccess})
		case len(connection.Tokens) == 0:
			// a Google connection only an Android phone made: that phone's grant, which no record holds
			planned = append(planned, &ConnectionPlannedToken{Platform: DeviceSealPlatformAndroid, How: ConnectionEndNowhere})
		}
	}
	return planned
}

// What disconnecting repoId's connection would do, for the person's confirmation, its links first.
func (self *ConnectionDisconnect) Plan(ctx context.Context, repoId Id) (*ConnectionDisconnectPlan, error) {
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	store, err := client.connector.store()
	if err != nil {
		return nil, err
	}
	me, memberId, err := store.member(true)
	if err != nil {
		return nil, err
	}
	if err := store.ownRepo(repoId, memberId); err != nil {
		return nil, err
	}
	entry, err := store.Read(ctx, repoId)
	if err != nil {
		return nil, err
	}
	links, err := self.naming(ctx, repoId)
	if err != nil {
		return nil, err
	}
	// a service the policy no longer lists still goes: its tokens are then no one's to end here
	definition, err := store.Definition(entry.Connection)
	if err != nil && !errors.Is(err, ErrConnectionService) {
		return nil, err
	}
	plan := &ConnectionDisconnectPlan{
		RepoId:  repoId,
		Label:   entry.Connection.Label,
		Service: entry.Connection.Service.Id,
		Account: entry.Connection.Account.Name,
		Links:   []*CalendarLinkView{},
		Tokens:  connectionPlannedTokens(entry.Connection, definition, me.Platform),
		Pages:   connectionRevokePages(definition),
	}
	for _, link := range links {
		plan.Links = append(plan.Links, calendarLinkViewOf(link))
	}
	return plan, nil
}

// The member's calendar links that name repoId's connection.
func (self *ConnectionDisconnect) naming(ctx context.Context, repoId Id) ([]*CalendarLinkEntry, error) {
	links, err := self.links()
	if err != nil {
		return nil, err
	}
	entries, err := links.List(ctx)
	if err != nil {
		return nil, err
	}
	return connectionNamingLinks(entries, repoId), nil
}

// Disconnects repoId's connection: see the file header. ErrConnectionNotRevoked, beside what came of each token, where one
// was not ended and the person did not go on anyway; the record then stays removed, its repo and links kept.
func (self *ConnectionDisconnect) Disconnect(ctx context.Context, args *ConnectionDisconnectRunArgs) (*ConnectionDisconnected, error) {
	if args == nil {
		return nil, ErrConnectRefused
	}
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	store, err := client.connector.store()
	if err != nil {
		return nil, err
	}
	me, memberId, err := client.connector.who(args.Origin, store)
	if err != nil {
		return nil, err
	}
	if err := store.ownRepo(args.RepoId, memberId); err != nil {
		return nil, err
	}
	entry, err := store.Read(ctx, args.RepoId)
	if err != nil {
		return nil, err
	}
	naming, err := self.naming(ctx, args.RepoId)
	if err != nil {
		return nil, err
	}
	for _, link := range naming {
		if !slices.Contains(args.LinkRepoIds, link.RepoId) {
			return nil, ErrConnectionDisconnectChanged
		}
	}
	// every device's tools stop before anything ends at the provider
	entry, err = store.Update(ctx, args.RepoId, func(connection *Connection) (*Connection, error) {
		if connection.State == ConnectionStateRemoved {
			return nil, nil
		}
		connection.State, connection.Reason, connection.Refresh = ConnectionStateRemoved, "", nil
		return connection, nil
	})
	if err != nil {
		return nil, err
	}
	client.drop(args.RepoId)
	connection := entry.Connection
	result := &ConnectionDisconnected{
		RepoId:  args.RepoId,
		Label:   connection.Label,
		Service: connection.Service.Id,
		Account: connection.Account.Name,
		Tokens:  []*ConnectionTokenRevocation{},
		Links:   []*CalendarLinkView{},
	}
	if definition, err := store.Definition(connection); err == nil {
		result.Pages = connectionRevokePages(definition)
	}
	result.Tokens, err = client.revokeOwn(ctx, store, &connectionRevokeArgs{
		RepoId:     args.RepoId,
		Connection: connection,
		SidecarId:  me.SidecarId,
		Platform:   me.Platform,
		KeepExit:   store.KeepExit(args.RepoId),
		Android:    true,
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// the definition cannot be read, so no endpoint may take a token
		result.Tokens = []*ConnectionTokenRevocation{}
		for _, token := range connection.Tokens {
			revocation := &ConnectionTokenRevocation{Platform: token.Platform}
			revocation.settle(serviceRefusal(ServiceCodeRefused, err, "the connection's service is no longer one this device may use"))
			result.Tokens = append(result.Tokens, revocation)
		}
	}
	if connectionRevokeFailed(result.Tokens) && !args.Anyway {
		return result, fmt.Errorf("%w: nothing was deleted, and the connection's tools are off", ErrConnectionNotRevoked)
	}
	links, err := self.links()
	if err != nil {
		return result, err
	}
	for _, link := range naming {
		if err := links.Remove(ctx, link.RepoId, true); err != nil && !errors.Is(err, ErrCalendarLinkNotFound) {
			return result, err
		}
		result.Links = append(result.Links, calendarLinkViewOf(link))
	}
	if err := store.repos.deleteRepo(ctx, args.RepoId); err != nil {
		// another of the member's devices may have deleted it first
		if repo, repoErr := store.sealer.host.repo(args.RepoId); repoErr != nil || repo == nil || !repo.Deleted {
			return result, err
		}
	}
	result.Deleted = true
	self.deleted(args.RepoId)
	client.connector.emit(NewConnectionEvent(ConnectionEventRemoved, connection))
	return result, nil
}

// Why a connection is offered for Replace: identifiers.
type ConnectionReplaceReason string

const (
	// The record's sealed entries named the revoked device.
	ConnectionReplaceReasonHeld ConnectionReplaceReason = "held"
	// The connection stood while the device was admitted, which may have held a token's copy.
	ConnectionReplaceReasonStood ConnectionReplaceReason = "stood"
)

// One connection to replace after a device's revocation: every token of it, since the device held them all (QD-1659).
type ConnectionToReplace struct {
	RepoId  Id                      `json:"repo_id"`
	Label   string                  `json:"label"`
	Service string                  `json:"service"`
	Account string                  `json:"account"`
	Reason  ConnectionReplaceReason `json:"reason"`
	// Each token's generation, by its client, as the listing read it.
	Generations map[string]uint64 `json:"generations"`
}

// What a listing takes.
type ConnectionReplaceListArgs struct {
	RevokedSidecarId Id
	// When its revocation took effect, api's time; zero takes every connection as standing then.
	RevokedAt time.Time
	// How far a connecting device's clock may stand from it: a connection made within it of the revocation stood.
	ClockMargin time.Duration
	// The revocation ended an enclave incarnation (its stop or loss, §25.7): nothing is listed.
	EnclaveIncarnationEnded bool
	// The device was read_only, which asks for no entry, so it held one only where the record names it.
	ReadOnly bool
	// The device was an agents' enclave's incarnation, which no Android phone's AuthorizationClient grant reaches.
	Enclave bool
}

// The connections of entries to replace for args (see the file header), in their order.
func ConnectionsToReplace(entries []*ConnectionEntry, args *ConnectionReplaceListArgs) []*ConnectionToReplace {
	listed := []*ConnectionToReplace{}
	if args == nil || args.EnclaveIncarnationEnded {
		return listed
	}
	for _, entry := range entries {
		connection := entry.Connection
		if connection.State == ConnectionStateRemoved {
			continue
		}
		toReplace := &ConnectionToReplace{
			RepoId:      entry.RepoId,
			Label:       connection.Label,
			Service:     connection.Service.Id,
			Account:     connection.Account.Name,
			Reason:      ConnectionReplaceReasonHeld,
			Generations: map[string]uint64{},
		}
		for _, token := range connection.Tokens {
			toReplace.Generations[token.ClientId] = token.Generation
		}
		held := slices.ContainsFunc(connection.SealedSecrets(), func(secret *DeviceSealedSecret) bool {
			return secret.Entry(args.RevokedSidecarId) != nil
		})
		if !held {
			connectedAt := time.UnixMilli(connection.Saved.ConnectedAtMs)
			if args.ReadOnly || (!args.RevokedAt.IsZero() && args.RevokedAt.Add(max(0, args.ClockMargin)).Before(connectedAt)) {
				continue
			}
			if len(connection.Tokens) == 0 && args.Enclave {
				// a Google connection only an Android phone made, whose grant no enclave held
				continue
			}
			toReplace.Reason = ConnectionReplaceReasonStood
		}
		listed = append(listed, toReplace)
	}
	return listed
}

// One offer as this device keeps it: the connection, and the revoked device it is offered for.
type ConnectionReplaceOffer struct {
	ConnectionToReplace
	// connectionNoteFormat.
	Format uint32 `json:"format"`
	// The revoked device, and whether its revocation was for a compromise.
	SidecarId  Id    `json:"sidecar_id"`
	Compromise bool  `json:"compromise"`
	AtMs       int64 `json:"at_ms"`
	// Whether each token listed was written anew since, which may have been a Replace on another device; read as the
	// offers are listed, and kept false.
	Renewed bool `json:"renewed"`
	// Where the person removes the app at a provider that ends no single token; read as the offers are listed, and kept
	// empty.
	Pages []*ServiceRevocationPage `json:"pages,omitempty"`
	// The provider ends no single token, whether or not a page is known; read as the offers are listed, and kept false.
	KeepsOld bool `json:"keeps_old,omitempty"`
	// The service's name, empty where the policy lists it no more, and whether Begin can sign in again on this device; read
	// as the offers are listed, and kept empty and false.
	ServiceName string `json:"service_name,omitempty"`
	Here        bool   `json:"here,omitempty"`
}

// What a ConnectionReplace is built on, each read at use.
type connectionReplaceArgs struct {
	Client func() (*ConnectionClient, error)
	// The member's calendar links; nil offers none.
	Links    func() (ConnectionCalendarLinks, error)
	Notes    *connectionNotes
	Settings *OauthSettings
	Clock    Clock
	Log      Logger
}

// The offers and the person's Replace on one device: see the file header.
type ConnectionReplace struct {
	client   func() (*ConnectionClient, error)
	links    func() (ConnectionCalendarLinks, error)
	notes    *connectionNotes
	settings *OauthSettings
	clock    Clock
	log      Logger

	// one change of the offers at a time, held across its I/O
	changeLock sync.Mutex
}

// A Replace over args.
func newConnectionReplace(args *connectionReplaceArgs) (*ConnectionReplace, error) {
	if args == nil || args.Client == nil || args.Notes == nil || args.Settings == nil {
		return nil, errors.New("connection replace: a client, this device's notes and settings")
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &ConnectionReplace{client: args.Client, links: args.Links, notes: args.Notes, settings: args.Settings, clock: clockOrReal(args.Clock), log: log}, nil
}

// The name an offer is kept under.
func connectionOfferName(repoId Id, sidecarId Id) string {
	return connectionOfferPrefix + repoId.String() + "-" + sidecarId.String()
}

// Offers the member's connections a revoked device could read: those newly offered, the member's connections read now.
// Offers kept already are left as they are, but for a removed device that is found compromised since: its offer says so
// from then on, stands its whole time again and is among those answered, once. Past ReplaceOfferMaxCount none is added.
func (self *ConnectionReplace) offer(ctx context.Context, args *ConnectionReplaceListArgs, compromise bool) ([]*ConnectionReplaceOffer, error) {
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	store, err := client.connector.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	names, err := self.notes.names(connectionOfferPrefix)
	if err != nil {
		return nil, err
	}
	offers := []*ConnectionReplaceOffer{}
	for _, toReplace := range ConnectionsToReplace(entries, args) {
		name := connectionOfferName(toReplace.RepoId, args.RevokedSidecarId)
		if slices.Contains(names, name) {
			if !compromise {
				continue
			}
			kept := &ConnectionReplaceOffer{}
			found, err := self.notes.read(name, kept)
			if err != nil {
				return nil, err
			}
			if !found || kept.Compromise {
				continue
			}
			kept.Compromise, kept.AtMs = true, self.clock.Now().UnixMilli()
			if err := self.notes.write(name, kept); err != nil {
				return nil, err
			}
			offers = append(offers, kept)
			continue
		}
		if self.settings.ReplaceOfferMaxCount <= len(names) {
			self.log.Warningf("[connections]this device keeps as many offers to replace as it may: a connection is not offered")
			break
		}
		offer := &ConnectionReplaceOffer{
			ConnectionToReplace: *toReplace,
			Format:              connectionNoteFormat,
			SidecarId:           args.RevokedSidecarId,
			Compromise:          compromise,
			AtMs:                self.clock.Now().UnixMilli(),
		}
		if err := self.notes.write(name, offer); err != nil {
			return nil, err
		}
		names = append(names, name)
		offers = append(offers, offer)
	}
	return offers, nil
}

// Whether every token offer names was written anew in connection since the offer was made.
func connectionOfferRenewed(offer *ConnectionReplaceOffer, connection *Connection) bool {
	for clientId, generation := range offer.Generations {
		if token := connection.Token(clientId); token != nil && token.Generation <= generation {
			return false
		}
	}
	return 0 < len(offer.Generations)
}

// Whether connection, as it stands under definition, ended offer: gone, or under a strict rotation every token the revoked
// device may have held written anew since, which spent it (see the file header).
func connectionOfferEnded(offer *ConnectionReplaceOffer, connection *Connection, definition *ServiceDefinition) bool {
	if connection == nil || connection.State == ConnectionStateRemoved {
		return true
	}
	return definition != nil && definition.Rotation.Kind == ServiceRotationStrict && connectionOfferRenewed(offer, connection)
}

// The offers that stand, sorted by label, then by when each was made: those ended, gone or past ReplaceOfferKeepTimeout
// dropped.
func (self *ConnectionReplace) Offers(ctx context.Context) ([]*ConnectionReplaceOffer, error) {
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	store, err := client.connector.store()
	if err != nil {
		return nil, err
	}
	// refused on a device that is no consented device of its member any more
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	me, _, err := store.member(false)
	if err != nil {
		return nil, err
	}
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	names, err := self.notes.names(connectionOfferPrefix)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	offers := []*ConnectionReplaceOffer{}
	for _, name := range names {
		offer := &ConnectionReplaceOffer{}
		found, err := self.notes.read(name, offer)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		index := slices.IndexFunc(entries, func(entry *ConnectionEntry) bool { return entry.RepoId == offer.RepoId })
		var connection *Connection
		var definition *ServiceDefinition
		if 0 <= index {
			connection = entries[index].Connection
			if definition, err = store.Definition(connection); err != nil && !errors.Is(err, ErrConnectionService) {
				return nil, err
			}
		}
		if connectionOfferEnded(offer, connection, definition) || !now.Before(time.UnixMilli(offer.AtMs).Add(self.settings.ReplaceOfferKeepTimeout)) {
			if err := self.notes.remove(name); err != nil {
				return nil, err
			}
			continue
		}
		offer.Renewed = connectionOfferRenewed(offer, connection)
		offer.Pages = connectionRevokePages(definition)
		offer.KeepsOld = connectionKeepsOld(definition)
		offer.Here = connectionReplacedHere(connection, definition, me.Platform)
		if definition != nil {
			offer.ServiceName = definition.Name
		}
		offers = append(offers, offer)
	}
	slices.SortStableFunc(offers, func(a *ConnectionReplaceOffer, b *ConnectionReplaceOffer) int {
		if order := strings.Compare(a.Label, b.Label); order != 0 {
			return order
		}
		return int(a.AtMs - b.AtMs)
	})
	return offers, nil
}

// Drops every offer of repoId's connection or calendar.
func (self *ConnectionReplace) drop(repoId Id) error {
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	for _, prefix := range []string{connectionOfferPrefix, calendarOfferPrefix} {
		names, err := self.notes.names(prefix + repoId.String() + "-")
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := self.notes.remove(name); err != nil {
				return err
			}
		}
	}
	return nil
}

// The person's answer that repoId's connection or calendar need not be replaced: its offers go from this device.
func (self *ConnectionReplace) Dismiss(ctx context.Context, origin SidecarActOrigin, repoId Id) error {
	if origin != SidecarActConfirmed {
		return ErrConnectRefused
	}
	return self.drop(repoId)
}

// What a Replace is asked.
type ConnectionReplaceArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	RepoId Id
	// The member the app is signed in as (ConnectArgs.MemberId): another's device ends and begins nothing. Nil names none.
	MemberId *Id
	// Android: the definition's private-use scheme in place of its App Link (ConnectArgs.AndroidScheme).
	AndroidScheme bool
}

// What a Replace began.
type ConnectionReplacing struct {
	// Each token the record held, ended at the provider, and on an Android phone AuthorizationClient's grant; none where
	// the provider ends no single token.
	Revoked []*ConnectionTokenRevocation
	// Every old sign-in has ended at the provider; false where it ends no single token.
	Ended bool
	// Where the person removes the app before signing in again, at a provider that ends no single token.
	Pages []*ServiceRevocationPage
	// The sign-in as the same account, which the caller opens and waits on or completes as any (oauth_flow.go), and
	// closes; nil on an Android phone's Google connection.
	Flow *ConnectFlow
	// An Android phone's Google connection: AuthorizationClient answered for the record's account again.
	Usable bool
}

// Begins a Replace of repoId's connection, the person's act: see the file header. ErrConnectionReplaceEnded with why, where
// every old sign-in ended and the new one could not begin or, on an Android phone's Google connection, was not made;
// ErrConnectionNotRevoked where one was not ended, others perhaps having been.
func (self *ConnectionReplace) Begin(ctx context.Context, args *ConnectionReplaceArgs) (*ConnectionReplacing, error) {
	if args == nil {
		return nil, ErrConnectRefused
	}
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	connector := client.connector
	store, err := connector.store()
	if err != nil {
		return nil, err
	}
	if err := connector.forMember(args.Origin, store, args.MemberId); err != nil {
		return nil, err
	}
	me, memberId, err := connector.who(args.Origin, store)
	if err != nil {
		return nil, err
	}
	if err := store.ownRepo(args.RepoId, memberId); err != nil {
		return nil, err
	}
	entry, err := store.Read(ctx, args.RepoId)
	if err != nil {
		return nil, err
	}
	connection := entry.Connection
	if connection.State == ConnectionStateRemoved {
		return nil, ErrConnectionNotFound
	}
	definition, err := store.Definition(connection)
	if err != nil {
		return nil, err
	}
	revokeArgs := &connectionRevokeArgs{
		RepoId:     args.RepoId,
		Connection: connection,
		SidecarId:  me.SidecarId,
		Platform:   me.Platform,
		KeepExit:   store.KeepExit(args.RepoId),
	}
	if android := connectionAndroidClient(definition); android != nil && me.Platform == DeviceSealPlatformAndroid {
		if err := connectionUsable(connection); err != nil {
			return nil, err
		}
		revoked, err := self.end(ctx, client, store, revokeArgs, definition, "")
		if err != nil {
			if !errors.Is(err, ErrConnectionNotRevoked) {
				// the tokens ended, and AuthorizationClient's grant, which a lost phone has too, still stands
				err = fmt.Errorf("%w: %w", ErrConnectionNotRevoked, err)
			}
			return nil, err
		}
		grant := &ConnectionTokenRevocation{Platform: DeviceSealPlatformAndroid}
		grant.settle(client.revokeAndroid(ctx, connection, definition, android))
		revoked = append(revoked, grant)
		if grant.Outcome != ConnectionRevokeEnded {
			return nil, fmt.Errorf("%w: %w", ErrConnectionNotRevoked, grant.err)
		}
		client.drop(args.RepoId)
		used, err := client.UseHere(ctx, &ConnectionUseHereArgs{Origin: args.Origin, RepoId: args.RepoId})
		if err != nil {
			return nil, connectionReplaceEnded(err)
		}
		if err := self.drop(args.RepoId); err != nil {
			self.log.Warningf("[connections]a replaced connection's offers stay: %s", err)
		}
		connector.emit(NewConnectionEvent(ConnectionEventReplaced, connection))
		return &ConnectionReplacing{Revoked: revoked, Ended: true, Usable: used.Usable}, nil
	}
	// any consented device replaces the connection, whichever platform made it (D-CONN-12, QD-1659): with no token of this
	// platform to write over, every token ends and leaves the record, and the sign-in writes this platform's first
	keep := ""
	if token := connection.TokenFor(me.Platform); token != nil {
		keep = token.ClientId
	}
	flow, err := connector.Begin(ctx, &ConnectArgs{Origin: args.Origin, Purpose: ConnectPurposeReplace, RepoId: args.RepoId, MemberId: args.MemberId, AndroidScheme: args.AndroidScheme})
	if err != nil {
		return nil, err
	}
	replacing := &ConnectionReplacing{Revoked: []*ConnectionTokenRevocation{}, Flow: flow}
	if connectionKeepsOld(definition) {
		replacing.Pages = connectionRevokePages(definition)
	} else {
		replacing.Revoked, err = self.end(ctx, client, store, revokeArgs, definition, keep)
		if err != nil {
			flow.Close()
			if !errors.Is(err, ErrConnectionNotRevoked) {
				err = connectionReplaceEnded(err)
			}
			return nil, err
		}
		replacing.Ended = true
	}
	// the sign-in's write is what ends this device's offers
	flow.written = func() {
		if err := self.drop(args.RepoId); err != nil {
			self.log.Warningf("[connections]a replaced connection's offers stay: %s", err)
		}
	}
	return replacing, nil
}

// err as why a Replace that ended every old sign-in did not sign in again.
func connectionReplaceEnded(err error) error {
	return fmt.Errorf("%w: %w", ErrConnectionReplaceEnded, err)
}

// Ends every token of args' connection at the provider, the device holding each (QD-1659), keep's client's last, and
// takes each but keep's, every one where keep is empty, out of the record (see the file header's Replace row): what came of
// each, up to one that was not ended, ErrConnectionNotRevoked then, those ended before it taken out all the same. Any other
// error is of a record that could not be written once every token had ended.
func (self *ConnectionReplace) end(ctx context.Context, client *ConnectionClient, store *ConnectionStore, args *connectionRevokeArgs, definition *ServiceDefinition, keep string) ([]*ConnectionTokenRevocation, error) {
	tokens := slices.Clone(args.Connection.Tokens)
	slices.SortStableFunc(tokens, func(a *ConnectionTokenEntry, b *ConnectionTokenEntry) int {
		switch {
		case a.ClientId == keep && b.ClientId != keep:
			return 1
		case a.ClientId != keep && b.ClientId == keep:
			return -1
		}
		return 0
	})
	revoked := []*ConnectionTokenRevocation{}
	ended := map[string]uint64{}
	var failed error
	for _, token := range tokens {
		revocation := &ConnectionTokenRevocation{Platform: token.Platform}
		revocation.settle(client.revokeEntry(ctx, store, args, definition, token))
		revoked = append(revoked, revocation)
		if revocation.Outcome != ConnectionRevokeEnded {
			failed = revocation.err
			if failed == nil {
				failed = connectionOnDeviceRefusal()
			}
			break
		}
		if token.ClientId != keep {
			ended[token.ClientId] = token.Generation
		}
	}
	client.drop(args.RepoId)
	if 0 < len(ended) {
		if _, err := store.DropTokens(ctx, args.RepoId, ended); err != nil && failed == nil {
			return revoked, err
		}
	}
	if failed != nil {
		return revoked, fmt.Errorf("%w: %w", ErrConnectionNotRevoked, failed)
	}
	return revoked, nil
}
