//go:build !ios_extension && !sidecar_http

// Tokens in use (DESIGN-COMPUTE §25.7's Refresh, Per platform, Idle and Suspended rows, §25.6's Access tokens; R-CONN-4,
// D-CONN-4, D-CONN-12, D-CONN-14, IC-20; Q-CONN-4 as QD-1272 answers it; CONN-M13-06): ConnectionClient is what every
// connection's tool and the calendar's OAuth forms take a token from (CONN-M13-08, MAILCAL-M13-12).
//
//	memory     an access token lives only in this process's memory, for the calls it serves and their refresh, never
//	           written to disk or EVS, and is dropped within AccessTokenMaxAge or its own lifetime, whichever is first;
//	           a device that restarts refreshes from EVS. While held, each is in the daemon's secret matcher
//	           (ComputeCustodySource), so no tool result carries one
//	refresh    when the device holds none for the connection, holds one within RefreshBeforeExpiry of its expiry, or a
//	           call got a 401 (Unauthorized) for the one held, through the connection's exit (§25.8), one refresh at a
//	           time per connection on this device; by the definition's rotation: none and rotating here and in
//	           oauth_refresh.go, strict under its attempt (oauth_strict.go)
//	one 401    calls that were each refused one token refresh it once (DESIGN-THIRD-PASS §53.4): a call that comes to the
//	           slot after another's refresh takes the token held now, and says nothing of the one it was refused
//	answers    invalid_grant, or a 401 with a fresh token no newer one has followed, marks the connection rejected, and
//	           the apps ask the person to connect again; invalid_client, unauthorized_client or deleted_client marks the
//	           member's connections to that service suspended (a person's own definition's alone, its client its own),
//	           their records kept, no one asked to reconnect, the tools answering service_suspended (D-CONN-14); each
//	           change emits its event
//	platform   a per_platform definition's token is used only by devices of the platform whose client minted it, though
//	           every device of the member holds it (QD-1659), so one whose platform the record holds no token of makes
//	           the connection usable by Use on this device (oauth_here.go), and until then the connection's tools raise
//	           a ui_request of kind connect in a run the person is attached to, waiting up to ConnectOnDeviceWait, and
//	           answer connect_on_device to any other caller
//	idle       no device refreshes a connection no tool uses: nothing here runs but a caller's call, and Lapse tells the
//	           screen when an unused connection lapses at its provider (§25.7's Idle)
//
// Safe for concurrent use: stateLock guards the held tokens and the per-connection marks, never across I/O; a refresh
// holds its connection's slot, a one-place channel taken with the caller's context, across its I/O, so a second call
// of the same connection waits for the first's token rather than refreshing again.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
)

// The device's own state for a strict refresh's notes (oauth_strict.go): identifiers.
const (
	connectionNotesDirectory = "connections"
	connectionNotesClass     = "connections"
)

// What a ConnectionClient is built on.
type connectionClientArgs struct {
	// Required: the store, the egress, the policy, the authorizer, the events and the settings.
	Connector *Connector
	// The device's own state for a strict refresh's notes; nil, or an error, refuses every strict refresh before
	// anything is presented.
	Notes func() (SidecarStore, error)
	// Calls notify at each change of repoId's files this device reads, until the answer removes it; nil for none, a
	// strict wait then reading the record every StrictAttemptPollInterval.
	Watch func(repoId Id, notify func()) func()
	// Optional support log for completed plain refresh attempts.
	SupportLog SupportLogWriter
}

// A connection's access token held in memory: by connection and the client it was minted for.
type connectionHeldKey struct {
	repoId   Id
	clientId string
}

// One held access token.
type connectionHeld struct {
	accessToken []byte
	expiresAt   time.Time
	// which of the tokens this process was given for its key it is, counted from 1
	mint uint64
}

// See the file header.
type ConnectionClient struct {
	connector  *Connector
	notes      func() (SidecarStore, error)
	watch      func(repoId Id, notify func()) func()
	settings   *OauthSettings
	clock      Clock
	log        Logger
	supportLog SupportLogWriter

	stateLock sync.Mutex
	held      map[connectionHeldKey]*connectionHeld
	// how many tokens this process was given for each key
	keyMints map[connectionHeldKey]uint64
	// one refresh at a time per connection on this device
	refreshing map[Id]chan struct{}
	// Android: the connections whose subject this process read at its first token (§25.7)
	androidChecked map[Id]bool
	// when this device last refreshed each connection, for a non-rotating one's lapse
	refreshedAt map[Id]time.Time
	// the strict tokens this device is presenting, each to its answer's write whatever becomes of its call
	// (oauth_present.go)
	presentations *strictPresentations
}

// A client over args.
func newConnectionClient(args *connectionClientArgs) (*ConnectionClient, error) {
	if args == nil || args.Connector == nil {
		return nil, errors.New("connection client: a connector")
	}
	notes := args.Notes
	if notes == nil {
		notes = func() (SidecarStore, error) {
			return nil, errors.New("connection client: no state for a strict refresh's notes on this device")
		}
	}
	return &ConnectionClient{
		connector:      args.Connector,
		notes:          notes,
		watch:          args.Watch,
		settings:       args.Connector.settings,
		clock:          args.Connector.clock,
		log:            args.Connector.log,
		supportLog:     SupportLogOrNone(args.SupportLog),
		held:           map[connectionHeldKey]*connectionHeld{},
		keyMints:       map[connectionHeldKey]uint64{},
		refreshing:     map[Id]chan struct{}{},
		androidChecked: map[Id]bool{},
		refreshedAt:    map[Id]time.Time{},
		presentations:  newStrictPresentations(),
	}, nil
}

// See ComputeCustodySource: a copy of each access token held now.
func (self *ConnectionClient) CustodyCredentials(ctx context.Context) ([][]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	credentials := [][]byte{}
	for _, held := range self.held {
		credentials = append(credentials, slices.Clone(held.accessToken))
	}
	return credentials, nil
}

// What Token is asked.
type ConnectionTokenArgs struct {
	RepoId Id
	// Raises a ui_request of kind connect in the caller's run, which a person attached to it answers by making the
	// connection usable here (§25.7's Use on this device); nil where no person can answer, which answers
	// connect_on_device at once.
	Ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)
}

// A token for one call: the connection as read, its definition as it reads now, and the access token, a copy the
// caller clears once the call is done. Not safe for concurrent use.
type ConnectionAccess struct {
	RepoId     Id
	Connection *Connection
	Definition *ServiceDefinition
	// The client the token was minted for.
	ClientId  string
	ExpiresAt time.Time
	// Minted by a refresh for this call: a 401 answering it rejects the connection (§25.7), unless another call was
	// given a newer one since.
	Fresh bool
	// A fresh one's: the generation the connection's token for ClientId holds since that refresh, 0 where the record keeps
	// none. A 401 that comes once it holds another says nothing of the connection as it stands.
	generation  uint64
	accessToken []byte
	// the held token's (connectionHeld)
	mint uint64
}

// Whether connection still holds the token a fresh access was minted from or brought: the person did not connect again
// and no other device wrote a newer one since.
func (self *ConnectionAccess) current(connection *Connection) bool {
	token := connection.Token(self.ClientId)
	if token == nil {
		return self.generation == 0
	}
	return token.Generation == self.generation
}

// The access token, borrowed: valid until Clear.
func (self *ConnectionAccess) AccessToken() []byte {
	return self.accessToken
}

// Zeroes the caller's copy of the access token.
func (self *ConnectionAccess) Clear() {
	clear(self.accessToken)
	self.accessToken = nil
}

// The refusal a connection in its state answers, nil for an active one.
func connectionUsable(connection *Connection) error {
	switch connection.State {
	case ConnectionStateActive:
		return nil
	case ConnectionStateRejected:
		if connection.Reason == ConnectionReasonRefreshLost {
			return serviceRefusal(ServiceCodeConnectionRejected, nil, "a refresh was cut off: the person must connect again")
		}
		return serviceRefusal(ServiceCodeConnectionRejected, nil, "the provider ended the grant: the person must connect again")
	case ConnectionStateSuspended:
		return serviceRefusal(ServiceCodeServiceSuspended, nil, "the provider has stopped URnetwork's app")
	}
	return serviceRefusal(ServiceCodeNoConnection, ErrConnectionNotFound, "the connection was removed")
}

// Takes the connection's refresh slot with ctx, once no strict token of it is still being presented for a call that
// ended; the answer gives it back.
func (self *ConnectionClient) acquire(ctx context.Context, repoId Id) (func(), error) {
	slot := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		slot, ok := self.refreshing[repoId]
		if !ok {
			slot = make(chan struct{}, 1)
			self.refreshing[repoId] = slot
		}
		return slot
	}()
	select {
	case slot <- struct{}{}:
		if err := self.presentations.wait(ctx, repoId.String()); err != nil {
			<-slot
			return nil, err
		}
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A token for one call of repoId's connection: one held in memory while it is good, else a refresh by the
// definition's rotation (see the file header).
func (self *ConnectionClient) Token(ctx context.Context, args *ConnectionTokenArgs) (*ConnectionAccess, error) {
	if args == nil {
		return nil, serviceRefusal(ServiceCodeNoConnection, nil, "no connection named")
	}
	release, err := self.acquire(ctx, args.RepoId)
	if err != nil {
		return nil, err
	}
	defer release()
	return self.token(ctx, args)
}

// The access of a call given held, its own copy, fresh where a refresh got it for this call.
func newConnectionAccess(repoId Id, connection *Connection, definition *ServiceDefinition, clientId string, held *connectionHeld, fresh bool) *ConnectionAccess {
	return &ConnectionAccess{RepoId: repoId, Connection: connection, Definition: definition, ClientId: clientId,
		ExpiresAt: held.expiresAt, Fresh: fresh, accessToken: held.accessToken, mint: held.mint}
}

// Token's body, its slot held.
func (self *ConnectionClient) token(ctx context.Context, args *ConnectionTokenArgs) (*ConnectionAccess, error) {
	asked := false
	for range max(0, self.settings.ConnectionWriteRetryCount) + 2 {
		store, err := self.connector.store()
		if err != nil {
			return nil, err
		}
		me, memberId, err := store.member(false)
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
		if err := connectionUsable(entry.Connection); err != nil {
			if attempt := self.unspentAttempt(store, entry, me); attempt != nil {
				// given up over this device's own refresh, which spent nothing: put back, and read again
				if err := self.clearAttempt(ctx, attempt); err != nil {
					return nil, serviceRefusal(ServiceCodeUnreachable, err, "a refresh that spent nothing could not be put back yet")
				}
				continue
			}
			self.drop(args.RepoId)
			return nil, err
		}
		definition, err := store.Definition(entry.Connection)
		if err != nil {
			return nil, serviceRefusal(ServiceCodeRefused, err, "the connection's service is no longer one this device may use")
		}
		if android := definition.Client(ServicePlatformAndroid); me.Platform == DeviceSealPlatformAndroid && android != nil &&
			android.Redirect.Kind == ServiceRedirectAndroidAuthorization {
			return self.androidToken(ctx, args, entry, definition, android, false)
		}
		if me.Platform == DeviceSealPlatformPage && !entry.Connection.pageServiceClient(definition) {
			self.drop(args.RepoId)
			return nil, connectionOnDeviceRefusal()
		}
		tokenEntry := entry.Connection.TokenFor(me.Platform)
		if tokenEntry == nil {
			if asked {
				return nil, connectionOnDeviceRefusal()
			}
			if err := self.askHere(ctx, args, entry.Connection); err != nil {
				return nil, err
			}
			asked = true
			continue
		}
		key := connectionHeldKey{repoId: args.RepoId, clientId: tokenEntry.ClientId}
		if held := self.heldToken(key); held != nil {
			return newConnectionAccess(args.RepoId, entry.Connection, definition, tokenEntry.ClientId, held, false), nil
		}
		var access *ConnectionAccess
		again := false
		if definition.Rotation.Kind == ServiceRotationStrict {
			access, again, err = self.refreshStrict(ctx, store, entry, definition, tokenEntry, me)
		} else {
			access, again, err = self.refreshPlain(ctx, store, entry, definition, tokenEntry)
			if !again {
				if err != nil {
					self.reportPlainRefreshFailure(ServiceErrorCodeOf(err))
				} else if access != nil && access.Fresh {
					self.supportLog.Event(SupportLogCodeConnectionsRefreshed)
				}
			}
		}
		if again {
			continue
		}
		return access, err
	}
	return nil, serviceRefusal(ServiceCodeUnreachable, errDeviceSealConflict, "the connection kept changing under the refresh")
}

// Reports a returned plain refresh failure by its public class.
func (self *ConnectionClient) reportPlainRefreshFailure(code ServiceErrorCode) {
	switch code {
	case ServiceCodeConnectionRejected:
		self.supportLog.Event(SupportLogCodeConnectionsRefreshRejected)
	case ServiceCodeServiceSuspended:
		self.supportLog.Event(SupportLogCodeConnectionsRefreshSuspended)
	default:
		self.supportLog.Event(SupportLogCodeConnectionsRefreshFailed)
	}
}

// A call's 401 for access (§25.7). Where another call has been given a newer token since, or the connection holds another
// one, the person having connected again, the answer is that one, held or refreshed again, and access's 401 says nothing
// of the grant. For the newest, one minted fresh for the call means the grant is broken, and the connection is rejected;
// an older one is dropped and refreshed once.
func (self *ConnectionClient) Unauthorized(ctx context.Context, access *ConnectionAccess) (*ConnectionAccess, error) {
	if access == nil {
		return nil, serviceRefusal(ServiceCodeNoConnection, nil, "no token to judge")
	}
	release, err := self.acquire(ctx, access.RepoId)
	if err != nil {
		return nil, err
	}
	defer release()
	newest := self.refused(connectionHeldKey{repoId: access.RepoId, clientId: access.ClientId}, access.mint)
	if newest && access.Fresh {
		moved := false
		err := self.reject(ctx, access.RepoId, ConnectionReasonUnauthorized, func(connection *Connection) bool {
			moved = !access.current(connection)
			return !moved
		})
		if err != nil {
			return nil, err
		}
		if !moved {
			return nil, serviceRefusal(ServiceCodeConnectionRejected, nil, "the provider refused a fresh token: the person must connect again")
		}
	}
	return self.token(ctx, &ConnectionTokenArgs{RepoId: access.RepoId})
}

// Drops the token held for key where mint names it, the one a call was refused, and answers whether mint is the newest
// this process was given for key.
func (self *ConnectionClient) refused(key connectionHeldKey, mint uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.held[key]; held != nil && held.mint == mint {
		clear(held.accessToken)
		delete(self.held, key)
	}
	return self.keyMints[key] <= mint
}

// A copy of the held token of key while it is good: ahead of its expiry by more than RefreshBeforeExpiry. One that
// is not is dropped.
func (self *ConnectionClient) heldToken(key connectionHeldKey) *connectionHeld {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.held[key]
	if held == nil {
		return nil
	}
	if !now.Before(held.expiresAt.Add(-self.settings.RefreshBeforeExpiry)) {
		clear(held.accessToken)
		delete(self.held, key)
		return nil
	}
	return &connectionHeld{accessToken: slices.Clone(held.accessToken), expiresAt: held.expiresAt, mint: held.mint}
}

// Holds accessToken for key, lasting expiresIn, at most AccessTokenMaxAge, from now; the access a caller takes, its
// own copy.
func (self *ConnectionClient) hold(key connectionHeldKey, accessToken []byte, expiresIn time.Duration) *connectionHeld {
	lifetime := expiresIn
	if lifetime <= 0 || self.settings.AccessTokenMaxAge < lifetime {
		lifetime = self.settings.AccessTokenMaxAge
	}
	now := self.clock.Now()
	held := &connectionHeld{accessToken: slices.Clone(accessToken), expiresAt: now.Add(lifetime)}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if previous := self.held[key]; previous != nil {
			clear(previous.accessToken)
		}
		self.keyMints[key] += 1
		held.mint = self.keyMints[key]
		self.held[key] = held
		self.refreshedAt[key.repoId] = now
	}()
	return &connectionHeld{accessToken: slices.Clone(accessToken), expiresAt: held.expiresAt, mint: held.mint}
}

// Drops every token held for repoId's connection.
func (self *ConnectionClient) drop(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, held := range self.held {
		if key.repoId == repoId {
			clear(held.accessToken)
			delete(self.held, key)
		}
	}
}

// Drops the token held for key.
func (self *ConnectionClient) dropKey(key connectionHeldKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.held[key]; held != nil {
		clear(held.accessToken)
		delete(self.held, key)
	}
}

// connect_on_device: this device's platform holds no token for the connection, in a run no person can answer.
func connectionOnDeviceRefusal() error {
	return serviceRefusal(ServiceCodeConnectOnDevice, nil, "the person must make the connection usable on this device once (Use on this device, or ur connect <label> --here)")
}

// What a ui_request of kind connect names when a connection is not yet usable here (§25.7): the connection, never a
// credential.
type ConnectionUseHereRequest struct {
	Kind       string `json:"kind"`
	Connection string `json:"connection"`
	Service    string `json:"service"`
	Account    string `json:"account"`
}

// The kind ConnectionUseHereRequest names: an identifier.
const connectionUseHereRequestKind = "use_here"

// Raises a ui_request of kind connect naming the connection, waiting up to ConnectOnDeviceWait for the person to make
// it usable here; with no person to ask, or no answer in time, connect_on_device.
func (self *ConnectionClient) askHere(ctx context.Context, args *ConnectionTokenArgs, connection *Connection) error {
	if args.Ask == nil {
		return connectionOnDeviceRefusal()
	}
	request := &ConnectionUseHereRequest{Kind: connectionUseHereRequestKind, Connection: connection.Label}
	if connection.Service != nil {
		request.Service = connection.Service.Id
	}
	if connection.Account != nil {
		request.Account = connection.Account.Name
	}
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	wait := &HarnessWait{Row: "K-75", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall,
		On: connection.Label + " to be usable on this device", Deadline: self.clock.Now().Add(self.settings.ConnectOnDeviceWait)}
	answer, err := waitForWork(ctx, self.clock, wait, func(ctx context.Context) (*HarnessUiResponse, error) {
		return args.Ask(ctx, &HarnessUiRequest{
			Method:  HarnessUiConnect,
			Title:   "Use " + connection.Label + " on this device",
			Connect: body,
		})
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || answer == nil || answer.Cancelled || (answer.Confirmed != nil && !*answer.Confirmed) {
		if err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[connections]use on this device was not answered: %v", err)
		}
		return connectionOnDeviceRefusal()
	}
	return nil
}

// A session on the connection's route and exit for hosts, the egress's KeepExit writing a replaced exit into the
// record: for a refresh the definition's endpoint hosts, for a call the API hosts the call reaches (CONN-M13-08).
func (self *ConnectionClient) Session(store *ConnectionStore, entry *ConnectionEntry, definition *ServiceDefinition, hosts []string) (*ServiceEgressSession, error) {
	connect, err := self.connector.connectPolicy()
	if err != nil {
		return nil, err
	}
	egress, err := self.connector.egress()
	if err != nil {
		return nil, err
	}
	return egress.Session(&ServiceEgressSessionArgs{
		Policy:   &connect.ComputeRoutePolicy,
		Route:    &ServiceRoute{Egress: entry.Connection.Egress, Exit: entry.Connection.Exit},
		Hosts:    definition.EgressHosts(hosts),
		KeepExit: store.KeepExit(entry.RepoId),
		Keep:     &entry.RepoId,
	})
}

// The endpoints a refresh uses: those the record kept at connect, which the session holds to the current definition's
// hosts, or the issuer's discovery where the record kept none.
func (self *ConnectionClient) endpoints(ctx context.Context, session *ServiceEgressSession, entry *ConnectionEntry, definition *ServiceDefinition) (*ServiceEndpoints, error) {
	if issuer := entry.Connection.Issuer; issuer != nil && issuer.Endpoints != nil && issuer.Endpoints.Token != "" {
		endpoints := *issuer.Endpoints
		return &endpoints, nil
	}
	var document []byte
	if discoveryUrl := definition.DiscoveryUrl(); discoveryUrl != "" {
		var err error
		document, err = ServiceDiscoveryFetch(session, Version, self.settings)(ctx, discoveryUrl)
		if err != nil {
			return nil, err
		}
	}
	return definition.ReadDiscovery(document, self.settings)
}

// Marks repoId's connection rejected for reason, while still decides it should, unless it was removed; emits its event
// once written.
func (self *ConnectionClient) reject(ctx context.Context, repoId Id, reason ConnectionReason, still func(connection *Connection) bool) error {
	return self.mark(ctx, repoId, ConnectionStateRejected, reason, ConnectionEventRejected, still)
}

// Marks repoId's connection state for reason while decide says so and it stands, emitting kind once written.
func (self *ConnectionClient) mark(ctx context.Context, repoId Id, state ConnectionState, reason ConnectionReason, kind ConnectionEventKind, decide func(connection *Connection) bool) error {
	store, err := self.connector.store()
	if err != nil {
		return err
	}
	written := false
	entry, err := store.Update(ctx, repoId, func(connection *Connection) (*Connection, error) {
		written = false
		if connection.State == ConnectionStateRemoved || !decide(connection) ||
			(connection.State == state && connection.Reason == reason) {
			return nil, nil
		}
		connection.State, connection.Reason = state, reason
		written = true
		return connection, nil
	})
	if err != nil {
		return err
	}
	self.drop(repoId)
	if written && entry != nil {
		self.connector.emit(NewConnectionEvent(kind, entry.Connection))
	}
	return nil
}

// Marks suspended the member's connections to definition's service: every one of the member's under a policy's
// definition, since its client is refused for all (D-CONN-14); a person's own definition's client is its own, so that
// connection alone.
func (self *ConnectionClient) suspend(ctx context.Context, store *ConnectionStore, entry *ConnectionEntry, definition *ServiceDefinition) error {
	repoIds := []Id{entry.RepoId}
	if !definition.Own() {
		entries, err := store.List(ctx)
		if err != nil {
			return err
		}
		repoIds = []Id{}
		for _, other := range entries {
			if other.Connection.Service != nil && other.Connection.Service.Id == definition.Id {
				repoIds = append(repoIds, other.RepoId)
			}
		}
	}
	var firstErr error
	for _, repoId := range repoIds {
		err := self.mark(ctx, repoId, ConnectionStateSuspended, ConnectionReasonClientRefused, ConnectionEventSuspended,
			func(connection *Connection) bool { return true })
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// The refusal the error of a refresh with presented, the token entry's as opened, answers, having marked the connection
// as §25.7 says: rejected for invalid_grant, suspended for a refused client; anything else leaves it as it stands. True
// where an invalid_grant came for a token the connection holds no more, the person having connected again: the caller
// reads the record again.
func (self *ConnectionClient) refreshRefused(ctx context.Context, store *ConnectionStore, entry *ConnectionEntry, definition *ServiceDefinition, presented *ConnectionTokenEntry, err error) (bool, error) {
	var refusal *connectTokenRefusal
	if !errors.As(err, &refusal) {
		if errors.Is(err, errConnectTokenLost) {
			return false, serviceRefusal(ServiceCodeUnreachable, err, "the provider's answer to the refresh did not arrive")
		}
		return false, err
	}
	switch refusal.code {
	case connectErrorInvalidGrant:
		moved := false
		markErr := self.reject(ctx, entry.RepoId, ConnectionReasonInvalidGrant, func(connection *Connection) bool {
			token := connection.Token(presented.ClientId)
			moved = token != nil && token.Generation != presented.Generation
			return !moved
		})
		if markErr != nil || moved {
			return moved, markErr
		}
		return false, serviceRefusal(ServiceCodeConnectionRejected, nil, "the provider ended the grant: the person must connect again")
	case connectErrorInvalidClient, connectErrorUnauthorizedClient, connectErrorDeletedClient:
		if markErr := self.suspend(ctx, store, entry, definition); markErr != nil {
			return false, markErr
		}
		return false, serviceRefusal(ServiceCodeServiceSuspended, nil, "the provider has stopped URnetwork's app")
	}
	return false, serviceRefusal(ServiceCodeUnreachable, nil, "the provider refused the refresh (%s)", refusal.code)
}

// When repoId's connection lapses at its provider if no device uses it (§25.7's Idle), for the screen: a rotating
// definition's stored token RotatingTokenLapse after it was issued; any other's UnusedTokenLapse after this device's
// last refresh, or its stored token's issue where this device has not refreshed it. Zero for a connection that keeps
// no token, as an Android phone's Google one.
func (self *ConnectionClient) Lapse(entry *ConnectionEntry, definition *ServiceDefinition) time.Time {
	if entry == nil || definition == nil {
		return time.Time{}
	}
	issuedMs := int64(0)
	for _, token := range entry.Connection.Tokens {
		if token != nil && issuedMs < token.IssuedMs {
			issuedMs = token.IssuedMs
		}
	}
	if issuedMs == 0 {
		return time.Time{}
	}
	issued := time.UnixMilli(issuedMs)
	if definition.Rotation.Kind == ServiceRotationRotating {
		return issued.Add(self.settings.RotatingTokenLapse)
	}
	used := issued
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if refreshed, ok := self.refreshedAt[entry.RepoId]; ok && refreshed.After(used) {
			used = refreshed
		}
	}()
	return used.Add(self.settings.UnusedTokenLapse)
}
