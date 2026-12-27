//go:build !ios_extension && !sidecar_http

// The person's plan logins (DESIGN-COMPUTE §30.6; R-PLAN-2, R-PLAN-7, R-PLAN-10, D-PLAN-2; PLAN-M12-03): the connection
// store's records of kind plan (plan_login.go), read and written through that store, so a login takes its seals,
// versionless writes and conflict rules and no second store exists.
//
//   - List and Get: the person's logins, found among their own secret repos as their connections are, never in
//     connections_list and toward no member's 16 connections. A person holds one account per plan: where two devices
//     signed in at once and two logins stand, every device reads the same one, the first connected (then the lower
//     repo id), and the other is its signer's to end.
//   - Save: a sign-in's new login (PLAN-M12-05, -06 call it), the person's confirmed act on their own device that is not
//     read_only, under a plan the newest verified policy lists on, its endpoints on the plan's signed hosts, written
//     create-only with both tokens sealed before the first is used. A second account of a plan is refused here: the
//     replace that names both is the sign-in's (PLAN-M12-05).
//   - Open: this device's copy of the renewal and access tokens and its host id, for one renewal or call, cleared by
//     the caller; while opened they are in the daemon's secret matcher (ComputeCustodySource, through the connection
//     store's registration), so no tool result, log or record carries one. A device with no copy yet asks for one by
//     the keeper's ask file (oauth_seal_ask.go) and answers ErrPlanWaitingForDevice, "Waiting for another of your
//     devices"; any device that holds the tokens seals it a copy at its next sync.
//   - Update: the record's state, exit or host ids, never its tokens, which only a sign-in's Save and a renewal's
//     write (plan_renew.go) write.
//
// Who: every call is refused on a tagged sidecar, another member's device, a device not consented and, for a change, a
// read_only one (the connection store's own check), and on an agents' enclave, which holds no copy until PLAN-M14-01's
// per-enclave switch (plans30-cathedral-copy). On Community the repos are the network's current store, so an island
// keeps its own login (R-PLAN-10). Safe for concurrent use: saveLock makes one Save at a time on this device; every
// write is held to the version it read.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// The newest verified policy lists the plan off, or not at all: its models leave every list, sign-in is refused,
	// and its logins stay unused (§30.4's on).
	ErrPlanOff = errors.New("plan_off: the newest verified policy does not list the plan on")
	// The person holds no login of the plan.
	ErrPlanNotConnected = errors.New("no login of the plan")
	// The person holds a login of the plan already: a person holds one account per plan (§30.5).
	ErrPlanLoginStands = errors.New("the person holds a login of the plan already")
	// An enclave without an eligible sponsor or enabled copy.
	ErrPlanEnclave = errors.New("this enclave has no authorized plan login")
	// This device holds no copy of the login yet: it asked, and a device that holds it seals one at its next sync.
	ErrPlanWaitingForDevice = errors.New("Waiting for another of your devices")
)

// A definition source that reads a policy the device fetches only once it is wanted.
type planDefinitionWanter interface {
	WantPlanDefinitions()
}

// What builds a PlanStore.
type planStoreArgs struct {
	Connections *ConnectionStore
	// The plans this device may use (Sidecar.PlanDefinitionSource); nil lists none.
	Definitions PlanDefinitionSource
	// Nil reads the defaults.
	Settings *PlanSettings
	// Whether this sidecar is an agents' enclave, read at each use; nil for never.
	Enclave func() bool
}

// The person's plan logins on one device: see the file header.
type PlanStore struct {
	supportLog  SupportLogWriter
	connections *ConnectionStore
	definitions PlanDefinitionSource
	settings    *PlanSettings
	enclave     func() bool

	// one Save at a time on this device, held across its I/O
	saveLock sync.Mutex
}

// A store over args.
func newPlanStore(args *planStoreArgs) (*PlanStore, error) {
	if args == nil || args.Connections == nil {
		return nil, errors.New("plans: a connection store")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultPlanSettings()
	}
	enclave := args.Enclave
	if enclave == nil {
		enclave = func() bool { return false }
	}
	return &PlanStore{supportLog: SupportLogOrNone(nil), connections: args.Connections, definitions: args.Definitions, settings: settings, enclave: enclave}, nil
}

// This device as a keeper of its person's plan logins: the connection store's member.
// An enclave needs a scoped sealer, which rechecks its authorization on every operation.
func (self *PlanStore) member(change bool) (*deviceSealSelf, Id, error) {
	if _, scoped := self.connections.sealer.host.(*planDeviceSealHost); self.enclave() && !scoped {
		return nil, Id{}, ErrPlanEnclave
	}
	return self.connections.member(change)
}

// The plan's definition in the newest verified policy, and that policy's version: ErrPlanOff where it lists none on.
func (self *PlanStore) Definition(planId string) (*PlanDefinition, uint64, error) {
	if self.definitions == nil {
		return nil, 0, fmt.Errorf("%w: no policy lists a plan on this device", ErrPlanOff)
	}
	definitions, err := self.definitions.PlanDefinitions()
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrPlanOff, err)
	}
	definition := definitions.Get(planId)
	if definition == nil {
		return nil, 0, ErrPlanOff
	}
	return definition, definitions.PolicyVersion, nil
}

// A plan in use, or about to be: this device keeps up with the policy that defines it.
func (self *PlanStore) wantDefinitions() {
	if source, ok := self.definitions.(planDefinitionWanter); ok {
		source.WantPlanDefinitions()
	}
}

// The person's logins, of every plan, sorted by plan, then by when each was connected, then by repo id: see the file
// header.
func (self *PlanStore) List(ctx context.Context) ([]*ConnectionEntry, error) {
	_, memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	return self.list(ctx, memberId)
}

// memberId's plan logins in List's order.
func (self *PlanStore) list(ctx context.Context, memberId Id) ([]*ConnectionEntry, error) {
	entries, err := self.connections.listKind(ctx, memberId, ConnectionKindPlan)
	if err != nil {
		return nil, err
	}
	if 0 < len(entries) {
		self.wantDefinitions()
	}
	slices.SortFunc(entries, func(a *ConnectionEntry, b *ConnectionEntry) int {
		return cmp.Or(
			cmp.Compare(a.Connection.Plan.Id, b.Connection.Plan.Id),
			cmp.Compare(a.Connection.Saved.ConnectedAtMs, b.Connection.Saved.ConnectedAtMs),
			a.RepoId.Cmp(b.RepoId),
		)
	})
	return entries, nil
}

// list for a sign-in, which must not end because another of the person's devices signs in at the same moment: listed
// again while a repo is still settling (connectionRepoUnsettled), SignInRepoWaitCount times.
func (self *PlanStore) listSettled(ctx context.Context, memberId Id) ([]*ConnectionEntry, error) {
	return listSettledRepos(ctx, self.connections.clock, self.settings.SignInRepoWait, self.settings.SignInRepoWaitCount, func() ([]*ConnectionEntry, error) {
		return self.list(ctx, memberId)
	})
}

// The first of entries that is a standing login of planId, in List's order; nil for none.
func planLoginOf(entries []*ConnectionEntry, planId string) *ConnectionEntry {
	for _, entry := range entries {
		if entry.Connection.Plan.Id == planId && entry.Connection.State != ConnectionStateRemoved {
			return entry
		}
	}
	return nil
}

// The person's login of planId: the first connected where two stand (see the file header). ErrPlanNotConnected for
// none.
func (self *PlanStore) Get(ctx context.Context, planId string) (*ConnectionEntry, error) {
	return self.get(ctx, planId, self.list)
}

// Get for a sign-in: see listSettled.
func (self *PlanStore) getSettled(ctx context.Context, planId string) (*ConnectionEntry, error) {
	return self.get(ctx, planId, self.listSettled)
}

// Get by list, one of this store's two.
func (self *PlanStore) get(ctx context.Context, planId string, list func(ctx context.Context, memberId Id) ([]*ConnectionEntry, error)) (*ConnectionEntry, error) {
	_, memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	entries, err := list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	entry := planLoginOf(entries, planId)
	if entry == nil {
		return nil, ErrPlanNotConnected
	}
	return entry, nil
}

// What a sign-in saves as a new login (§30.5's step 4): the fields as the sign-in found them, the ID token's checks done.
type PlanSaveArgs struct {
	// The person confirmed the act on /dev/tty or in an app's UI. False is refused.
	Confirmed bool
	PlanId    string
	// The issuer the ID token named, and the endpoints the sign-in used, each on the plan's signed hosts.
	Iss       string
	Endpoints *ServiceEndpoints
	Account   *ConnectionAccount
	Subject   string
	// The scopes the token answer granted.
	Scopes []string
	// The client the tokens were minted for: ChatGPT's registered for this person, or the policy's.
	ClientId string
	// Read here and never kept: the caller clears them after.
	RefreshToken []byte
	AccessToken  []byte
	// When the access token lapses.
	AccessExpiresAt time.Time
	// This device's host id, hex of HostIdByteCount random bytes.
	HostId string
	// The exit the plan's calls leave by; empty is device (Q-PLAN-7).
	Egress ModelEgress
	// Under auto, the exit the sign-in's calls kept; nil for none.
	Exit *ServiceExit
}

// The login args make under definition and policyVersion, before its repo and save are set.
func (self *PlanStore) draft(args *PlanSaveArgs, definition *PlanDefinition, policyVersion uint64, me *deviceSealSelf) (*Connection, error) {
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s", ErrConnectionInvalid, message)
	}
	if args.Endpoints == nil || args.Endpoints.Token == "" {
		return nil, refuse("a plan's login without its token endpoint")
	}
	for _, endpoint := range []string{args.Endpoints.Authorization, args.Endpoints.Token, args.Endpoints.Revocation, args.Endpoints.Userinfo} {
		if endpoint != "" && !definition.AllowsUrl(endpoint) {
			// a token goes to no host the plans line does not list (§30.4)
			return nil, refuse("an endpoint off the plan's signed hosts")
		}
	}
	switch {
	case len(args.RefreshToken) == 0 || len(args.AccessToken) == 0 || args.AccessExpiresAt.IsZero():
		return nil, refuse("a plan's login without both of its tokens")
	case len(args.HostId) != 2*self.settings.HostIdByteCount || !planHexValid(args.HostId, 2*self.settings.HostIdByteCount):
		return nil, refuse("a host id that is not this device's random bytes")
	case args.ClientId == "" || !serviceClientPattern.MatchString(args.ClientId):
		return nil, refuse("a plan's login without its client")
	}
	egress := args.Egress
	if egress == "" {
		egress = ModelEgressDevice
	}
	apiHost := strings.TrimSuffix(strings.TrimPrefix(definition.Hosts.Api, "https://"), ":443")
	connection := &Connection{
		Format:   connectionFormat,
		Kind:     ConnectionKindPlan,
		Label:    definition.Id,
		Service:  &ConnectionService{Id: definition.Id, PolicyVersion: policyVersion},
		Issuer:   &ConnectionIssuer{Iss: args.Iss},
		Subject:  args.Subject,
		Features: []*ConnectionFeature{},
		Scopes:   slices.Clone(args.Scopes),
		ApiHosts: []string{apiHost},
		Tokens: []*ConnectionTokenEntry{{
			Platform:     DeviceSealPlatformAny,
			ClientId:     args.ClientId,
			RefreshToken: &DeviceSealedSecret{Purpose: ConnectionRefreshTokenPurpose(args.ClientId), Platform: DeviceSealPlatformAny},
			Generation:   1,
			Scopes:       slices.Clone(args.Scopes),
		}},
		State: ConnectionStateActive,
		Plan: &PlanLogin{
			Id:               definition.Id,
			AccessToken:      &DeviceSealedSecret{Purpose: PlanAccessTokenPurpose(args.ClientId), Platform: DeviceSealPlatformAny},
			AccessGeneration: 1,
			AccessExpiresMs:  args.AccessExpiresAt.UnixMilli(),
			Hosts:            []*PlanHost{{SidecarId: me.SidecarId, HostId: args.HostId}},
			Egress:           egress,
		},
	}
	if connection.Scopes == nil {
		connection.Scopes, connection.Tokens[0].Scopes = []string{}, []string{}
	}
	endpoints := *args.Endpoints
	connection.Issuer.Endpoints = &endpoints
	if args.Account != nil {
		account := *args.Account
		connection.Account = &account
	}
	if args.Exit != nil {
		connection.Exit = args.Exit.clone()
	}
	return connection, nil
}

// nil once this device knows that its network can keep a plan's login. An answer still on its way is waited for, so the
// login a company gave is not lost to a change another device made meanwhile.
func (self *PlanStore) awaitKept(ctx context.Context) error {
	admitted, err := self.connections.repos.awaitVersionlessAdmitted(ctx, self.settings.SignInGateWaitMax)
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		// the sign-in itself ended
		return err
	case err != nil:
		// no answer came, as also while no client of the network's store runs: a device that just started, or whose store
		// changes
		return fmt.Errorf("%w: %w", ErrPlanSigninUnheard, err)
	case !admitted:
		return fmt.Errorf("%w: %w", ErrPlanSigninUnkept, errConnectionVersionless)
	}
	return nil
}

// Saves a sign-in's new login: see the file header. The saved entry, as read back once written, before which the
// caller uses neither token.
func (self *PlanStore) Save(ctx context.Context, args *PlanSaveArgs) (*ConnectionEntry, error) {
	if self.enclave() {
		return nil, ErrPlanEnclave
	}
	if args == nil || !args.Confirmed {
		return nil, ErrConnectionUnconfirmed
	}
	me, memberId, err := self.member(true)
	if err != nil {
		return nil, err
	}
	store := self.connections
	if err := self.awaitKept(ctx); err != nil {
		return nil, err
	}
	definition, policyVersion, err := self.Definition(args.PlanId)
	if err != nil {
		return nil, err
	}
	draft, err := self.draft(args, definition, policyVersion, me)
	if err != nil {
		return nil, err
	}
	refreshToken, accessToken := slices.Clone(args.RefreshToken), slices.Clone(args.AccessToken)
	defer clear(refreshToken)
	defer clear(accessToken)
	testHookSecret(connectionCredentialSecretKind, refreshToken)
	testHookSecret(connectionCredentialSecretKind, accessToken)

	self.saveLock.Lock()
	defer self.saveLock.Unlock()
	entries, err := self.listSettled(ctx, memberId)
	if err != nil {
		return nil, err
	}
	if planLoginOf(entries, definition.Id) != nil {
		return nil, ErrPlanLoginStands
	}
	if err := ctx.Err(); err != nil {
		// the person left, and nothing was made
		return nil, err
	}
	// finished or undone from here on, whoever leaves, as ConnectionStore.Save is
	callerCtx := ctx
	ctx, end := store.saveContext(callerCtx)
	defer end()
	repoId, err := store.repos.createRepo(ctx, memberId, args.Confirmed)
	if err != nil {
		return nil, err
	}
	entry, err := func() (*ConnectionEntry, error) {
		connection := draft.Clone()
		now := store.clock.Now().UnixMilli()
		connection.Saved = &ConnectionSaved{ConnectedBy: me.SidecarId, ConnectedAtMs: now, WrittenBy: me.SidecarId, WrittenAtMs: now}
		connection.Tokens[0].IssuedMs = now
		if err := connection.Tokens[0].RefreshToken.Seal(ctx, store.sealer, repoId, refreshToken); err != nil {
			return nil, err
		}
		if err := connection.Plan.AccessToken.Seal(ctx, store.sealer, repoId, accessToken); err != nil {
			return nil, err
		}
		if err := store.write(ctx, repoId, connection, nil); err != nil {
			return nil, err
		}
		entry, err := store.read(ctx, repoId)
		if err == nil && entry == nil {
			err = fmt.Errorf("%w: connection.json was not there to read back", ErrConnectionNotFound)
		}
		return entry, err
	}()
	if err == nil {
		// another device's sign-in of the same plan may have landed meanwhile: the first connected stands
		var standing []*ConnectionEntry
		if standing, err = self.listSettled(ctx, memberId); err == nil {
			if winner := planLoginOf(standing, definition.Id); winner != nil && winner.RepoId != repoId {
				err = ErrPlanLoginStands
			}
		}
	}
	if err != nil {
		// the person is told only that the sign-in did not hold (PlanControlError)
		store.log.Warningf("[plans]a new login in %s is not kept: %s", repoId, err)
		undoCtx, end := store.saveContext(callerCtx)
		defer end()
		if deleteErr := store.repos.deleteRepo(undoCtx, repoId); deleteErr != nil {
			store.log.Warningf("[plans]a plan login's repo %s left behind was not deleted: %s", repoId, deleteErr)
		}
		return nil, err
	}
	store.poke()
	return entry, nil
}

// A plan's login opened for one renewal or call (see the file header): the record, and this device's copies of its
// tokens and host id, which the caller clears once done. Not safe for concurrent use.
type PlanOpened struct {
	RepoId     Id
	Version    uint64
	Connection *Connection
	opened     *ConnectionOpened
}

// The renewal token.
func (self *PlanOpened) RefreshToken() []byte {
	return self.opened.RefreshToken()
}

// The shared access token; nil before one is written.
func (self *PlanOpened) AccessToken() []byte {
	return self.opened.accessToken
}

// This device's host id as the record keeps it; nil for none.
func (self *PlanOpened) HostId() []byte {
	return self.opened.hostId
}

// The client the tokens were minted for.
func (self *PlanOpened) ClientId() string {
	return self.Connection.Tokens[0].ClientId
}

// Zeroes the copies and takes them out of the matcher.
func (self *PlanOpened) Clear() {
	if self.opened != nil {
		self.opened.Clear()
	}
}

// The person's login of planId opened on this device: see PlanOpened. ErrPlanWaitingForDevice where this device holds
// no copy yet, having asked for one.
func (self *PlanStore) Open(ctx context.Context, planId string) (*PlanOpened, error) {
	entry, err := self.Get(ctx, planId)
	if err != nil {
		return nil, err
	}
	return self.openRepo(ctx, entry.RepoId)
}

// repoId's plan login opened on this device.
func (self *PlanStore) openRepo(ctx context.Context, repoId Id) (*PlanOpened, error) {
	if _, scoped := self.connections.sealer.host.(*planDeviceSealHost); self.enclave() && !scoped {
		return nil, ErrPlanEnclave
	}
	opened, err := self.connections.open(ctx, repoId, ConnectionKindPlan)
	if errors.Is(err, ErrDeviceSealNoEntry) {
		// the store poked the keeper, which asks (oauth_seal_ask.go)
		return nil, fmt.Errorf("%w: %w", ErrPlanWaitingForDevice, err)
	}
	if err != nil {
		return nil, err
	}
	if len(opened.RefreshToken()) == 0 {
		opened.Clear()
		return nil, fmt.Errorf("%w: no renewal token opened", ErrPlanWaitingForDevice)
	}
	return &PlanOpened{RepoId: opened.RepoId, Version: opened.Version, Connection: opened.Connection, opened: opened}, nil
}

// Changes repoId's plan login by change, a copy of the record as read, held to the version read and applied again
// after a lost race: its state, exit or host ids. change answers nil to write nothing; a change of a token is refused.
// The entry as it stands after.
func (self *PlanStore) Update(ctx context.Context, repoId Id, change func(connection *Connection) (*Connection, error)) (*ConnectionEntry, error) {
	if _, _, err := self.member(true); err != nil {
		return nil, err
	}
	return self.connections.Update(ctx, repoId, func(connection *Connection) (*Connection, error) {
		if connection.Kind != ConnectionKindPlan {
			return nil, ErrConnectionNotFound
		}
		return change(connection)
	})
}

// Records hostId as this device's for repoId's login where the record keeps none for it yet; a device keeps the one it
// made (§30.5's step 2).
func (self *PlanStore) KeepHostId(ctx context.Context, repoId Id, hostId string) (*ConnectionEntry, error) {
	if len(hostId) != 2*self.settings.HostIdByteCount || !planHexValid(hostId, 2*self.settings.HostIdByteCount) {
		return nil, fmt.Errorf("%w: a host id that is not this device's random bytes", ErrConnectionInvalid)
	}
	me, _, err := self.member(true)
	if err != nil {
		return nil, err
	}
	return self.Update(ctx, repoId, func(connection *Connection) (*Connection, error) {
		if connection.Plan.HostId(me.SidecarId) != "" {
			return nil, nil
		}
		connection.Plan.Hosts = append(connection.Plan.Hosts, &PlanHost{SidecarId: me.SidecarId, HostId: hostId})
		return connection, nil
	})
}

// What a renewal writes (plan_renew.go): the next renewal token and its access token, in one write, under the
// attempt that presented the generation before.
type planRenewalWrite struct {
	RepoId  Id
	Attempt *ConnectionRefresh
	// Read here and never kept: the caller clears them after.
	RefreshToken []byte
	AccessToken  []byte
	ExpiresAt    time.Time
	// The scopes the answer granted; nil keeps the entry's.
	Scopes []string
}

// Writes a renewal's answer as the login's next generation, both tokens sealed anew for this device and every device
// that holds a copy, the attempt cleared, in one write held to the version read; or, the record having moved past the
// attempt (the person signed in again, or another device's answer), writes nothing and answers false: the caller drops
// both tokens unused. A login rejected because this attempt's answer was lost is restored by it (§25.7).
func (self *PlanStore) writeRenewal(ctx context.Context, args *planRenewalWrite) (*ConnectionEntry, bool, error) {
	if args == nil || args.Attempt == nil || len(args.RefreshToken) == 0 || len(args.AccessToken) == 0 {
		return nil, false, fmt.Errorf("%w: a renewal write without its attempt or tokens", ErrConnectionInvalid)
	}
	me, _, err := self.member(true)
	if err != nil {
		return nil, false, err
	}
	store := self.connections
	testHookSecret(connectionCredentialSecretKind, args.RefreshToken)
	testHookSecret(connectionCredentialSecretKind, args.AccessToken)
	late := false
	entry, written, err := store.change(ctx, args.RepoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
		late = false
		if connection.Kind != ConnectionKindPlan || connection.State == ConnectionStateRemoved {
			return nil, ErrConnectionNotFound
		}
		refresh := connection.Refresh
		token := connection.Tokens[0]
		if refresh == nil || string(refresh.AttemptId) != string(args.Attempt.AttemptId) || refresh.ClientId != token.ClientId ||
			refresh.Generation != args.Attempt.Generation || token.Generation != args.Attempt.Generation {
			late = true
			return nil, nil
		}
		if err := token.RefreshToken.Seal(ctx, store.sealer, entry.RepoId, args.RefreshToken); err != nil {
			return nil, err
		}
		token.Generation += 1
		token.IssuedMs = store.clock.Now().UnixMilli()
		if args.Scopes != nil {
			token.Scopes = slices.Clone(args.Scopes)
		}
		if connection.Plan.AccessToken == nil {
			connection.Plan.AccessToken = &DeviceSealedSecret{Purpose: PlanAccessTokenPurpose(token.ClientId), Platform: DeviceSealPlatformAny}
		}
		if err := connection.Plan.AccessToken.Seal(ctx, store.sealer, entry.RepoId, args.AccessToken); err != nil {
			return nil, err
		}
		connection.Plan.AccessGeneration = token.Generation
		connection.Plan.AccessExpiresMs = args.ExpiresAt.UnixMilli()
		connection.Refresh = nil
		if connection.State == ConnectionStateRejected && connection.Reason == ConnectionReasonRefreshLost {
			connection.State, connection.Reason = ConnectionStateActive, ""
		}
		return connection, nil
	})
	if err != nil {
		return nil, false, err
	}
	if late {
		return entry, false, nil
	}
	if written {
		store.poke()
	}
	return entry, written, nil
}

// This Sidecar's plan logins (§30.6), over its connection store and its plan definitions, refused on an enclave and
// wherever the Sidecar cannot read whether it is one; or an error wrapping ErrComputeComponentUnavailable that says why
// there are none.
func (self *Sidecar) PlanStore() (*PlanStore, error) {
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return nil, err
	}
	return plans.planStore(self)
}
