//go:build !ios_extension && !sidecar_http

// The member's connections (DESIGN-COMPUTE §25.6's What EVS holds, Where, Write-back, Access tokens, Google on Android,
// Readers and Sealed rows; R-CONN-4, R-CONN-5, D-CONN-3, D-CONN-4, IC-20, I-7; Q-CONN-4 as QD-1272 answers it, Q-CONN-15
// as QD-1269 does; CONN-M13-04): one owner-bound secret repo per connection, created by the device that connects it,
// with no label or display name in the config repo, so other members' devices, tagged sidecars and other members'
// enclaves see one more secret repo id and nothing of the connection.
//
//   - List: the member's consented devices find their connections by reading connection.json in each of the member's
//     own secret repos in the verified state, where one stands (the same kind holds calendar links and the ACME key), at
//     most the seal's RepoScanMaxCount repos in id order, as its keeper scans them, and again while another of their
//     devices is making or deleting one, ListRepoWaitCount times. Read reads one repo's record for any
//     sidecar that reads the repo, a Team's audit reader among them, which opens no token.
//   - Save: a person, on their own device that is not read_only, after a sign-in (CONN-M13-05; Confirmed): a new repo,
//     the record and its credentials written in it create-only before any token is used, at most ConnectionMaxCount a
//     member, one label once. The definition is the newest verified policy's under its id, read here, else none is
//     connectable (Q-CONN-1); or a person's own, on a desktop (CO-41). The token is sealed to this device under its
//     client's entry, the platform a per_platform definition binds it to (desktop or ios) or any for a per_client one;
//     a Google connection an Android phone makes has none (§25.6's Google on Android).
//   - WriteToken: a new refresh token as its entry's next generation (§25.6's Write-back): for a strict definition only
//     while the record's refresh still names the attempt it answers (§25.7), its answer clearing it; for a rotating one,
//     whose old tokens stay valid (Microsoft), only once the stored token is RotatingWriteBackAge old, so an hour of
//     refreshes shows storage no write; for a none one whenever a refresh brings one; and a sign-in's (connecting again,
//     adding a feature, Use on this device) at once, ending any refresh attempt on its entry. Every write lands only
//     while the entry holds the generation the caller read, and one that finds a newer generation keeps that one: the
//     caller drops its own token unused. The token is sealed anew for this device and every device that held an entry.
//   - Update: any other change of the record (its state, the refresh attempt, features, the exit, the generic switch),
//     never its tokens or client secret, which only WriteToken and Save write.
//   - DropTokens: the token entries a Replace ended at their provider, each only at the generation it ended (§25.7's A
//     lost device as QD-1659 amends it), so their platforms' devices make the connection usable again.
//   - Open: this device's token and the client secret opened for one refresh and its calls, the caller clearing them;
//     an entry sealed to an older ReaderKey of this device re-sealed and written back as it opens (§25.6).
//   - KeepExit: the egress's conditional write of the connection's exit (§25.8, ServiceEgressSessionArgs.KeepExit).
//
// A plan's login (plan_login.go, §30.6) is a connection of kind plan in this store: List, Save, Open, WriteToken and
// KeepExit serve services alone and pass a plan's login over or refuse it, so it is never in connections_list and counts
// toward no member's ConnectionMaxCount; the plan store (plan_store.go) reads and writes it through the store's own
// read, change, write and open.
//
// A service's access tokens are never written (Q-CONN-4): nothing here takes one, and a service's record holding one
// is refused (Connection.checkSealed). Every write is held to the version this device
// read (EvsPathWrite.IfVersion, an EXACT_HEAD push; DESIGN §11.7, §11.8): a new connection's is create-only, and a write
// that lost to another device's reads connection.json again and decides again, up to ConnectionWriteRetryCount times.
// connection.json is versionless, so a network whose evs does not take versionless files yet saves no connection.
//
// A credential reaches no error, log line or event here, and testHookSecret sees it at each seal and open. While a call
// holds a connection opened, from Open until its Clear, its credentials are in the daemon's secret matcher
// (ComputeCustodySource, §2.5, CONTRACTS C-41), so no tool result of the call carries one. Barriers:
// oauth_connection.write.before and .after around each conditional write, keyed by the repo's id. Safe for concurrent
// use: saveLock makes one Save at a time on this device, so the member's count and the label are judged once, held
// across its I/O; openedLock guards the opened connections, never across I/O; other calls take no lock, each write
// held to the version it read. Order: saveLock, then openedLock.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The component's name (compute_sidecar.go).
const connectionComponentName = "connections"

var (
	// A connection made without the person's confirmed act on /dev/tty or in an app's UI (§25.5's Who).
	ErrConnectionUnconfirmed = errors.New("a connection is made only by its person's confirmed act")
	// A new connection past the member's ConnectionMaxCount.
	ErrConnectionMaxCount = errors.New("the member keeps the most connections a member may")
	// A new connection under a label another of the member's connections has.
	ErrConnectionLabelTaken = errors.New("another of the member's connections has that label")
	// No connection stands in that repo.
	ErrConnectionNotFound = errors.New("no such connection")
	// A sidecar that may not keep the member's connections: a tagged sidecar, another member's device, a device not
	// consented, or, for a change, a read_only one.
	ErrConnectionRefused = errors.New("not a device of the member that keeps connections")
	// The connection's service is no definition this device may use: the newest verified policy lists none under its
	// id, or a person's own definition off a desktop.
	ErrConnectionService = errors.New("no definition this device may use")
)

// What the store reads and writes of the member's repos in evs: the keeper's store, and the creation and deletion of a
// connection's repo. A test fakes it. Safe for concurrent use.
type connectionRepos interface {
	deviceSealStore
	// A new owner-bound secret repo of memberId's, with no label or display name; confirmed is the person's
	// confirmation of the act that makes it.
	createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error)
	// Deletes repoId now (DESIGN §11.12).
	deleteRepo(ctx context.Context, repoId Id) error
}

// What builds a ConnectionStore.
type connectionStoreArgs struct {
	// The seal the keeper keeps with, which seals and opens each connection's credentials.
	Sealer *DeviceSealer
	Repos  connectionRepos
	// The services a connection may be made under (Sidecar.ServiceDefinitions): nil lists none.
	Definitions ServiceDefinitionSource
	// Nil reads the defaults.
	Settings *OauthSettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// Asks the keeper for a sync soon, after a write, so a device that asks for its entry is answered; nil for none.
	Poke func()
}

// The member's connections on one device: see the file header.
type ConnectionStore struct {
	sealer      *DeviceSealer
	repos       connectionRepos
	definitions ServiceDefinitionSource
	settings    *OauthSettings
	clock       Clock
	log         Logger
	poke        func()

	// one Save at a time on this device, held across its I/O
	saveLock sync.Mutex

	// the connections opened and not yet cleared, whose credentials the matcher holds
	openedLock sync.Mutex
	opened     map[*ConnectionOpened]bool
	// the runs that hold a value the person saved (human_input_saved.go)
	savedUses *humanSavedUses
	// removes the store's registration with its Sidecar's matcher; nil for none
	unregisterCustody func()
}

// A store over args.
func newConnectionStore(args *connectionStoreArgs) (*ConnectionStore, error) {
	if args == nil || args.Sealer == nil || args.Repos == nil {
		return nil, errors.New("connections: a sealer and a store")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	if settings.Seal == nil {
		return nil, errors.New("connections: settings without the seal's")
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	poke := args.Poke
	if poke == nil {
		poke = func() {}
	}
	return &ConnectionStore{
		sealer:      args.Sealer,
		repos:       args.Repos,
		definitions: args.Definitions,
		settings:    settings,
		clock:       clockOrReal(args.Clock),
		log:         log,
		poke:        poke,
		opened:      map[*ConnectionOpened]bool{},
		savedUses:   newHumanSavedUses(),
	}, nil
}

// See ComputeCustodySource: a copy of each credential a call holds opened now, none where none is.
func (self *ConnectionStore) CustodyCredentials(ctx context.Context) ([][]byte, error) {
	self.openedLock.Lock()
	defer self.openedLock.Unlock()
	credentials := [][]byte{}
	for opened := range self.opened {
		for _, credential := range [][]byte{opened.refreshToken, opened.clientSecret, opened.accessToken, opened.hostId} {
			if 0 < len(credential) {
				credentials = append(credentials, slices.Clone(credential))
			}
		}
	}
	return credentials, nil
}

// Ends the store's registration with its Sidecar's matcher, as the Sidecar ends.
func (self *ConnectionStore) close() {
	if self.unregisterCustody != nil {
		self.unregisterCustody()
	}
}

// One connection as the store found it: its repo id, which names it for good, the record and the path version read.
type ConnectionEntry struct {
	RepoId     Id
	Connection *Connection
	Version    uint64
	// The verified head that served this version.
	head evsSecretWriteHead
}

// This device as a keeper of its member's connections: a consented device of the member its admission names, and for
// a change one that is not read_only.
func (self *ConnectionStore) member(change bool) (*deviceSealSelf, Id, error) {
	return self.memberBy(self.sealer, change)
}

// member, by the host of sealer, which one kind of record may have for itself.
func (self *ConnectionStore) memberBy(sealer *DeviceSealer, change bool) (*deviceSealSelf, Id, error) {
	me, err := sealer.host.self()
	if err != nil {
		return nil, Id{}, err
	}
	if me.MemberId == nil {
		return nil, Id{}, ErrConnectionRefused
	}
	consented, err := sealer.host.consented(me.SidecarId, *me.MemberId)
	if err != nil {
		return nil, Id{}, err
	}
	if !consented || (change && me.ReadOnly) {
		return nil, Id{}, ErrConnectionRefused
	}
	return me, *me.MemberId, nil
}

// Refuses repoId unless it is an owner-bound secret repo of memberId's that stands: a connection this device opens or
// writes is its own member's, never one a Team's audit reader holds of another member.
func (self *ConnectionStore) ownRepo(repoId Id, memberId Id) error {
	repo, err := self.sealer.host.repo(repoId)
	if err != nil {
		return err
	}
	if repo == nil || repo.Kind != protocol.RepoKind_REPO_KIND_SECRET || repo.OwnerMemberId == nil ||
		*repo.OwnerMemberId != memberId || repo.Deleted {
		return ErrConnectionRefused
	}
	return nil
}

// The member's connections of services, sorted by label, then by when each was connected, the newest first: see the
// file header. A repo that holds no connection.json is passed over, as is one that does not hold to the format or the
// settings, which no tool may use, and a plan's login, which the plan store lists.
func (self *ConnectionStore) List(ctx context.Context) ([]*ConnectionEntry, error) {
	_, memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	return self.listServices(ctx, memberId)
}

// The member's connections of services in list's order, read again while one of the repos is still settling
// (connectionRepoUnsettled), ListRepoWaitCount times: another of the person's devices makes or deletes a secret repo of
// any kind at that moment, and it must cost neither a sign-in, whose token is lost when its save fails, nor the call of
// a tool that looks for its connection.
func (self *ConnectionStore) listServices(ctx context.Context, memberId Id) ([]*ConnectionEntry, error) {
	return listSettledRepos(ctx, self.clock, self.settings.ListRepoWait, self.settings.ListRepoWaitCount, func() ([]*ConnectionEntry, error) {
		return self.listKind(ctx, memberId, ConnectionKindService)
	})
}

// list for what a person does or is shown, read again as listServices is: a repo that another of their devices makes or
// deletes at that moment is no answer about their connections.
func (self *ConnectionStore) listSettled(ctx context.Context, memberId Id) ([]*ConnectionEntry, error) {
	return listSettledRepos(ctx, self.clock, self.settings.ListRepoWait, self.settings.ListRepoWaitCount, func() ([]*ConnectionEntry, error) {
		return self.list(ctx, memberId)
	})
}

// The connections of kind among memberId's secret repos, in list's order.
func (self *ConnectionStore) listKind(ctx context.Context, memberId Id, kind ConnectionKind) ([]*ConnectionEntry, error) {
	entries, err := self.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(entry *ConnectionEntry) bool { return entry.Connection.Kind != kind }), nil
}

// The connections of memberId's secret repos, of every kind.
func (self *ConnectionStore) list(ctx context.Context, memberId Id) ([]*ConnectionEntry, error) {
	repoIds, err := self.repos.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	repoIds = repoIds[:min(len(repoIds), max(0, self.settings.Seal.RepoScanMaxCount))]
	entries := []*ConnectionEntry{}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := self.read(ctx, repoId)
		if errors.Is(err, ErrConnectionInvalid) || errors.Is(err, errConnectionFormat) {
			if self.log.V(1).Enabled() {
				self.log.Infof("[connections]the connection in %s is passed over: %v", repoId, err)
			}
			continue
		}
		if connectionRepoHoldsNone(err) {
			// another device is making or deleting it this moment, or stopped halfway: no other connection waits on it
			if self.log.V(1).Enabled() {
				self.log.Infof("[connections]%s holds no connection: %v", repoId, err)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if entry != nil {
			entries = append(entries, entry)
		}
	}
	slices.SortFunc(entries, func(a *ConnectionEntry, b *ConnectionEntry) int {
		return cmp.Or(
			cmp.Compare(a.Connection.Label, b.Connection.Label),
			cmp.Compare(b.Connection.Saved.ConnectedAtMs, a.Connection.Saved.ConnectedAtMs),
			b.RepoId.Cmp(a.RepoId),
		)
	})
	return entries, nil
}

// Whether a read's error says that its repo can hold no connection: gkm holds no group for it, so nothing was ever sealed
// to it, evs answers that it is deleted, the device that filed it was removed before it was placed, or evs refused its id
// as another creator's, whose placement never changes hands. A repo of the first two kinds stands in the state from its
// RepoCreate until its group forms, and from its deletion until this device reads the RepoDelete; one of the others
// stands there until somebody deletes it.
func connectionRepoHoldsNone(err error) bool {
	return errors.Is(err, errGkmGroupUnformed) || errors.Is(err, errDeviceSealRepoAbandoned) || IsEvsRepoPlaced(err) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING)
}

// Whether a read's error is one that another device's work on the repo passes through: a RepoCreate that this device's
// config client has published and not yet handed to its key client (ConfigClient.publish saves the log between the two),
// a group whose first generation has not reached this device, a repo that evs has not activated, or a scope that api no
// longer gives, or does not give yet. A repo may also stay so, and one that does may hold a connection, so a caller
// waits only for a time.
func connectionRepoUnsettled(err error) bool {
	return errors.Is(err, ErrGkmNoRepo) || errors.Is(err, ErrGkmKeyMissing) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING) ||
		(errors.Is(err, errEvsNoServiceToken) || errors.Is(err, errGkmNoServiceToken)) && sidecarServiceTokenRefusalOf(err).scopeRefused
}

// What list reads of a person's secret repos, listed again while its error says that one of them is still settling
// (connectionRepoUnsettled): waitCount times at most, wait apart. A repo that stays so may hold what the caller looks
// for, so its error is then the caller's.
func listSettledRepos[T any](ctx context.Context, clock Clock, wait time.Duration, waitCount int, list func() ([]T, error)) ([]T, error) {
	for waited := 0; ; waited += 1 {
		entries, err := list()
		if err == nil || !connectionRepoUnsettled(err) || waitCount <= waited {
			return entries, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-clock.After(wait):
		}
	}
}

// The connection repoId holds, read and checked; nil where no connection.json stands.
func (self *ConnectionStore) read(ctx context.Context, repoId Id) (*ConnectionEntry, error) {
	file, err := self.repos.readFile(ctx, repoId, connectionFileName, self.settings.Seal.RecordMaxByteCount)
	if errors.Is(err, errDeviceSealFormat) {
		return nil, fmt.Errorf("%w: connection.json is longer than %d bytes", ErrConnectionInvalid, self.settings.Seal.RecordMaxByteCount)
	}
	if err != nil {
		return nil, err
	}
	if file == nil {
		return nil, nil
	}
	connection, err := parseConnectionRecord(file.Content)
	if err != nil {
		return nil, err
	}
	if err := connection.check(self.settings); err != nil {
		return nil, err
	}
	return &ConnectionEntry{RepoId: repoId, Connection: connection, Version: file.Version, head: file.head}, nil
}

// The connection repoId holds, for any sidecar that reads the repo: the member's devices, and a Team's audit reader,
// which reads the record, its service, account, features and scopes, and opens no token. ErrConnectionNotFound where
// none stands.
func (self *ConnectionStore) Read(ctx context.Context, repoId Id) (*ConnectionEntry, error) {
	entry, err := self.read(ctx, repoId)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, ErrConnectionNotFound
	}
	return entry, nil
}

// The definition connection was made under as it reads now (§25.4, D-CONN-1): a person's own from its record; a
// policy's, the newest verified policy's under its id, which only narrows the connection (ServiceDefinition.Narrow).
// ErrConnectionService where the policy lists it no more, or no policy is verified.
func (self *ConnectionStore) Definition(connection *Connection) (*ServiceDefinition, error) {
	if connection == nil || connection.Service == nil {
		return nil, ErrConnectionService
	}
	if connection.Kind != ConnectionKindService {
		// a plan's login is made under the policy's plans line, never a service's definition
		return nil, fmt.Errorf("%w: a plan's login is no service's connection", ErrConnectionService)
	}
	if connection.Service.Id == ServiceCustomId {
		definition, err := ParseServiceOwnDefinition(connection.Service.Definition, self.settings)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrConnectionService, err)
		}
		return definition, nil
	}
	definition, _, err := self.policyDefinition(connection.Service.Id)
	return definition, err
}

// The newest verified policy's definition of id and the policy's version: ErrConnectionService where it lists none.
func (self *ConnectionStore) policyDefinition(id string) (*ServiceDefinition, uint64, error) {
	if self.definitions == nil {
		return nil, 0, fmt.Errorf("%w: no policy lists a service on this device", ErrConnectionService)
	}
	definitions, err := self.definitions.ServiceDefinitions()
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrConnectionService, err)
	}
	definition := definitions.Get(id)
	if definition == nil {
		return nil, 0, fmt.Errorf("%w: the newest verified policy lists no such service", ErrConnectionService)
	}
	return definition, definitions.PolicyVersion, nil
}

// What a person's sign-in saves as a new connection (§25.5's Saved): the fields as CONN-M13-05's flow found them, the
// ID token's checks done.
type ConnectionSaveArgs struct {
	// The person confirmed the act on /dev/tty or in an app's UI. False is refused.
	Confirmed bool
	// The member the sign-in began for. Another by the time it is saved is refused with ErrSidecarOtherMember: the
	// device was signed in again meanwhile, and the account is the first one's. Nil holds it to none.
	MemberId *Id
	Label    string
	// The service: a policy's definition by its id, which the newest verified policy must list now; or a person's own
	// definition (ServiceDefinitionDiscover) in its place, on a desktop alone.
	ServiceId     string
	OwnDefinition *ServiceDefinition
	// The issuer the ID token named, and the endpoints used.
	Iss       string
	Endpoints *ServiceEndpoints
	Account   *ConnectionAccount
	Subject   string
	// The features the person chose, each named by the definition.
	Features []string
	// The scopes the token response granted.
	Scopes []string
	// The API hosts shown at connect, each the definition's; nil takes every one the definition lists.
	ApiHosts []string
	// The refresh token the code exchange returned, read here and never kept: the caller clears it after. Nil only for
	// a Google connection an Android phone makes, which Google issues none.
	RefreshToken []byte
	// A person's own client's secret, read here and never kept; nil for none. A policy's definition takes none.
	ClientSecret []byte
	// auto, or direct; empty takes the definition's own default (§25.4's egress).
	Egress AclComputeEgress
	// Under auto, the exit the code exchange kept (ServiceEgressSession.Exit); nil for none.
	Exit *ServiceExit
	// Keeps service_call off the connection; it is on by default (§25.9's Policy row).
	GenericOff bool
	// On ur.io's page: a sign-in that the person confirmed there (ConnectFlow.confirmOnPage), without which a page saves none.
	pageConfirmed bool
}

// The connection args make and the definition it is made under, before its repo and save are set, and the values its
// credentials seal, copies the caller of draft clears.
func (self *ConnectionStore) draft(args *ConnectionSaveArgs, me *deviceSealSelf) (*Connection, *ServiceDefinition, []byte, []byte, error) {
	refuse := func(format string, values ...any) error {
		return fmt.Errorf("%w: %s", ErrConnectionInvalid, fmt.Sprintf(format, values...))
	}
	var definition *ServiceDefinition
	service := &ConnectionService{}
	switch {
	case args.OwnDefinition != nil && args.ServiceId == "":
		if !args.OwnDefinition.Own() {
			return nil, nil, nil, nil, refuse("an own definition with a policy's id")
		}
		if me.Platform != DeviceSealPlatformDesktop {
			// a person's own definitions are made on desktops (CO-41's answer to Q-CONN-2)
			return nil, nil, nil, nil, fmt.Errorf("%w: a person's own definition off a desktop", ErrConnectionService)
		}
		raw, err := args.OwnDefinition.Json()
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if definition, err = ParseServiceOwnDefinition(raw, self.settings); err != nil {
			return nil, nil, nil, nil, err
		}
		service.Id, service.Definition = ServiceCustomId, raw
	case args.OwnDefinition == nil && args.ServiceId != "" && args.ServiceId != ServiceCustomId:
		policyDefinition, policyVersion, err := self.policyDefinition(args.ServiceId)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		definition = policyDefinition
		service.Id, service.PolicyVersion = definition.Id, policyVersion
	default:
		return nil, nil, nil, nil, refuse("a service by id or a person's own definition, one of them")
	}
	for _, feature := range args.Features {
		if definition.Feature(feature) == nil {
			return nil, nil, nil, nil, refuse("a feature the definition does not name")
		}
	}
	apiHosts := slices.Clone(args.ApiHosts)
	if apiHosts == nil {
		apiHosts = slices.Clone(definition.ApiHosts.Hosts)
	}
	for _, host := range apiHosts {
		if !slices.Contains(definition.ApiHosts.Hosts, host) {
			return nil, nil, nil, nil, refuse("an API host the definition does not list")
		}
	}
	egress := args.Egress
	if egress == "" {
		egress = definition.Egress
	}
	connection := &Connection{
		Format:   connectionFormat,
		Label:    args.Label,
		Service:  service,
		Issuer:   &ConnectionIssuer{Iss: args.Iss},
		Subject:  args.Subject,
		Features: connectionFeatures(definition, args.Features, args.Scopes),
		Scopes:   slices.Clone(args.Scopes),
		ApiHosts: apiHosts,
		Tokens:   []*ConnectionTokenEntry{},
		Egress:   egress,
		Generic:  !args.GenericOff,
		State:    ConnectionStateActive,
	}
	if args.Endpoints != nil {
		endpoints := *args.Endpoints
		connection.Issuer.Endpoints = &endpoints
	}
	if args.Account != nil {
		account := *args.Account
		connection.Account = &account
	}
	if egress == AclComputeEgressAuto && args.Exit != nil {
		connection.Exit = args.Exit.clone()
	}
	client := connectionClientFor(definition, me.Platform)
	if client == nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: the definition has no client for this device's platform", ErrConnectionService)
	}
	platform := connectionTokenPlatform(definition, client)
	switch {
	case platform == "" && len(args.RefreshToken) != 0:
		return nil, nil, nil, nil, refuse("a refresh token from a client that keeps none")
	case platform != "" && len(args.RefreshToken) == 0:
		// every credential the connection holds is written before its first use (CO-37, IC-20): a connection with
		// none is a Google connection an Android phone made alone
		return nil, nil, nil, nil, refuse("a connection without its refresh token")
	case 0 < len(args.ClientSecret) && !definition.Own():
		return nil, nil, nil, nil, refuse("a client secret for a policy's client")
	}
	var token []byte
	if platform != "" {
		token = slices.Clone(args.RefreshToken)
		connection.Tokens = append(connection.Tokens, &ConnectionTokenEntry{
			Platform:     platform,
			ClientId:     client.ClientId,
			RefreshToken: &DeviceSealedSecret{Purpose: ConnectionRefreshTokenPurpose(client.ClientId), Platform: platform},
			Generation:   1,
			Scopes:       slices.Clone(args.Scopes),
		})
	}
	var clientSecret []byte
	if 0 < len(args.ClientSecret) {
		clientSecret = slices.Clone(args.ClientSecret)
		connection.ClientSecret = &DeviceSealedSecret{Purpose: ConnectionClientSecretPurpose(client.ClientId), Platform: DeviceSealPlatformAny}
	}
	return connection, definition, token, clientSecret, nil
}

// Saves a new connection: see the file header. The saved entry, as read back once written, before which the caller
// uses none of its tokens.
func (self *ConnectionStore) Save(ctx context.Context, args *ConnectionSaveArgs) (*ConnectionEntry, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrConnectionUnconfirmed
	}
	me, memberId, err := self.member(true)
	if err != nil {
		return nil, err
	}
	if args.MemberId != nil && *args.MemberId != memberId {
		return nil, ErrSidecarOtherMember
	}
	if me.Platform == DeviceSealPlatformPage && !args.pageConfirmed {
		return nil, ErrConnectionRefused
	}
	if !ConnectionLabelValid(args.Label, self.settings) {
		return nil, fmt.Errorf("%w: a label outside [a-z0-9][a-z0-9-]{0,%d}", ErrConnectionInvalid, max(0, self.settings.LabelMaxByteCount-1))
	}
	draft, _, token, clientSecret, err := self.draft(args, me)
	if err != nil {
		return nil, err
	}
	defer clear(token)
	defer clear(clientSecret)
	for _, value := range [][]byte{token, clientSecret} {
		if 0 < len(value) {
			testHookSecret(connectionCredentialSecretKind, value)
		}
	}

	self.saveLock.Lock()
	defer self.saveLock.Unlock()
	// a plan's login counts toward no member's connections, and its label is the plan's (§30.6)
	entries, err := self.listServices(ctx, memberId)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(entries, func(entry *ConnectionEntry) bool { return entry.Connection.Label == draft.Label }) {
		return nil, ErrConnectionLabelTaken
	}
	if max(0, self.settings.ConnectionMaxCount) <= len(entries) {
		return nil, ErrConnectionMaxCount
	}
	if err := ctx.Err(); err != nil {
		// the person left, and nothing was made
		return nil, err
	}
	// The repo and its file are one save. The person may leave from here on, or their app's connection end, and it is
	// finished, or undone: never a repo without its file.
	saveCtx, end := self.saveContext(ctx)
	defer end()
	repoId, err := self.repos.createRepo(saveCtx, memberId, args.Confirmed)
	if err != nil {
		return nil, err
	}
	entry, err := func() (*ConnectionEntry, error) {
		ctx := saveCtx
		connection := draft.Clone()
		now := self.clock.Now().UnixMilli()
		connection.Saved = &ConnectionSaved{ConnectedBy: me.SidecarId, ConnectedAtMs: now, WrittenBy: me.SidecarId, WrittenAtMs: now}
		if 0 < len(connection.Tokens) {
			connection.Tokens[0].IssuedMs = now
			if err := connection.Tokens[0].RefreshToken.Seal(ctx, self.sealer, repoId, token); err != nil {
				return nil, err
			}
		}
		if connection.ClientSecret != nil {
			if err := connection.ClientSecret.Seal(ctx, self.sealer, repoId, clientSecret); err != nil {
				return nil, err
			}
		}
		if err := self.write(ctx, repoId, connection, nil); err != nil {
			return nil, err
		}
		entry, err := self.read(ctx, repoId)
		if err == nil && entry == nil {
			err = fmt.Errorf("%w: connection.json was not there to read back", ErrConnectionNotFound)
		}
		return entry, err
	}()
	if err != nil {
		// a bound of its own: the save's may be what ended it
		undoCtx, end := self.saveContext(ctx)
		defer end()
		if deleteErr := self.repos.deleteRepo(undoCtx, repoId); deleteErr != nil {
			self.log.Warningf("[connections]a connection's repo %s left without its file was not deleted: %s", repoId, deleteErr)
		}
		return nil, err
	}
	self.poke()
	return entry, nil
}

// A context for a write that is finished once it began: ctx's values, ended by SaveTimeout or the returned function, and
// not by ctx.
func (self *ConnectionStore) saveContext(ctx context.Context) (context.Context, func()) {
	saveCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := self.clock.AfterFunc(self.settings.SaveTimeout, cancel)
	return saveCtx, func() {
		stop()
		cancel()
	}
}

// Writes connection.json after checking its format and settings. Creation has no existing head and uses
// a create-only path version of zero. A rewrite keeps both the version and the verified head it read.
func (self *ConnectionStore) write(ctx context.Context, repoId Id, connection *Connection, previous *ConnectionEntry) error {
	if err := connection.check(self.settings); err != nil {
		return err
	}
	content, err := connection.Marshal()
	if err != nil {
		return err
	}
	if self.settings.Seal.RecordMaxByteCount < len(content) {
		return fmt.Errorf("%w: connection.json would pass %d bytes", ErrConnectionInvalid, self.settings.Seal.RecordMaxByteCount)
	}
	write := &deviceSealWrite{Path: connectionFileName, Content: content, Versionless: true}
	var head *evsSecretWriteHead
	if previous != nil {
		write.IfVersion = previous.Version
		head = &previous.head
	}
	testHookBarrier("oauth_connection.write.before", repoId.String())
	err = self.repos.write(ctx, repoId, []*deviceSealWrite{write}, head)
	testHookBarrier("oauth_connection.write.after", repoId.String())
	return err
}

// Reads repoId's connection and decides on it, writing what decide answers held to the version read, the save's
// writing device and time set; nil writes nothing. A write that lost to another device's reads again and decides again,
// up to ConnectionWriteRetryCount times. ErrConnectionNotFound where no connection stands there. The entry as it stands
// after, read back where written, and whether it was written.
func (self *ConnectionStore) change(ctx context.Context, repoId Id, me *deviceSealSelf, decide func(entry *ConnectionEntry, connection *Connection) (*Connection, error)) (*ConnectionEntry, bool, error) {
	if me.MemberId == nil {
		return nil, false, ErrConnectionRefused
	}
	if err := self.ownRepo(repoId, *me.MemberId); err != nil {
		return nil, false, err
	}
	conflicts := 0
	for {
		entry, err := self.read(ctx, repoId)
		if err != nil {
			return nil, false, err
		}
		if entry == nil {
			return nil, false, ErrConnectionNotFound
		}
		next, err := decide(entry, entry.Connection.Clone())
		if err != nil {
			return entry, false, err
		}
		if next == nil {
			return entry, false, nil
		}
		next.Saved = &ConnectionSaved{
			ConnectedBy: entry.Connection.Saved.ConnectedBy, ConnectedAtMs: entry.Connection.Saved.ConnectedAtMs,
			WrittenBy: me.SidecarId, WrittenAtMs: self.clock.Now().UnixMilli(),
		}
		err = self.write(ctx, repoId, next, entry)
		if errors.Is(err, errDeviceSealConflict) {
			conflicts += 1
			if max(0, self.settings.ConnectionWriteRetryCount) < conflicts {
				return entry, false, err
			}
			continue
		}
		if err != nil {
			return entry, false, err
		}
		written, err := self.read(ctx, repoId)
		if err == nil && written == nil {
			err = ErrConnectionNotFound
		}
		return written, err == nil, err
	}
}

// The sealed values of connection as JSON, which Update holds unchanged: a plan's access token among them, which only
// a plan's renewal or sign-in writes (plan_store.go).
func connectionCredentialsJson(connection *Connection) ([]byte, error) {
	var accessToken *DeviceSealedSecret
	if connection.Plan != nil {
		accessToken = connection.Plan.AccessToken
	}
	return json.Marshal(struct {
		Tokens       []*ConnectionTokenEntry `json:"tokens"`
		ClientSecret *DeviceSealedSecret     `json:"client_secret"`
		AccessToken  *DeviceSealedSecret     `json:"access_token"`
	}{Tokens: connection.Tokens, ClientSecret: connection.ClientSecret, AccessToken: accessToken})
}

// Changes repoId's connection by change, a copy of the record as read, held to the version read and applied again
// after a lost race (see the file header): its state, its refresh attempt (CONN-M13-06), its features, its exit, its
// egress, its generic switch. change answers nil to write nothing. A change of a token entry or the client secret is
// refused: those go through WriteToken. The entry as it stands after.
func (self *ConnectionStore) Update(ctx context.Context, repoId Id, change func(connection *Connection) (*Connection, error)) (*ConnectionEntry, error) {
	me, _, err := self.member(true)
	if err != nil {
		return nil, err
	}
	entry, _, err := self.change(ctx, repoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
		next, err := change(connection)
		if err != nil || next == nil {
			return nil, err
		}
		before, err := connectionCredentialsJson(entry.Connection)
		if err != nil {
			return nil, err
		}
		after, err := connectionCredentialsJson(next)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(before, after) {
			return nil, fmt.Errorf("%w: a change of a token or the client secret, which only WriteToken writes", ErrConnectionInvalid)
		}
		return next, nil
	})
	return entry, err
}

// Takes out of repoId's connection the token entries ended at their provider, by client id, each only while it still
// holds the generation ended (see the file header's DropTokens row), with a refresh attempt on one of them: an entry
// written anew since stays, its token never ended. The entry as it stands after.
func (self *ConnectionStore) DropTokens(ctx context.Context, repoId Id, ended map[string]uint64) (*ConnectionEntry, error) {
	me, _, err := self.member(true)
	if err != nil {
		return nil, err
	}
	entry, _, err := self.change(ctx, repoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
		dropped := func(token *ConnectionTokenEntry) bool {
			generation, found := ended[token.ClientId]
			return found && token.Generation == generation
		}
		if !slices.ContainsFunc(connection.Tokens, dropped) {
			return nil, nil
		}
		if refresh := connection.Refresh; refresh != nil {
			if token := connection.Token(refresh.ClientId); token != nil && dropped(token) {
				connection.Refresh = nil
			}
		}
		connection.Tokens = slices.DeleteFunc(connection.Tokens, dropped)
		return connection, nil
	})
	return entry, err
}

// How a token WriteToken writes came (§25.6, §25.7): identifiers.
type ConnectionTokenSource string

const (
	// A refresh's answer, under the definition's rotation.
	ConnectionTokenRefreshed ConnectionTokenSource = "refreshed"
	// A sign-in's: connecting again, adding a feature, or Use on this device's first token on a platform.
	ConnectionTokenSignedIn ConnectionTokenSource = "signed_in"
)

// What WriteToken writes.
type ConnectionWriteTokenArgs struct {
	RepoId Id
	// The entry, by the client the token was minted for.
	ClientId string
	// The entry's generation the caller read, and a refresh presented: 0 where no entry stood, Use on this device's
	// first token. The write lands only while the entry still holds it.
	Generation uint64
	Source     ConnectionTokenSource
	// A strict definition's refresh: the attempt this answer belongs to (ConnectionRefresh.AttemptId).
	AttemptId []byte
	// Read here and never kept: the caller clears it after.
	RefreshToken []byte
	// The scopes the answer granted to this token; nil keeps the entry's.
	Scopes []string
	// A sign-in's: the features the person has after it, each named by the definition, the record's scopes set to
	// Scopes; nil keeps the record's.
	Features []string
	// See ConnectionSaveArgs.
	pageConfirmed bool
}

// What WriteToken did: identifiers.
type ConnectionWriteTokenOutcome string

const (
	// Written as the entry's next generation.
	ConnectionTokenWritten ConnectionWriteTokenOutcome = "written"
	// A rotating definition's stored token younger than RotatingWriteBackAge: nothing written, the stored one still
	// valid at the provider.
	ConnectionTokenKept ConnectionWriteTokenOutcome = "kept"
	// The entry holds a newer generation another device wrote, which the caller uses: its own token is dropped unused.
	ConnectionTokenNewer ConnectionWriteTokenOutcome = "newer"
	// A strict refresh's answer whose attempt the record no longer names, the person having connected again: dropped
	// unused (§25.7).
	ConnectionTokenLate ConnectionWriteTokenOutcome = "late"
)

// What WriteToken answers: what it did, and the connection as it stands after.
type ConnectionWriteTokenResult struct {
	Outcome ConnectionWriteTokenOutcome
	Entry   *ConnectionEntry
	// The write made a rejected connection serve again.
	Restored bool
}

// Writes a new refresh token as its entry's next generation, or decides not to: see the file header's WriteToken row.
// The token is sealed for this device and again for every device that holds an entry of it, each to its newest
// ReaderKey; a device of a platform the entry does not serve writes none (ErrDeviceSealPlatform). Only once this
// answers ConnectionTokenWritten may the caller use the token's access token; any other outcome drops it.
func (self *ConnectionStore) WriteToken(ctx context.Context, args *ConnectionWriteTokenArgs) (*ConnectionWriteTokenResult, error) {
	if args == nil || args.ClientId == "" || len(args.RefreshToken) == 0 {
		return nil, fmt.Errorf("%w: a token write without its client or token", ErrConnectionInvalid)
	}
	if args.Source != ConnectionTokenRefreshed && args.Source != ConnectionTokenSignedIn {
		return nil, fmt.Errorf("%w: a token write from no source this build takes", ErrConnectionInvalid)
	}
	me, _, err := self.member(true)
	if err != nil {
		return nil, err
	}
	testHookSecret(connectionCredentialSecretKind, args.RefreshToken)
	outcome := ConnectionTokenWritten
	restored := false
	entry, written, err := self.change(ctx, args.RepoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
		rejected := connection.State == ConnectionStateRejected
		next, decided, err := self.nextToken(ctx, args, me, entry, connection)
		outcome = decided
		restored = rejected && next != nil && next.State == ConnectionStateActive
		return next, err
	})
	if err != nil {
		return nil, err
	}
	if written {
		self.poke()
	}
	return &ConnectionWriteTokenResult{Outcome: outcome, Entry: entry, Restored: written && restored}, nil
}

// connection with args' token as its entry's next generation, or nil and why not (WriteToken).
func (self *ConnectionStore) nextToken(ctx context.Context, args *ConnectionWriteTokenArgs, me *deviceSealSelf, entry *ConnectionEntry, connection *Connection) (*Connection, ConnectionWriteTokenOutcome, error) {
	if connection.State == ConnectionStateRemoved {
		return nil, "", ErrConnectionNotFound
	}
	definition, err := self.Definition(connection)
	if err != nil {
		return nil, "", err
	}
	standing := connection.Token(args.ClientId)
	if me.Platform == DeviceSealPlatformPage && !(args.Source == ConnectionTokenSignedIn && args.pageConfirmed && definition.Binding == ServiceBindingPerClient) &&
		(args.Source != ConnectionTokenRefreshed || standing == nil || !connection.pageServiceClient(definition)) {
		return nil, "", ErrConnectionRefused
	}
	standingGeneration := uint64(0)
	if standing != nil {
		standingGeneration = standing.Generation
	}
	if standingGeneration != args.Generation {
		if args.Source == ConnectionTokenRefreshed && definition.Rotation.Kind == ServiceRotationStrict {
			// the entry moved past the generation the attempt presented: the person connected again, and the answer is
			// late (§25.7)
			return nil, ConnectionTokenLate, nil
		}
		// another device wrote a newer generation since the caller read: the caller keeps that one
		return nil, ConnectionTokenNewer, nil
	}
	now := self.clock.Now()
	switch args.Source {
	case ConnectionTokenRefreshed:
		if standing == nil {
			return nil, "", fmt.Errorf("%w: a refresh's answer for an entry that does not stand", ErrConnectionInvalid)
		}
		switch definition.Rotation.Kind {
		case ServiceRotationStrict:
			refresh := connection.Refresh
			if refresh == nil || !bytes.Equal(refresh.AttemptId, args.AttemptId) || refresh.ClientId != args.ClientId ||
				refresh.Generation != args.Generation {
				return nil, ConnectionTokenLate, nil
			}
			connection.Refresh = nil
			if connection.State == ConnectionStateRejected && connection.Reason == ConnectionReasonRefreshLost {
				// the attempt's own answer came after all: it restores the connection (§25.7)
				connection.State, connection.Reason = ConnectionStateActive, ""
			}
		case ServiceRotationRotating:
			// a token issued later than now was written by a clock that ran ahead: kept until that date, it could end
			// at its service first, and with it the connection of every device that reads it
			if issued := time.UnixMilli(standing.IssuedMs); !now.Before(issued) && now.Before(issued.Add(self.settings.RotatingWriteBackAge)) {
				return nil, ConnectionTokenKept, nil
			}
		}
	case ConnectionTokenSignedIn:
		if args.Features != nil {
			if args.Scopes == nil {
				return nil, "", fmt.Errorf("%w: a sign-in's features without the scopes it granted", ErrConnectionInvalid)
			}
			for _, feature := range args.Features {
				if definition.Feature(feature) == nil {
					return nil, "", fmt.Errorf("%w: a feature the definition does not name", ErrConnectionInvalid)
				}
			}
			connection.Features = connectionFeatures(definition, args.Features, args.Scopes)
			connection.Scopes = slices.Clone(args.Scopes)
		}
		if refresh := connection.Refresh; refresh != nil && refresh.ClientId == args.ClientId {
			// connecting again ends the attempt: its late answer is dropped (§25.7)
			connection.Refresh = nil
		}
		connection.State, connection.Reason = ConnectionStateActive, ""
	}
	if standing == nil {
		client := slices.IndexFunc(definition.Clients, func(client *ServiceDefinitionClient) bool { return client.ClientId == args.ClientId })
		if client < 0 {
			return nil, "", fmt.Errorf("%w: a token of a client the definition does not name", ErrConnectionService)
		}
		platform := connectionTokenPlatform(definition, definition.Clients[client])
		if platform == "" {
			return nil, "", fmt.Errorf("%w: a token of a client that keeps none", ErrConnectionInvalid)
		}
		standing = &ConnectionTokenEntry{
			Platform:     platform,
			ClientId:     args.ClientId,
			RefreshToken: &DeviceSealedSecret{Purpose: ConnectionRefreshTokenPurpose(args.ClientId), Platform: platform},
			Scopes:       []string{},
		}
		if platform == DeviceSealPlatformAny && args.Source == ConnectionTokenSignedIn {
			connection.takeOver(standing)
		}
		connection.Tokens = append(connection.Tokens, standing)
	}
	// its holders are sealed anew, each to the ReaderKey gkm serves it now
	if err := standing.RefreshToken.Seal(ctx, self.sealer, entry.RepoId, args.RefreshToken); err != nil {
		return nil, "", err
	}
	standing.Generation = args.Generation + 1
	standing.IssuedMs = now.UnixMilli()
	if args.Scopes != nil {
		standing.Scopes = slices.Clone(args.Scopes)
	}
	return connection, ConnectionTokenWritten, nil
}

// Puts entry, a sign-in's with another client of the definition, in the place of the one that every device used: ur.io's
// page signs in with a client of its own. Whoever held the former value is sealed the new one, and an attempt to refresh
// the former one ends with it. As when the same client signs in again, that value is dropped and not revoked.
func (self *Connection) takeOver(entry *ConnectionTokenEntry) {
	index := slices.IndexFunc(self.Tokens, func(other *ConnectionTokenEntry) bool { return other.Platform == DeviceSealPlatformAny })
	if index < 0 {
		return
	}
	former := self.Tokens[index]
	entry.RefreshToken.Entries = slices.Clone(former.RefreshToken.Entries)
	self.Tokens = slices.Delete(self.Tokens, index, index+1)
	if self.Refresh != nil && self.Refresh.ClientId == former.ClientId {
		self.Refresh = nil
	}
}

// A connection opened for one refresh and its calls (§25.6's Readers): the record, the entry this device refreshes
// with, and its credentials, which the caller clears once done. They reach no agent's context, tool result, record
// entry, approval, error or log. Not safe for concurrent use.
type ConnectionOpened struct {
	RepoId     Id
	Version    uint64
	Connection *Connection
	// The entry a device of this platform refreshes with; nil where none serves it, as on an Android phone for a
	// Google connection, whose tokens come from AuthorizationClient (§25.6), or on a platform the connection has not
	// been made usable on (Use on this device).
	Entry        *ConnectionTokenEntry
	refreshToken []byte
	clientSecret []byte
	// a plan's alone: the shared access token, and this device's host id as the record keeps it (§30.6)
	accessToken []byte
	hostId      []byte
	// the store whose matcher source holds the credentials until Clear; nil once cleared or for none opened
	store *ConnectionStore
}

// The entry's refresh token; nil where no entry serves this device.
func (self *ConnectionOpened) RefreshToken() []byte {
	return self.refreshToken
}

// A person's own client's secret; nil for none.
func (self *ConnectionOpened) ClientSecret() []byte {
	return self.clientSecret
}

// Zeroes the credentials and takes them out of the matcher; the opened connection holds none after.
func (self *ConnectionOpened) Clear() {
	if store := self.store; store != nil {
		func() {
			store.openedLock.Lock()
			defer store.openedLock.Unlock()
			delete(store.opened, self)
		}()
		self.store = nil
	}
	clear(self.refreshToken)
	clear(self.clientSecret)
	clear(self.accessToken)
	clear(self.hostId)
	self.refreshToken, self.clientSecret, self.accessToken, self.hostId = nil, nil, nil, nil
}

// repoId's connection with this device's credentials opened for one refresh and its calls: see ConnectionOpened.
// Where an entry was sealed to an older ReaderKey of this device, the re-sealed one is written back, held to the
// version read, and a write that does not land is the keeper's again at its next sync. A device with an entry of its
// platform but none sealed to it gets ErrDeviceSealNoEntry, and the keeper is poked, so it asks for one. A removed
// connection opens nothing, nor does a plan's login, which the plan store opens.
func (self *ConnectionStore) Open(ctx context.Context, repoId Id) (*ConnectionOpened, error) {
	return self.open(ctx, repoId, ConnectionKindService)
}

// repoId's connection of kind opened as Open does; for a plan's login, its access token and this device's host id
// with it.
func (self *ConnectionStore) open(ctx context.Context, repoId Id, kind ConnectionKind) (*ConnectionOpened, error) {
	me, memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	if err := self.ownRepo(repoId, memberId); err != nil {
		return nil, err
	}
	entry, err := self.read(ctx, repoId)
	if err != nil {
		return nil, err
	}
	if entry == nil || entry.Connection.State == ConnectionStateRemoved || entry.Connection.Kind != kind {
		return nil, ErrConnectionNotFound
	}
	connection := entry.Connection.Clone()
	if me.Platform == DeviceSealPlatformPage && kind == ConnectionKindService {
		definition, err := self.Definition(connection)
		if err != nil || !connection.pageServiceClient(definition) {
			return nil, ErrConnectionRefused
		}
	}
	opened := &ConnectionOpened{RepoId: repoId, Version: entry.Version, Connection: connection, Entry: connection.TokenFor(me.Platform)}
	// each value opened, or nil where none is sealed: the entry's refresh token, then the client secret
	resealed := false
	open := func(secret *DeviceSealedSecret) ([]byte, error) {
		if secret == nil {
			return nil, nil
		}
		value, resealedOne, err := secret.Open(ctx, self.sealer, repoId)
		if errors.Is(err, ErrDeviceSealNoEntry) {
			self.poke()
		}
		if err != nil {
			return nil, err
		}
		testHookSecret(connectionCredentialSecretKind, value)
		resealed = resealed || resealedOne
		return value, nil
	}
	if opened.Entry != nil {
		if opened.refreshToken, err = open(opened.Entry.RefreshToken); err != nil {
			return nil, err
		}
	}
	if opened.clientSecret, err = open(connection.ClientSecret); err != nil {
		clear(opened.refreshToken)
		return nil, err
	}
	if connection.Plan != nil {
		if opened.accessToken, err = open(connection.Plan.AccessToken); err != nil {
			clear(opened.refreshToken)
			clear(opened.clientSecret)
			return nil, err
		}
		if hostId := connection.Plan.HostId(me.SidecarId); hostId != "" {
			opened.hostId = []byte(hostId)
		}
	}
	if resealed {
		if err := self.write(ctx, repoId, connection, entry); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[connections]the re-sealed entries of %s wait for the keeper: %v", repoId, err)
		}
	}
	if opened.refreshToken != nil || opened.clientSecret != nil || opened.accessToken != nil || opened.hostId != nil {
		opened.store = self
		func() {
			self.openedLock.Lock()
			defer self.openedLock.Unlock()
			self.opened[opened] = true
		}()
	}
	return opened, nil
}

// The egress's conditional write of repoId's exit (ServiceEgressSessionArgs.KeepExit; §25.8's One exit): next written
// in place of previous, held to the version read, while the record still keeps previous, and answered; else, another
// device's write having landed first, the exit the record keeps, which the session then follows.
func (self *ConnectionStore) KeepExit(repoId Id) func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
	return func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
		if next == nil || !next.valid() {
			return nil, fmt.Errorf("%w: an exit this build does not write", ErrConnectionInvalid)
		}
		me, _, err := self.member(true)
		if err != nil {
			return nil, err
		}
		entry, written, err := self.change(ctx, repoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
			if connection.Egress != AclComputeEgressAuto {
				return nil, fmt.Errorf("%w: an exit for a connection not under auto", ErrConnectionInvalid)
			}
			if !connection.Exit.same(previous) {
				return nil, nil
			}
			connection.Exit = next.clone()
			return connection, nil
		})
		if err != nil {
			return nil, err
		}
		if !written {
			return entry.Connection.Exit.clone(), nil
		}
		return next.clone(), nil
	}
}

// Registers the store, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(connectionComponentName, newSidecarServiceStore, (*ConnectionStore).close)
}

// The store over sidecar's own DeviceSealer, with the keeper's seal settings, its evs and its services. Reads nothing
// of the network while it constructs.
func newSidecarConnectionStore(sidecar *Sidecar) (*ConnectionStore, error) {
	sealer, err := newSidecarDeviceSealer(sidecar)
	if err != nil {
		return nil, err
	}
	var settings *OauthSettings
	if sidecar.settings != nil {
		settings = sidecar.settings.Oauth
	}
	store, err := newConnectionStore(&connectionStoreArgs{
		Sealer:      sealer,
		Repos:       &connectionSidecarRepos{deviceSealSidecarStore: deviceSealSidecarStore{sidecar: sidecar}},
		Definitions: &connectionSidecarDefinitions{sidecar: sidecar},
		Settings:    settings,
		Clock:       sidecar.clock,
		Log:         sidecar.log,
		Poke: func() {
			if keeper, err := sidecar.DeviceSealKeeper(); err == nil {
				keeper.Poke()
			}
		},
	})
	if err != nil {
		return nil, err
	}
	// with no place in the matcher a connection's credential could reach a tool result, so the store does not construct
	unregister, err := sidecar.RegisterComputeCustody(ComputeCustodyKindConnectionCredential, store)
	if err != nil {
		return nil, err
	}
	store.unregisterCustody = unregister
	return store, nil
}

// This Sidecar's connections (§25.6), or an error wrapping ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) ConnectionStore() (*ConnectionStore, error) {
	return sidecarComputeComponent[ConnectionStore](self, connectionComponentName)
}

// The services a Sidecar's connections are made under, its connected services component's source read at each use,
// since that component may construct after the store.
type connectionSidecarDefinitions struct {
	sidecar *Sidecar
}

// See ServiceDefinitionSource.
func (self *connectionSidecarDefinitions) ServiceDefinitions() (*ServiceDefinitions, error) {
	source, err := self.sidecar.ServiceDefinitions()
	if err != nil {
		return nil, err
	}
	return source.ServiceDefinitions()
}

// The store's repos over a Sidecar: the keeper's store over its verified state and evs client, and the creation and
// deletion of a connection's repo through that client.
type connectionSidecarRepos struct {
	deviceSealSidecarStore
}

// See connectionRepos.
func (self *connectionSidecarRepos) createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error) {
	client, err := self.evs()
	if err != nil {
		return Id{}, err
	}
	return self.sidecar.createSecretRepo(ctx, client, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: confirmed})
}
