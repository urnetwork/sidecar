//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

// The connection metadata shown on the member's own device (DESIGN-COMPUTE §15.3, §25.6).
type ConnectionStatus struct {
	Label   string          `json:"label"`
	Service string          `json:"service"`
	Account string          `json:"account"`
	State   ConnectionState `json:"state"`
	// The chosen features, with their grants evaluated for this platform under the current definition.
	Features []ConnectionFeature `json:"features"`
	// The scopes recorded for the connection.
	Scopes []string `json:"scopes"`
}

// Shows the consenting member's connection metadata in the store's order. The enrolled owner and its consent
// must still agree when the result is ready.
func (self *Sidecar) ConnectionStatuses(ctx context.Context) ([]ConnectionStatus, error) {
	return readConnectionRecords(self, ctx, connectionStatusOf)
}

// A connection's metadata under definition, its features' grants evaluated for platform.
func connectionStatusOf(entry *ConnectionEntry, definition *ServiceDefinition, platform DeviceSealPlatform) ConnectionStatus {
	connection := entry.Connection
	status := ConnectionStatus{
		Label:    connection.Label,
		Service:  connection.Service.Id,
		Account:  connection.Account.Name,
		State:    connection.State,
		Features: make([]ConnectionFeature, 0, len(connection.Features)),
		Scopes:   append([]string{}, connection.Scopes...),
	}
	for _, feature := range connection.Features {
		status.Features = append(status.Features, ConnectionFeature{
			Name: feature.Name,
			On:   connection.FeatureOnFor(definition, feature.Name, platform),
		})
	}
	return status
}

// Reads the consenting member's connections in the store's order, removed ones left out, each projected under the
// definition it reads under now, between two samples of the read's scope: the enrolled owner, its admission and the
// member's consent. A scope that moved refuses the whole read, a storage refusal among it.
func readConnectionRecords[T any](self *Sidecar, ctx context.Context, project func(entry *ConnectionEntry, definition *ServiceDefinition, platform DeviceSealPlatform) T) ([]T, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.ConnectionStore()
	if err != nil {
		return nil, err
	}
	// Before taking the enrollment interlock, keep the unenrolled answer even while the run loop is starting.
	if self.currentIdentity() == nil {
		return nil, ErrSidecarNoIdentity
	}
	scope, err := self.connectionStatusScope(store)
	if err != nil {
		return nil, err
	}

	rows, readErr := func() ([]T, error) {
		entries, err := store.list(ctx, scope.memberId)
		if err != nil {
			return nil, err
		}
		rows := make([]T, 0, len(entries))
		for _, entry := range entries {
			connection := entry.Connection
			if connection.State == ConnectionStateRemoved {
				continue
			}
			var definition *ServiceDefinition
			switch {
			case connection.Service.Id == ServiceCustomId:
				definition, err = store.Definition(connection)
				if err != nil && !errors.Is(err, ErrConnectionService) {
					return nil, err
				}
			case store.definitions != nil:
				// The store groups source failures and absent definitions under ErrConnectionService.
				// Here a missing policy leaves the features off, and a failed read belongs to this scope.
				definitions, err := store.definitions.ServiceDefinitions()
				if err == nil {
					definition = definitions.Get(connection.Service.Id)
				} else if !errors.Is(err, ErrComputeComponentUnavailable) {
					return nil, fmt.Errorf("%w: %w", ErrConnectionService, err)
				}
			}
			rows = append(rows, project(entry, definition, scope.platform))
		}
		return rows, nil
	}()
	current, err := self.connectionStatusScope(store)
	if err != nil || !scope.matches(current) {
		return nil, errConnectionReadMoved
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, readErr
}

// Runs one of this file's reads for a person, again while only what it read under moved: each read refuses whole where
// the network's log, its policy or a lock of theirs moves under it, as one does for a moment after every statement, the
// member's own last connection's among them, and that moment is no answer about the person. So does one that meets a
// secret repo which another of their devices makes or deletes just then (connectionRepoUnsettled). A refusal of the device
// itself is answered at once, and what still moves after ConnectionReadMovedTimeout as it stands. What a read takes itself
// is not held against it: one longer than that, as a busy phone's can be, is made again all the same where it began within
// it, so their number stays bounded by the pause between two.
func SettledConnectionRead[T any](ctx context.Context, sidecar *Sidecar, read func(ctx context.Context) (T, error)) (T, error) {
	store, err := sidecar.ConnectionStore()
	if err != nil {
		// the read says what is missing
		return read(ctx)
	}
	clock := clockOrReal(sidecar.clock)
	first := clock.Now()
	for began := first; ; began = clock.Now() {
		result, err := read(ctx)
		if !errors.Is(err, errConnectionReadMoved) && !errors.Is(err, ErrComputePolicyUnread) && !connectionRepoUnsettled(err) ||
			store.settings.ConnectionReadMovedTimeout <= began.Sub(first) {
			return result, err
		}
		select {
		case <-clock.After(store.settings.ConnectionReadMovedInterval):
		case <-ctx.Done():
			return result, err
		}
	}
}

// A connection as ur connections and the daemon show it (DESIGN-COMPUTE §15.1's rows, §25.6): ConnectionStatus's
// metadata with the repo id that names the connection for an act, why it was rejected or suspended, its route, whether
// service_call may use it, and when it was connected and its refresh token last written. Never a token, an exit, a
// subject, an issuer or a client.
type ConnectionView struct {
	RepoId Id `json:"repo_id"`
	ConnectionStatus
	Reason  ConnectionReason `json:"reason,omitempty"`
	Egress  AclComputeEgress `json:"egress"`
	Generic bool             `json:"generic"`
	// Unix milliseconds by the connecting device's clock.
	ConnectedAtMs int64 `json:"connected_at_ms,omitempty"`
	// The last refresh storage holds (a reading of §15.1's "last refresh": access tokens are never written, Q-CONN-4, so
	// what a device records of a refresh is the refresh token its answer wrote back, §25.6's Write-back): when the newest
	// generation of any of the connection's token entries was written, Unix milliseconds by its writer's clock; 0 where
	// the record holds no token, as a Google connection only an Android phone made.
	RefreshedAtMs int64 `json:"refreshed_at_ms,omitempty"`
}

// A connection's view under definition, its features' grants evaluated for platform.
func connectionViewOf(entry *ConnectionEntry, definition *ServiceDefinition, platform DeviceSealPlatform) *ConnectionView {
	connection := entry.Connection
	view := &ConnectionView{
		RepoId:           entry.RepoId,
		ConnectionStatus: connectionStatusOf(entry, definition, platform),
		Reason:           connection.Reason,
		Egress:           connection.Egress,
		Generic:          connection.Generic,
	}
	if view.Egress == "" {
		// a record that names no route takes auto (ServiceRoute)
		view.Egress = AclComputeEgressAuto
	}
	if connection.Saved != nil {
		view.ConnectedAtMs = connection.Saved.ConnectedAtMs
	}
	for _, token := range connection.Tokens {
		view.RefreshedAtMs = max(view.RefreshedAtMs, token.IssuedMs)
	}
	return view
}

// The consenting member's connections as ur connections shows them, read as ConnectionStatuses reads (see
// readConnectionRecords).
func (self *Sidecar) ConnectionViews(ctx context.Context) ([]*ConnectionView, error) {
	return readConnectionRecords(self, ctx, connectionViewOf)
}

// The consenting member's connection labeled label: ErrConnectionNotFound where none of theirs is. A label names one
// connection of a member (ConnectionStore.Save); where two stand, as two devices saving at once can leave them, the
// store's order names the newest.
func (self *Sidecar) ConnectionViewByLabel(ctx context.Context, label string) (*ConnectionView, error) {
	views, err := self.ConnectionViews(ctx)
	if err != nil {
		return nil, err
	}
	for _, view := range views {
		if view.Label == label {
			return view, nil
		}
	}
	return nil, ErrConnectionNotFound
}

// A service choice with its verified, localized connection disclosure and their common compute policy version.
type ConnectionServiceWithDisclosure struct {
	*ServiceListedService
	PolicyVersion uint64                      `json:"policy_version"`
	Disclosure    ConnectionServiceDisclosure `json:"disclosure"`
}

// The plain text of a connection disclosure and the version, revision and actual locale it came from.
type ConnectionServiceDisclosure struct {
	Id       string   `json:"id"`
	Version  uint32   `json:"version"`
	Revision uint32   `json:"revision"`
	Locale   string   `json:"locale"`
	Summary  string   `json:"summary"`
	Exposed  []string `json:"exposed"`
	Private  []string `json:"private"`
}

// Shows service choices for the consenting member's platform under the two locally verified policies. It fetches none.
func (self *Sidecar) ConnectionServices(ctx context.Context) ([]*ServiceListedService, error) {
	return readConnectionServices(self, ctx, false, func(services []*ServiceListedService, _ *ComputePolicy) ([]*ServiceListedService, error) {
		return services, nil
	})
}

// The services the network lets its members connect, whether or not this device's platform can connect them: what a
// device that connects none names the member's connections by.
func (self *Sidecar) ConnectionServicesAnywhere(ctx context.Context) ([]*ServiceListedService, error) {
	return readConnectionServices(self, ctx, true, func(services []*ServiceListedService, _ *ComputePolicy) ([]*ServiceListedService, error) {
		return services, nil
	})
}

// Has this device fetch a newer signed policy than the one it holds, for a person who looks at the services that they can
// connect, at their connections or at their calendars: it may name services that this release's copy lacks. It waits for
// nothing: SidecarEventComputePolicyChanged has an open page read again. Whoever reads the services for anything else does
// not call it, so a device where nobody looks fetches nothing for them (ComputePolicyGate.WantNewer).
func (self *Sidecar) wantConnectionServices() {
	if gate := self.connectionServicesGate(); gate != nil {
		gate.WantNewer()
	}
}

// The gate over the policy that names the services, nil where this device has none.
func (self *Sidecar) connectionServicesGate() *ComputePolicyGate {
	if self.currentIdentity() == nil {
		// nobody's yet, and with no place to keep a policy
		return nil
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil
	}
	return gate
}

// Shows a person permitted service choices with their disclosure text from the same verified compute policy, and has a
// newer policy fetched (wantConnectionServices): what the apps' and ur.io's Connected services and Calendars read.
func (self *Sidecar) ConnectionServicesWithDisclosures(ctx context.Context, locale string) ([]*ConnectionServiceWithDisclosure, error) {
	self.wantConnectionServices()
	return readConnectionServices(self, ctx, false, func(services []*ServiceListedService, policy *ComputePolicy) ([]*ConnectionServiceWithDisclosure, error) {
		if policy == nil {
			return nil, ErrComputeDisclosurePolicyUnavailable
		}
		rows := make([]*ConnectionServiceWithDisclosure, 0, len(services))
		if len(services) == 0 {
			return rows, nil
		}
		registry, err := self.ComputeDisclosureRegistry()
		if err != nil {
			return nil, err
		}
		snapshot, err := registry.current()
		if err != nil {
			return nil, err
		}
		if snapshot.policy != policy {
			return nil, errConnectionReadMoved
		}
		for _, service := range services {
			disclosure, err := snapshot.disclosure(serviceDisclosurePrefix + service.Id)
			if err != nil {
				return nil, err
			}
			if disclosure.PolicyVersion != policy.Version {
				return nil, errConnectionReadMoved
			}
			view := NewComputeDisclosureView(disclosure, locale)
			rows = append(rows, &ConnectionServiceWithDisclosure{
				ServiceListedService: service,
				PolicyVersion:        policy.Version,
				Disclosure: ConnectionServiceDisclosure{
					Id:       view.Id,
					Version:  view.Version,
					Revision: view.Revision,
					Locale:   view.Locale,
					Summary:  view.Summary,
					Exposed:  view.Exposed,
					Private:  view.Private,
				},
			})
		}
		return rows, nil
	})
}

// Reads and projects one catalogue between two checks of the consenting owner, ACL and release policy.
// Browsing needs neither a connection record nor a running transport. anywhere takes in what another platform connects.
func readConnectionServices[T any](self *Sidecar, ctx context.Context, anywhere bool, project func([]*ServiceListedService, *ComputePolicy) ([]T, error)) ([]T, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.ConnectionStore()
	if err != nil {
		return nil, err
	}
	if self.currentIdentity() == nil {
		return nil, ErrSidecarNoIdentity
	}
	scope, err := self.connectionStatusScope(store)
	if err != nil {
		return nil, err
	}
	installed, err := scope.connectionServiceACL()
	if err != nil {
		return nil, err
	}

	policyStore, readErr := self.ComputePolicyStore()
	var policy *ComputePolicy
	var rows []T
	if readErr == nil {
		policy = policyStore.Newest()
		view := NewComputePolicyView(installed.local.Compute, scope.configState.AuthFeatureOn(AuthFeatureComputePolicy))
		var services []*ServiceListedService
		services, readErr = connectionListedServices(view, scope.platform, anywhere, policy, store.settings)
		if readErr == nil {
			rows, readErr = project(services, policy)
		}
	}

	current, err := self.connectionStatusScope(store)
	if err != nil || !scope.matches(current) || scope.configState != current.configState ||
		scope.installedConfig != current.installedConfig || scope.installedState != current.installedState ||
		scope.followerChanged != current.followerChanged || !self.connectionServicePolicyCurrent(policyStore, policy) {
		return nil, errConnectionReadMoved
	}
	currentInstall, err := current.connectionServiceACL()
	if err != nil || currentInstall != installed || !self.connectionServicePolicyCurrent(policyStore, policy) ||
		!self.connectionServiceOwnerCurrent(current) {
		return nil, errConnectionReadMoved
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, readErr
}

// Projects the signed catalogue in its original order, without exposing the definition's operational fields.
func connectionListedServices(view *ComputePolicyView, platform DeviceSealPlatform, anywhere bool, policy *ComputePolicy, settings *OauthSettings) ([]*ServiceListedService, error) {
	services := []*ServiceListedService{}
	if policy == nil {
		return services, nil
	}
	definitions, err := ParseServiceDefinitions(policy.Services, policy.Version, settings)
	if err != nil {
		return nil, err
	}
	for _, definition := range definitions.List() {
		if !view.AllowsService(definition.Id) || !anywhere && !connectionStartsOn(definition, platform) {
			continue
		}
		service := &ServiceListedService{
			Id:       definition.Id,
			Name:     definition.Name,
			Features: make([]*ServiceListedWords, 0, len(definition.Features)),
		}
		for _, feature := range definition.Features {
			service.Features = append(service.Features, &ServiceListedWords{Name: feature.Name, Words: serviceFeatureWords(feature)})
		}
		services = append(services, service)
	}
	return services, nil
}

// Checks the accepted catalogue in memory. A reply can also carry the original component error.
func (self *Sidecar) connectionServicePolicyCurrent(store *ComputePolicyStore, policy *ComputePolicy) bool {
	current, err := self.ComputePolicyStore()
	if store == nil {
		return err != nil
	}
	return err == nil && current == store && current.snapshot().newest == policy
}

// Checks the owner and installed authority after the two-client sample. Open lifetimes cannot be reopened under
// their old change channels, and installation changes have their own counter.
func (self *Sidecar) connectionServiceOwnerCurrent(scope connectionStatusScope) bool {
	owner, err := self.connectionStatusOwner()
	if err != nil || !scope.owner.matches(owner) || !self.authorities.stateLock.TryLock() {
		return false
	}
	changes := self.authorities.changes
	self.authorities.stateLock.Unlock()
	if changes != scope.authorityChanges {
		return false
	}
	select {
	case <-scope.instanceChanged:
		return false
	case <-scope.followerChanged:
		return false
	default:
		return true
	}
}

// One reader of the common confirmed authorization state and the state this read checked with that reader.
type connectionServiceConfig struct {
	client *ConfigClient
	state  *ConfigState
}

// Reads the ACL engine's immutable compiled policy at the exact confirmed member and admission position. Follow
// locks keep the normal appliers from changing the published logs. The separate state locks also fence hints that
// can arrive before either follow starts. None of these locks encloses a file read or an authority callback.
func (self connectionStatusScope) connectionServiceACL() (*aclEngineInstall, error) {
	replicaState, installedState := self.configState, self.installedState
	if self.follower == nil {
		// nothing on this device reads the network's log, so no later read finds a policy either
		return nil, fmt.Errorf("%w: nothing here reads the network's log", ErrConnectionRefused)
	}
	if self.config == nil || self.installedConfig == nil ||
		replicaState == nil || installedState == nil || replicaState.Base() == nil || installedState.Base() == nil ||
		replicaState.NetworkId() != self.owner.identity.NetworkId || installedState.NetworkId() != replicaState.NetworkId() ||
		replicaState.n == 0 || installedState.n != replicaState.n || installedState.chain != replicaState.chain {
		return nil, errConnectionReadMoved
	}
	engine, config := self.follower.StandingPolicy()
	if config != self.config {
		return nil, errConnectionReadMoved
	}
	acl, err := replicaState.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConnectionRefused, err)
	}
	readers := [...]connectionServiceConfig{
		{client: self.config, state: replicaState},
		{client: self.installedConfig, state: installedState},
	}
	configs := readers[:]
	if self.config == self.installedConfig {
		if replicaState != installedState {
			return nil, errConnectionReadMoved
		}
		configs = configs[:1]
	}
	for _, reader := range configs {
		if !reader.client.followLock.TryLock() {
			return nil, errConnectionReadMoved
		}
		defer reader.client.followLock.Unlock()
	}
	for _, reader := range configs {
		if !reader.client.stateLock.TryLock() {
			return nil, errConnectionReadMoved
		}
		defer reader.client.stateLock.Unlock()
	}
	var previousLog *ConfigLog
	for _, reader := range configs {
		client, state := reader.client, reader.state
		log := client.configLog.Load()
		if log == nil || log.rowsOnly || log.State() != state || client.ctx == nil || client.ctx.Err() != nil ||
			client.starting.Load() != nil || client.unconfirmed.Load() != nil || client.stoppedAtStart() ||
			client.hinted > state.n || !client.withheldSince.IsZero() {
			return nil, errConnectionReadMoved
		}
		if floor := client.floor; floor != nil &&
			(floor.GetVersion() > state.n || (floor.GetVersion() == state.n && !bytes.Equal(floor.GetChain(), state.chain[:]))) {
			return nil, errConnectionReadMoved
		}
		if log != previousLog {
			if !log.stateLock.TryLock() {
				return nil, errConnectionReadMoved
			}
			defer log.stateLock.Unlock()
			if log.fork != nil || log.rederive != nil {
				return nil, fmt.Errorf("%w: the network's log has stopped here", ErrConnectionRefused)
			}
			previousLog = log
		}
	}
	if engine == nil {
		return nil, ErrComputePolicyUnread
	}
	install := engine.installed.Load()
	if install == nil || install.state != acl || install.local == nil {
		return nil, ErrComputePolicyUnread
	}
	return install, nil
}

// The member, platform and live instance owning a metadata read.
type connectionStatusScope struct {
	owner            connectionStatusOwner
	follower         *SidecarConfigFollower
	config           *ConfigClient
	configState      *ConfigState
	installedConfig  *ConfigClient
	installedState   *ConfigState
	authorityChanges uint64
	memberId         Id
	platform         DeviceSealPlatform
	instanceChanged  <-chan struct{}
	followerChanged  <-chan struct{}
}

// A successful scan and a storage refusal both belong to their original scope.
func (self connectionStatusScope) matches(other connectionStatusScope) bool {
	return self.memberId == other.memberId && self.platform == other.platform &&
		self.instanceChanged == other.instanceChanged && self.follower == other.follower && self.config == other.config &&
		self.authorityChanges == other.authorityChanges && self.owner.matches(other.owner)
}

// Verifies the local binding, then the member's current consent. Repo and definition reads run between two such
// samples, outside the enrollment and owner locks.
func (self *Sidecar) connectionStatusScope(store *ConnectionStore) (connectionStatusScope, error) {
	owner, err := self.connectionStatusOwner()
	if err != nil {
		return connectionStatusScope{}, err
	}
	follower := self.connectionStatusFollower(owner)
	var installedConfig *ConfigClient
	var installedState *ConfigState
	var authorityChanges uint64
	if follower != nil {
		// The follower installs a ConfigAuthority. Its admission state may differ from the replica's
		// standing config, so keep both snapshots current through the read check.
		authority, changes := func() (*ConfigAuthority, uint64) {
			self.authorities.stateLock.Lock()
			defer self.authorities.stateLock.Unlock()
			configAuthority, _ := self.authorities.authority.(*ConfigAuthority)
			return configAuthority, self.authorities.changes
		}()
		if authority == nil || authority.client == nil {
			return connectionStatusScope{}, ErrConnectionRefused
		}
		installedConfig = authority.client
		installedState = installedConfig.State()
		if installedState == nil || installedState.NetworkId() != owner.identity.NetworkId || !self.admittedBy(authority) {
			return connectionStatusScope{}, ErrConnectionRefused
		}
		authorityChanges = changes
	}
	if !self.enrollLock.TryLock() {
		return connectionStatusScope{}, errConnectionReadMoved
	}
	defer self.enrollLock.Unlock()
	if self.instance == nil {
		return connectionStatusScope{}, ErrConnectionRefused
	}
	instanceState, instanceChanged := self.instance.State()
	if instanceState != SidecarInstanceOpen {
		return connectionStatusScope{}, ErrConnectionRefused
	}
	identity := owner.identity
	row, found := self.networkRecordOf(identity.NetworkId)
	if !found || row.ReplaceRequired || row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId ||
		(row.Generation != 0 && row.Generation != identity.Generation) {
		return connectionStatusScope{}, ErrConnectionRefused
	}
	bound, err := loadSidecarIdentity(self.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace))
	if err != nil {
		return connectionStatusScope{}, ErrConnectionRefused
	}
	bound.keys.erase()
	if !connectionStatusIdentityMatches(identity, bound.identity) {
		return connectionStatusScope{}, ErrConnectionRefused
	}
	me, memberId, err := store.member(false)
	if err != nil {
		return connectionStatusScope{}, err
	}
	if me.SidecarId != identity.SidecarId || memberId == (Id{}) {
		return connectionStatusScope{}, ErrConnectionRefused
	}

	var config *ConfigClient
	var state *ConfigState
	var followerChanged <-chan struct{}
	if follower != nil {
		followerState, changed := follower.state.Get()
		if followerState != SidecarConfigFollowerStanding {
			return connectionStatusScope{}, ErrConnectionRefused
		}
		followerChanged = changed
		if owner.replica != nil {
			config = owner.replica.Config()
		} else {
			config = follower.Client()
		}
		if config == nil {
			return connectionStatusScope{}, ErrConnectionRefused
		}
		state = config.State()
		if state == nil || state.NetworkId() != identity.NetworkId ||
			!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) {
			return connectionStatusScope{}, ErrConnectionRefused
		}
		acl, err := state.Acl()
		if err != nil || !deviceSealHolder(acl, identity.SidecarId, memberId, clockOrReal(self.clock).Now()) {
			return connectionStatusScope{}, ErrConnectionRefused
		}
	}

	// After the getters have finished, refuse a retired owner or a replica whose verified state has moved.
	current, err := self.connectionStatusOwner()
	if err != nil || !owner.matches(current) {
		return connectionStatusScope{}, errConnectionReadMoved
	}
	if config != nil {
		if !self.authorities.stateLock.TryLock() {
			return connectionStatusScope{}, errConnectionReadMoved
		}
		currentChanges := self.authorities.changes
		self.authorities.stateLock.Unlock()
		if currentChanges != authorityChanges || config.State() != state || installedConfig.State() != installedState {
			return connectionStatusScope{}, errConnectionReadMoved
		}
	}
	select {
	case <-instanceChanged:
		return connectionStatusScope{}, errConnectionReadMoved
	case <-followerChanged:
		return connectionStatusScope{}, errConnectionReadMoved
	default:
		return connectionStatusScope{
			owner:            owner,
			follower:         follower,
			config:           config,
			configState:      state,
			installedConfig:  installedConfig,
			installedState:   installedState,
			authorityChanges: authorityChanges,
			memberId:         memberId,
			platform:         me.Platform,
			instanceChanged:  instanceChanged,
			followerChanged:  followerChanged,
		}, nil
	}
}

// Sets the route of the consenting member's connection labeled label (DESIGN-COMPUTE §15.1's ur connect <label>
// --egress, §25.8; Q-CONN-16 as QD-1270 answers it): auto or direct, the person's confirmed act on their
// approval-capable device. Refused where the network's policy sets every connection's route, since the choice would not
// take (ServiceEgressModeOf). The connection's kept exit stays, so a route back to auto leaves by it again; the token
// and the client secret are untouched (ConnectionStore.Update). The view as it stands after.
func (self *Sidecar) SetConnectionEgress(ctx context.Context, origin SidecarActOrigin, label string, egress AclComputeEgress) (*ConnectionView, error) {
	connector, err := self.Connector()
	if err != nil {
		return nil, err
	}
	return connectionSetEgress(ctx, connector, origin, label, egress)
}

// SetConnectionEgress over connector's store and policy.
func connectionSetEgress(ctx context.Context, connector *Connector, origin SidecarActOrigin, label string, egress AclComputeEgress) (*ConnectionView, error) {
	if origin != SidecarActConfirmed {
		// before anything is read (§25.5's Who)
		return nil, ErrConnectRefused
	}
	if egress != AclComputeEgressAuto && egress != AclComputeEgressDirect {
		return nil, fmt.Errorf("%w: an egress other than auto or direct", ErrConnectionInvalid)
	}
	capable, err := connector.approvalCapable()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	if !capable {
		return nil, ErrConnectRefused
	}
	connect, err := connector.connectPolicy()
	if err != nil {
		return nil, err
	}
	if connect.Egress != AclComputeEgressAuto && connect.Egress != "" {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the network's policy sets every connection's route")
	}
	store, err := connector.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	found := serviceConnectionByLabel(entries, label)
	if found == nil {
		return nil, ErrConnectionNotFound
	}
	entry, err := store.Update(ctx, found.RepoId, func(connection *Connection) (*Connection, error) {
		current := connection.Egress
		if current == "" {
			current = AclComputeEgressAuto
		}
		if current == egress {
			return nil, nil
		}
		connection.Egress = egress
		return connection, nil
	})
	if err != nil {
		return nil, err
	}
	me, _, err := store.member(false)
	if err != nil {
		return nil, err
	}
	definition, err := store.Definition(entry.Connection)
	if err != nil && !errors.Is(err, ErrConnectionService) {
		return nil, err
	}
	return connectionViewOf(entry, definition, me.Platform), nil
}

// The daemon's connection methods (oauth_daemon_methods.go) as ur connect, ur connections, ur disconnect and a
// remote-mode app call them: their names, params, notifications and refusal replies, on every compute leg, so the sdk
// names them where the daemon is not built.

// The methods.
const (
	DaemonMethodConnectionsLs             = "connections.ls"
	DaemonMethodConnectionsServices       = "connections.services"
	DaemonMethodConnectionsStatuses       = "connections.statuses"
	DaemonMethodConnectionsServicesShown  = "connections.services.shown"
	DaemonMethodConnectionsShow           = "connections.show"
	DaemonMethodConnectionsDisconnectPlan = "connections.disconnect.plan"
	DaemonMethodConnectionsDisconnect     = "connections.disconnect"
	DaemonMethodConnectionsLeavePlan      = "connections.leave.plan"
	DaemonMethodConnectionsLeave          = "connections.leave"
	DaemonMethodConnectionsConnectCheck   = "connections.connect.check"
	DaemonMethodConnectionsConnect        = "connections.connect"
	DaemonMethodConnectionsEgress         = "connections.egress"
	DaemonMethodConnectionsAnswer         = "connections.answer"
	DaemonMethodConnectionsReplaceLs      = "connections.replace.ls"
	DaemonMethodConnectionsReplaceDismiss = "connections.replace.dismiss"
	DaemonNotifyConnectionsConnectBrowser = "connections.connect.browser"
)

// The refusal codes a connection method answers beside §25.11's (ServiceErrorCode): identifiers.
const (
	DaemonConnectionCodeNotEnrolled  = "not_enrolled"
	DaemonConnectionCodeRefused      = "refused"
	DaemonConnectionCodeNotFound     = "not_found"
	DaemonConnectionCodeUnconfirmed  = "unconfirmed"
	DaemonConnectionCodeChanged      = "changed"
	DaemonConnectionCodeNotRevoked   = "not_revoked"
	DaemonConnectionCodeMaxCount     = "max_count"
	DaemonConnectionCodeLabelTaken   = "label_taken"
	DaemonConnectionCodeNoService    = "no_service"
	DaemonConnectionCodeInvalid      = "invalid"
	DaemonConnectionCodeUnavailable  = "unavailable"
	DaemonConnectionCodePolicyUnread = "policy_unread"
	DaemonConnectionCodeDeclined     = "declined"
	DaemonConnectionCodeExpired      = "expired"
	DaemonConnectionCodeRedirect     = "redirect_refused"
	// The app is signed in as another member than this device.
	DaemonConnectionCodeOtherMember = "other_member"
	// Another sign-in was begun while this one's page stood open, which ended it.
	DaemonConnectionCodeReplaced = "replaced"
)

// connections.ls's, connections.services', connections.leave.plan's and connections.replace.ls's params.
type DaemonConnectionsParams struct {
	Network string `json:"network,omitempty"`
}

// connections.services.shown's params: the locale the app shows the disclosures in.
type DaemonConnectionServicesShownParams struct {
	Network string `json:"network,omitempty"`
	Locale  string `json:"locale,omitempty"`
}

// connections.show's and connections.disconnect.plan's params.
type DaemonConnectionLabelParams struct {
	Network string `json:"network,omitempty"`
	Label   string `json:"label"`
}

// connections.disconnect's params: the connection the plan the person confirmed named, the calendar links it listed,
// and whether the person goes on though a token could not be ended at its provider.
type DaemonConnectionDisconnectParams struct {
	Network     string `json:"network,omitempty"`
	RepoId      Id     `json:"repo_id"`
	LinkRepoIds []Id   `json:"link_repo_ids"`
	Anyway      bool   `json:"anyway,omitempty"`
}

// connections.replace.dismiss's params: the connection or the calendar that connections.replace.ls named.
type DaemonConnectionReplaceDismissParams struct {
	Network string `json:"network,omitempty"`
	RepoId  Id     `json:"repo_id"`
}

// connections.leave's params: the connections, the plan logins and the calendar links the plan the person confirmed listed,
// and whether the person goes on though a token could not be ended at its provider.
type DaemonConnectionLeaveParams struct {
	Network     string `json:"network,omitempty"`
	RepoIds     []Id   `json:"repo_ids"`
	LinkRepoIds []Id   `json:"link_repo_ids"`
	Anyway      bool   `json:"anyway,omitempty"`
}

// connections.answer's params: the person's answer to the connection_request card that waits under RequestId
// (oauth_request.go).
type DaemonConnectionAnswerParams struct {
	Network   string                  `json:"network,omitempty"`
	RequestId string                  `json:"request_id"`
	Answer    ConnectionRequestAnswer `json:"answer"`
}

// connections.answer's result: the card that closed.
type DaemonConnectionAnswered struct {
	RequestId string `json:"request_id"`
}

// connections.connect.check's and connections.connect's params (DESIGN-COMPUTE §15.1's ur connect rows): a new
// connection of a policy's service, or of a person's own definition by its issuer (desktops), or a sign-in again for a
// connection by its repo or its label: a feature added, the connection made usable on this device, one that its provider
// ended connected again, or one a removed device could read replaced (ConnectionReplace.Begin).
type DaemonConnectionConnectParams struct {
	Network string         `json:"network,omitempty"`
	Purpose ConnectPurpose `json:"purpose"`
	// The member the app is signed in as: a device of another's is refused before anything is read or asked
	// (other_member). A terminal names none.
	ExpectedMemberId *Id `json:"expected_member_id,omitempty"`
	// A sign-in again's connection, as connections.ls names it; none for the one of Label.
	RepoId *Id `json:"repo_id,omitempty"`
	// A new connection of a policy's service.
	Service string `json:"service,omitempty"`
	// A new connection: the features the person chose, none for all of the service's. Adding a feature: the one added.
	Features []string `json:"features,omitempty"`
	// A new connection's label, empty for the service's id; a sign-in again's connection.
	Label  string           `json:"label,omitempty"`
	Egress AclComputeEgress `json:"egress,omitempty"`
	// A person's own definition: the issuer, the client they registered, its API hosts and scopes.
	Issuer   string   `json:"issuer,omitempty"`
	ClientId string   `json:"client_id,omitempty"`
	ApiHosts []string `json:"api_hosts,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
	// A person's own client's secret where their provider issued one, read on /dev/tty or the app's secure field.
	ClientSecret string `json:"client_secret,omitempty"`
}

// What connections.connect.check found of a person's own definition, shown before the flow (§15.1's --issuer row):
// the issuer, every host the connection's tools and sign-in reach, and the scopes it asks.
type DaemonConnectionConnectCheck struct {
	Issuer   string   `json:"issuer"`
	Name     string   `json:"name"`
	Hosts    []string `json:"hosts"`
	ApiHosts []string `json:"api_hosts"`
	Scopes   []string `json:"scopes"`
	// Whether the issuer ends a token on request (RFC 7009); without it, disconnecting leaves the token to lapse.
	Revocation bool `json:"revocation"`
}

// connections.connect.browser's params: the sign-in's page, which ur opens in the system browser, outside the egress
// (Q-CONN-10), and where its answer comes back.
type DaemonConnectionBrowser struct {
	Url         string `json:"url"`
	RedirectUri string `json:"redirect_uri"`
	// Unix milliseconds by the daemon's clock, past which the sign-in has ended.
	ExpiresAtMs int64 `json:"expires_at_ms"`
	// A Replace's: every old sign-in has ended at the provider by now.
	OldEnded bool `json:"old_ended,omitempty"`
	// A Replace's at a provider that ends no single token: where the person removes the app before they sign in.
	Pages []*ServiceRevocationPage `json:"pages,omitempty"`
}

// What a completed sign-in made: the connection as it stands, and the features the person chose that stay off for want
// of a scope the provider did not grant.
type DaemonConnectionConnected struct {
	Connection  *ConnectionView `json:"connection"`
	FeaturesOff []string        `json:"features_off"`
}

// connections.egress's params: a connection's route, auto or direct (Q-CONN-16).
type DaemonConnectionEgressParams struct {
	Network string           `json:"network,omitempty"`
	Label   string           `json:"label"`
	Egress  AclComputeEgress `json:"egress"`
}

// A refusal's reply.
type DaemonConnectionRefusalReply struct {
	Refusal *DaemonConnectionRefusal `json:"refusal"`
	// What a disconnect that could not end every token came to: each token's outcome; the record stays removed and
	// nothing was deleted.
	Disconnected *ConnectionDisconnected `json:"disconnected,omitempty"`
	// Every old sign-in of the connection to replace ended at its provider before this refusal of the new one, so no device
	// uses it until the person signs in again (ErrConnectionReplaceEnded).
	OldEnded bool `json:"old_ended,omitempty"`
	// What a leave that could not end every login came to, each connection's and each plan's outcome.
	Left *ConnectionLeaving `json:"left,omitempty"`
}

// A refusal's code (ConnectionRefusalCode), with a disclosure's id, version and summary line where the code is
// disclosure_required, and the refusal's message where it is a connected service's, which names no token, path, query
// or body (ServiceError's Message).
type DaemonConnectionRefusal struct {
	Code       string `json:"code"`
	Disclosure string `json:"disclosure,omitempty"`
	Version    uint32 `json:"version,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Message    string `json:"message,omitempty"`
}

// The code a connection method answers err by, empty for an error that is no refusal: the daemon's and the sdk's
// local backend alike.
func ConnectionRefusalCode(err error) string {
	var required *DisclosureRequiredError
	if errors.As(err, &required) {
		return ComputeDisclosureCodeRequired
	}
	if code := ServiceErrorCodeOf(err); code != "" {
		return string(code)
	}
	var refusal *ConnectRefusal
	if errors.As(err, &refusal) && refusal.Declined {
		// on the provider's page
		return DaemonConnectionCodeDeclined
	}
	switch {
	case errors.Is(err, ErrSidecarNoIdentity):
		return DaemonConnectionCodeNotEnrolled
	case errors.Is(err, ErrConnectionNotFound), errors.Is(err, ErrConnectionRequestNotFound):
		return DaemonConnectionCodeNotFound
	case errors.Is(err, ErrConnectionUnconfirmed):
		return DaemonConnectionCodeUnconfirmed
	case errors.Is(err, ErrConnectionDisconnectChanged):
		return DaemonConnectionCodeChanged
	case errors.Is(err, ErrConnectionNotRevoked), errors.Is(err, ErrPlanNotRevoked):
		return DaemonConnectionCodeNotRevoked
	case errors.Is(err, ErrConnectionMaxCount):
		return DaemonConnectionCodeMaxCount
	case errors.Is(err, ErrConnectionLabelTaken):
		return DaemonConnectionCodeLabelTaken
	case errors.Is(err, ErrConnectionService):
		return DaemonConnectionCodeNoService
	case errors.Is(err, ErrSidecarOtherMember):
		return DaemonConnectionCodeOtherMember
	case errors.Is(err, ErrConnectReplaced):
		return DaemonConnectionCodeReplaced
	case errors.Is(err, ErrConnectDeclined):
		return DaemonConnectionCodeDeclined
	case errors.Is(err, ErrConnectFlowExpired), errors.Is(err, ErrConnectFlowSpent):
		return DaemonConnectionCodeExpired
	case errors.Is(err, ErrConnectRedirect), errors.Is(err, ErrConnectIdToken):
		return DaemonConnectionCodeRedirect
	case errors.Is(err, ErrConnectionRefused), errors.Is(err, ErrConnectRefused), errors.Is(err, ErrPlanSigninRefused):
		return DaemonConnectionCodeRefused
	case errors.Is(err, ErrConnectionInvalid), errors.Is(err, ErrConnectionRequestAnswer):
		return DaemonConnectionCodeInvalid
	case errors.Is(err, ErrComputePolicyUnread), errors.Is(err, ErrComputeDisclosurePolicyUnavailable):
		return DaemonConnectionCodePolicyUnread
	case errors.Is(err, ErrComputeComponentUnavailable):
		return DaemonConnectionCodeUnavailable
	}
	return ""
}

// err as a refusal's reply, nil for an error that is no refusal. One of any kind that follows the end of the old sign-ins
// is one, unavailable where it has no code, so that their end is told.
func NewDaemonConnectionRefusalReply(err error) *DaemonConnectionRefusalReply {
	code := ConnectionRefusalCode(err)
	oldEnded := errors.Is(err, ErrConnectionReplaceEnded)
	if code == "" && oldEnded {
		code = DaemonConnectionCodeUnavailable
	}
	if code == "" {
		return nil
	}
	refusal := &DaemonConnectionRefusal{Code: code}
	var required *DisclosureRequiredError
	if errors.As(err, &required) {
		refusal.Disclosure, refusal.Version, refusal.Summary = required.Id, required.Version, required.Summary
	}
	var serviceError *ServiceError
	if errors.As(err, &serviceError) {
		refusal.Message = serviceError.Message
	}
	return &DaemonConnectionRefusalReply{Refusal: refusal, OldEnded: oldEnded}
}
