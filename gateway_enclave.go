//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The measured daemon owns the listener, process table, grants and
// credentials. Only the container's private namespace holds its sockets.
// No desktop command, inherited descriptor or filesystem state participates
// in the gateway in §8.7 and §11.10 (IC-11, IC-14, QD-2059).
package sidecar

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
)

// All binds, including the port search, must enter the agents' namespace.
type gatewayContainerNamespace interface {
	ListenInNamespace(network string, address string) (net.Listener, error)
	Contains(pid int) (int, bool)
	OwnsUid(uid uint32) bool
}

// The daemon chooses this one enrolled network. The gateway can read its
// sponsor's policy but cannot change it or ask for an increased budget.
type gatewayContainerNetwork interface {
	GatewayNetwork
	resolveAgentId(label string, register bool) (Id, error)
	ModelsKey(context.Context) (*HarnessModelsKeyRead, error)
	InferModels(context.Context, *InferModelsFilter, *InferPull) (*InferModelsListing, error)
}

// One incarnation and one namespace, served from outside that namespace.
type GatewayContainerListener struct {
	server    *GatewayServer
	namespace gatewayContainerNamespace
	networkId Id
	network   gatewayContainerNetwork
	port      int
	active    atomic.Bool
	// why no call is served now, nil where one may be: an agent here works for a teammate, whose limit can't count what
	// the container calls (harness_guest_tools.go)
	refusal func() error
}

// Only a reserved, authenticated agents' role can create this server.
// Its private daemon never registers the desktop gateway methods.
func (self *EnclaveSshBinding) ContainerGateway(daemon *Daemon, binder GatewayRunBinder, container *EnclaveContainer) (*GatewayContainerListener, error) {
	if self == nil || self.bridge == nil || daemon == nil || binder == nil || container == nil {
		return nil, ErrGatewayNotServing
	}
	owner := self.bridge.owner
	if owner.enclaveInferenceSponsor() == nil {
		return nil, ErrHarnessConfigUnavailable
	}
	hosts := GatewayDaemonHosts(daemon)
	if gatewayHostedNetwork(hosts, self.host.network) != owner {
		return nil, ErrGatewayNotServing
	}
	settings := owner.settings
	listener := newGatewayContainerListener(container, self.host.network, owner, &GatewayServerArgs{
		Settings: settings.Gateway, Clock: owner.clock, Log: settings.Log, ModelsKey: settings.ModelsKey, Infer: settings.Infer,
	})
	listener.refusal = func() error {
		harness, err := owner.Harness()
		if err != nil {
			return err
		}
		return harness.outsideRefusal()
	}
	server := listener.server
	server.SetHosts(hosts)
	server.SetRunBinder(binder)
	fronts := server.MountFronts(&GatewayFrontsArgs{})
	fronts.SetRecorder(NewGatewayCallRecorder(&GatewayCallRecorderArgs{Hosts: hosts, Clock: owner.clock, Log: settings.Log}))
	return listener, nil
}

// Never inherit the desktop's listener, state directory or port lookup.
// Unavailable namespace entry must fail even while choosing the port.
func newGatewayContainerListener(namespace gatewayContainerNamespace, networkId Id, network gatewayContainerNetwork, args *GatewayServerArgs) *GatewayContainerListener {
	local := &GatewayContainerListener{namespace: namespace, networkId: networkId, network: network}
	local.server = NewGatewayServer(&GatewayServerArgs{
		Settings: args.Settings, Clock: args.Clock, Log: args.Log, Random: args.Random, Processes: args.Processes,
		ModelsKey: args.ModelsKey, Infer: args.Infer, Listen: local.listen,
	})
	local.server.container = local
	return local
}

// There is deliberately no default listener for this role.
func (self *GatewayContainerListener) listen(network string, address string) (net.Listener, error) {
	if self.namespace == nil {
		return nil, ErrGatewayNotServing
	}
	return self.namespace.ListenInNamespace(network, address)
}

// Called once after the container is running. A socket arriving early
// receives a refusal, including during the daemon's port probes.
func (self *GatewayContainerListener) Start() error {
	if self == nil || self.namespace == nil || self.network == nil || self.networkId == (Id{}) || self.port != 0 {
		return ErrGatewayNotServing
	}
	// An import's snapshot keeps its harness's settings, which name the port of the incarnation that made them. The
	// container has loopback addresses of its own, so every incarnation takes the range's first port, and any other
	// only where something in the container holds that one.
	first := *self.server.settings
	first.PortLast, first.PortChoiceAttemptCount = first.PortFirst, 1
	port, err := ChooseGatewayPort(&first, self.listen, self.server.random)
	if err != nil {
		port, err = ChooseGatewayPort(self.server.settings, self.listen, self.server.random)
	}
	if err != nil {
		return err
	}
	self.port = port
	status := self.server.Start()
	if !status.Serving {
		return ErrGatewayNotServing
	}
	key, err := self.server.ListenerKey()
	if err != nil {
		return err
	}
	if _, err := GatewayListenerAddressesToProve(key); err != nil {
		return err
	}
	self.active.Store(true)
	return nil
}

// No calls after role shutdown, even while the listener is draining.
func (self *GatewayContainerListener) Close() {
	self.active.Store(false)
	self.server.Close()
}

// The socket authenticates the caller. Check the namespace and process
// identity again at use so a departed caller cannot leave a usable PID.
func (self *GatewayContainerListener) accepts(caller *EnclaveContainerCaller) bool {
	if !self.active.Load() || caller == nil || !caller.Tainted || !self.namespace.OwnsUid(caller.Peer.Uid) ||
		caller.NamespacePid <= 0 || len(caller.Ancestors) == 0 || caller.Ancestors[0].Pid != caller.Peer.Pid {
		return false
	}
	pid, inside := self.namespace.Contains(caller.Peer.Pid)
	if !inside || pid != caller.NamespacePid {
		return false
	}
	proc, err := self.server.processes.Process(caller.Peer.Pid)
	return err == nil && proc != nil && proc.Identity == caller.Ancestors[0] && proc.Identity.StartMillis > 0
}

// Check the executable and every parent link on the daemon's table.
// Never bind an ancestor outside the container, including the daemon
// that launched the entry point.
func (self *GatewayContainerListener) handle(caller *EnclaveContainerCaller, harness string) (*GatewayRunHandle, error) {
	if !self.accepts(caller) || !caller.Harness.Known() {
		return nil, ErrEnclaveContainerCaller
	}
	pid := caller.Peer.Pid
	var handle *GatewayRunHandle
	for _, ancestor := range caller.Ancestors {
		if _, inside := self.namespace.Contains(ancestor.Pid); !inside {
			break
		}
		proc, err := self.server.processes.Process(ancestor.Pid)
		if err != nil || proc == nil || ancestor.Pid != pid || proc.Identity != ancestor || ancestor.StartMillis <= 0 {
			return nil, ErrEnclaveContainerCaller
		}
		if ancestor == caller.Harness {
			if handle != nil || !gatewayHarnessNameMatches(self.server.settings.HarnessProcessNames[harness], proc.Name) {
				return nil, ErrEnclaveContainerCaller
			}
			handle = &GatewayRunHandle{Process: ancestor}
		} else if handle != nil {
			handle.Above = append(handle.Above, ancestor)
		}
		pid = proc.ParentPid
	}
	if handle == nil {
		return nil, ErrEnclaveContainerCaller
	}
	return handle, nil
}

// Verify the exact model names with the current signed catalog. Return
// just the metadata the installer uses. No config, costs, provider
// credentials, disclosure or unrelated catalog entries leave the daemon.
func gatewayContainerModels(harness string, key *HarnessModelsKeyRead, listing *InferModelsListing) (map[string]string, []string, []*EnclaveContainerModel, error) {
	if key == nil || key.Unreadable || key.Key == nil || listing == nil || len(harnessModelsTiers[harness]) == 0 ||
		key.Key.Allow != nil && len(key.Key.Allow) == 0 {
		return nil, nil, nil, ErrGatewayGrantInvalid
	}
	allowed := &GatewayGrant{Models: key.Key.Allow}
	tiers := map[string]string{}
	names := []string{}
	models := []*EnclaveContainerModel{}
	for _, tier := range harnessModelsTiers[harness] {
		name := key.Key.Harness[harness][tier]
		if name == "" || strings.ContainsAny(name, "*?[]") || !allowed.AllowsModel(name) {
			return nil, nil, nil, ErrGatewayGrantInvalid
		}
		tiers[tier] = name
		if slices.Contains(names, name) {
			continue
		}
		i := slices.IndexFunc(listing.Entries, func(entry *InferModelsEntry) bool {
			// no enclave has a copy of a person's own key
			return entry != nil && entry.Signed && entry.Kind != InferCatalogKindKey && entry.Unavailable == "" && entry.Tools && slices.Contains(entry.Names, name) &&
				slices.Contains(key.Key.TiersOn(), entry.Tier)
		})
		if i < 0 {
			return nil, nil, nil, ErrGatewayGrantInvalid
		}
		entry := listing.Entries[i]
		effort := strings.TrimPrefix(name, entry.Alias+"-")
		if entry.Alias == "" || effort == name {
			effort = string(entry.DefaultEffort)
		}
		models = append(models, &EnclaveContainerModel{
			Name: name, ContextWindow: entry.ContextWindow, MaxOutput: entry.MaxOutput, Tools: entry.Tools, Effort: effort,
			Images: slices.Contains(entry.Modalities, InferModalityImage),
		})
		names = append(names, name)
	}
	slices.Sort(names)
	slices.SortFunc(models, func(a, b *EnclaveContainerModel) int { return strings.Compare(a.Name, b.Name) })
	return tiers, names, models, nil
}

// What the sponsor's settings let harness use now.
func gatewayContainerSelection(ctx context.Context, network gatewayContainerNetwork, harness string) (map[string]string, []string, []*EnclaveContainerModel, error) {
	if ctx.Err() != nil || len(harnessModelsTiers[harness]) == 0 {
		return nil, nil, nil, ErrEnclaveContainerNoGrant
	}
	key, err := network.ModelsKey(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	listing, err := network.InferModels(ctx, nil, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	return gatewayContainerModels(harness, key, listing)
}

// Makes the container's grant for the harness of an import that was put back into a new incarnation (§43.7). Its snapshot
// keeps the harness's settings, and the grant that its `ur install <harness> --gateway` asked for ended with the daemon
// that made it. It is the grant a new install would make: the sponsor's models as they are now and the enclave's own
// limits. The room calls it, never the container, once the import's sealed files are proved.
func (self *Sidecar) restoreContainerGrant(ctx context.Context, harness string) error {
	if self.enclaveInferenceSponsor() == nil {
		return ErrHarnessConfigUnavailable
	}
	return restoreGatewayContainerGrant(ctx, self, harness)
}

// Makes the container grant of a harness again, for the models the sponsor's settings name now and the agent already
// registered.
func restoreGatewayContainerGrant(ctx context.Context, network gatewayContainerNetwork, harness string) error {
	_, names, _, err := gatewayContainerSelection(ctx, network, harness)
	if err != nil {
		return err
	}
	store, err := network.GatewayGrants()
	if err != nil {
		return err
	}
	id, err := network.resolveAgentId(harness, true)
	if err != nil {
		return err
	}
	_, _, err = store.Make(ctx, &GatewayGrantArgs{container: true, Harness: harness, AgentLabel: harness, AgentId: id, Models: names})
	return err
}

// Read the sponsor's settings on every use. No caller can supply a
// model, disclosure, price, budget, agent id or another network.
func (self *GatewayContainerListener) selection(ctx context.Context, harness string, agent string) (*EnclaveContainerGrant, []string, error) {
	if !self.active.Load() || agent != "" && agent != harness {
		return nil, nil, ErrEnclaveContainerNoGrant
	}
	tiers, names, models, err := gatewayContainerSelection(ctx, self.network, harness)
	if err != nil {
		return nil, nil, err
	}
	return &EnclaveContainerGrant{Harness: harness, Agent: harness, Container: true, NetworkId: self.networkId, Port: self.port, Tiers: tiers, Models: models}, names, nil
}

// A preview never registers an agent, writes a grant or issues a token.
// A real install leaves budget fields unset for the tagged subject's
// current limits and follows the ordinary inference disclosure gate.
func (self *GatewayContainerListener) MakeContainerGrant(ctx context.Context, caller *EnclaveContainerCaller, request *EnclaveContainerGrantRequest) (*EnclaveContainerGrant, error) {
	if !self.accepts(caller) || request == nil || request.Existing && !request.Preview ||
		request.Network != "" && !ToolIdNames(request.Network, self.networkId) {
		return nil, ErrEnclaveContainerCaller
	}
	view, names, err := self.selection(ctx, request.Harness, request.Agent)
	if err != nil {
		return nil, err
	}
	if request.Existing {
		if _, _, err := self.standing(ctx, view, names); err != nil {
			return nil, err
		}
	}
	if !self.accepts(caller) || ctx.Err() != nil {
		return nil, ErrEnclaveContainerCaller
	}
	if request.Preview {
		view.Challenge, err = self.challenge()
		if err != nil {
			return nil, err
		}
		return view, nil
	}
	store, err := self.network.GatewayGrants()
	if err != nil {
		return nil, err
	}
	id, err := self.network.resolveAgentId(view.Agent, true)
	if err != nil {
		return nil, err
	}
	if !self.accepts(caller) {
		return nil, ErrEnclaveContainerCaller
	}
	_, _, err = store.Make(ctx, &GatewayGrantArgs{container: true, Harness: view.Harness, AgentLabel: view.Agent, AgentId: id, Models: names})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// Read-only standing check, also required after authorization changes.
func (self *GatewayContainerListener) standing(ctx context.Context, view *EnclaveContainerGrant, names []string) (*GatewayGrantStore, *GatewayGrant, error) {
	store, err := self.network.GatewayGrants()
	if err != nil {
		return nil, nil, err
	}
	grant, err := store.GrantOf(view.Harness, view.Agent)
	if err != nil {
		return nil, nil, err
	}
	id, err := self.network.resolveAgentId(view.Agent, false)
	if err != nil || !grant.Container || grant.AgentId != id || !slices.Equal(grant.Models, names) ||
		grant.DayNanoUsd != nil || grant.MonthNanoUsd != nil || ctx.Err() != nil || !self.active.Load() {
		return nil, nil, ErrEnclaveContainerNoGrant
	}
	return store, grant, nil
}

// The socket asks for a grant separately. Minting rechecks it.
func (self *GatewayContainerListener) ContainerGrant(ctx context.Context, harness string, agent string) (*EnclaveContainerGrant, error) {
	view, names, err := self.selection(ctx, harness, agent)
	if err != nil {
		return nil, err
	}
	if _, _, err := self.standing(ctx, view, names); err != nil {
		return nil, err
	}
	return view, nil
}

// Bind to the authenticated socket caller, never a supplied process or
// an unbound session. Only the short-lived token crosses the socket.
func (self *GatewayContainerListener) MintContainerToken(ctx context.Context, caller *EnclaveContainerCaller, grant *EnclaveContainerGrant) (*EnclaveContainerToken, error) {
	if !self.accepts(caller) || grant == nil || !grant.Container || grant.NetworkId != self.networkId {
		return nil, ErrEnclaveContainerCaller
	}
	view, names, err := self.selection(ctx, grant.Harness, grant.Agent)
	if err != nil {
		return nil, err
	}
	store, current, err := self.standing(ctx, view, names)
	if err != nil {
		return nil, err
	}
	if store.settings.TokenLife <= 0 || store.settings.TokenLife > DefaultGatewaySettings().TokenLife {
		return nil, ErrGatewayGrantInvalid
	}
	handle, err := self.handle(caller, grant.Harness)
	if err != nil {
		return nil, err
	}
	token, record, err := store.mint(ctx, current.GrantId, handle, true)
	if err != nil {
		return nil, err
	}
	if !self.accepts(caller) || !self.permits(ctx, self.networkId, current, record) {
		return nil, ErrEnclaveContainerCaller
	}
	return &EnclaveContainerToken{Token: token, ExpiresMillis: record.ExpiresMillis}, nil
}

// Tokens lose authority when the process, grant, registration, sponsor,
// network, current model selection or the incarnation stops matching.
func (self *GatewayContainerListener) permits(ctx context.Context, networkId Id, grant *GatewayGrant, record *GatewayTokenRecord) bool {
	if !self.active.Load() || networkId != self.networkId || grant == nil || !grant.Container || record == nil ||
		record.GrantId != grant.GrantId || record.Handle == nil || record.ExpiresMillis <= self.server.clock.Now().UnixMilli() {
		return false
	}
	proc := record.Handle.Process
	if _, inside := self.namespace.Contains(proc.Pid); !inside {
		return false
	}
	current, err := self.server.processes.Process(proc.Pid)
	if err != nil || current == nil || proc.StartMillis <= 0 || current.Identity != proc ||
		!gatewayHarnessNameMatches(self.server.settings.HarnessProcessNames[grant.Harness], current.Name) {
		return false
	}
	view, names, err := self.selection(ctx, grant.Harness, grant.AgentLabel)
	if err != nil {
		return false
	}
	_, live, err := self.standing(ctx, view, names)
	return err == nil && grant.GrantId == live.GrantId && grant.AgentId == live.AgentId && slices.Equal(grant.Models, live.Models)
}

// Keep the key outside the container. Only the SHA-256 digest of each
// address's expected answer crosses the socket, for a single nonce.
func (self *GatewayContainerListener) challenge() (*EnclaveContainerChallenge, error) {
	key, err := self.server.ListenerKey()
	if err != nil {
		return nil, err
	}
	addresses, err := GatewayListenerAddressesToProve(key)
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(key.Key)
	if err != nil || len(raw) == 0 {
		return nil, ErrGatewayListenerUnproven
	}
	defer clear(raw)
	proof := self.server.proof
	challenge := &EnclaveContainerChallenge{KeyId: key.KeyId, Nonce: make([]byte, self.server.settings.ListenerProofNonceByteCount), Digests: map[string][]byte{}}
	if _, err := io.ReadFull(proof.random, challenge.Nonce); err != nil {
		return nil, err
	}
	proof.stateLock.Lock()
	defer proof.stateLock.Unlock()
	held := proof.keyIdKeys[key.KeyId]
	if held == nil || !hmac.Equal(held.key, raw) {
		return nil, ErrGatewayListenerUnproven
	}
	held.nonce = slices.Clone(challenge.Nonce)
	held.pending = slices.Clone(addresses)
	for _, address := range addresses {
		digest := sha256.Sum256(GatewayListenerMac(raw, key.KeyId, challenge.Nonce, address))
		challenge.Digests[address] = digest[:]
	}
	return challenge, nil
}

// Verify each actual loopback response before asking for a credential.
// The daemon can name only the port's IPv4 and optional IPv6 loopbacks.
func ProveContainerGateway(ctx context.Context, settings *GatewaySettings, grant *EnclaveContainerGrant) error {
	return proveContainerGateway(ctx, settings, grant, proveGatewayListenerMac)
}

// The proof verifier sees the response of the requested address only.
// Tests supply the same verifier over a synthetic listener.
func proveContainerGateway(ctx context.Context, settings *GatewaySettings, grant *EnclaveContainerGrant,
	prove func(context.Context, *GatewaySettings, string, string, []byte, func([]byte) bool) error) error {
	if settings == nil || grant == nil || !grant.Container || grant.Challenge == nil || grant.Port < 1 || grant.Port > 65535 {
		return ErrGatewayListenerUnproven
	}
	proof := grant.Challenge
	if len(proof.Nonce) != settings.ListenerProofNonceByteCount || proof.KeyId == "" || len(proof.Digests) < 1 || len(proof.Digests) > 2 {
		return ErrGatewayListenerUnproven
	}
	for _, address := range GatewayLoopbackAddresses(grant.Port)[:len(proof.Digests)] {
		want := proof.Digests[address]
		if len(want) != sha256.Size {
			return ErrGatewayListenerUnproven
		}
		if err := prove(ctx, settings, proof.KeyId, address, proof.Nonce, func(mac []byte) bool {
			got := sha256.Sum256(mac)
			return hmac.Equal(got[:], want)
		}); err != nil {
			return err
		}
	}
	return nil
}
