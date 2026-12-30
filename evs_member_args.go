//go:build !ios_extension

// The store's endpoints, sealed storage and verified state used by app and browser EVS and gkm clients: each client
// takes its endpoint from the store handle (sidecar_store_handle.go), today's on Pro and Team.
package sidecar

import (
	"context"
	"fmt"
)

// The args an EvsClient takes from this Sidecar for the network it is enrolled in: the store handle's evs endpoint,
// on hosted the service url, SidecarApi's transport, ServiceToken and ForgetServiceToken, and on a store this device
// holds its own service with no token; Sign, the identity, the evs component's sealed directory, events,
// the clock, the log, settings.Evs, the team directory's hooks around a create (§16.11's default and private rows,
// QD-748), and SignProvenance with settings.AgentSubkeys, so the agent's subkey in this network's keychain.ur signs a
// push made for its agent_id and a reader holds certificates to this sidecar's bound (evs_provenance.go; owner decision
// 470). gkm, the verified config state and the statement poster are the caller's, from KEYS, TEAM and CORE-M2-02 as
// each lands. ConfigFollow and ConfigWait go to this Sidecar's config follower, whose verified state a member's config
// is: a caller whose config no follower moves clears ConfigWait, so a pin above its state is withheld at once.
func (self *Sidecar) EvsClientArgs(gkm GkmClient, config EvsConfigFunction, fileStatement EvsFileStatementFunction) (*EvsClientArgs, error) {
	return self.evsClientArgs(gkm, config, fileStatement, nil)
}

// Builds EVS args from the active store, or from a handle the caller already uses for the log.
func (self *Sidecar) evsClientArgs(gkm GkmClient, config EvsConfigFunction, fileStatement EvsFileStatementFunction, handle *StorageStoreHandle) (*EvsClientArgs, error) {
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return nil, fmt.Errorf("%w: evs needs an enrolled network", errInvalidSettings)
	}
	store, err := self.instance.Store(networkId).Directory(evsComponentName, evsComponentName)
	if err != nil {
		return nil, err
	}
	// the store handle's evs endpoint: today's url, transport and tokens on hosted, the device's own service on an
	// island it holds (sidecar_store_handle.go)
	if handle == nil {
		handle = self.CurrentStore()
	}
	if err := handle.Err(); err != nil {
		return nil, err
	}
	endpoint := handle.Evs()
	args := &EvsClientArgs{
		SupportLog:         self.settings.SupportLog,
		NetworkId:          *networkId,
		EvsUrl:             endpoint.Url,
		Transport:          endpoint.Transport,
		ServiceToken:       endpoint.Token,
		ForgetServiceToken: endpoint.ForgetToken,
		PeerAuthenticated:  endpoint.PeerAuthenticated,
		observeStoreMove:   endpoint.observeStoreMove,
		repoRoute:          endpoint.repoRoute,
		observeStoreStop:   endpoint.observeStoreStop,
		Sign:               self.Sign,
		Identity:           self.currentIdentity,
		Out:                self.out,
		Gkm:                gkm,
		Store:              store,
		GitDirectory:       self.gitDirectory(*networkId),
		Git:                self.settings.Git,
		TemporaryDirectory: self.instance.temporaryDirectory(),
		Config:             config,
		FileStatement:      fileStatement,
		Emit:               self.emitEvent,
		Clock:              self.clock,
		Log:                self.log,
		Settings:           self.settings.Evs,
		RepoCreated:        self.announceCreatedRepo,
		ConfigFollow:       self.evsConfigFollow,
		ConfigWait:         self.evsConfigWait,
		SignProvenance:     self.signEvsProvenance,
		AgentSubkeys:       self.settings.AgentSubkeys,
	}
	self.setMemberEvsHooks(args)
	return args, nil
}

// The args a GkmApi takes from this Sidecar for the network it is enrolled in: the store handle's gkm endpoint, on
// hosted the gkm url, SidecarApi's transport, ServiceToken, GrantedServiceToken and ForgetServiceToken, which drops a
// token gkm answered 401 so the call's one retry presents a new one, and on a store this device holds its own service
// with no token; the clock and settings.Gkm. The caller sets the repo scopes its verified state gives (SetRepoScopes).
// Off the forwarding extension's leg, whose gkm clients take hosted args of their own (bridge_forward_client.go).
func (self *Sidecar) GkmApiArgs() (*GkmApiArgs, error) {
	if self.enrolledNetworkId() == nil || self.sidecarApi == nil {
		return nil, fmt.Errorf("%w: gkm needs an enrolled network", errInvalidSettings)
	}
	// the store handle's gkm endpoint: today's url, transport and tokens on hosted, the device's own service on an
	// island it holds (sidecar_store_handle.go)
	handle := self.CurrentStore()
	if err := handle.Err(); err != nil {
		return nil, err
	}
	endpoint := handle.Gkm()
	return &GkmApiArgs{
		GkmUrl:              endpoint.Url,
		Transport:           endpoint.Transport,
		ServiceToken:        GkmServiceTokenFunction(endpoint.Token),
		GrantedServiceToken: endpoint.GrantedToken,
		ForgetServiceToken:  GkmForgetServiceTokenFunction(endpoint.ForgetToken),
		PeerAuthenticated:   endpoint.PeerAuthenticated,
		repoRoute:           endpoint.repoRoute,
		Settings:            self.settings.Gkm,
		Clock:               self.clock,
	}, nil
}

// EvsClientArgs.ConfigFollow: one follow of the network's authorization log through the config follower's client
// (ConfigClient.CatchUp, within its FollowTimeout). Nothing where no follower stands yet, which follows on its own.
func (self *Sidecar) evsConfigFollow(ctx context.Context) error {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil
	}
	client := follower.Client()
	if client == nil {
		return nil
	}
	return client.CatchUp(ctx)
}

// EvsClientArgs.ConfigWait: waits until the network's config follower's client has applied position n
// (ConfigClient.WaitForPin), the client whose newest verified state the follower's VerifiedState gives, standing or
// still catching up to its anchor; a read's wait (evsReadWaitKey) ends sooner where the follows go on failing
// (waitForReadersPin). ErrEvsNoConfig at once where no follower or client runs, which withholds the statement as before.
func (self *Sidecar) evsConfigWait(ctx context.Context, n uint64) error {
	follower := self.ConfigFollower()
	if follower == nil {
		return ErrEvsNoConfig
	}
	client := follower.followingClient()
	if client == nil {
		return ErrEvsNoConfig
	}
	wait := client.WaitForPin
	if ctx.Value(evsReadWaitKey{}) != nil {
		wait = client.waitForReadersPin
	}
	_, err := wait(ctx, n)
	return err
}

// What EnablePrefixRules takes from this Sidecar (DESIGN-DETAILS 16.2.5, 16.2.7): the config follower's head reader,
// which opens a set whose entry this device no longer keeps, and its AclEngine's AllowPrefixWrite, the writer's local
// refusal. With no follower standing no set is opened that way and every write to a ruled repo is refused pending.
func (self *Sidecar) EvsPrefixRulesArgs() *EvsPrefixRulesArgs {
	return &EvsPrefixRulesArgs{
		Heads: func() ConfigHeadReader {
			follower := self.ConfigFollower()
			if follower == nil {
				return nil
			}
			return follower.Heads()
		},
		AllowWrite: func(write *AclPrefixWrite) AclPrefixWriteDecision {
			var engine *AclEngine
			if follower := self.ConfigFollower(); follower != nil {
				engine = follower.AclEngine()
			}
			if engine == nil {
				return AclPrefixWriteDecision{AclDecision: AclDecision{Reason: AclReasonNoState}, Line: AclPrefixReasonPending, Detail: AclPrefixDetailPending}
			}
			return engine.AllowPrefixWrite(write)
		},
	}
}
