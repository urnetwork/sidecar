//go:build !ios_extension && !sidecar_http

// How a Go app's run joins the network as itself (go_app_member.go says what that is; DESIGN-COMPUTE.md §58.6).
//
//	client    an ephemeral child of this device's client, which api ends once it was away for its time. Its token, like
//	          each key here, stays in this process: the Go app calls the host and never holds one
//	admitted  by the file's Delegation (go_app_delegation.go), for a day at the most. A run that lasts longer joins again
//	reads     with service tokens of its own, so the storage gives it what its tag may read, and with the repo keys that
//	          this device wrapped to the Delegation. What it keeps is in memory and ends with it
//	storage   hosted, or held by this device. Through a store on another device a run would need a connection of its own
//	          there: until then such a run is refused, and nothing is written under the person's name instead
//	leaves    revoked by its own signature where the network answers in time. Where it doesn't the admission ends by
//	          itself, and nobody has the key

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	goAppAdmissionLifetime = 24 * time.Hour
	// how often a run says that it is there, well within the time after which api ends an ephemeral client
	goAppPresenceInterval = 10 * time.Minute
	// how long after an entry of the log the services' gates may still not know it, and how often it is tried again
	goAppGateLag  = 15 * time.Second
	goAppGateWait = 500 * time.Millisecond
	// how often a repo key that isn't there yet is asked for, each wait twice the one before
	goAppKeyTryCount = 5
	// api learns that it is a Go app and never which
	goAppClientDescription = "Go app"
	// how a run's sidecar ends, as api's tick would end it. As lost or removed it would drop its Delegation's reader key
	// (configApplySidecarRevoke), so each stop would cost the file its Delegation and the repos a new key
	goAppLeaveReason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED
)

var (
	errGoAppNoNetwork = newGoAppError(GoAppCodeOffline, "this Go app can't sign for itself while the network is away, so nothing is read or written", nil)
	errGoAppElsewhere = newGoAppError(GoAppCodeRefused, "the network's storage is on another device, where a Go app can't go as itself yet", nil)
	errGoAppUnshared  = newGoAppError(GoAppCodeRefused, "this device may not share that storage with a Go app: a device that administers it has to run it", nil)
	errGoAppOldServer = errors.New("go app: the server doesn't know a Go app's own client")
)

// Why a run couldn't join, for its program.
func goAppJoinError(err error) error {
	refusal, apiErr := &GoAppError{}, &SidecarApiError{}
	switch {
	case err == nil || errors.As(err, &refusal):
		return err
	case errors.Is(err, errGoAppOldServer):
		return newGoAppError(GoAppCodeRefused, "the network's server is older than Go apps that sign for themselves", err)
	case errors.Is(err, ErrSidecarActRefused), errors.As(err, &apiErr) && apiErr.Status/100 == 4 && apiErr.Status != http.StatusTooManyRequests:
		return newGoAppError(GoAppCodeRefused, "the network didn't let this Go app sign for itself", err)
	}
	return newGoAppError(GoAppCodeOffline, errGoAppNoNetwork.Message, err)
}

// A run's sidecar in the network. See goAppMember.
type goAppSidecarMember struct {
	network  *goAppSidecarNetwork
	args     *goAppJoinArgs
	identity *SidecarIdentity
	// of the Delegation that admitted it
	delegationId []byte
	tagId        Id
	readerKey    hpke.PrivateKey
	end          time.Time

	ctx    context.Context
	cancel context.CancelFunc
	work   sync.WaitGroup

	api      *SidecarApi
	tokens   sidecarServiceTokens
	gkmApi   *GkmApi
	gkm      *GkmGroupClient
	evs      *EvsClient
	instance *SidecarInstance
	lapsed   atomic.Bool

	stateLock sync.Mutex
	// nil once it left
	keys *sidecarIdentityKeys
	// until then a gate may not know what the log says
	lagEnd      time.Time
	repoIdRepos map[Id]goAppEvsRepo
}

var _ goAppMember = (*goAppSidecarMember)(nil)

// See goAppNetwork.
func (self *goAppSidecarNetwork) join(ctx context.Context, args *goAppJoinArgs) (goAppMember, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.JoinTimeout)
	defer cancel()
	member, err := self.joinSidecar(ctx, args)
	if err != nil {
		self.sidecar.log.Infof("[go-app]a run couldn't join the network: %v", err)
		return nil, goAppJoinError(err)
	}
	return member, nil
}

// The storage as a run's own sidecar reaches it: hosted under its tokens, or this device's own service under its key.
func (self *goAppSidecarNetwork) memberStore(member *goAppSidecarMember) (evs StorageEndpoint, gkm StorageEndpoint, err error) {
	store := self.sidecar.CurrentStore()
	if err := store.Err(); err != nil {
		return StorageEndpoint{}, StorageEndpoint{}, err
	}
	evs, gkm = store.Evs(), store.Gkm()
	if !evs.PeerAuthenticated {
		for _, endpoint := range []*StorageEndpoint{&evs, &gkm} {
			endpoint.Token, endpoint.GrantedToken, endpoint.ForgetToken = member.token, member.grantedToken, member.forgetToken
			// a move of the store is the device's to follow
			endpoint.observeStoreMove = nil
		}
		return evs, gkm, nil
	}
	own, ok := evs.Transport.(*storageOwnTransport)
	if !ok {
		return StorageEndpoint{}, StorageEndpoint{}, errGoAppElsewhere
	}
	if member.identity == nil {
		// asked before there is one
		return evs, gkm, nil
	}
	// not as the device's own caller, which the service lets do all: by the key that the log admitted
	handle := NewStorageInProcessStoreHandle(store.Ref(), own.service, &StoragePeer{
		NetworkId: member.identity.NetworkId, ClientId: member.identity.ClientId, SidecarId: member.identity.SidecarId,
		IdentityPublicKey: bytes.Clone(member.identity.IdentityPublicKey), Tagged: true,
	})
	return handle.Evs(), handle.Gkm(), nil
}

// Makes a sidecar for the run and has the file's Delegation admit it.
func (self *goAppSidecarNetwork) joinSidecar(ctx context.Context, args *goAppJoinArgs) (joined *goAppSidecarMember, returnErr error) {
	sidecar := self.sidecar
	member := &goAppSidecarMember{network: self, args: args, repoIdRepos: map[Id]goAppEvsRepo{}}
	if _, _, err := self.memberStore(member); err != nil {
		return nil, err
	}
	if sidecar.sidecarApi == nil || sidecar.instance == nil {
		return nil, errGoAppNoNetwork
	}
	delegation, err := self.delegations.ensure(ctx, args)
	if err != nil {
		return nil, err
	}
	defer delegation.erase()
	member.delegationId, member.tagId = delegation.Id, delegation.TagId
	if member.readerKey, err = LoadGkmDelegationKey(delegation.ReaderSeed); err != nil {
		return nil, err
	}
	if member.keys, err = newSidecarIdentityKeys(rand.Reader); err != nil {
		return nil, err
	}
	member.ctx, member.cancel = context.WithCancel(sidecar.ctx)
	defer func() {
		if returnErr != nil {
			member.close()
		}
	}()
	if err := member.mint(ctx); err != nil {
		return nil, err
	}

	client, state, _, err := self.delegations.log()
	if err != nil {
		return nil, err
	}
	now := sidecar.statementTime()
	endMillis := min(now.Add(goAppAdmissionLifetime).UnixMilli(), delegation.EndMillis)
	admission, err := delegation.admit(state, member.identity, endMillis, sidecar.statementNotAfterMs())
	if err != nil {
		return nil, err
	}
	if err := self.postSigned(ctx, client, admission); err != nil {
		return nil, err
	}
	if row := client.VerifiedState().SidecarRow(member.identity.SidecarId); row == nil || row.GetRevokedAt() != 0 {
		return nil, fmt.Errorf("%w: a Go app's sidecar", ErrSidecarActRefused)
	}
	member.end = time.UnixMilli(endMillis)
	member.lag()
	if err := member.open(client.VerifiedState()); err != nil {
		return nil, err
	}
	member.work.Go(member.stay)
	return member, nil
}

// Files a statement that this device didn't sign, and waits until its log has it.
func (self *goAppSidecarNetwork) postSigned(ctx context.Context, client *ConfigClient, signed []byte) error {
	log, err := self.sidecar.CurrentStore().LogClient()
	if err != nil {
		return err
	}
	pin, err := log.PostConfigDelta(ctx, signed)
	if err != nil {
		return err
	}
	return goAppAwaitLog(ctx, client, pin.GetVersion())
}

// Has api make the run's client and binds it to the run's key.
func (self *goAppSidecarMember) mint(ctx context.Context) error {
	sidecar := self.network.sidecar
	device := sidecar.currentIdentity()
	if device == nil {
		return errGoAppNoNetwork
	}
	minted, err := sidecar.sidecarApi.AuthClient(ctx, &SidecarAuthClientArgs{SourceClientId: &device.ClientId,
		Description: goAppClientDescription, DeclaresNoEgress: true, Ephemeral: true})
	if err != nil {
		return err
	}
	if minted.ByClientJwt == "" {
		return errGoAppOldServer
	}
	networkId, clientId, ok := sidecarJwtClient(minted.ByClientJwt)
	self.api = sidecar.sidecarApi.withByJwt(minted.ByClientJwt)
	// known from here on, so that leaving removes it
	self.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), ClientId: clientId, Generation: 1,
		IdentityPublicKey: self.keys.identityPublicKey(), ClientPublicKey: self.keys.clientPublicKey()}
	if !ok || networkId != device.NetworkId || minted.ClientId != (Id{}) && minted.ClientId != clientId {
		return fmt.Errorf("%w: the token doesn't name the client that was made", ErrSidecarApiReply)
	}
	if !minted.AdminRefused || !minted.StrictExp || !minted.DeclaresNoEgress || minted.Close == "" {
		// it could do more than a Go app may, or would outlive it
		return errGoAppOldServer
	}
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{NetworkId: networkId, SidecarId: self.identity.SidecarId, ClientId: clientId,
		Generation: 1, IssuedAt: sidecar.clock.Now()}, self.keys.identitySeed, self.keys.clientKeySeed)
	if err != nil {
		return err
	}
	if generation, err := self.api.Bind(ctx, binding); err != nil {
		return err
	} else if generation != 1 {
		return fmt.Errorf("%w: api bound generation %d of a new client", ErrSidecarApiReply, generation)
	}
	clientKeySeed := self.keys.clientKeySeedCopy()
	defer clear(clientKeySeed)
	signer, err := newDpopSigner(clientKeySeed, sidecar.clock.Now, self.api.currentApiClockOffset, rand.Reader)
	if err != nil {
		return err
	}
	self.api.setDpopSigner(signer)
	return nil
}

// Makes its clients of the storage and of the keys, which keep what they hold in memory.
func (self *goAppSidecarMember) open(state *ConfigState) error {
	sidecar, networkId := self.network.sidecar, self.identity.NetworkId
	host := sidecar.EvsClient()
	if host == nil {
		return errGoAppNoNetwork
	}
	evs, gkm, err := self.network.memberStore(self)
	if err != nil {
		return err
	}
	instanceSettings := DefaultSidecarSettings()
	instanceSettings.Log = sidecar.log
	instanceSettings.KeychainSettings.AutoLockTimeout = 0
	if self.instance, err = NewSidecarInstance(self.ctx, &SidecarInstanceArgs{Backend: NewSidecarMemoryBackend(), KeyStore: NewSidecarMemoryKeyStore(), Settings: instanceSettings}); err != nil {
		return err
	}
	if err := self.instance.Unlock(nil); err != nil {
		return err
	}
	if _, err := self.instance.createKeychain(networkId); err != nil {
		return err
	}
	if self.gkmApi, err = NewGkmApi(&GkmApiArgs{GkmUrl: gkm.Url, Transport: gkm.Transport, ServiceToken: GkmServiceTokenFunction(gkm.Token),
		GrantedServiceToken: gkm.GrantedToken, ForgetServiceToken: GkmForgetServiceTokenFunction(gkm.ForgetToken),
		PeerAuthenticated: gkm.PeerAuthenticated, Settings: sidecar.settings.Gkm, Clock: sidecar.clock}); err != nil {
		return err
	}
	self.setScopes(state)
	readerKeySha256 := sha256.Sum256(self.readerKey.PublicKey().Bytes())
	if self.gkm, err = NewGkmGroupClient(&GkmGroupClientArgs{SidecarId: self.identity.SidecarId, NetworkId: networkId, DelegationId: self.delegationId, Api: self.gkmApi,
		Sign: self.signNothing, Secrets: self.instance.secrets(networkId, gkmUpkeepSecretsNamespace), IdentityPublicKey: self.identity.IdentityPublicKey,
		ReaderPrivateKey: func(keySha256 []byte) (hpke.PrivateKey, error) {
			if !bytes.Equal(keySha256, readerKeySha256[:]) {
				return nil, ErrGkmKeyMissing
			}
			return self.readerKey, nil
		},
		Settings: sidecar.settings.Gkm, Clock: sidecar.clock, Log: sidecar.log}); err != nil {
		return err
	}
	self.gkm.AuthAdvanced(state)
	store, err := self.instance.Store(&networkId).Directory(evsComponentName, evsComponentName)
	if err != nil {
		return err
	}
	if self.evs, err = NewEvsClient(&EvsClientArgs{NetworkId: networkId, EvsUrl: evs.Url, Transport: evs.Transport, ServiceToken: evs.Token,
		ForgetServiceToken: evs.ForgetToken, PeerAuthenticated: evs.PeerAuthenticated, Sign: self.sign,
		// this member's own instance is memory alone
		TemporaryDirectory: sidecar.instance.temporaryDirectory(),
		Identity:           func() *SidecarIdentity { return self.identity.clone() }, Gkm: &goAppKeys{gkmRefusingClient: gkmRefusingClient{}, member: self}, Store: store,
		Config: func() GkmAuthView {
			if _, state, _, err := self.network.delegations.log(); err == nil {
				return state
			}
			return nil
		},
		ConfigWait: sidecar.evsConfigWait, ConfigFollow: sidecar.evsConfigFollow, Clock: sidecar.clock, Log: sidecar.log, Settings: self.network.settings.memberEvs(sidecar.settings.Evs)}); err != nil {
		return err
	}
	self.evs.EnablePrefixRules(sidecar.EvsPrefixRulesArgs())
	return self.evs.StartSubscriptions()
}

// How a run's sidecar uses the storage, by how its device does. Nothing starts again as this client, so closing it takes
// its leases off evs, which else tells a client that is gone of each change for up to evsLeaseLife.
func (self *GoAppSettings) memberEvs(device *EvsSettings) *EvsSettings {
	settings := *device
	settings.CacheByteCount = self.JoinCacheByteCount
	settings.SubscribeWakesOnly, settings.SubscribeCloseTimeout = true, self.LeaveTimeout
	return &settings
}

// Says now and then that the run is there, which keeps its client, and hears when the network let go of it.
func (self *goAppSidecarMember) stay() {
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-self.network.sidecar.clock.After(goAppPresenceInterval):
		}
		_, err := self.api.SyncPoll(self.ctx, nil)
		if apiErr := (&SidecarApiError{}); errors.As(err, &apiErr) && (apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden) {
			self.lapsed.Store(true)
			return
		}
	}
}

// See goAppMember.
func (self *goAppSidecarMember) sidecarId() Id {
	return self.identity.SidecarId
}

// See goAppMember.
func (self *goAppSidecarMember) evsRepo(ctx context.Context, repoId Id) (goAppEvsRepo, error) {
	write, ok := self.args.access()[repoId]
	if !ok {
		if goAppChecksSwitchedOff() {
			// a test asks what the run's keys and the network's policy say to that by themselves
			return &goAppMemberRepo{EvsRepo: self.evs.Repo(repoId), member: self, repoId: repoId}, nil
		}
		return nil, errGoAppRefused
	}
	_, state, _, err := self.network.delegations.log()
	if err != nil {
		return nil, err
	}
	now := self.network.sidecar.statementTime()
	if row := state.SidecarRow(self.identity.SidecarId); self.lapsed.Load() || !now.Before(self.end) || row == nil || row.GetRevokedAt() != 0 {
		return nil, errGoAppLapsed
	}
	if !self.mayReach(state, repoId, write, now) {
		// allowed since it joined
		ctx, cancel := context.WithTimeout(ctx, self.network.settings.JoinTimeout)
		defer cancel()
		delegation, err := self.network.delegations.ensure(ctx, self.args)
		if err != nil {
			return nil, goAppJoinError(err)
		}
		delegation.erase()
		if !bytes.Equal(delegation.Id, self.delegationId) {
			return nil, errGoAppLapsed
		}
		if _, state, _, err = self.network.delegations.log(); err != nil {
			return nil, err
		}
		if !self.mayReach(state, repoId, write, now) {
			return nil, errGoAppUnshared
		}
		self.lag()
		self.setScopes(state)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo := self.repoIdRepos[repoId]
	if repo == nil {
		repo = &goAppHeldRepo{repo: &goAppMemberRepo{EvsRepo: self.evs.Repo(repoId), member: self, repoId: repoId}, repoId: repoId, allows: self.args.allows}
		self.repoIdRepos[repoId] = repo
	}
	return repo, nil
}

// Whether the log lets the run into a repo as far as this.
func (self *goAppSidecarMember) mayReach(state *ConfigState, repoId Id, write bool, now time.Time) bool {
	acl, err := state.Acl()
	if err != nil {
		return false
	}
	rights := acl.EvsAccess(AclSidecarSubject(self.identity.SidecarId), repoId, AclTokenAudienceEvs, now).Rights
	return rights.Has(AclEvsRead) && (!write || rights.Has(AclEvsWrite))
}

// Has the key client ask for what the tag may do now.
func (self *goAppSidecarMember) setScopes(state *ConfigState) {
	acl, err := state.Acl()
	if err != nil {
		return
	}
	scopes := []GkmRepoScope{}
	for repoId, write := range acl.goAppGrants(self.tagId, self.network.sidecar.statementTime()) {
		role := GkmScopeRoleRead
		if write {
			role = GkmScopeRoleWrite
		}
		scopes = append(scopes, GkmRepoScope{RepoId: repoId, Role: role})
	}
	self.gkmApi.SetRepoScopes(scopes)
}

// Notes that the log just changed for this sidecar.
func (self *goAppSidecarMember) lag() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lagEnd = self.network.sidecar.clock.Now().Add(goAppGateLag)
}

// Signs as the run, and only what a run signs: its files' pushes.
func (self *goAppSidecarMember) sign(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
	if purpose != evsPushPurpose || signedType != bridge.SignedType_SIGNED_EVS_PUSH {
		return nil, fmt.Errorf("%w: a Go app signs no type %#x", ErrSidecarSignRefused, int32(signedType))
	}
	return self.signAs(purpose, signedType, body)
}

// Refuses: the device rotates and delivers a repo's keys, never a Go app.
func (self *goAppSidecarMember) signNothing(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
	return nil, fmt.Errorf("%w: a Go app signs no type %#x", ErrSidecarSignRefused, int32(signedType))
}

// Signs as the app's device, for the one purpose. An error once it has left.
func (self *goAppSidecarMember) signAs(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keys == nil {
		return nil, fmt.Errorf("%w: the Go app ended", ErrSidecarSignRefused)
	}
	key, err := bridge.NewSigningKey(self.keys.identitySeed)
	if err != nil {
		return nil, err
	}
	signature, err := key.Sign(purpose, signedType, body)
	if err != nil {
		return nil, err
	}
	signed := &bridge.Signed{Type: uint32(signedType), SignerId: self.identity.SidecarId.Bytes(), Body: bytes.Clone(body), Signature: signature}
	if SignedCarriesSignerKey(signedType) {
		signed.PublicKey = key.PublicKey()
	}
	return signed, nil
}

// See EvsServiceTokenFunction.
func (self *goAppSidecarMember) token(ctx context.Context, resource string, scopes []string) (string, error) {
	token, _, err := self.grantedToken(ctx, resource, scopes)
	return token, err
}

// See EvsForgetServiceTokenFunction.
func (self *goAppSidecarMember) forgetToken(resource string, scopes []string) {
	self.tokens.forget(newSidecarServiceTokenKey(resource, scopes))
}

// A service token of the run's own. Right after the log changed it waits for a gate that doesn't know that yet, the run's
// own admission included.
func (self *goAppSidecarMember) grantedToken(ctx context.Context, resource string, scopes []string) (string, []string, error) {
	scopes = slices.Compact(slices.Sorted(slices.Values(scopes)))
	key, clock := newSidecarServiceTokenKey(resource, scopes), self.network.sidecar.clock
	for {
		now := clock.Now()
		if token, ok := self.tokens.get(key, 1, now); ok {
			return token, scopes, nil
		}
		token, err := self.api.ExchangeToken(ctx, resource, scopes)
		if err == nil && key == newSidecarServiceTokenKey(resource, token.Scopes) {
			keepFor := self.network.sidecar.settings.TokenRefreshSettings.ServiceTokenCacheTimeout
			if 0 < token.ExpiresIn {
				keepFor = min(keepFor, token.ExpiresIn)
			}
			self.tokens.put(key, &sidecarServiceTokenEntry{accessToken: token.AccessToken, generation: 1, keepUntil: now.Add(keepFor)})
			return token.AccessToken, scopes, nil
		}
		self.stateLock.Lock()
		lags := now.Before(self.lagEnd)
		self.stateLock.Unlock()
		if err != nil {
			refusal := sidecarServiceTokenRefusalOf(err)
			behind := lags && (refusal.scopeRefused || refusal.unadmitted && self.admittedInLog())
			if !behind {
				if refusal.final && !refusal.scopeRefused {
					// api doesn't know the client any more
					self.lapsed.Store(true)
				}
				return "", nil, err
			}
			// api's gate doesn't know yet that the log let the run in, or how far
		} else if !lags {
			return token.AccessToken, slices.Clone(token.Scopes), nil
		}
		select {
		case <-clock.After(goAppGateWait):
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}
}

// Whether the log as this device has it admits the run, where the exchange refuses its client as one that isn't admitted.
// api's gate hears of an entry within 5 s (DESIGN.md §8.9), and a run asks for its first token sooner than that. A run that
// the network let go of has no such wait.
func (self *goAppSidecarMember) admittedInLog() bool {
	_, state, _, err := self.network.delegations.log()
	if err != nil {
		return false
	}
	row := state.SidecarRow(self.identity.SidecarId)
	return row != nil && row.GetRevokedAt() == 0
}

// See goAppMember.
func (self *goAppSidecarMember) close() {
	self.lapsed.Store(true)
	self.cancel()
	self.work.Wait()
	if self.evs != nil {
		self.evs.Close()
	}
	sidecar := self.network.sidecar
	// each waits for itself: a log that is slow doesn't keep the client with api
	leave := func(what string, act func(ctx context.Context) error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(self.ctx), self.network.settings.LeaveTimeout)
		defer cancel()
		if err := act(ctx); err != nil {
			sidecar.log.Infof("[go-app]a run's %s ends by itself: %v", what, err)
		}
	}
	leave("sidecar", self.revoke)
	self.stateLock.Lock()
	keys := self.keys
	self.keys = nil
	self.stateLock.Unlock()
	if keys != nil {
		keys.erase()
	}
	if self.api != nil {
		leave("client", func(ctx context.Context) error { return self.api.RemoveClient(ctx, self.identity.ClientId) })
	}
	self.tokens.clear()
	if self.instance != nil {
		self.instance.Close()
	}
}

// Has the log end the run's sidecar, by its own signature, where it stands.
func (self *goAppSidecarMember) revoke(ctx context.Context) error {
	if self.identity == nil {
		return nil
	}
	_, state, _, err := self.network.delegations.log()
	if err != nil {
		return err
	}
	if row := state.SidecarRow(self.identity.SidecarId); row == nil || row.GetRevokedAt() != 0 {
		return nil
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.SidecarRevoke{
		Header: &bridge.StatementHeader{NetworkId: self.identity.NetworkId.Bytes(), At: state.Pin(), Nonce: nonce,
			NotAfterMs: self.network.sidecar.statementNotAfterMs()},
		SidecarId: self.identity.SidecarId.Bytes(), Reason: goAppLeaveReason,
	})
	if err != nil {
		return err
	}
	signed, err := self.signAs(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_REVOKE, body)
	if err != nil {
		return err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	log, err := self.network.sidecar.CurrentStore().LogClient()
	if err != nil {
		return err
	}
	_, err = log.PostConfigDelta(ctx, signedBytes)
	return err
}

// The keys of a run: the ones that were wrapped to its Delegation. It rotates and hands on none, which the refusing
// client that this stands on says for each other act.
type goAppKeys struct {
	gkmRefusingClient
	member *goAppSidecarMember
}

var (
	_ GkmClient          = (*goAppKeys)(nil)
	_ GkmStatementSealer = (*goAppKeys)(nil)
)

// Reads a key as the log stands now, and has this device wrap it to the Delegation where it isn't there yet.
func (self *goAppKeys) open(ctx context.Context, read func(client *GkmGroupClient) (*EvsRepoKey, error)) (*EvsRepoKey, error) {
	member := self.member
	wait := goAppGateWait
	for try := 1; ; try += 1 {
		if _, state, _, err := member.network.delegations.log(); err == nil {
			member.gkm.AuthAdvanced(state)
		}
		key, err := read(member.gkm)
		if !errors.Is(err, ErrGkmKeyMissing) || try == goAppKeyTryCount {
			return key, err
		}
		if err := self.deliver(ctx); err != nil {
			member.network.sidecar.log.Infof("[go-app]a repo's key isn't with a Go app yet: %v", err)
		}
		if key, err := read(member.gkm); !errors.Is(err, ErrGkmKeyMissing) {
			return key, err
		}
		select {
		case <-member.network.sidecar.clock.After(wait):
			wait *= 2
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// This device's own key client.
func (self *goAppKeys) host() (GkmClient, error) {
	client := self.member.network.sidecar.EvsClient()
	if client == nil {
		return nil, ErrGkmUnavailable
	}
	return client.args.Gkm, nil
}

// Has this device wrap the keys that the Delegation may read to it.
func (self *goAppKeys) deliver(ctx context.Context) error {
	host, err := self.host()
	if err != nil {
		return err
	}
	deliverer, ok := host.(interface {
		DeliverDelegationWraps(ctx context.Context, delegationId []byte) error
	})
	if !ok {
		return ErrGkmUnavailable
	}
	return deliverer.DeliverDelegationWraps(ctx, self.member.delegationId)
}

// See GkmClient.
func (self *goAppKeys) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return self.open(ctx, func(client *GkmGroupClient) (*EvsRepoKey, error) { return client.CurrentRepoKey(ctx, repoId) })
}

// See GkmClient.
func (self *goAppKeys) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	return self.open(ctx, func(client *GkmGroupClient) (*EvsRepoKey, error) { return client.RepoKey(ctx, repoId, generation) })
}

// See GkmClient: this device rotates where that is due, and the run writes with that very generation.
func (self *goAppKeys) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return self.ensured(ctx, repoId, func(host GkmClient) (*EvsRepoKey, error) { return host.EnsureWritable(ctx, repoId) })
}

// See GkmStatementSealer, as EnsureWritable.
func (self *goAppKeys) EnsureSealable(ctx context.Context, configRepoId Id) (*EvsRepoKey, error) {
	return self.ensured(ctx, configRepoId, func(host GkmClient) (*EvsRepoKey, error) { return gkmStatementKey(ctx, host, configRepoId) })
}

// See GkmStatementSealer, as EnsureWritable.
func (self *goAppKeys) EnsureRulesSealable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return self.ensured(ctx, repoId, func(host GkmClient) (*EvsRepoKey, error) { return gkmRulesKey(ctx, host, repoId) })
}

// The run's own key of the generation that ensure gets from this device's client.
func (self *goAppKeys) ensured(ctx context.Context, repoId Id, ensure func(host GkmClient) (*EvsRepoKey, error)) (*EvsRepoKey, error) {
	host, err := self.host()
	if err != nil {
		return nil, err
	}
	newest, err := ensure(host)
	if err != nil {
		return nil, err
	}
	return self.RepoKey(ctx, repoId, newest.Generation())
}

// See GkmClient.
func (self *goAppKeys) AuthAdvanced(state GkmAuthView) {
	self.member.gkm.AuthAdvanced(state)
}

// A repo through the run's own client, which hears of changes from this device's: the run has no connection of its own.
// No content passes between the two.
type goAppMemberRepo struct {
	*EvsRepo
	member *goAppSidecarMember
	repoId Id
}

// See goAppEvsRepo.
func (self *goAppMemberRepo) FollowFolder(ctx context.Context, args *EvsFollowArgs) (EvsFolderFollower, error) {
	host := self.member.network.sidecar.EvsClient()
	if host == nil {
		return nil, errGoAppNoNetwork
	}
	paths := []string{}
	if args.Folder != "" {
		paths = append(paths, args.Folder)
	}
	// before the folder is read, so nothing falls between the two
	heard, err := host.Repo(self.repoId).Subscribe(ctx, &EvsSubscribeArgs{Paths: paths, Changes: self.heard})
	if err != nil {
		return nil, err
	}
	follower, err := self.EvsRepo.FollowFolder(ctx, args)
	if err != nil {
		heard.Close()
		return nil, err
	}
	return &goAppFolderFollower{EvsFolderFollower: follower, heard: heard}, nil
}

// Has the run's client look for what this device heard of. It must not block.
func (self *goAppMemberRepo) heard(change *EvsRepoChange) {
	client, key := self.member.evs, evsRefKey{repoId: change.RepoId, refId: change.RefId}
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.hintedVersions[key] = max(client.hintedVersions[key], change.Version)
	}()
	client.notices.noteRef(key)
	client.subscriber.noteResync(change.RepoId, change.Version)
}

// A folder's follower with the subscription by which it hears of changes.
type goAppFolderFollower struct {
	EvsFolderFollower
	heard *EvsSubscription
}

// See EvsFolderFollower.
func (self *goAppFolderFollower) Close() {
	self.heard.Close()
	self.EvsFolderFollower.Close()
}
