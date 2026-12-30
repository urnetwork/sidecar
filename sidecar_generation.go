// One client generation (§5.5): what every leg runs for it, and the seam to what only the leg runs. On every leg a
// generation installs its token and the ClientKey's DPoP signer in SidecarApi and runs D-CORE-8's refresher
// (api_token_manager.go); on connect legs the leg adds the client, its subprotocol and each component's Attach
// (sidecar_new_connect.go), and installs each refreshed token in connect's holders too. A connect leg's client
// presents the connect identity the core keeps with its generation and hands it at every start (identity_connect.go),
// so a restart under the kept generation costs its peers none of the contracts they hold to its client.
//
// Only the run loop starts and ends a generation, so a generation's teardown never runs on a goroutine it would
// join: the refresher's refusal, connect's notifications and a component's call each ask the run loop, through
// wake, rather than tear anything down themselves. Events and moves carry the generation, so an older generation's
// are dropped (D-SDK-14).
//
// A start that fails on a sealed file of the network's subprotocol store is §5.9's Failed (owner decision 616): the
// sidecar stays Offline at the generation with subprotocol_store_failed, raises refused as it enters that, and
// waits for a wake, which retries. A retry that fails the same way raises nothing more, and nothing here wakes the
// loop, so a damaged store never spins it.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"time"
)

// A leg's start that failed on a sealed file of the network's subprotocol store, which the leg wraps the store's
// ErrSidecarStoreFailed in, so the core names that store and no other as the reason (owner decision 616).
var errSidecarSubprotocolStoreFailed = errors.New("the subprotocol store failed")

// A generation's connect identity seed (identity_connect.go): HKDF-SHA256's input, 32 bytes, a cryptographic constant.
const sidecarConnectIdentitySeedByteCount = 32

// What only a leg runs beside the core. Every method is called from the run loop or a host's call, never under
// stateLock.
type sidecarLeg interface {
	// Whether each generation's client is a connect client, whose connect identity the core keeps with the generation
	// in the keychain and hands the leg at every start (identity_connect.go).
	keepsConnectIdentity() bool
	// Starts the leg's half of generation, which must end with generation's ctx. An error leaves nothing running, and
	// one from a sealed file of the network's subprotocol store wraps errSidecarSubprotocolStoreFailed.
	startGeneration(generation *sidecarGeneration) (sidecarLegGeneration, error)
	// The components that re-register after a restore (§19.10).
	restorers() []SidecarRestorer
	// The running generation's dispatcher's counters, zero with none.
	subprotocolStats() SidecarSubprotocolStats
	// SidecarStatus.DeviceLimitRetryAt and DeviceLimit of the running generation, zero with none.
	deviceLimitHold() (retryTime time.Time, refusal *QuotaRefusal)
	// Closes each component, once the last generation has ended.
	close()
}

// The leg's half of one generation.
type sidecarLegGeneration interface {
	// Begins what reports on or uses the generation, once the run loop has published it: the watch on the
	// connection and each component's Attach, so a report or a removal always finds the generation it names.
	start()
	// Installs a refreshed token in the leg's holders: connect's api, transport and out-of-band control.
	install(byJwt string)
	// Brings the attached components in line with the leg's list.
	reconcileComponents()
	// The generation's dispatcher's counters.
	subprotocolStats() SidecarSubprotocolStats
	// When its client next tries, held off because the network was at its plan's number of devices, and the limit with
	// its numbers once they are known; zero for not so.
	deviceLimitHold() (retryTime time.Time, refusal *QuotaRefusal)
	// Ends the client and everything on it and joins them. The generation's ctx has already ended. pause says that the
	// app may run again at any moment, so what the client still tells api goes on beside the next generation.
	closeAndWait(pause bool)
}

// What the run loop starts a generation from: an identity the keychain holds, with its token and ClientKey seed.
type sidecarGenerationArgs struct {
	identity          *SidecarIdentity
	networkId         Id
	connectInstanceId Id
	byJwt             string
	// a copy, which the generation erases once the leg has read it
	clientKeySeed []byte
	// the seed of the connect identity the keychain keeps for the generation, on a leg that keeps one
	// (identity_connect.go), nil on one that does not; a copy, erased as clientKeySeed is
	connectIdentitySeed []byte
	// the generation's marshalled SignedSidecarIdentityBinding, which §6's Hello carries
	binding []byte
	// the core's namespace of the network's keychain
	secrets SidecarSecrets
	// the client is a child of a device client (sidecar.json's record)
	child bool
	// The keychain has just opened, and the enrollment it holds was checked. The status then goes from Locked straight to
	// Offline: an app that read the device as not enrolled in between would set it up a second time, and the server would
	// end the client that starts here.
	fromLocked bool
}

// One running client generation.
type sidecarGeneration struct {
	sidecar           *Sidecar
	generation        int64
	identity          *SidecarIdentity
	networkId         Id
	connectInstanceId Id
	byJwt             string
	// read by the leg while it starts, then erased
	clientKeySeed []byte
	// the kept connect identity's seed, read by the leg while it starts, then erased
	connectIdentitySeed []byte
	// the generation's marshalled SignedSidecarIdentityBinding, which §6's Hello carries
	binding []byte
	ctx     context.Context
	cancel  context.CancelFunc
	// set once the refresher runs
	tokenManager atomic.Pointer[sidecarTokenManager]
	// connect reported a refused credential the refresher has not been asked about. The leg's client dials before the
	// refresher runs, and connect then holds its dials for minutes and reports nothing more, so a report that came
	// first waits here.
	credentialRefused atomic.Bool
	leg               sidecarLegGeneration
	// closed once the start's post of pending statements has returned (identity_pending.go)
	pendingDone chan struct{}
	// closed once the generation sends this device's join no more (identity_member_invite.go)
	memberAskDone chan struct{}
	// closed once the generation tells api no more of who is let in (identity_let_in_api.go)
	letInsDone chan struct{}
	// closed once nothing is left of a bundle's admission to post, or the generation ends (repostBundleAdmission)
	admissionDone chan struct{}
	// closed once the start's post of the replaced clients' removals has returned (identity_remove_api.go)
	replacedDone chan struct{}
	core         sidecarCoreSync
	// whether api is asked for core while the client is not connected too: a page's, whose requests pass where its
	// socket is refused (§6.8's pages in place of hints)
	coreByRequests bool
	// hands core's raise of the secure floor to the leg's dispatcher (§6.4), and answers whether it is past this release's
	// own secure_version; set by the leg as it starts, nil on one with no Hello
	applySecureFloor func(floor uint32) (updateDue bool)
	// the newest core answer's floor is past this release, which ur status shows
	secureUpdateDue atomic.Bool
}

// connect's AuthorizationClosed for this generation's client: a close for unavailability is ignored, and anything
// else asks the refresher for a refresh and nothing more (connect/transport.go:528).
func (self *sidecarGeneration) authorizationClosed(unavailable bool) {
	if unavailable {
		return
	}
	self.credentialRefused.Store(true)
	self.passCredentialRefusal()
}

// Asks the refresher about a refused credential, once. A report calls this after it is kept and the start after the
// refresher is set, so whichever comes second asks.
func (self *sidecarGeneration) passCredentialRefusal() {
	if manager := self.tokenManager.Load(); manager != nil && self.credentialRefused.CompareAndSwap(true, false) {
		manager.authorizationClosed(false)
	}
}

// The client connected or lost its connection: Online or Offline at this generation, which the machine drops once a
// newer generation runs or this one was refused.
func (self *sidecarGeneration) connectionChanged(connected bool) {
	if self.ctx.Err() != nil {
		return
	}
	to := SidecarStateOffline
	self.core.requests.Update(func(request sidecarCoreRequest) sidecarCoreRequest {
		if request.online != connected {
			request.online = connected
			request.revision++
		}
		return request
	})
	if connected {
		to = SidecarStateOnline
	}
	self.sidecar.applyTransition(sidecarTransition{to: to, generation: self.generation, clientReport: true})
	if connected && storageHolderReconnected != nil {
		storageHolderReconnected(self.sidecar)
	}
}

// Told that the client connected, on a leg that dials another device's store (storage_current_remote.go).
var storageHolderReconnected func(*Sidecar)

// Told of each word of a peer's verified session, on a leg that dials another device's store (storage_current_remote.go):
// the peer's sidecar_id, and whether it answered something this device sent.
var storagePeerHeard func(sidecar *Sidecar, sidecarId Id, answer bool)

// The generation the run loop is running, or nil.
func (self *Sidecar) runningGeneration() *sidecarGeneration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.generation
}

// Starts args' generation: Offline at its number, then the leg's client and the refresher. The run loop calls this
// with no generation running. A leg that cannot start leaves the sidecar Offline with no client, which the next wake
// tries again; nothing here wakes the loop, so a failure cannot spin it. A start that failed on the subprotocol store
// leaves Offline with that store's reason and one refused (subprotocolStoreFailed); a retry keeps the reason until
// the leg starts, so a store that fails again raises nothing more.
func (self *Sidecar) startGeneration(args *sidecarGenerationArgs) {
	defer clear(args.clientKeySeed)
	defer clear(args.connectIdentitySeed)
	generationNumber := args.identity.Generation
	// what a kill or a lost answer left pending as the generation starts, read before its token is installed: the
	// repost below posts these alone, so a statement an act keeps once the generation runs stays its act's to post, and
	// the retry loop's after it (ErrSidecarActPending), and a repost that runs late never posts it beside them, past a
	// re-check made since (D-TEAM-29's re-check before each post or retry)
	startPendings, startPendingsErr := self.pendingStatements()
	// The generation's proof signer and token are installed before the status names the generation, so a host
	// or component that acts on that status finds them. A refused move takes them back out.
	signer, signerErr := newDpopSigner(args.clientKeySeed, self.clock.Now, self.apiClockOffset, rand.Reader)
	if signerErr == nil {
		self.sidecarApi.setDpopSigner(signer)
		self.sidecarApi.SetByJwt(args.byJwt)
	}
	storeFailed := sidecarLifecycle{
		state:      SidecarStateOffline,
		reason:     SidecarReasonSubprotocolStoreFailed,
		generation: generationNumber,
	}
	retrying := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.lifecycle == storeFailed
	}()
	if !retrying {
		moved := self.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: generationNumber, verifiedPausedEnrollment: args.fromLocked})
		if !moved && self.lifecycleState() != SidecarStateOffline {
			if signerErr == nil {
				self.dropStartToken()
			}
			self.log.Warningf("[sidecar]generation %d did not start from %s", generationNumber, self.lifecycleState())
			return
		}
	}
	if signerErr != nil {
		self.log.Errorf("[sidecar]generation %d has no proof signer: %s", generationNumber, signerErr)
		return
	}

	generationCtx, cancel := context.WithCancel(self.ctx)
	generation := &sidecarGeneration{
		sidecar:             self,
		generation:          generationNumber,
		identity:            args.identity,
		networkId:           args.networkId,
		connectInstanceId:   args.connectInstanceId,
		byJwt:               args.byJwt,
		clientKeySeed:       args.clientKeySeed,
		connectIdentitySeed: args.connectIdentitySeed,
		binding:             args.binding,
		ctx:                 generationCtx,
		cancel:              cancel,
		core:                sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{})},
		coreByRequests:      0 < self.settings.ProtocolSettings.UnhintedRefetchInterval,
	}
	if self.leg != nil {
		testHookBarrier("sidecar.generation.start.before", args.identity.SidecarId.String())
		legGeneration, err := self.leg.startGeneration(generation)
		testHookBarrier("sidecar.generation.start.after", args.identity.SidecarId.String())
		if err != nil {
			cancel()
			self.dropStartToken()
			self.log.Errorf("[sidecar]generation %d did not start: %s", generationNumber, err)
			if errors.Is(err, errSidecarSubprotocolStoreFailed) {
				self.subprotocolStoreFailed(generationNumber)
			}
			return
		}
		generation.leg = legGeneration
	}
	if retrying {
		// the store that failed before read this time, so its reason ends before anything sees the generation run
		self.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: generationNumber})
	}
	install := func(byJwt string) {
		generation.refreshCore()
		if generation.leg != nil {
			generation.leg.install(byJwt)
		}
	}
	secrets := args.secrets
	persist := func(byJwt string) error {
		if err := persistSidecarByJwt(secrets, byJwt); err != nil {
			return err
		}
		if record, ok := self.networkRecordOf(args.identity.NetworkId); ok {
			self.noteNetworkName(record, byJwt)
		}
		return nil
	}
	// an sdk host's token source refreshes once it holds this generation's signer, and only then does the core's
	// refresher stand down (CORE-M8-01)
	source := self.hostTokenSource()
	hostRefreshes := self.handOffDpopSigner(source, signer, args.identity)
	manager := newSidecarTokenManager(generationCtx, &sidecarTokenManagerArgs{
		Api:                self.sidecarApi,
		Settings:           self.settings.TokenRefreshSettings,
		Clock:              self.clock,
		Log:                self.log,
		Generation:         generationNumber,
		Child:              args.child,
		HostRefreshes:      hostRefreshes,
		Persist:            persist,
		Install:            install,
		RequestHostRefresh: hostRefreshRequest(source),
		Refused: func(refusedGeneration int64, reason SidecarStateReason) {
			// read before the generation's end takes the token out of SidecarApi
			refusedByJwt := self.sidecarApi.currentByJwt()
			self.tokenRefusedOf(&args.identity.SidecarId, refusedGeneration, reason)
			if self.generationRefusedOf(args.identity.SidecarId, refusedGeneration) && reason != SidecarReasonExpired {
				self.checkRemoval(refusedGeneration, refusedByJwt)
			}
		},
		Deleted: self.expiredQuestion(generationNumber),
		Restore: func(ctx context.Context) error {
			var restorers []SidecarRestorer
			if self.leg != nil {
				restorers = self.leg.restorers()
			}
			return self.restoreRegistrations(ctx, restorers)
		},
	})
	if hostRefreshes {
		self.followTokenSource(generationCtx, source, generationNumber, args.identity, persist, install, manager.end)
	}
	// after the host's source is followed, so what comes of a refresh this asks the host for is heard
	generation.tokenManager.Store(manager)
	generation.passCredentialRefusal()
	// made before the generation is published, so whoever reads the generation can wait on its repost below
	generation.pendingDone = make(chan struct{})
	generation.memberAskDone = make(chan struct{})
	generation.letInsDone = make(chan struct{})
	generation.admissionDone = make(chan struct{})
	generation.replacedDone = make(chan struct{})
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.generation = generation
		if self.followCoreGates {
			generation.startCoreSyncWithLock()
		}
	}()
	self.runningGenerationNumber.Set(generationNumber)
	self.stats.generationCount.Add(1)
	if generation.leg != nil {
		// published first, so a component removed meanwhile is detached from this generation or never attached,
		// and Online names a generation Status and the components already see
		generation.leg.start()
	}
	// what was pending at the start goes again, the same bytes, on the new generation's token (§5.6's sign row); what
	// an act signed and is still pending goes round in the retry loop (retryPendingStatements), and the device's own
	// admission by a pre-approved key until the log answers it (repostBundleAdmission)
	repostKey := args.identity.SidecarId.String()
	go func() {
		// beside the rest of the start, none of which waits for api's answer to it
		defer close(generation.replacedDone)
		self.repostPendingRemoves(generationCtx, self.pendingReplacedRemoves)
	}()
	go func() {
		defer close(generation.admissionDone)
		<-generation.pendingDone
		if repostBundleAdmission != nil {
			repostBundleAdmission(self, generationCtx)
		}
	}()
	go func() {
		defer close(generation.pendingDone)
		testHookBarrier("sidecar.generation.repost.before", repostKey)
		err := startPendingsErr
		if err == nil {
			err = self.postPendingStatements(generationCtx, startPendings)
		}
		if resumeBundleStoreJoin != nil {
			resumeBundleStoreJoin(self)
		}
		if err != nil && generationCtx.Err() == nil {
			self.log.Infof("[identity]pending statements stay pending: %s", err)
			self.retryPendingStatements()
		}
		testHookBarrier("sidecar.generation.repost.after", repostKey)
	}()
	go func() {
		defer close(generation.memberAskDone)
		self.followMemberAsk(generationCtx)
	}()
	go func() {
		defer close(generation.letInsDone)
		self.followLetIns(generationCtx)
	}()
	if self.log.V(1).Enabled() {
		self.log.Infof("[sidecar]generation %d started", generationNumber)
	}
}

// Takes what a start that failed installed in SidecarApi out of it again. The token stays where a logout holds one: it
// began beside this start, posts with that token, and wakes the loop as it ends (holdForSignOut).
func (self *Sidecar) dropStartToken() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.signingOut {
			// under the lock, so a logout that begins now finds the token gone, or keeps it
			self.sidecarApi.SetByJwt("")
		}
	}()
	self.sidecarApi.setDpopSigner(nil)
}

// §5.9's Failed for generation's start on the subprotocol store (owner decision 616): Offline at generation with the
// store's reason, so Status and `ur status` say why no client runs, and one refused, raised only as the sidecar enters
// that, so a retry that fails again raises nothing. It wakes nothing: the next wake retries. Runs on the run loop, and
// on the sidecar_http leg's poll loop for a poll client it starts later in a generation (sidecar_generation_http.go).
func (self *Sidecar) subprotocolStoreFailed(generation int64) {
	entered := self.applyTransition(sidecarTransition{
		to:           SidecarStateOffline,
		reason:       SidecarReasonSubprotocolStoreFailed,
		generation:   generation,
		clientReport: true,
	})
	if !entered {
		return
	}
	self.emitEvent(SidecarEvent{
		Kind:       SidecarEventRefused,
		Generation: generation,
		State:      SidecarStateOffline,
		Reason:     SidecarReasonSubprotocolStoreFailed,
	})
}

// A confirmed rejection ended sidecarId's generation: it is not started again, and the run loop tears it down. False, and
// nothing ends, once a logout took that identity away: the word is late, and the next enrollment counts its generations
// from 1 again, so it would never run.
func (self *Sidecar) generationRefusedOf(sidecarId Id, generation int64) bool {
	ended := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.identity == nil || self.identity.SidecarId != sidecarId {
			return false
		}
		self.endedGeneration = max(self.endedGeneration, generation)
		return true
	}()
	if ended {
		self.wake()
	}
	return ended
}

// Ends the running generation, if any, and joins everything it started: the leg's client and components' calls,
// then the refresher. The token and signer leave SidecarApi with it, and so does every cached service token. Runs on
// the run loop only.
func (self *Sidecar) stopGeneration() {
	self.endGeneration(false)
}

// stopGeneration at a pause of the app role. A push or the person may let the app run again at once, and until this
// returns it does not (pauseGeneration); a client whose network went away as it slept has contract reports to send for
// up to a minute, which it therefore leaves to the leg.
func (self *Sidecar) stopGenerationAtPause() {
	self.endGeneration(true)
}

// See stopGeneration and stopGenerationAtPause.
func (self *Sidecar) endGeneration(pause bool) {
	var generation *sidecarGeneration
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		generation = self.generation
		self.generation = nil
	}()
	if generation == nil {
		return
	}
	testHookBarrier("sidecar.generation.stop.before", generation.identity.SidecarId.String())
	generation.cancel()
	if generation.core.done != nil {
		<-generation.core.done
	}
	if generation.pendingDone != nil {
		<-generation.pendingDone
	}
	if generation.memberAskDone != nil {
		<-generation.memberAskDone
	}
	if generation.letInsDone != nil {
		<-generation.letInsDone
	}
	if generation.admissionDone != nil {
		<-generation.admissionDone
	}
	if generation.replacedDone != nil {
		<-generation.replacedDone
	}
	if generation.leg != nil {
		generation.leg.closeAndWait(pause)
	}
	if manager := generation.tokenManager.Load(); manager != nil {
		manager.closeAndWait()
	}
	self.sidecarApi.SetByJwt("")
	self.sidecarApi.setDpopSigner(nil)
	self.serviceTokens.clear()
	self.runningGenerationNumber.Set(0)
	testHookBarrier("sidecar.generation.stop.after", generation.identity.SidecarId.String())
	if self.log.V(1).Enabled() {
		self.log.Infof("[sidecar]generation %d ended", generation.generation)
	}
}
