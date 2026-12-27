//go:build !ios_extension

// Child enrollment for an sdk host (§5.6's sdk host row, §18.5's EnrollWithDevice, §18.7; CORE-M8-01): the device's
// token mints this sidecar's client as a child of the device client, admin_refused and strict_exp (§7.4), and the
// host's TokenSource refreshes it with the core's DPoP signer (api_token_source.go). The sidecar role never holds the
// device's token: the host mints through MintChild, naming the ClientKey this generation made, and hands back only
// the child's answer, of which only the child's token enters the keychain.
//
// The order is Enroll's, failing closed (D-CORE-7): keys in memory, the mint, the binding, and only once the mint
// confirmed admin_refused and strict_exp and the binding is recorded, the keychain and then sidecar.json, marked a child
// so a confirmed rejection reads as parent_lost (plan-CORE-parent-lost-signal). Without the marks nothing is kept and
// the child is removed, best effort, with its own token. A re-pair keeps the sidecar_id and identity key and binds
// generation n+1 on a new ClientKey, removing the old child (§5.8). A child token minted elsewhere carries no answer
// this sidecar saw, so Enroll refuses ChildJwt alone (ErrSidecarEnrollChild).
//
// A first enrollment whose bind got no answer may have been recorded, so its child is not removed: its keys and signed
// binding stay in memory, never on disk, and the next try under the same device posts the same bytes, which api answers
// again, so a cut enrollment ends with one bound client and one sidecar_id. A mint that got no answer may have made a
// client no one can name but by its key, so its keys stay in memory the same way and the next try mints with them, which
// api answers with the client it made. Another device's try, a refused binding and the Sidecar's end drop them.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
)

// The enrollment reply's format version.
const SidecarEnrollmentVersion = 1

// The committed enrollment of this core's network. ParentClientId is empty when the mint's parent is unknown.
type SidecarEnrollment struct {
	Version        int32  `json:"v"`
	Enrolled       bool   `json:"enrolled"`
	ParentClientId string `json:"parent_client_id"`
	Generation     int64  `json:"generation"`
	// Whose sidecar this is: the member its own client token names (SidecarTokenMemberId), or sidecar.json while the
	// keychain does not open, for a team is one network of several people. While a start over waits for its new device,
	// not enrolled, the person who confirmed it. Empty where nothing names one, and from an older core.
	MemberId string `json:"member_id"`
}

// The enrollment as persisted, independently of whether its client is running. The parent is attribution only.
func (self *Sidecar) Enrollment() SidecarEnrollment {
	enrollment := SidecarEnrollment{Version: SidecarEnrollmentVersion}
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return enrollment
	}
	owner, _ := self.instance.recordedOwner(*networkId)
	row, ok := self.networkRecordOf(*networkId)
	if !ok {
		enrollment.setMember(owner.memberId)
		return enrollment
	}
	enrollment.Enrolled = true
	if row.Child && row.ParentClientId != (Id{}) {
		enrollment.ParentClientId = row.ParentClientId.String()
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	memberId, _, err := sidecarBoundMemberId(secrets, *networkId)
	if err != nil {
		memberId = owner.memberId
	}
	enrollment.setMember(memberId)
	enrollment.Generation = row.Generation
	if row.Generation == 0 {
		// An older file left the generation in the keychain. Read it only if it belongs to this row's client.
		record, err := loadSidecarIdentity(secrets)
		if err == nil {
			defer record.keys.erase()
			if record.identity.ClientId == row.ClientId && record.identity.SidecarId == row.SidecarId {
				enrollment.Generation = record.identity.Generation
			}
		}
	}
	return enrollment
}

// Names the member the sidecar is bound to, and nobody for the zero id.
func (self *SidecarEnrollment) setMember(memberId Id) {
	if memberId != (Id{}) {
		self.MemberId = memberId.String()
	}
}

// Enrolls this sidecar as a child of its host's device client, credential.MintChild minting it. Called by Enroll.
func (self *Sidecar) enrollChild(ctx context.Context, credential *SidecarEnrollCredential) error {
	if err := self.enrollMintedClient(ctx, credential, nil, bindingChild, credential.MintChild); err != nil {
		return err
	}
	self.endNetworkStart()
	return nil
}

// Binds a top-level, read-only browser client to this keychain. The key-origin
// document exchanges its one-time code and returns only the marked client. A burner requires a
// memory-only instance. The opened network is checked before the binding or any persistence.
func (self *Sidecar) EnrollPageClient(ctx context.Context, networkId Id, ephemeral bool, mint func(context.Context) (*SidecarAuthClientResult, error)) error {
	if networkId == (Id{}) || mint == nil {
		return ErrSidecarApiArgs
	}
	operation := bindingPage
	if ephemeral {
		operation = bindingBurner
	}
	return self.enrollMintedClient(ctx, &SidecarEnrollCredential{Ephemeral: ephemeral}, &networkId, operation,
		func(ctx context.Context, _ []byte) (*SidecarAuthClientResult, error) { return mint(ctx) })
}

// Child, browser and network-starting clients use the same identity binding and storage order. Only a device's
// child mint takes the ClientKey before binding or records the child lifecycle.
func (self *Sidecar) enrollMintedClient(ctx context.Context, credential *SidecarEnrollCredential, pageNetwork *Id, operation sidecarBindingOperation,
	mint func(context.Context, []byte) (*SidecarAuthClientResult, error)) error {
	if self.instance == nil || self.sidecarApi == nil {
		return ErrSidecarClosed
	}
	// the network an invite vouches for, checked whole before anything is sent (§5.6's genesis row)
	anchor, err := sidecarAnchorOfCredential(credential, nil)
	if err != nil {
		return err
	}
	if err := self.awaitUnlockReconciled(ctx); err != nil {
		return err
	}
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	knownNetworkId := self.enrolledNetworkId()
	startingOver := self.isStartingOver(knownNetworkId)
	allowStartOver := startingOver && operation == bindingChild && !credential.Replace && !credential.Ephemeral
	if (startingOver || self.isStartingOver(pageNetwork)) && !allowStartOver {
		return ErrSidecarStartOverPending
	}
	source := sidecarBindingSource{operation: operation, parentClientId: credential.ParentClientId}
	if pageNetwork != nil && knownNetworkId != nil && *pageNetwork != *knownNetworkId {
		return ErrSidecarEnrolled
	}
	// a client with no parent lives by its own marks alone
	topLevel := operation != bindingChild
	enrollErr := self.checkEnrollable(credential)
	if enrollErr != nil && !errors.Is(enrollErr, ErrSidecarEnrolled) {
		return enrollErr
	}
	if knownNetworkId != nil && credential.MemberId != (Id{}) {
		if err := self.checkContinues(*knownNetworkId, credential.MemberId, false); err != nil {
			return err
		}
	}
	if !startingOver {
		if bound, err := self.resumeBinding(ctx, knownNetworkId, credential.Replace, source, nil); err != nil || bound != nil {
			return err
		}
	}
	if enrollErr != nil {
		return enrollErr
	}
	// only a device's first child: a re-enrollment has its journal, and a page client is minted once by its code
	first := knownNetworkId == nil && !startingOver && operation == bindingChild
	unanswered := self.takeUnansweredChild(ctx, first, credential.ParentClientId)
	var previous *sidecarIdentityRecord
	previousByJwt := ""
	if knownNetworkId != nil && !startingOver {
		secrets := self.instance.secrets(*knownNetworkId, sidecarCoreSecretsNamespace)
		record, err := loadSidecarIdentity(secrets)
		switch {
		case err == nil:
			previous = record
			defer previous.keys.erase()
			previousByJwt, _ = loadSidecarByJwt(secrets)
		case !errors.Is(err, ErrSidecarNoIdentity):
			// locked, failed or lost: create nothing (D-CORE-15)
			return err
		}
	}
	var keys *sidecarIdentityKeys
	var sidecarId Id
	generation := int64(1)
	switch {
	case previous != nil:
		keys, err = previous.keys.withNewClientKey(rand.Reader)
		sidecarId = previous.identity.SidecarId
		generation = previous.identity.Generation + 1
	case unanswered != nil:
		keys, sidecarId = unanswered.keys, unanswered.sidecarId
	default:
		keys, err = newSidecarIdentityKeys(rand.Reader)
		sidecarId = NewId()
	}
	if err != nil {
		return err
	}
	kept := false
	defer func() {
		if !kept {
			keys.erase()
		}
	}()
	var readerKeySeed []byte
	switch {
	case unanswered != nil:
		readerKeySeed = unanswered.readerKeySeed
	case previous == nil:
		readerKeySeed, err = newSidecarReaderKeySeed(rand.Reader)
		if err != nil {
			return err
		}
	}
	defer func() {
		if !kept {
			clear(readerKeySeed)
		}
	}()

	var result *SidecarAuthClientResult
	if unanswered.bound() {
		result = unanswered.result
		if credential.UseChild != nil {
			credential.UseChild(result)
		}
	} else {
		testHookBarrier("identity.enroll_child.mint.before", sidecarId.String())
		result, err = mint(ctx, keys.clientPublicKey())
		testHookBarrier("identity.enroll_child.mint.after", sidecarId.String())
		if err != nil {
			if first {
				// a refusal's keys are as good for the next try as a lost answer's, and only the host tells the two apart
				kept = true
				self.keepUnansweredChild(&sidecarUnansweredChild{
					parentClientId: credential.ParentClientId, keys: keys, readerKeySeed: readerKeySeed, sidecarId: sidecarId,
				})
			}
			return err
		}
	}
	if result == nil || result.ByClientJwt == "" {
		return fmt.Errorf("%w: the mint answered no child", ErrSidecarApiReply)
	}
	childApi := self.sidecarApi.withByJwt(result.ByClientJwt)
	abandon := func(cause error) error {
		if result.ClientId != (Id{}) {
			removeCtx, cancel := self.abandonContext(ctx)
			defer cancel()
			if err := childApi.RemoveClient(removeCtx, result.ClientId); err != nil {
				self.log.Warningf("[identity]an abandoned child's client was not removed: %s", err)
			}
		}
		return cause
	}
	if !result.AdminRefused || !result.StrictExp || (topLevel && (!result.DeclaresNoEgress || result.ForwardOnly)) {
		// the child could administer the network or outlive its 7 days: nothing of it is kept (D-CORE-7, §7.4)
		return abandon(ErrSidecarEnrollNotAdminRefused)
	}
	if topLevel {
		claims := parseSidecarJwt(result.ByClientJwt).claims
		if claims["admin_refused"] != true || claims["strict_exp"] != true || claims["declares_no_egress"] != true || claims["forward_only"] == true {
			return abandon(ErrSidecarEnrollNotAdminRefused)
		}
	}
	networkId, clientId, ok := sidecarJwtClient(result.ByClientJwt)
	if !ok || (result.ClientId != (Id{}) && clientId != result.ClientId) {
		return abandon(fmt.Errorf("%w: the child's token does not name the minted client", ErrSidecarApiReply))
	}
	result.ClientId = clientId
	if pageNetwork != nil && *pageNetwork != networkId {
		return abandon(fmt.Errorf("%w: minted client belongs to another network", ErrSidecarApiReply))
	}
	if knownNetworkId != nil && *knownNetworkId != networkId {
		return abandon(fmt.Errorf("%w: the device is another network's than this sidecar's", ErrSidecarEnrolled))
	}
	if knownNetworkId == nil {
		if _, recorded := self.connectInstanceIdOf(networkId); recorded {
			return abandon(fmt.Errorf("%w: this instance is enrolled in that network already", ErrSidecarEnrolled))
		}
	}
	if self.instance.startOverPending(networkId) && !allowStartOver {
		return abandon(ErrSidecarStartOverPending)
	}

	if previous != nil || startingOver {
		if err := self.checkSameMember(networkId, result.ByClientJwt, source.operation); err != nil {
			return abandon(err)
		}
	}

	var signedBinding []byte
	if unanswered.bound() {
		signedBinding = unanswered.signedBinding
	} else {
		signedBinding, err = NewSidecarIdentityBinding(&SidecarIdentityBinding{
			NetworkId:  networkId,
			SidecarId:  sidecarId,
			ClientId:   clientId,
			Generation: generation,
			IssuedAt:   self.clock.Now(),
			// a page and a burner are browsers, and a device that was one stays one under the same identity
			Browser: operation == bindingPage || operation == bindingBurner || previous != nil && previous.identity.Browser,
		}, keys.identitySeed, keys.clientKeySeed)
		if err != nil {
			return abandon(err)
		}
	}
	if previous != nil {
		_, err := self.changeBinding(ctx, previous, keys, signedBinding, result.ByClientJwt, previousByJwt, source, false, nil)
		return err
	}
	testHookBarrier("identity.bind.before", sidecarId.String())
	boundGeneration, err := childApi.Bind(ctx, signedBinding)
	testHookBarrier("identity.bind.after", sidecarId.String())
	var refusal *SidecarApiError
	if err != nil && first && (!errors.As(err, &refusal) || http.StatusInternalServerError <= refusal.Status) {
		kept = true
		self.keepUnansweredChild(&sidecarUnansweredChild{
			parentClientId: credential.ParentClientId, keys: keys, readerKeySeed: readerKeySeed, sidecarId: sidecarId,
			result: result, signedBinding: signedBinding,
		})
		return err
	}
	if err != nil {
		return abandon(err)
	}
	if boundGeneration != generation {
		return abandon(fmt.Errorf("%w: api bound generation %d, not %d", ErrSidecarApiReply, boundGeneration, generation))
	}

	err = self.persistFirstEnrollment(ctx, &sidecarFirstEnrollment{
		record: SidecarNetworkRecord{
			NetworkId: networkId, ClientId: clientId, SidecarId: sidecarId, Generation: generation,
			Child: !topLevel, ParentClientId: source.parentClientId,
		},
		keys: keys, binding: signedBinding, byJwt: result.ByClientJwt, readerKeySeed: readerKeySeed, anchor: anchor,
		knownNetwork: knownNetworkId != nil, startingOver: startingOver, allowStartOver: allowStartOver,
	})
	if err != nil {
		if errors.Is(err, ErrSidecarStartOverCommitPending) {
			return err
		}
		return abandon(err)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		id := networkId
		self.networkId = &id
	}()
	self.log.Infof("[identity]enrolled client generation %d", generation)
	self.wake()
	return nil
}

// Whether its mint was answered, so it holds the child and the binding posted for it. False for a nil one.
func (self *sidecarUnansweredChild) bound() bool {
	return self != nil && self.result != nil
}

// Zeroes what it holds of the keys.
func (self *sidecarUnansweredChild) erase() {
	self.keys.erase()
	clear(self.readerKeySeed)
}

// Keeps unanswered for the next try, until the Sidecar ends. Called with enrollLock held.
func (self *Sidecar) keepUnansweredChild(unanswered *sidecarUnansweredChild) {
	self.unansweredChild = unanswered
	context.AfterFunc(self.ctx, func() {
		self.enrollLock.Lock()
		defer self.enrollLock.Unlock()
		if self.unansweredChild == unanswered {
			self.unansweredChild = nil
			unanswered.erase()
		}
	})
}

// The unanswered enrollment a first child enrollment under parentClientId goes on with, taken from self, nil for none.
// One of another device, or where this try is no first enrollment, is dropped, and its client removed, best effort.
// Called with enrollLock held.
func (self *Sidecar) takeUnansweredChild(ctx context.Context, first bool, parentClientId Id) *sidecarUnansweredChild {
	unanswered := self.unansweredChild
	self.unansweredChild = nil
	if unanswered == nil || first && unanswered.parentClientId == parentClientId {
		return unanswered
	}
	defer unanswered.erase()
	if !unanswered.bound() {
		// no token names the client a lost mint may have made, which the reaper removes
		return nil
	}
	if clientId := unanswered.result.ClientId; clientId != (Id{}) {
		removeCtx, cancel := self.abandonContext(ctx)
		defer cancel()
		if err := self.sidecarApi.withByJwt(unanswered.result.ByClientJwt).RemoveClient(removeCtx, clientId); err != nil {
			self.log.Infof("[identity]an unanswered enrollment's client was not removed: %s", err)
		}
	}
	return nil
}
