//go:build !ios_extension

// Sidecar.Enroll (§5.6, D-CORE-7, R-CORE-9, R-CORE-11): a top-level client from a §7 auth key, in the order that
// fails closed. The key's client-only #<bundle> is split off before anything else reads it (TEAM-M1-05's
// ParseAuthKey), and a urn_ API key or any other network credential is refused. The identity key, ClientKey seed,
// ReaderKey and sidecar_id are made in memory; POST /network/enroll sends only the bearer, with admin_refused and
// strict_exp always (§7.4), declares_no_egress unless `ur proxy` or a public exit is set (§20.8), and a body
// CheckAuthKeyBody passed (api_routes_core.go); POST /sidecar/bind posts the dual-signed binding; and only once the
// reply confirms admin_refused and the binding is recorded does anything persist, the keychain first and sidecar.json
// last of all. Without the mark nothing is kept, the new client is removed best effort, and the error stops the
// daemon from starting on it (D-CORE-7).
//
// An enclave's incarnation enrolls with AttestedKeys (DESIGN-COMPUTE §11.7 step 8; ENC-M14-10): the identity key,
// ClientKey seed and ReaderKey its measured init made in memory and its evidence bound, and the sidecar_id its device
// drew, in place of the ones made here, so its client is bound under the attested ClientKey; only as a first
// enrollment, on a keychain in memory, every refusal before anything is sent (ErrSidecarEnrollAttested).
//
// A re-enrollment after Unenrolled keeps the sidecar_id and identity key: a new ClientKey binds generation n+1, and
// the existing keychain journals the immutable candidate before the bind, and the old client is removed, best effort,
// with its own token after the new generation commits (§5.5). A refused, expired or ended generation is the
// one case: a lost keychain (keystore_lost) enrolls only after the person confirms a new device (D-CORE-15), and a
// revoked sidecar never again. The key must be the same member's as the identity, or the next admin's for a tagged
// one (identity_member.go): another person logs this one out first. Enrollment belongs to the app or daemon. The forwarding role uses its own Delegation.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// The keychain record of the core's namespace holding this sidecar's first ReaderKey, an X-Wing seed (§10.5): the
// slot KEYS-M2-18's upkeep takes over, replacing the pair once it is 6 days old.
const sidecarReaderKeyRecordName = "reader_key"

// The device description an enrollment sends when the credential names none.
const sidecarDefaultDeviceSpec = "ur"

// A first ReaderKey: a fresh X-Wing seed, which the KEM must take as a private key.
func newSidecarReaderKeySeed(random io.Reader) ([]byte, error) {
	seed := make([]byte, 32)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, fmt.Errorf("no randomness for a key: %w", err)
	}
	if _, err := hpke.MLKEM768X25519().NewPrivateKey(seed); err != nil {
		clear(seed)
		return nil, fmt.Errorf("reader key: %w", err)
	}
	testHookSecret("ReaderKey", seed)
	return seed, nil
}

// A client of api on the same settings and transport presenting byJwt, with no proof signer: an enrollment's calls
// for a client this sidecar does not keep yet, or one it is leaving.
func (self *SidecarApi) withByJwt(byJwt string) *SidecarApi {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &SidecarApi{
		settings:  self.settings,
		log:       self.log,
		now:       self.now,
		byJwt:     byJwt,
		transport: self.transport,
	}
}

// Enrolls this sidecar from credential, in D-CORE-7's order, erasing the credential whatever the outcome. On success
// the keychain holds the identity, the new generation's binding and token, and sidecar.json records the network; the
// run loop then starts the generation, which Status shows Offline and then Online. Refusals: a urn_ key
// (ErrAuthKeyIsApiKey), a bundle (ErrSidecarEnrollBundle), a child token (ErrSidecarEnrollChild), a readable
// network credential on this host (ErrSidecarHostCredentialStore), a working enrollment (ErrSidecarEnrolled), api's
// refusal (*SidecarEnrollError, preview and no_genesis among them), a reply without admin_refused
// (ErrSidecarEnrollNotAdminRefused), and a key of another member than the enrolled identity's or than the one who
// started over (ErrSidecarOtherMember). Every refusal leaves nothing on disk.
func (self *Sidecar) Enroll(ctx context.Context, credential *SidecarEnrollCredential) error {
	if credential == nil {
		return fmt.Errorf("%w: no credential", ErrSidecarApiArgs)
	}
	defer credential.Erase()
	if credential.MintChild != nil {
		if credential.ChildJwt != "" || credential.AuthKey != "" || credential.Bundle != nil {
			return fmt.Errorf("%w: a child enrollment takes its mint alone", ErrSidecarApiArgs)
		}
		return self.enrollChild(ctx, credential)
	}
	if credential.ChildJwt != "" {
		return ErrSidecarEnrollChild
	}
	if credential.Bundle != nil {
		return ErrSidecarEnrollBundle
	}
	// the bundle comes off before anything else reads the key
	authKey, err := ParseAuthKey(credential.AuthKey, nil)
	if err != nil {
		return err
	}
	defer authKey.Erase()
	if authKey.Bundle() != nil {
		return ErrSidecarEnrollBundle
	}
	if self.instance == nil || self.sidecarApi == nil {
		return ErrSidecarClosed
	}
	// the network the credential vouches for, checked whole before anything is sent (§5.6's genesis row)
	anchor, err := sidecarAnchorOfCredential(credential, nil)
	if err != nil {
		return err
	}
	// an enclave's attested keys (§11.7 step 8): a first enrollment, in memory alone, checked before anything is sent
	attested := credential.AttestedKeys
	if attested != nil {
		if err := attested.check(); err != nil {
			return err
		}
		if credential.Replace || credential.Ephemeral || !self.instance.memoryOnly() {
			return fmt.Errorf("%w: not with --replace, as ephemeral, or on a keychain that reaches a disk", ErrSidecarEnrollAttested)
		}
	}
	if credential.FirstEphemeral && (!credential.Ephemeral || credential.Replace || attested != nil || !self.instance.memoryOnly()) {
		return ErrSidecarEnrollFirstEphemeral
	}

	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	knownNetworkId := self.enrolledNetworkId()
	if document := self.instance.currentDocument(); credential.FirstEphemeral && (knownNetworkId != nil || document == nil || len(document.NetworkRecords) != 0) {
		return ErrSidecarEnrollFirstEphemeral
	}
	startingOver := self.isStartingOver(knownNetworkId)
	allowStartOver := startingOver && !credential.Replace && !credential.Ephemeral && attested == nil
	if startingOver && !allowStartOver {
		return ErrSidecarStartOverPending
	}
	if attested != nil && knownNetworkId != nil {
		return fmt.Errorf("%w: this sidecar is enrolled already", ErrSidecarEnrollAttested)
	}
	enrollErr := self.checkEnrollable(credential)
	if enrollErr != nil && !errors.Is(enrollErr, ErrSidecarEnrolled) {
		return enrollErr
	}
	source := sidecarBindingSource{operation: bindingAuthKey}
	if !startingOver {
		if bound, err := self.resumeBinding(ctx, knownNetworkId, credential.Replace, source, nil); err != nil || bound != nil {
			return err
		}
	}
	if enrollErr != nil {
		return enrollErr
	}

	// a re-enrollment keeps the identity and binds the next generation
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
			if anchor != nil {
				// the device keeps its own anchor, which a later invite's only has to agree with, before anything is sent
				recorded, err := readSidecarAnchor(secrets)
				switch {
				case err == nil:
					if err := recorded.Check(anchor.GenesisSha256, recorded.Head); err != nil {
						return err
					}
					anchor = nil
				case !errors.Is(err, ErrSidecarStoreAbsent):
					return err
				}
			}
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
	case attested != nil:
		// the keys the evidence bound, made in the enclave's memory at boot: none is made here
		keys = &sidecarIdentityKeys{identitySeed: bytes.Clone(attested.IdentitySeed), clientKeySeed: bytes.Clone(attested.ClientKeySeed)}
		sidecarId = attested.SidecarId
	default:
		keys, err = newSidecarIdentityKeys(rand.Reader)
		sidecarId = NewId()
	}
	if err != nil {
		return err
	}
	defer keys.erase()
	var readerKeySeed []byte
	switch {
	case previous == nil && attested != nil:
		readerKeySeed = bytes.Clone(attested.ReaderKeySeed)
		defer clear(readerKeySeed)
	case previous == nil:
		readerKeySeed, err = newSidecarReaderKeySeed(rand.Reader)
		if err != nil {
			return err
		}
		defer clear(readerKeySeed)
	}

	deviceSpec := credential.DeviceSpec
	if deviceSpec == "" {
		deviceSpec = sidecarDefaultDeviceSpec
	}
	testHookBarrier("identity.enroll.before", sidecarId.String())
	result, err := self.sidecarApi.Enroll(ctx, &SidecarEnrollArgs{
		AuthKey:          authKey.Bearer(),
		ClientPublicKey:  keys.clientPublicKey(),
		DeviceSpec:       deviceSpec,
		DeclaresNoEgress: !credential.DeclaresEgress,
	})
	testHookBarrier("identity.enroll.after", sidecarId.String())
	if err != nil {
		var apiErr *SidecarApiError
		if errors.As(err, &apiErr) {
			return newSidecarEnrollError(apiErr)
		}
		return err
	}
	enrollApi := self.sidecarApi.withByJwt(result.ByClientJwt)
	// keeps nothing, removes the new client best effort, and answers cause, with what is left where the removal failed
	abandon := func(cause error) error {
		if err := enrollApi.RemoveClient(ctx, result.ClientId); err != nil {
			self.log.Warningf("[identity]an abandoned enrollment's client was not removed: %s", err)
			networkId, _, _ := sidecarJwtClient(result.ByClientJwt)
			return &SidecarEnrollLeftError{NetworkId: networkId, ClientId: result.ClientId, NetworkName: sidecarTokenNetworkName(result.ByClientJwt), Cause: cause}
		}
		return cause
	}
	if !result.AdminRefused {
		return abandon(ErrSidecarEnrollNotAdminRefused)
	}
	if credential.FirstEphemeral && result.Close == "" {
		// api answers a close code with an ephemeral device alone
		return abandon(ErrSidecarEnrollFirstEphemeral)
	}
	networkId, tokenClientId, ok := sidecarJwtClient(result.ByClientJwt)
	if !ok || tokenClientId != result.ClientId {
		return abandon(fmt.Errorf("%w: the token does not name the enrolled client", ErrSidecarApiReply))
	}
	if knownNetworkId != nil && *knownNetworkId != networkId {
		return abandon(fmt.Errorf("%w: the key is another network's than this sidecar's", ErrSidecarEnrolled))
	}
	if knownNetworkId == nil {
		if _, recorded := self.connectInstanceIdOf(networkId); recorded {
			// a network this instance holds already is its own Sidecar's to re-enroll: a second identity there would take
			// that network's keychain (CORE-M6-01)
			return abandon(fmt.Errorf("%w: this instance is enrolled in that network already; re-enroll it by name", ErrSidecarEnrolled))
		}
	}
	if self.instance.startOverPending(networkId) && !allowStartOver {
		return abandon(ErrSidecarStartOverPending)
	}

	if previous != nil || startingOver {
		// whose key it is, only api says, in the client it enrolled
		if err := self.checkSameMember(networkId, result.ByClientJwt, source.operation); err != nil {
			return abandon(err)
		}
	}

	signedBinding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId:  networkId,
		SidecarId:  sidecarId,
		ClientId:   result.ClientId,
		Generation: generation,
		IssuedAt:   self.clock.Now(),
		Browser:    previous != nil && previous.identity.Browser,
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		return abandon(err)
	}
	if previous != nil {
		return self.changeBinding(ctx, previous, keys, signedBinding, result.ByClientJwt, previousByJwt, source, credential.Replace, anchor)
	}
	testHookBarrier("identity.bind.before", sidecarId.String())
	boundGeneration, err := enrollApi.Bind(ctx, signedBinding)
	testHookBarrier("identity.bind.after", sidecarId.String())
	if err != nil {
		return abandon(err)
	}
	if boundGeneration != generation {
		return abandon(fmt.Errorf("%w: api bound generation %d, not %d", ErrSidecarApiReply, boundGeneration, generation))
	}

	err = self.persistFirstEnrollment(ctx, &sidecarFirstEnrollment{
		record: SidecarNetworkRecord{
			NetworkId: networkId, ClientId: result.ClientId, SidecarId: sidecarId, Generation: generation,
		},
		keys: keys, binding: signedBinding, byJwt: result.ByClientJwt, readerKeySeed: readerKeySeed,
		anchor: anchor, replace: credential.Replace, knownNetwork: knownNetworkId != nil,
		startingOver: startingOver, allowStartOver: allowStartOver, holdsStart: credential.HoldsStart,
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
	self.log.Infof("[identity]enrolled generation %d", generation)
	self.wake()
	return nil
}

// Whether this sidecar's client is a child of a device client, paired or an sdk host's: sidecar.json's mark, which a
// confirmed rejection reads as parent_lost (plan-CORE-parent-lost-signal) and which lets ur login unpair it while it
// runs (identity_pair.go).
func (self *Sidecar) Paired() bool {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return false
	}
	record, ok := self.networkRecordOf(*networkId)
	return ok && record.Child
}

// Why this sidecar cannot enroll now, or nil. Runs under enrollLock.
func (self *Sidecar) checkEnrollable(credential *SidecarEnrollCredential) error {
	if self.isClosed() {
		return ErrSidecarClosed
	}
	if err := self.instance.stateError(); err != nil {
		return err
	}
	var lifecycle sidecarLifecycle
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		lifecycle = self.lifecycle
	}()
	switch lifecycle.state {
	case SidecarStateRevoked:
		return ErrSidecarRevoked
	case SidecarStateOnline, SidecarStateOffline:
		// a paired sidecar re-enrolls while it runs: ur login unpairs it, a top-level client as the next generation,
		// and a host re-pairs it (§5.8's unpair row, CORE-M8-02)
		// one that started its network goes back to its host's child the same way (identity_network_start.go)
		if !self.Paired() && (credential.MintChild == nil || self.NetworkStart() != SidecarNetworkStartReturn) {
			return ErrSidecarEnrolled
		}
	case SidecarStateLocked:
		return ErrSidecarStoreLocked
	}
	if lifecycle.reason == SidecarReasonKeystoreLost && !self.isStartingOver(self.enrolledNetworkId()) {
		// only the person's confirmation of a new device goes on from here (D-CORE-15)
		return ErrSidecarKeystoreLost
	}
	if credential.Ephemeral && !self.instance.memoryOnly() {
		return ErrSidecarEnrollEphemeral
	}
	if self.instance.networkRestored(self.enrolledNetworkId()) && !credential.Replace {
		return ErrSidecarRestored
	}
	if !credential.paired {
		// D-TRUST-3: ur refuses to enroll beside a readable network credential
		if stores := self.hostCredentialStores(true); 0 < len(stores) {
			return &SidecarHostCredentialStoreError{Stores: stores}
		}
	}
	return nil
}

// Whether every file of this instance lives in memory, as an ephemeral sidecar's must (§5.6).
func (self *SidecarInstance) memoryOnly() bool {
	_, ok := self.backend.(*memoryStoreBackend)
	return ok
}
