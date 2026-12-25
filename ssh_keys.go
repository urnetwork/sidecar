//go:build !ios_extension && !sidecar_http

// The bundled SSH's device keys and verified key registry (DESIGN-COMPUTE §12.5 and §12.6).

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The bundled key component in the compute registry.
const sshKeysComponentName = "ssh-keys"

// The offered or registered device SSH key, a client key or an incarnation's host key (purpose ssh), does not
// belong to the expected standing sidecar. A member's sshsig keys refuse with ErrSshKeyRefused (daemon_ssh_key.go).
var ErrSshDeviceKeyRefused = errors.New("SSH device key refused")

// The refusal with its reason, which names no key, token or person.
func sshKeyRefused(why string) error {
	return &sshKeyRefusal{why: why}
}

// ErrSshDeviceKeyRefused with words for whoever asked, ur.io's page among them (pageHarnessKeyRefusal).
type sshKeyRefusal struct {
	why string
}

// The refusal and why, as a person reads it.
func (self *sshKeyRefusal) Error() string {
	return ErrSshDeviceKeyRefused.Error() + ": " + self.why
}

// The one refusal that every reason is of.
func (self *sshKeyRefusal) Unwrap() error {
	return ErrSshDeviceKeyRefused
}

// Registers the keys with the compute components of each eligible Sidecar.
func init() {
	registerComputeComponent(sshKeysComponentName, func(sidecar *Sidecar) (*SshKeys, error) {
		return &SshKeys{sidecar: sidecar}, nil
	}, nil)
	pairedSshOwnKeyFor = sshPairedOwnKey
}

// The key this device states to a device it is paired with (storage_pair_ssh.go): the bundled client key once its
// person registered it in this device's own store, nil while none is made or registered. It never makes or registers
// one. What cannot be told now, as while the config is held or behind, is an error, so nothing is stated of it.
func sshPairedOwnKey(sidecar *Sidecar) ([]byte, error) {
	authority, ok := sidecar.authority().(*ConfigAuthority)
	if !ok || authority == nil || authority.client == nil {
		return nil, ErrSshDeviceKeyRefused
	}
	keys, err := sidecar.SshDeviceKeys()
	if err != nil {
		return nil, err
	}
	identity, err := keys.activeIdentity()
	if err != nil {
		return nil, err
	}
	signer, err := keys.readSigner(false)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state := sshKeyConfigState(authority.client)
	if state == nil || state.NetworkId() != identity.NetworkId || !sshSameOwner(signer.owner.identity, identity) {
		return nil, ErrSshDeviceKeyRefused
	}
	owner, live := sshRegisteredOwner(state, signer.public, max(state.TimeMs(), authority.client.clock.Now().UnixMilli()))
	if !live || owner != identity.SidecarId {
		return nil, nil
	}
	return bytes.Clone(signer.public), nil
}

// One sidecar's bundled SSH client key. The key lives in the enrolled network's sealed keychain.
// The component and its signers are safe for concurrent use.
type SshKeys struct {
	sidecar      *Sidecar
	registerLock sync.Mutex
	signingLock  sync.Mutex
	// Set under signingLock while this component holds the enrollment lock for a registration.
	posting bool
}

// The device SSH key component of this Sidecar. SshKeys (daemon_ssh_key.go) lists the member's sshsig keys instead.
func (self *Sidecar) SshDeviceKeys() (*SshKeys, error) {
	return sidecarComputeComponent[SshKeys](self, sshKeysComponentName)
}

// The committed client and the keychain opening under which a signer was issued.
type sshKeyOwner struct {
	identity        *SidecarIdentity
	instanceChanged <-chan struct{}
}

// Matches an enrollment without carrying or comparing tokens. Refreshing one client's token keeps its signer.
func (self sshKeyOwner) matches(other sshKeyOwner) bool {
	return self.instanceChanged == other.instanceChanged && sshSameOwner(self.identity, other.identity)
}

// The current credential's identity as published by the Sidecar lifecycle.
func (self *SshKeys) activeIdentity() (*SidecarIdentity, error) {
	sidecar := self.sidecar
	sidecar.stateLock.Lock()
	defer sidecar.stateLock.Unlock()
	if sidecar.closed || (sidecar.ctx != nil && sidecar.ctx.Err() != nil) {
		return nil, ErrSidecarClosed
	}
	switch sidecar.lifecycle.state {
	case SidecarStateOffline, SidecarStateOnline:
	case SidecarStateLocked:
		return nil, ErrSidecarStoreLocked
	default:
		return nil, sshKeyRefused("this device is not enrolled now")
	}
	identity := sidecar.identity
	if identity == nil || sidecar.networkId == nil {
		return nil, ErrSidecarNoIdentity
	}
	if identity.NetworkId != *sidecar.networkId || identity.SidecarId == (Id{}) ||
		identity.ClientId == (Id{}) || identity.Generation <= 0 || identity.Generation <= sidecar.endedGeneration ||
		sidecar.lifecycle.generation != identity.Generation || sidecar.lifecycle.reason != "" {
		return nil, sshKeyRefused("this device's enrollment is not settled")
	}
	return identity, nil
}

// The current committed enrollment and its keychain. The cached identity by itself can precede a completed bind.
func (self *SshKeys) owner() (sshKeyOwner, *keychain, error) {
	identity, err := self.activeIdentity()
	if err != nil {
		return sshKeyOwner{}, nil, err
	}
	sidecar := self.sidecar
	instance := sidecar.instance
	if instance == nil {
		return sshKeyOwner{}, nil, ErrSidecarNoIdentity
	}
	state, changed := instance.State()
	if state != SidecarInstanceOpen {
		return sshKeyOwner{}, nil, ErrSidecarStoreLocked
	}
	row, ok := sidecar.networkRecordOf(identity.NetworkId)
	if !ok || row.ReplaceRequired || row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId ||
		(row.Generation != 0 && row.Generation != identity.Generation) {
		return sshKeyOwner{}, nil, sshKeyRefused("this device's network record names another client")
	}
	opened, err := instance.keychainFor(identity.NetworkId)
	if err != nil {
		return sshKeyOwner{}, nil, err
	}
	secrets := instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		return sshKeyOwner{}, nil, err
	}
	defer record.keys.erase()
	binding, err := VerifySidecarIdentityBinding(record.binding)
	if err != nil || !sshSameOwner(record.identity, identity) ||
		binding.NetworkId != identity.NetworkId || binding.SidecarId != identity.SidecarId ||
		binding.ClientId != identity.ClientId || binding.Generation != identity.Generation ||
		!bytes.Equal(binding.IdentityPublicKey, identity.IdentityPublicKey) ||
		!bytes.Equal(binding.ClientPublicKey, identity.ClientPublicKey) {
		return sshKeyOwner{}, nil, sshKeyRefused("the kept identity is another client's")
	}
	token, err := loadSidecarByJwt(secrets)
	if err != nil || !sshTokenMatches(token, identity, sidecar.clock.Now()) {
		return sshKeyOwner{}, nil, sshKeyRefused("the kept token is another client's or has expired")
	}
	current, err := self.activeIdentity()
	if err != nil {
		return sshKeyOwner{}, nil, err
	}
	if !sshSameOwner(current, identity) {
		return sshKeyOwner{}, nil, sshKeyRefused("this device was enrolled anew meanwhile")
	}
	if err := opened.requireOpen(); err != nil {
		return sshKeyOwner{}, nil, err
	}
	select {
	case <-changed:
		return sshKeyOwner{}, nil, sshKeyRefused("the keychain was closed meanwhile")
	default:
		return sshKeyOwner{identity: identity, instanceChanged: changed}, opened, nil
	}
}

// Compares the sealed or installed token to the committed client. The claims are a consistency check on that client.
func sshTokenMatches(token string, identity *SidecarIdentity, now time.Time) bool {
	networkId, clientId, ok := sidecarJwtClient(token)
	expires := sidecarJwtExpiration(token)
	return ok && networkId == identity.NetworkId && clientId == identity.ClientId &&
		(expires.IsZero() || now.Before(expires))
}

// The current keychain only if the originally admitted client and keychain opening still stand.
func (self *SshKeys) ownedKeychain(owner sshKeyOwner) (*keychain, error) {
	current, opened, err := self.owner()
	if err != nil {
		return nil, err
	}
	if !owner.matches(current) {
		return nil, sshKeyRefused("this device was enrolled anew meanwhile")
	}
	return opened, nil
}

// The signed device and its client generation, as captured for the use of a key.
func sshSameOwner(first *SidecarIdentity, second *SidecarIdentity) bool {
	return first.NetworkId == second.NetworkId && first.SidecarId == second.SidecarId &&
		first.ClientId == second.ClientId && first.Generation == second.Generation &&
		bytes.Equal(first.IdentityPublicKey, second.IdentityPublicKey) &&
		bytes.Equal(first.ClientPublicKey, second.ClientPublicKey)
}

// This Sidecar's SSH settings, the defaults where it holds none.
func (self *SshKeys) settings() *SshSettings {
	if held := self.sidecar.settings; held != nil && held.Ssh != nil {
		return held.Ssh
	}
	return DefaultSshSettings()
}

// Takes the enrollment for a moment. The check of a member's scope holds it that long too (member_team_scope.go), and
// every link to another device makes one, so a check is waited out. What holds it longer, as an enrollment or a logout
// does, refuses. locks are taken in their order, or none of them.
func (self *SshKeys) lockEnrollment(locks ...*sync.Mutex) bool {
	sidecar, settings := self.sidecar, self.settings()
	ctx := sidecar.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, settings.ScopeBusyTimeout)
	defer cancel()
	for i, lock := range locks {
		if !lock.TryLock() && recordLockContext(ctx, lock) != nil {
			for _, held := range slices.Backward(locks[:i]) {
				held.Unlock()
			}
			return false
		}
	}
	return true
}

// Takes enrollment exclusion for local key use. A concurrent registration already provides that exclusion. The use is
// as short as a check of the enrollment, and counts as one (lockEnrollCheck): each link to another device signs, and a
// run that reads its instructions meanwhile waits for it and is not refused.
func (self *SshKeys) lockSigningEnrollment() (func(), error) {
	self.signingLock.Lock()
	if self.posting {
		return self.signingLock.Unlock, nil
	}
	if !self.lockEnrollment(&self.sidecar.enrollCheckLock, &self.sidecar.enrollLock) {
		self.signingLock.Unlock()
		return nil, ErrSshDeviceKeyRefused
	}
	return func() {
		self.sidecar.enrollLock.Unlock()
		self.sidecar.enrollCheckLock.Unlock()
		self.signingLock.Unlock()
	}, nil
}

// A handle to the device's Ed25519 key, created on first use. A client renewal keeps the same
// key for this sidecar. A handle from the old enrollment refuses to sign after the renewal.
func (self *SshKeys) Signer() (ssh.Signer, error) {
	signer, err := self.signer()
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// Loads the client seed, creating it only when the keychain reports absence.
func (self *SshKeys) signer() (*sshDeviceSigner, error) {
	return self.readSigner(true)
}

// Only the explicit enrollment or preview path can create a key. A
// registration confirmation or incoming link must never replace one.
func (self *SshKeys) readSigner(create bool) (*sshDeviceSigner, error) {
	unlock, err := self.lockSigningEnrollment()
	if err != nil {
		return nil, err
	}
	defer unlock()
	owner, opened, err := self.owner()
	if err != nil {
		return nil, err
	}
	name := sidecarCoreSecretsNamespace + "/ssh/client/" + owner.identity.SidecarId.String()
	seed, err := opened.getRecord(name)
	if create && errors.Is(err, ErrSidecarStoreAbsent) {
		generated, generateErr := newSidecarKeySeed(rand.Reader, "ssh_client_key", ed25519.SeedSize)
		if generateErr != nil {
			return nil, generateErr
		}
		defer clear(generated)
		if _, err := self.ownedKeychain(owner); err != nil {
			return nil, err
		}
		// Only this component writes the record, and signingLock is held from the absence check through the read
		// below, so the put cannot replace a seed another signer created.
		if err := opened.updateRecords(keychainEdit{name: name, value: bytes.Clone(generated)}); err != nil {
			return nil, err
		}
		seed, err = opened.getRecord(name)
	}
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, ErrSidecarStoreFailed
	}
	testHookSecret("ssh_client_key", seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	testHookSecret("ssh_client_private_key", key)
	public := key.Public().(ed25519.PublicKey)
	if _, err := self.ownedKeychain(owner); err != nil {
		return nil, err
	}
	return &sshDeviceSigner{keys: self, owner: owner, name: name, public: public}, nil
}

// The enrollment and public key held by an issued signing handle. The handle holds no private key.
type sshDeviceSigner struct {
	keys   *SshKeys
	owner  sshKeyOwner
	name   string
	public ed25519.PublicKey
}

// A copy of the handle's public key, also after the handle can no longer sign.
func (self *sshDeviceSigner) PublicKey() ssh.PublicKey {
	// Signer checks the seed's size before deriving this Ed25519 public key.
	publicKey, _ := ssh.NewPublicKey(ed25519.PublicKey(bytes.Clone(self.public)))
	return publicKey
}

// Unwraps the bound key for one Ed25519 signature only.
func (self *sshDeviceSigner) Sign(_ io.Reader, message []byte) (*ssh.Signature, error) {
	unlock, err := self.keys.lockSigningEnrollment()
	if err != nil {
		return nil, err
	}
	defer unlock()
	opened, err := self.keys.ownedKeychain(self.owner)
	if err != nil {
		return nil, err
	}
	seed, err := opened.getRecord(self.name)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, ErrSidecarStoreFailed
	}
	testHookSecret("ssh_client_key", seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	testHookSecret("ssh_client_private_key", key)
	if !bytes.Equal(key[ed25519.SeedSize:], self.public) {
		return nil, ErrSshDeviceKeyRefused
	}
	signature := ed25519.Sign(key, message)
	if _, err := self.keys.ownedKeychain(self.owner); err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: signature}, nil
}

// Registers the client key through the person's confirmed act. A retry posts the same pending statement where one
// stands. It succeeds when the verified config contains this sidecar's exact live key.
func (self *SshKeys) Register(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return self.register(ctx, origin, check, nil)
}

// The same authority and presence requirements apply to a reviewed
// key. When a review is supplied its original seed must still exist.
//
// Another device's entry, as the registration of that one's own key, may reach this device meanwhile, and until it is
// followed the checks refuse. They wait for it, for a bounded time, and are made again under it. A person already asked
// for their presence is not asked a second time, so a configuration that moved during the prompt refuses.
func (self *SshKeys) register(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck, review *sshKeyReview) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if !self.registerLock.TryLock() {
		return ErrSshDeviceKeyRefused
	}
	defer self.registerLock.Unlock()
	sidecar := self.sidecar
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if sidecar.ctx != nil {
		stop := context.AfterFunc(sidecar.ctx, cancel)
		defer stop()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	authority, ok := sidecar.authority().(*ConfigAuthority)
	if !ok {
		return ErrSidecarActNoAuthority
	}
	var settled error
	err := sshCheckFollowed(ctx, authority.client, self.settings(), func() error {
		asked, err := self.registerFollowed(ctx, authority, origin, check, review)
		if asked || !errors.Is(err, ErrSshDeviceKeyRefused) {
			settled = err
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	return settled
}

// One registration under the configuration this device follows now, and whether the person was asked for their presence.
// Repeated after a refusal it signs nothing twice: a statement it filed is found registered, or still pending.
func (self *SshKeys) registerFollowed(ctx context.Context, authority *ConfigAuthority, origin SidecarActOrigin,
	check SidecarPresenceCheck, review *sshKeyReview,
) (asked bool, err error) {
	sidecar := self.sidecar
	owner, _, err := self.owner()
	if err != nil {
		return false, err
	}
	state, row, err := self.registrationState(authority, owner)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	signer, err := self.readSigner(review == nil)
	if err != nil {
		return false, err
	}
	if !owner.matches(signer.owner) || review != nil && !review.matches(signer, authority, state) {
		return asked, ErrSshDeviceKeyRefused
	}
	// One key id for this SSH client key. The log itself refuses a duplicate id.
	keyIdBody := append([]byte("urnetwork-sidecar-v1/ssh-client-key\x00"), owner.identity.SidecarId[:]...)
	keyId := sha256.Sum256(append(keyIdBody, signer.public...))
	if key := state.RegisteredKey(keyId[:]); key != nil {
		return asked, self.checkRegisteredKey(ctx, authority, owner, keyId[:], signer.public)
	}
	// A KeyRegister needs an expiry. A client key lasts as long as its admission, with no separate expiry on a
	// permanent admission. The key and the admission can both be revoked.
	notAfter := row.GetNotAfter()
	if notAfter == 0 {
		notAfter = math.MaxInt64
	}
	register := &protocol.KeyRegister{
		MemberId:  bytes.Clone(row.GetMemberId()),
		KeyId:     keyId[:],
		Alg:       bridge.KeyAlg_KEY_ALG_SSH_ED25519,
		PublicKey: bytes.Clone(signer.public),
		Purpose:   bridge.KeyPurpose_KEY_PURPOSE_SSH,
		NotAfter:  notAfter,
	}
	pending, err := self.pendingRegistration(owner.identity, register)
	if err != nil {
		return asked, err
	}
	var act *sidecarAct
	if pending == nil {
		act, err = sidecar.newAct(origin)
		if err != nil {
			return asked, err
		}
		if act.authority != authority || !sshSameOwner(owner.identity, act.identity) || !proto.Equal(state.Pin(), act.at) {
			return asked, ErrSshDeviceKeyRefused
		}
		if err := act.Add(bridge.SignedType_SIGNED_KEY_REGISTER, register); err != nil {
			return asked, err
		}
		// Take the act's presence proof before excluding enrollment changes during signing and posting.
		countersigned, presence, err := act.CountersignedBytes()
		if err != nil {
			return asked, err
		}
		if presence {
			if check == nil {
				return asked, ErrSidecarActPresence
			}
			asked = true
			evidence, err := presenceCheckWithin(ctx, check)(countersigned)
			if err != nil {
				return asked, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
			}
			if err := act.Countersign(evidence); err != nil {
				return asked, err
			}
		}
	}
	pin, err := self.postRegistration(ctx, authority, owner, state, act, pending, keyId[:], signer.public, review)
	if err != nil {
		return asked, err
	}
	// A reply from api names a position. Only the follower's verified row makes the key usable.
	if pin != nil && authority.client.Pin().GetVersion() < pin.GetVersion() {
		if _, err := authority.client.WaitFor(ctx, pin.GetVersion()); err != nil {
			return asked, fmt.Errorf("%w: %w", ErrSidecarActPending, err)
		}
	}
	return asked, self.checkRegisteredKey(ctx, authority, owner, keyId[:], signer.public)
}

// Posts one confirmed statement under its original enrollment. A retry only uses the already confirmed bytes.
func (self *SshKeys) postRegistration(ctx context.Context, authority *ConfigAuthority, owner sshKeyOwner,
	state *ConfigState, act *sidecarAct, pending *sidecarPendingStatement, keyId []byte, public ed25519.PublicKey, review *sshKeyReview,
) (*bridge.AuthPin, error) {
	sidecar := self.sidecar
	self.signingLock.Lock()
	if !self.lockEnrollment(&sidecar.enrollLock) {
		self.signingLock.Unlock()
		return nil, ErrSshDeviceKeyRefused
	}
	self.posting = true
	self.signingLock.Unlock()
	defer func() {
		// Wait for any signer using this registration's enrollment lock before handing it back.
		self.signingLock.Lock()
		self.posting = false
		sidecar.enrollLock.Unlock()
		self.signingLock.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	current, _, err := self.registrationState(authority, owner)
	if err != nil {
		return nil, err
	}
	// Reopen after any presence prompt while enrollment is excluded,
	// before signing the act or forwarding earlier confirmed bytes.
	if review != nil {
		currentSigner, err := self.readSigner(false)
		if err != nil || !review.matches(currentSigner, authority, current) {
			return nil, ErrSshDeviceKeyRefused
		}
	}
	if current.RegisteredKey(keyId) != nil {
		return nil, self.checkRegisteredKey(ctx, authority, owner, keyId, public)
	}
	if sidecar.sidecarApi == nil || current != state ||
		!sshTokenMatches(sidecar.sidecarApi.currentByJwt(), owner.identity, sidecar.clock.Now()) {
		return nil, ErrSshDeviceKeyRefused
	}
	if pending != nil {
		standing, err := sidecar.pendingStands(pending)
		if err != nil {
			return nil, err
		}
		if !standing {
			return nil, ErrSidecarActPending
		}
		pin, err := sidecar.postPendingInOrder(ctx, pending)
		if err != nil && !errors.Is(err, ErrSidecarActRefused) {
			return nil, fmt.Errorf("%w: %w", ErrSidecarActPending, err)
		}
		return pin, err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return nil, err
	}
	if len(pins) != 1 || pins[0] == nil || pins[0].GetVersion() == 0 {
		return nil, ErrSshDeviceKeyRefused
	}
	return pins[0], nil
}

// The same enrollment and verified network still permit its own KeyRegister.
func (self *SshKeys) registrationState(authority *ConfigAuthority, owner sshKeyOwner) (*ConfigState, *bridge.SidecarRow, error) {
	if _, err := self.ownedKeychain(owner); err != nil {
		return nil, nil, err
	}
	identity := owner.identity
	state, behind := sshKeyConfigStanding(authority.client)
	if state == nil {
		return nil, nil, sshKeyRefused(behind)
	}
	if state.NetworkId() != identity.NetworkId || !state.AuthFeatureOn(AuthFeatureEnclaves) || self.sidecar.authority() != authority {
		return nil, nil, sshKeyRefused("the network's features do not let a device hold a key")
	}
	at := max(state.TimeMs(), self.sidecar.statementTime().UnixMilli())
	row, standing := state.standingSidecar(identity.SidecarId, at)
	if !standing || configRowReadOnly(row) || state.Suspended(identity.SidecarId) ||
		!state.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey) {
		return nil, nil, sshKeyRefused("this device's admission does not stand")
	}
	return state, row, nil
}

// The exact key must stand under its own identity in the verified config.
func (self *SshKeys) checkRegisteredKey(ctx context.Context, authority *ConfigAuthority, owner sshKeyOwner,
	keyId []byte, public ed25519.PublicKey,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state, _, err := self.registrationState(authority, owner)
	if err != nil {
		return err
	}
	at := max(state.TimeMs(), authority.client.clock.Now().UnixMilli())
	key := state.RegisteredKey(keyId)
	id, live := sshKeyRowOwner(state, key, at)
	if !live || id != owner.identity.SidecarId || !bytes.Equal(key.GetPublicKey(), public) {
		return ErrSshDeviceKeyRefused
	}
	registeredOwner, unique := sshRegisteredOwner(state, public, at)
	if !unique || registeredOwner != id {
		return ErrSshDeviceKeyRefused
	}
	if _, err := self.ownedKeychain(owner); err != nil {
		return err
	}
	if sshKeyConfigState(authority.client) != state || self.sidecar.authority() != authority {
		return ErrSshDeviceKeyRefused
	}
	return ctx.Err()
}

// The core's pending record for this registration, verified against the original network, signer and key.
func (self *SshKeys) pendingRegistration(owner *SidecarIdentity, expected *protocol.KeyRegister) (*sidecarPendingStatement, error) {
	pendings, err := self.sidecar.pendingStatements()
	if err != nil {
		return nil, err
	}
	var match *sidecarPendingStatement
	at := self.sidecar.statementTime().UnixMilli()
	const signedType = bridge.SignedType_SIGNED_KEY_REGISTER
	purpose, _ := sidecarIdentitySignedPurpose(signedType)
	for _, pending := range pendings {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(pending.signed, signed); err != nil {
			return nil, ErrSidecarStoreFailed
		}
		if signed.GetType() != uint32(signedType) || pending.notAfterMs <= at {
			continue
		}
		register := &protocol.KeyRegister{}
		if err := proto.Unmarshal(signed.GetBody(), register); err != nil {
			return nil, ErrSidecarStoreFailed
		}
		if !bytes.Equal(register.GetKeyId(), expected.GetKeyId()) {
			continue
		}
		header := register.GetHeader()
		register.Header = nil
		if match != nil || header == nil || header.GetNotAfterMs() != pending.notAfterMs ||
			!bytes.Equal(header.GetNetworkId(), owner.NetworkId.Bytes()) ||
			!bytes.Equal(signed.GetSignerId(), owner.SidecarId.Bytes()) || !proto.Equal(register, expected) ||
			bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgSigning, owner.IdentityPublicKey) != nil {
			return nil, ErrSshDeviceKeyRefused
		}
		match = pending
	}
	return match, nil
}

// An SSH key lookup over the current verified config. A caller presents the exact enclave incarnation it resolved
// and the host key its attestation bound.
type SshKeyRegistry struct {
	client *ConfigClient
	// The keys the devices this device is paired with stated for it (Sidecar.PairedSshKeys), nil for a registry that
	// takes this store's own rows alone, as an enclave's does.
	paired func() []*PairedSshKey
}

// Uses the verified config followed by client. A held or unavailable log supplies no key.
func NewSshKeyRegistry(client *ConfigClient) *SshKeyRegistry {
	return &SshKeyRegistry{client: client}
}

// Both registry and attachment checks require a plain SSH Ed25519 key.
// An SSH certificate cannot stand in for the registered key.
func sshPlainDeviceKey(key ssh.PublicKey) (ed25519.PublicKey, bool) {
	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok || key.Type() != ssh.KeyAlgoED25519 {
		return nil, false
	}
	raw, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return raw, true
}

// The unique standing sidecar that registered the offered Ed25519 public key, or the paired device that stated it.
func (self *SshKeyRegistry) Sidecar(key ssh.PublicKey) (Id, bool) {
	raw, ok := sshPlainDeviceKey(key)
	if !ok {
		return Id{}, false
	}
	state, at := self.current()
	if state == nil {
		return Id{}, false
	}
	owner, ok := self.owner(state, raw, at)
	if !ok || sshKeyConfigState(self.client) != state {
		return Id{}, false
	}
	return owner, true
}

// The attested key, only when the exact standing agents' incarnation registered that Ed25519 key
// and its signed admission names enclaveId.
func (self *SshKeyRegistry) HostKey(enclaveId Id, incarnationSidecarId Id, attestedKey ed25519.PublicKey) (ssh.PublicKey, error) {
	if enclaveId == (Id{}) || incarnationSidecarId == (Id{}) || len(attestedKey) != ed25519.PublicKeySize {
		return nil, ErrSshDeviceKeyRefused
	}
	state, at := self.current()
	if state == nil {
		return nil, ErrSshDeviceKeyRefused
	}
	tagId := EnclaveIdTagAtom(enclaveId)
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(incarnationSidecarId))
	claim := state.EnclaveTagClaim(tagId)
	if !ok || !admission.Agents || admission.EnclaveTagId != tagId ||
		!bytes.Equal(claim.GetMemberId(), admission.MemberId.Bytes()) {
		return nil, ErrSshDeviceKeyRefused
	}
	owner, ok := sshRegisteredOwner(state, attestedKey, at)
	if !ok || owner != incarnationSidecarId || sshKeyConfigState(self.client) != state {
		return nil, ErrSshDeviceKeyRefused
	}
	return ssh.NewPublicKey(ed25519.PublicKey(bytes.Clone(attestedKey)))
}

// A verified state whose enclave feature allows SSH key rows.
func (self *SshKeyRegistry) current() (*ConfigState, int64) {
	if self == nil || self.client == nil {
		return nil, 0
	}
	state := sshKeyConfigState(self.client)
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, 0
	}
	return state, max(state.TimeMs(), self.client.clock.Now().UnixMilli())
}

// The confirmed config state when the follower has a usable head.
func sshKeyConfigState(client *ConfigClient) *ConfigState {
	state, _ := sshKeyConfigStanding(client)
	return state
}

// sshKeyConfigState, or why there is none now.
func sshKeyConfigStanding(client *ConfigClient) (*ConfigState, string) {
	if client == nil || client.args == nil || client.ctx == nil || client.ctx.Err() != nil || client.clock == nil {
		return nil, "this device follows no configuration"
	}
	unready := func() bool {
		return client.starting.Load() != nil || client.unconfirmed.Load() != nil || client.ctx.Err() != nil
	}
	const starting = "this device's configuration is still being read"
	if unready() {
		return nil, starting
	}
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	log := client.Log()
	if log == nil || log.rowsOnly {
		return nil, starting
	}
	log.stateLock.Lock()
	defer log.stateLock.Unlock()
	state := log.State()
	if state == nil || state.NetworkId() != client.NetworkId() || client.Log() != log || unready() {
		return nil, starting
	}
	if client.startFork.Load() != nil || log.fork != nil || log.rederive != nil {
		return nil, "this device's configuration is in doubt"
	}
	if !client.withheldSince.IsZero() {
		return nil, "part of this device's configuration is withheld from it"
	}
	if client.hinted > state.n {
		return nil, fmt.Sprintf("this device knows of configuration %d and has checked %d", client.hinted, state.n)
	}
	if floor := client.floor; floor != nil &&
		(floor.GetVersion() > state.n || floor.GetVersion() == state.n && !bytes.Equal(floor.GetChain(), state.chain[:])) {
		return nil, fmt.Sprintf("this device held configuration %d and has checked %d", floor.GetVersion(), state.n)
	}
	return state, ""
}

// Whose key public is under state: the sidecar whose live row holds it, else the paired device that stated it. A key
// any row of this store holds, live or ended, is that row's alone, so no statement takes a registered device's key or
// brings back a revoked one.
func (self *SshKeyRegistry) owner(state *ConfigState, public ed25519.PublicKey, at int64) (Id, bool) {
	if owner, live := sshRegisteredOwner(state, public, at); live {
		return owner, true
	}
	if self.paired == nil {
		return Id{}, false
	}
	return sshPairedOwner(state, self.paired(), public, at)
}

// The one paired device that stated public for this device (storage_pair_ssh.go): its bit-5 admission stands under
// state, unsuspended, and names the identity key the statement was checked under. A key two of them stated is
// neither's, and one that any row of this store holds, live or ended, is that row's alone.
func sshPairedOwner(state *ConfigState, paired []*PairedSshKey, public ed25519.PublicKey, at int64) (Id, bool) {
	for _, key := range state.keys {
		if bytes.Equal(key.GetPublicKey(), public) {
			return Id{}, false
		}
	}
	var owner Id
	for _, key := range paired {
		if key == nil || len(key.PublicKey) != ed25519.PublicKeySize || !bytes.Equal(key.PublicKey, public) {
			continue
		}
		row, standing := state.standingSidecar(key.SidecarId, at)
		if !standing || !configRowPaired(row) || state.Suspended(key.SidecarId) ||
			!bytes.Equal(row.GetIdentityKeySha256(), key.IdentityKeySha256[:]) {
			continue
		}
		if owner != (Id{}) && owner != key.SidecarId {
			return Id{}, false
		}
		owner = key.SidecarId
	}
	return owner, owner != (Id{})
}

// Reads the matching verified rows. An ambiguous key names no sidecar.
func sshRegisteredOwner(state *ConfigState, public ed25519.PublicKey, at int64) (Id, bool) {
	var owner Id
	for _, key := range state.keys {
		if !bytes.Equal(key.GetPublicKey(), public) {
			continue
		}
		id, live := sshKeyRowOwner(state, key, at)
		if !live {
			continue
		}
		if owner != (Id{}) && owner != id {
			return Id{}, false
		}
		owner = id
	}
	return owner, owner != (Id{})
}

// The signed row's owner when its purpose, key, member and admission are all live.
func sshKeyRowOwner(state *ConfigState, key *bridge.KeyRow, at int64) (Id, bool) {
	if key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH ||
		key.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 ||
		len(key.GetPublicKey()) != ed25519.PublicKeySize ||
		key.GetRevokedAt() != 0 || key.GetNotAfter() <= at ||
		state.CascadeVoids(key.GetSigner(), key.GetAt()) {
		return Id{}, false
	}
	owner, err := IdFromBytes(key.GetSigner())
	if err != nil || owner == (Id{}) {
		return Id{}, false
	}
	row, standing := state.standingSidecar(owner, at)
	if !standing || configRowReadOnly(row) || state.Suspended(owner) || configCheckSshKeyMember(row, key.GetMemberId()) != nil {
		return Id{}, false
	}
	return owner, true
}
