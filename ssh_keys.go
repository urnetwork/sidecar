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
	"sync"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The bundled key component in the compute registry.
const sshKeysComponentName = "ssh-keys"

// The offered or registered key does not belong to the expected standing sidecar.
var ErrSshKeyRefused = errors.New("SSH key refused")

// Registers the keys with the compute components of each eligible Sidecar.
func init() {
	registerComputeComponent(sshKeysComponentName, func(sidecar *Sidecar) (*SshKeys, error) {
		return &SshKeys{sidecar: sidecar}, nil
	}, nil)
}

// One sidecar's bundled SSH client key. The key lives in the enrolled network's sealed keychain.
// The component and its signers are safe for concurrent use.
type SshKeys struct {
	sidecar      *Sidecar
	seedLock     sync.Mutex
	registerLock sync.Mutex
}

// The SSH key component of this Sidecar.
func (self *Sidecar) SshKeys() (*SshKeys, error) {
	return sidecarComputeComponent[SshKeys](self, sshKeysComponentName)
}

// The current enrollment and the namespace that owns its client key, sampled together.
func (self *SshKeys) owner() (*SidecarIdentity, SidecarSecrets, error) {
	sidecar := self.sidecar
	sidecar.stateLock.Lock()
	defer sidecar.stateLock.Unlock()
	if sidecar.closed || (sidecar.ctx != nil && sidecar.ctx.Err() != nil) {
		return nil, nil, ErrSidecarClosed
	}
	switch sidecar.lifecycle.state {
	case SidecarStateLocked:
		return nil, nil, ErrSidecarStoreLocked
	case SidecarStateRevoked:
		return nil, nil, ErrSshKeyRefused
	}
	identity := sidecar.identity
	if identity == nil || sidecar.coreSecrets == nil || sidecar.networkId == nil {
		return nil, nil, ErrSidecarNoIdentity
	}
	if identity.NetworkId != *sidecar.networkId || identity.SidecarId == (Id{}) ||
		identity.ClientId == (Id{}) || identity.Generation <= 0 || identity.Generation <= sidecar.endedGeneration {
		return nil, nil, ErrSshKeyRefused
	}
	return identity.clone(), sidecar.coreSecrets, nil
}

// Whether current is still the enrollment that supplied the key.
func (self *SshKeys) checkOwner(owner *SidecarIdentity) error {
	current, _, err := self.owner()
	if err != nil {
		return err
	}
	if !sshSameOwner(current, owner) {
		return ErrSshKeyRefused
	}
	return nil
}

// The signed device and its client generation, as captured for the use of a key.
func sshSameOwner(first *SidecarIdentity, second *SidecarIdentity) bool {
	return first.NetworkId == second.NetworkId && first.SidecarId == second.SidecarId &&
		first.ClientId == second.ClientId && first.Generation == second.Generation &&
		bytes.Equal(first.IdentityPublicKey, second.IdentityPublicKey) &&
		bytes.Equal(first.ClientPublicKey, second.ClientPublicKey)
}

// Signer returns a handle to the device's Ed25519 key, creating it on first use. A client renewal keeps the same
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
	self.seedLock.Lock()
	defer self.seedLock.Unlock()
	if !self.sidecar.enrollLock.TryLock() {
		return nil, ErrSshKeyRefused
	}
	defer self.sidecar.enrollLock.Unlock()
	owner, secrets, err := self.owner()
	if err != nil {
		return nil, err
	}
	name := "ssh/client/" + owner.SidecarId.String()
	seed, err := secrets.Get(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		seed = make([]byte, ed25519.SeedSize)
		defer clear(seed)
		rand.Read(seed)
		testHookSecret("ssh_client_key", seed)
		if err := self.checkOwner(owner); err != nil {
			return nil, err
		}
		if err := secrets.Put(name, seed); err != nil {
			return nil, err
		}
	} else {
		if err != nil {
			return nil, err
		}
		defer clear(seed)
		if len(seed) != ed25519.SeedSize {
			return nil, ErrSidecarStoreFailed
		}
		testHookSecret("ssh_client_key", seed)
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	testHookSecret("ssh_client_private_key", key)
	public := key.Public().(ed25519.PublicKey)
	if err := self.checkOwner(owner); err != nil {
		return nil, err
	}
	return &sshDeviceSigner{keys: self, owner: owner, name: name, public: public}, nil
}

// The enrollment and public key held by an issued signing handle. The handle holds no private key.
type sshDeviceSigner struct {
	keys   *SshKeys
	owner  *SidecarIdentity
	name   string
	public ed25519.PublicKey
}

// PublicKey returns a copy of the part the SSH peer may see.
func (self *sshDeviceSigner) PublicKey() ssh.PublicKey {
	// Signer checks the seed's size before deriving this Ed25519 public key.
	publicKey, _ := ssh.NewPublicKey(bytes.Clone(self.public))
	return publicKey
}

// Sign temporarily unwraps the bound key for one Ed25519 signature.
func (self *sshDeviceSigner) Sign(_ io.Reader, message []byte) (*ssh.Signature, error) {
	if !self.keys.sidecar.enrollLock.TryLock() {
		return nil, ErrSshKeyRefused
	}
	defer self.keys.sidecar.enrollLock.Unlock()
	if err := self.keys.checkOwner(self.owner); err != nil {
		return nil, err
	}
	_, secrets, err := self.keys.owner()
	if err != nil {
		return nil, err
	}
	seed, err := secrets.Get(self.name)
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
		return nil, ErrSshKeyRefused
	}
	signature := ed25519.Sign(key, message)
	if err := self.keys.checkOwner(self.owner); err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: signature}, nil
}

// Registers the client key through the person's confirmed act. A retry posts the same pending statement where one
// stands. It succeeds when the verified config contains this sidecar's exact live key.
func (self *SshKeys) Register(ctx context.Context, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if !self.registerLock.TryLock() {
		return ErrSshKeyRefused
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
	owner, _, err := self.owner()
	if err != nil {
		return err
	}
	state, row, err := self.registrationState(authority, owner)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	signer, err := self.signer()
	if err != nil {
		return err
	}
	if !sshSameOwner(owner, signer.owner) {
		return ErrSshKeyRefused
	}
	// One key id for this SSH client key. The log itself refuses a duplicate id.
	keyIdBody := append([]byte("urnetwork-sidecar-v1/ssh-client-key\x00"), owner.SidecarId[:]...)
	keyId := sha256.Sum256(append(keyIdBody, signer.public...))
	if key := state.RegisteredKey(keyId[:]); key != nil {
		return self.checkRegisteredKey(ctx, authority, owner, keyId[:], signer.public)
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
	pending, err := self.pendingRegistration(owner, register)
	if err != nil {
		return err
	}
	var act *sidecarAct
	if pending == nil {
		act, err = sidecar.newAct(origin)
		if err != nil {
			return err
		}
		if act.authority != authority || !sshSameOwner(owner, act.identity) || !proto.Equal(state.Pin(), act.at) {
			return ErrSshKeyRefused
		}
		if err := act.Add(bridge.SignedType_SIGNED_KEY_REGISTER, register); err != nil {
			return err
		}
		// Take the act's presence proof before excluding enrollment changes during signing and posting.
		countersigned, presence, err := act.CountersignedBytes()
		if err != nil {
			return err
		}
		if presence {
			if check == nil {
				return ErrSidecarActPresence
			}
			evidence, err := check(countersigned)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
			}
			if err := act.Countersign(evidence); err != nil {
				return err
			}
		}
	}
	pin, err := self.postRegistration(ctx, authority, owner, state, act, pending, keyId[:], signer.public)
	if err != nil {
		return err
	}
	// A reply from api names a position. Only the follower's verified row makes the key usable.
	if pin != nil && authority.client.Pin().GetVersion() < pin.GetVersion() {
		if _, err := authority.client.WaitFor(ctx, pin.GetVersion()); err != nil {
			return fmt.Errorf("%w: %w", ErrSidecarActPending, err)
		}
	}
	return self.checkRegisteredKey(ctx, authority, owner, keyId[:], signer.public)
}

// Posts one confirmed statement under its original enrollment. A retry only uses the already confirmed bytes.
func (self *SshKeys) postRegistration(ctx context.Context, authority *ConfigAuthority, owner *SidecarIdentity,
	state *ConfigState, act *sidecarAct, pending *sidecarPendingStatement, keyId []byte, public ed25519.PublicKey,
) (*bridge.AuthPin, error) {
	sidecar := self.sidecar
	if !sidecar.enrollLock.TryLock() {
		return nil, ErrSshKeyRefused
	}
	defer sidecar.enrollLock.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	current, _, err := self.registrationState(authority, owner)
	if err != nil {
		return nil, err
	}
	if current.RegisteredKey(keyId) != nil {
		return nil, self.checkRegisteredKey(ctx, authority, owner, keyId, public)
	}
	if sidecar.sidecarApi == nil || current != state {
		return nil, ErrSshKeyRefused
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
		return nil, ErrSshKeyRefused
	}
	return pins[0], nil
}

// The same enrollment and verified network still permit its own KeyRegister.
func (self *SshKeys) registrationState(authority *ConfigAuthority, owner *SidecarIdentity) (*ConfigState, *bridge.SidecarRow, error) {
	if err := self.checkOwner(owner); err != nil {
		return nil, nil, err
	}
	state := sshKeyConfigState(authority.client)
	if state == nil || state.NetworkId() != owner.NetworkId || !state.AuthFeatureOn(AuthFeatureEnclaves) ||
		self.sidecar.authority() != authority {
		return nil, nil, ErrSshKeyRefused
	}
	at := max(state.TimeMs(), self.sidecar.statementTime().UnixMilli())
	row, standing := state.standingSidecar(owner.SidecarId, at)
	if !standing || configRowReadOnly(row) || state.Suspended(owner.SidecarId) ||
		!bytes.Equal(row.GetIdentityPublicKey(), owner.IdentityPublicKey) {
		return nil, nil, ErrSshKeyRefused
	}
	return state, row, nil
}

// The exact key must stand under its own identity in the verified config.
func (self *SshKeys) checkRegisteredKey(ctx context.Context, authority *ConfigAuthority, owner *SidecarIdentity,
	keyId []byte, public ed25519.PublicKey,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state, _, err := self.registrationState(authority, owner)
	if err != nil {
		return err
	}
	at := max(state.TimeMs(), self.sidecar.statementTime().UnixMilli())
	key := state.RegisteredKey(keyId)
	id, live := sshKeyRowOwner(state, key, at)
	if !live || id != owner.SidecarId || !bytes.Equal(key.GetPublicKey(), public) ||
		sshKeyConfigState(authority.client) != state || self.sidecar.authority() != authority {
		return ErrSshKeyRefused
	}
	if err := self.checkOwner(owner); err != nil {
		return err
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
			bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgEd25519, owner.IdentityPublicKey) != nil {
			return nil, ErrSshKeyRefused
		}
		match = pending
	}
	return match, nil
}

// An SSH key lookup over the current verified config. A caller presents the exact enclave incarnation it resolved
// and the host key its attestation bound.
type SshKeyRegistry struct {
	client *ConfigClient
}

// Uses the verified config followed by client. A held or unavailable log supplies no key.
func NewSshKeyRegistry(client *ConfigClient) *SshKeyRegistry {
	return &SshKeyRegistry{client: client}
}

// Sidecar returns the unique standing sidecar that registered the offered Ed25519 public key.
func (self *SshKeyRegistry) Sidecar(key ssh.PublicKey) (Id, bool) {
	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok || key.Type() != ssh.KeyAlgoED25519 {
		return Id{}, false
	}
	raw, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(raw) != ed25519.PublicKeySize {
		return Id{}, false
	}
	state, at := self.current()
	if state == nil {
		return Id{}, false
	}
	owner, ok := sshRegisteredOwner(state, raw, at)
	if !ok || sshKeyConfigState(self.client) != state {
		return Id{}, false
	}
	return owner, true
}

// HostKey returns the key only when the exact standing agents' incarnation registered the attested Ed25519 key
// and its signed admission names enclaveId.
func (self *SshKeyRegistry) HostKey(enclaveId Id, incarnationSidecarId Id, attestedKey ed25519.PublicKey) (ssh.PublicKey, error) {
	if enclaveId == (Id{}) || incarnationSidecarId == (Id{}) || len(attestedKey) != ed25519.PublicKeySize {
		return nil, ErrSshKeyRefused
	}
	state, at := self.current()
	if state == nil {
		return nil, ErrSshKeyRefused
	}
	tagId := EnclaveIdTagAtom(enclaveId)
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(incarnationSidecarId))
	claim := state.EnclaveTagClaim(tagId)
	if !ok || !admission.Agents || admission.EnclaveTagId != tagId ||
		!bytes.Equal(claim.GetMemberId(), admission.MemberId.Bytes()) {
		return nil, ErrSshKeyRefused
	}
	owner, ok := sshRegisteredOwner(state, attestedKey, at)
	if !ok || owner != incarnationSidecarId || sshKeyConfigState(self.client) != state {
		return nil, ErrSshKeyRefused
	}
	return ssh.NewPublicKey(bytes.Clone(attestedKey))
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
	if client == nil || client.args == nil || client.ctx == nil || client.ctx.Err() != nil ||
		client.clock == nil || client.starting.Load() != nil || client.unconfirmed.Load() != nil {
		return nil
	}
	log := client.Log()
	if log == nil || log.rowsOnly || !client.stateLock.TryLock() {
		return nil
	}
	defer client.stateLock.Unlock()
	if !log.stateLock.TryLock() {
		return nil
	}
	defer log.stateLock.Unlock()
	state := log.State()
	if state == nil || state.NetworkId() != client.NetworkId() || client.Log() != log || client.startFork.Load() != nil ||
		client.starting.Load() != nil || client.unconfirmed.Load() != nil || client.ctx.Err() != nil ||
		log.fork != nil || log.rederive != nil || !client.withheldSince.IsZero() || client.hinted > state.n {
		return nil
	}
	if floor := client.floor; floor != nil &&
		(floor.GetVersion() > state.n || floor.GetVersion() == state.n && !bytes.Equal(floor.GetChain(), state.chain[:])) {
		return nil
	}
	return state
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
