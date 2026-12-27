//go:build !ios_extension

// The paired device's SSH key in the pairing exchange (§7.9's pair row; D-ACL-29; DESIGN-COMPUTE §7.10, §12.5; BOT-5).
// Each island's config holds only its own devices' SSH keys, so a paired device's daemon knows none of the other's, and
// a Harness attach between them has no key to hold either end to. Each side therefore states its own, a Signed
// PairedSshKey for that one peer (pairing_statement.go), on the pairing route's stream:
//
//	offered   the key this device's own island holds live for it, which its person registered there, or none; never a
//	          key made here
//	confirm   the confirm form carries the sender's, and the answer the answering side's once its person confirmed too;
//	          what came is kept only as the pairing is filed
//	reach     each reach form and its answer carry them again, so a key registered, replaced or revoked since is
//	          learned at the next one; the statement that arrives stands in place of the last, a key of none among them
//	kept      paired-ssh/<peer> in the core namespace, with the time it arrived; checked again as it is read, under the
//	          key this island's row of the peer names, and good for Storage.Pairing.PairedSshKeyMaxAge after it arrived.
//	          Of two statements the later issued stands, whichever came last, and one issued more than PairedIssuedSkew
//	          ahead of this device's clock is passed over, since it would stand over every later one. One that cannot be
//	          written stands in memory, so that a key revoked or replaced names its device no more
//	ended     an unpairing on either side drops it at once, before either island's config says so
//
// It proves whose key a key is and opens nothing: the attach rule of the island that receives the session, both
// devices' standing there and the enclaves feature decide as they do for a member's own device (ssh_device_attach.go).

package sidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The kept statements' prefix in the core namespace and the version of their storage envelope: the version, then the
// Unix millisecond the statement arrived at, then the statement.
const (
	sidecarPairedSshPrefix        = "paired-ssh/"
	sidecarPairedSshRecordVersion = 1
	sidecarPairedSshRecordHeader  = 1 + 8
)

// A paired device's kept SSH key statement.
type pairedSshRecord struct {
	// the marshalled Signed PairedSshKey, as it arrived last, and when
	signed []byte
	at     time.Time
	// the time the record kept in the core namespace holds
	keptAt time.Time
	// the key the statement holds and the parties it checked for, so that a session's repeated checks verify its
	// signature once
	public  []byte
	parties *pairedStatementParties
}

// Whether statement, checked for parties, may stand in the record's place, by when each was issued, and whether both
// hold the same key. Every one may where there is no record, or one of another identity or pairing.
func (self *pairedSshRecord) yieldsTo(parties *pairedStatementParties, statement *bridge.PairedSshKey) (yields bool, sameKey bool) {
	if self == nil {
		return true, false
	}
	last, err := parties.sshKey(self.signed)
	if err != nil {
		return true, false
	}
	return last.GetIssuedMs() <= statement.GetIssuedMs(), bytes.Equal(last.GetSshPublicKey(), statement.GetSshPublicKey())
}

// The record's envelope.
func (self *pairedSshRecord) encode() []byte {
	data := make([]byte, 0, sidecarPairedSshRecordHeader+len(self.signed))
	data = append(data, sidecarPairedSshRecordVersion)
	data = binary.BigEndian.AppendUint64(data, uint64(self.at.UnixMilli()))
	return append(data, self.signed...)
}

// A record from its envelope.
func decodePairedSshRecord(data []byte) (*pairedSshRecord, error) {
	if len(data) <= sidecarPairedSshRecordHeader || data[0] != sidecarPairedSshRecordVersion {
		return nil, fmt.Errorf("%w: a paired device's SSH key record", ErrSidecarStoreFailed)
	}
	at := time.UnixMilli(int64(binary.BigEndian.Uint64(data[1:sidecarPairedSshRecordHeader])))
	return &pairedSshRecord{signed: data[sidecarPairedSshRecordHeader:], at: at, keptAt: at}, nil
}

// A paired device's SSH key as this device holds it: whose it is, by its row's id and identity key hash, and the
// Ed25519 public key.
type PairedSshKey struct {
	SidecarId         Id
	IdentityKeySha256 [bridge.SigningKeyHashSize]byte
	PublicKey         []byte
}

// What peerId, whose identity key hashes to peerKeySha256, states to this device, as the parties of its statement.
func (self *islandPairingEngine) partiesFrom(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) (*pairedStatementParties, error) {
	networkId, sidecarId, identityPublicKey, err := self.deps.self()
	if err != nil {
		return nil, err
	}
	return &pairedStatementParties{
		networkId:       networkId,
		signerId:        peerId,
		signerKeySha256: peerKeySha256,
		peerId:          sidecarId,
		peerKeySha256:   bridge.SigningKeyHash(identityPublicKey),
	}, nil
}

// This device's SSH key statement for the peer, nil where this leg has no SSH key to speak of or it cannot be signed
// now: the pairing and the reach go on without it, and the next exchange states it again.
func (self *islandPairingEngine) ownSshKey(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) []byte {
	if self.deps.signSshKey == nil {
		return nil
	}
	signed, err := self.deps.signSshKey(peerId, peerKeySha256)
	if err != nil {
		return nil
	}
	return signed
}

// Keeps the statement a paired peer's own stream brought, in place of the last. One that does not check, one issued
// before the last, and none, leave what is held as it is. filed says that this device filed the peer's admission just
// now, which its config may not show yet; the key is read only once it does (pairedSshKeys).
func (self *islandPairingEngine) takeSshKey(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte, signed []byte, filed bool) {
	if len(signed) == 0 || self.deps.keepSshKey == nil {
		return
	}
	parties, err := self.partiesFrom(peerId, peerKeySha256)
	if err != nil {
		return
	}
	statement, err := parties.sshKey(signed)
	if err != nil {
		return
	}
	held := self.heldSshKey(peerId)
	now := self.deps.clock.Now()
	settings := self.settings()
	if now.Add(settings.PairedIssuedSkew).UnixMilli() < statement.GetIssuedMs() {
		return
	}
	record := &pairedSshRecord{signed: bytes.Clone(signed), at: now, keptAt: now, public: statement.GetSshPublicKey(), parties: parties}
	// under the journal's lock, which an unpairing holds while it drops the record, so none is kept after it
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	self.stateLock.Lock()
	refused := self.refusedWithLock(peerId)
	self.stateLock.Unlock()
	admission := self.admission(peerId)
	if self.ctx.Err() != nil || refused || !filed && (!admission.standing || admission.identityKeySha256 != peerKeySha256) {
		return
	}
	self.stateLock.Lock()
	if last := self.sshKeys[peerId]; last != nil {
		// another exchange with the peer may have ended since the read above
		held = last
	}
	self.stateLock.Unlock()
	yields, sameKey := held.yieldsTo(parties, statement)
	if !yields {
		return
	}
	if sameKey && now.Sub(held.keptAt) < settings.PairedSshKeyKeepInterval {
		record.keptAt = held.keptAt
	} else if self.deps.keepSshKey(peerId, record.encode()) != nil {
		// taken all the same, and written at the next exchange; the record before it goes, so a restart brings no key back
		// that the peer replaced or revoked
		record.keptAt = time.Time{}
		if !sameKey && self.deps.dropSshKey != nil {
			self.deps.dropSshKey(peerId)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sshKeys == nil {
		self.sshKeys = map[Id]*pairedSshRecord{}
	}
	self.sshKeys[peerId] = record
}

// Forgets what an unpaired peer stated, its key and its last reach, once the peer is refused here. A record that cannot
// be dropped names no key while the peer is refused, and none once its row is revoked.
func (self *islandPairingEngine) forgetStated(peerId Id) {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	self.forgetStatedWithJournal(peerId)
}

// See forgetStated; the caller holds the journal's lock.
func (self *islandPairingEngine) forgetStatedWithJournal(peerId Id) {
	self.stateLock.Lock()
	delete(self.sshKeys, peerId)
	delete(self.reaches, peerId)
	self.stateLock.Unlock()
	if self.deps.dropSshKey != nil {
		self.deps.dropSshKey(peerId)
	}
}

// The kept statement of a peer, read from the core namespace once.
func (self *islandPairingEngine) heldSshKey(peerId Id) *pairedSshRecord {
	self.stateLock.Lock()
	record, read := self.sshKeys[peerId]
	self.stateLock.Unlock()
	if read || self.deps.loadSshKey == nil {
		return record
	}
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	data, err := self.deps.loadSshKey(peerId)
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
	case err != nil:
		// locked or failing now: read again at the next ask
		return nil
	default:
		if record, err = decodePairedSshRecord(data); err != nil {
			record = nil
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held, read := self.sshKeys[peerId]; read {
		return held
	}
	if self.sshKeys == nil {
		self.sshKeys = map[Id]*pairedSshRecord{}
	}
	self.sshKeys[peerId] = record
	return record
}

// The SSH keys of the peers paired now, each of a standing bit-5 admission this device does not refuse, its statement
// checked under that admission's key and still within its age.
func (self *islandPairingEngine) pairedSshKeys() []*PairedSshKey {
	keys := []*PairedSshKey{}
	if self.deps.admitted == nil {
		return keys
	}
	now := self.deps.clock.Now()
	maxAge := self.settings().PairedSshKeyMaxAge
	for _, peer := range self.deps.admitted() {
		if self.peerRefused(peer.SidecarId) {
			continue
		}
		record := self.heldSshKey(peer.SidecarId)
		if record == nil || maxAge <= now.Sub(record.at) {
			continue
		}
		parties, err := self.partiesFrom(peer.SidecarId, peer.IdentityKeySha256)
		if err != nil {
			return []*PairedSshKey{}
		}
		public, err := self.statedSshKey(record, parties)
		if err != nil || len(public) == 0 {
			continue
		}
		keys = append(keys, &PairedSshKey{SidecarId: peer.SidecarId, IdentityKeySha256: peer.IdentityKeySha256, PublicKey: bytes.Clone(public)})
	}
	return keys
}

// The key a record's statement holds, checked for parties once.
func (self *islandPairingEngine) statedSshKey(record *pairedSshRecord, parties *pairedStatementParties) ([]byte, error) {
	self.stateLock.Lock()
	checked, public := record.parties, record.public
	self.stateLock.Unlock()
	if checked != nil && *checked == *parties {
		return public, nil
	}
	statement, err := parties.sshKey(record.signed)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	record.parties, record.public = parties, statement.GetSshPublicKey()
	return record.public, nil
}

// The SSH key each device this island is paired with stated for this one (the file's comment), for the check of a
// device session's two ends.
func (self *Sidecar) PairedSshKeys() []*PairedSshKey {
	return self.islandPairings().pairedSshKeys()
}

// The legs with a bundled SSH key set this: the Ed25519 public key this device's own island holds live for it, nil for
// none.
var pairedSshOwnKeyFor func(sidecar *Sidecar) ([]byte, error)

// This device's SSH key statement for the peer.
func (self *Sidecar) signPairedSshKey(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	public, err := pairedSshOwnKeyFor(self)
	if err != nil {
		return nil, err
	}
	pairing, err := sidecarPairingDigest(identity.NetworkId, bridge.SigningKeyHash(identity.IdentityPublicKey), peerKeySha256)
	if err != nil {
		return nil, err
	}
	return self.signPairedStatement(pairedSshKeyPurpose, bridge.SignedType_SIGNED_PAIRED_SSH_KEY, &bridge.PairedSshKey{
		NetworkId:     identity.NetworkId.Bytes(),
		PairingSha256: pairing[:],
		SidecarId:     identity.SidecarId.Bytes(),
		PeerSidecarId: peerId.Bytes(),
		SshPublicKey:  public,
		IssuedMs:      self.clock.Now().UnixMilli(),
	})
}

// The engine's part of the pairing's SSH keys, over networkId's core namespace; none on a leg with no bundled SSH.
func (self *Sidecar) pairedSshKeyDeps(networkId Id, deps *islandPairingDeps) {
	if pairedSshOwnKeyFor == nil {
		return
	}
	name := func(peerId Id) string { return sidecarPairedSshPrefix + peerId.String() }
	deps.signSshKey = self.signPairedSshKey
	deps.keepSshKey = func(peerId Id, record []byte) error {
		secrets := self.islandPairingSecrets(networkId)
		if secrets == nil {
			return ErrSidecarNoIdentity
		}
		return secrets.Put(name(peerId), record)
	}
	deps.dropSshKey = func(peerId Id) error {
		secrets := self.islandPairingSecrets(networkId)
		if secrets == nil {
			return ErrSidecarNoIdentity
		}
		return secrets.Delete(name(peerId))
	}
	deps.loadSshKey = func(peerId Id) ([]byte, error) {
		secrets := self.islandPairingSecrets(networkId)
		if secrets == nil {
			return nil, ErrSidecarNoIdentity
		}
		return secrets.Get(name(peerId))
	}
}
