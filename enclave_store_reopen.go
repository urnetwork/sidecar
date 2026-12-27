//go:build !ios_extension && !sidecar_http

// An enclave that holds the network's whole storage opens its disk again after a restart (owner decision 1620). Google
// and Amazon restart these machines on their own, and each start is another incarnation with other keys, which nothing
// has admitted. The log that would admit it lies on the very disk it may not open, so no entry can say yes: an Owner's
// device says it itself.
//
//	start     the device gives the VM a B that says reopens_store. Such a guest follows no log, takes no settings and
//	          serves two calls alone, to the device that made B (enclave_store_reopen_guest.go)
//	look      ENCLAVE_STORE_LOOK: the disk is mounted, never formatted, and its log read out. The device goes on from
//	          its own verified log over those entries, so it takes nothing on the enclave's word, and finds a disk that
//	          ends before what the person's devices have read (enclave_store_reopen_device.go)
//	yes       after the person's unlock the device signs, on that log's end, the removal of the earlier incarnations, the
//	          admission of this one and its naming as the holder, and over them an EnclaveStoreReopen
//	open      ENCLAVE_STORE_OPEN: the guest checks all of it against the log on the disk (enclave_store_reopen_log.go),
//	          writes the statements into that log by the log's own rules, and opens the store
//
// The EnclaveStoreReopen is what a copied disk, an older disk, another image or another person's machine fails by. It
// names one incarnation by its sidecar, its identity key's hash, SHA-256 of B and SHA-256 of the evidence that the
// device checked, so it opens nothing for another machine or image; the furthest that the person's devices have read
// the log and each repo, so it opens no older disk; and the log's own end, after which its statements go, so it opens
// once. Its signer must be an Owner's consented device in the log on the disk, whose key that log names. The disk holds
// no key of the network's: whoever copies it has sealed objects, as whoever holds the store always had.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why the disk stays closed, as ENCLAVE_STORE_OPEN_RESULT says it.
const (
	// The disk's log or one of its repos ends before what the person's devices have read, or goes another way.
	EnclaveStoreRefusedOlder = "enclave_store_older"
	// The yes names another enclave, incarnation, image, evidence or network than this one's.
	EnclaveStoreRefusedOther = "enclave_store_other"
	// Its signer is no Owner's consented device in the disk's log, or the signature isn't that device's.
	EnclaveStoreRefusedSigner = "enclave_store_signer"
	// The storage moved to another holder, or is still arriving here: this disk doesn't hold the network's only copy.
	EnclaveStoreRefusedMoved = "enclave_store_moved"
	// The disk's log goes on past where the yes was given: it was used, or something else landed.
	EnclaveStoreRefusedDone = "enclave_store_done"
	// The yes has ended.
	EnclaveStoreRefusedLate = "enclave_store_late"
)

// The bounds of a reopening.
const (
	// How long one yes may be used: the call follows it at once, and a call whose answer was lost goes again.
	enclaveStoreReopenLifetime = 10 * time.Minute
	// The most heads a yes or an answer names. A device that has read more names the ones it read last, which an older
	// disk lacks first.
	enclaveStoreHeadMaxCount = 6000
	// The most of the log's bytes, or of a base's rows, in one answer, which one message carries whole.
	enclaveStoreLookByteCount = 512 << 10
	// The most statements of one yes: the removals of earlier incarnations, the ends of other namings, one admission
	// and one naming.
	enclaveStoreStatementMaxCount = 64
	// An ENCLAVE_STORE_OPEN at most, within what a message's body may be.
	enclaveStoreOpenMaxByteCount = 960 << 10
)

// A reopening the enclave refused, or that this device refuses itself: its word, for errors.As.
type EnclaveStoreReopenError struct {
	Refusal string
	Err     error
}

// The word and its cause.
func (self *EnclaveStoreReopenError) Error() string {
	if self.Err == nil {
		return self.Refusal
	}
	return self.Refusal + ": " + self.Err.Error()
}

// The cause.
func (self *EnclaveStoreReopenError) Unwrap() error {
	return self.Err
}

// A refusal with a cause for the log.
func enclaveStoreRefused(refusal string, format string, values ...any) *EnclaveStoreReopenError {
	return &EnclaveStoreReopenError{Refusal: refusal, Err: fmt.Errorf(format, values...)}
}

// The word err refuses a reopening with, "" for an error that is no refusal.
func EnclaveStoreRefusalOf(err error) string {
	var refused *EnclaveStoreReopenError
	if errors.As(err, &refused) {
		return refused.Refusal
	}
	return ""
}

// What the guest's boot hands the host of an enclave whose B reopens a store (EnclaveGuestCloudArgs.Reopen).
type EnclaveStoreReopening struct {
	// B as the metadata held it, the sidecar it enrolled as, and SHA-256 of the evidence on its console.
	Bootstrap      []byte
	SidecarId      Id
	EvidenceSha256 [sha256.Size]byte
	// The network and the position that the invite anchored to.
	GenesisSha256 []byte
	HeadVersion   uint64
	// Opens the one bundle sealed to P (NewEnclaveSettingsOpener).
	Open func(sealed []byte) (*protocol.EnclaveProvisionBundle, error)
}

// One incarnation as a yes names it, from what the device verified, or from what the guest is itself.
type enclaveStoreIncarnation struct {
	networkId         Id
	genesisSha256     [sha256.Size]byte
	enclaveId         Id
	incarnation       uint64
	sidecarId         Id
	identityKeySha256 [bridge.SigningKeyHashSize]byte
	bootstrapSha256   [sha256.Size]byte
	evidenceSha256    [sha256.Size]byte
}

// The incarnation B names, enrolled as sidecarId under identityPublicKey with the evidence answer: the same bytes on
// the device, which read them off the console, and in the guest, which wrote them there.
func newEnclaveStoreIncarnation(bootstrapBytes []byte, formats *EnclaveFormatSettings, genesisSha256 []byte, sidecarId Id, identityPublicKey []byte, evidenceSha256 [sha256.Size]byte) (*enclaveStoreIncarnation, error) {
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, formats)
	if err != nil {
		return nil, err
	}
	if !bootstrap.GetReopensStore() || len(genesisSha256) != sha256.Size || sidecarId == (Id{}) || !configIdentityKeyValid(identityPublicKey) {
		return nil, fmt.Errorf("%w: B reopens no store, or names no incarnation", ErrEnclaveBootstrapInvalid)
	}
	networkId, networkErr := IdFromBytes(bootstrap.GetNetworkId())
	enclaveId, enclaveErr := IdFromBytes(bootstrap.GetEnclaveId())
	if err := errors.Join(networkErr, enclaveErr); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootstrapInvalid, err)
	}
	return &enclaveStoreIncarnation{
		networkId: networkId, genesisSha256: [sha256.Size]byte(genesisSha256), enclaveId: enclaveId,
		incarnation: bootstrap.GetIncarnation(), sidecarId: sidecarId, identityKeySha256: bridge.SigningKeyHash(identityPublicKey),
		bootstrapSha256: EnclaveBootstrapSha256(bootstrapBytes), evidenceSha256: evidenceSha256,
	}, nil
}

// The yes for this incarnation, without what it says of the log.
func (self *enclaveStoreIncarnation) reopen() *protocol.EnclaveStoreReopen {
	return &protocol.EnclaveStoreReopen{
		NetworkId: self.networkId.Bytes(), GenesisSha256: bytes.Clone(self.genesisSha256[:]), EnclaveId: self.enclaveId.Bytes(),
		Incarnation: self.incarnation, SidecarId: self.sidecarId.Bytes(), IdentityKeySha256: bytes.Clone(self.identityKeySha256[:]),
		BootstrapSha256: bytes.Clone(self.bootstrapSha256[:]), EvidenceSha256: bytes.Clone(self.evidenceSha256[:]),
	}
}

// Whether reopen names this incarnation and no other.
func (self *enclaveStoreIncarnation) named(reopen *protocol.EnclaveStoreReopen) bool {
	return bytes.Equal(reopen.GetNetworkId(), self.networkId.Bytes()) && bytes.Equal(reopen.GetGenesisSha256(), self.genesisSha256[:]) &&
		bytes.Equal(reopen.GetEnclaveId(), self.enclaveId.Bytes()) && reopen.GetIncarnation() == self.incarnation &&
		bytes.Equal(reopen.GetSidecarId(), self.sidecarId.Bytes()) && bytes.Equal(reopen.GetIdentityKeySha256(), self.identityKeySha256[:]) &&
		bytes.Equal(reopen.GetBootstrapSha256(), self.bootstrapSha256[:]) && bytes.Equal(reopen.GetEvidenceSha256(), self.evidenceSha256[:])
}

// SHA-256 over statements in order, each before its length in 4 bytes, so no two lists have one digest.
func enclaveStoreStatementsSha256(statements [][]byte) [sha256.Size]byte {
	digest := sha256.New()
	for _, statement := range statements {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(statement)))
		digest.Write(length[:])
		digest.Write(statement)
	}
	return [sha256.Size]byte(digest.Sum(nil))
}

// Reads the call's signed yes under the key keyHash names for its signer, holds it to the call's own statements and
// settings, and answers it with its signer. The key is the log's word: a signer that log doesn't know has none.
func openEnclaveStoreReopen(open *protocol.EnclaveStoreOpen, keyHash func(signerId Id) ([bridge.SigningKeyHashSize]byte, bool)) (*protocol.EnclaveStoreReopen, Id, error) {
	signed := &bridge.Signed{}
	if len(open.GetSignedReopen()) == 0 || proto.Unmarshal(open.GetSignedReopen(), signed) != nil || len(signed.GetKeyId()) != 0 {
		return nil, Id{}, enclaveStoreRefused(EnclaveStoreRefusedSigner, "the yes doesn't parse")
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil, Id{}, enclaveStoreRefused(EnclaveStoreRefusedSigner, "the yes names no signer")
	}
	key, known := keyHash(signerId)
	if !known {
		return nil, Id{}, enclaveStoreRefused(EnclaveStoreRefusedSigner, "the signer is not in the log")
	}
	if err := bridge.VerifySigned(signed, enclaveStoreReopenPurpose, bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN, bridge.SignedKeyAlgSigning, key[:]); err != nil {
		return nil, Id{}, enclaveStoreRefused(EnclaveStoreRefusedSigner, "the signature: %w", err)
	}
	reopen := &protocol.EnclaveStoreReopen{}
	if proto.Unmarshal(signed.GetBody(), reopen) != nil || len(reopen.ProtoReflect().GetUnknown()) != 0 ||
		!validConfigAdoptionPin(reopen.GetRead()) || !validConfigAdoptionPin(reopen.GetTip()) || enclaveStoreHeadMaxCount < len(reopen.GetHeads()) {
		return nil, Id{}, enclaveStoreRefused(EnclaveStoreRefusedOther, "the yes is not of its form")
	}
	statements, settings := enclaveStoreStatementsSha256(open.GetStatements()), sha256.Sum256(open.GetSealedSettings())
	if !bytes.Equal(reopen.GetStatementsSha256(), statements[:]) || !bytes.Equal(reopen.GetSettingsSha256(), settings[:]) {
		return nil, Id{}, enclaveStoreRefused(EnclaveStoreRefusedOther, "the statements or the settings are not the ones signed")
	}
	return reopen, signerId, nil
}

// What statements may do to state, the log on the disk, before any of them is written: end earlier incarnations of
// this enclave, end what names another holder, admit this incarnation once and name it. The log judges each by its own
// rules after that; here it is that nothing else rides on the person's yes. An incarnation that stands already, after
// an opening that was cut off, needs no second admission.
func (self *enclaveStoreIncarnation) checkStatements(state *ConfigState, statements [][]byte) error {
	other := func(format string, values ...any) error {
		return enclaveStoreRefused(EnclaveStoreRefusedOther, format, values...)
	}
	if len(statements) == 0 || enclaveStoreStatementMaxCount < len(statements) {
		return other("%d statements", len(statements))
	}
	earlier := state.EnclaveIncarnations(EnclaveIdTagAtom(self.enclaveId))
	admitted, named := slices.Contains(earlier, self.sidecarId), false
	for _, signedBytes := range statements {
		signed := &bridge.Signed{}
		if proto.Unmarshal(signedBytes, signed) != nil {
			return other("a statement doesn't parse")
		}
		if named {
			return other("a statement after the naming")
		}
		switch signedType := bridge.SignedType(signed.GetType()); signedType {
		case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
			revoke := &bridge.SidecarRevoke{}
			if proto.Unmarshal(signed.GetBody(), revoke) != nil {
				return other("a removal doesn't parse")
			}
			subjectId, err := IdFromBytes(revoke.GetSidecarId())
			if err != nil || subjectId == self.sidecarId || !slices.Contains(earlier, subjectId) {
				return other("a removal of what is no earlier start of this enclave")
			}
		case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
			admit := &protocol.SidecarAdmit{}
			if proto.Unmarshal(signed.GetBody(), admit) != nil {
				return other("an admission doesn't parse")
			}
			key := bridge.SigningKeyHash(admit.GetIdentityPublicKey())
			if admitted || !bytes.Equal(admit.GetSidecarId(), self.sidecarId.Bytes()) || key != self.identityKeySha256 {
				return other("an admission of another computer")
			}
			admitted = true
		case bridge.SignedType_SIGNED_INDEXER_SET:
			set := &protocol.IndexerSet{}
			if proto.Unmarshal(signed.GetBody(), set) != nil {
				return other("a naming doesn't parse")
			}
			if !set.GetStore() {
				// the end of a naming that would hold the store before this one
				if !slices.ContainsFunc(state.otherStoreDesignations(self.sidecarId), func(standing ConfigIndexer) bool {
					return bytes.Equal(set.GetSidecarId(), standing.SidecarId.Bytes()) && set.GetScope() == standing.Scope
				}) {
					return other("a naming that ends nothing")
				}
				continue
			}
			if !admitted || !bytes.Equal(set.GetSidecarId(), self.sidecarId.Bytes()) || set.GetRetire() || set.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
				return other("a naming of another holder")
			}
			named = true
		default:
			return other("a statement of type %#x", int32(signedType))
		}
	}
	if !named {
		return other("no naming")
	}
	return nil
}

// Whether state, the log's after the statements, says what they were signed for: this incarnation stands under its key,
// alone of its enclave, may keep a disk, and is the holder of the network's storage.
func (self *enclaveStoreIncarnation) holds(state *ConfigState, now time.Time) error {
	nowMs := max(state.timeMs, now.UnixMilli())
	row, standing := state.standingSidecar(self.sidecarId, nowMs)
	admission, isEnclave := ConfigRowEnclaveAdmission(row)
	holder, named := state.StoreIndexer()
	switch {
	case !standing || !isEnclave || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(self.enclaveId) ||
		row.GetCapabilities()&configCapabilityPersistentDisk == 0 || !bytes.Equal(row.GetIdentityKeySha256(), self.identityKeySha256[:]):
		return enclaveStoreRefused(EnclaveStoreRefusedOther, "the log doesn't admit this computer")
	case !slices.Equal(state.EnclaveIncarnations(EnclaveIdTagAtom(self.enclaveId)), []Id{self.sidecarId}):
		return enclaveStoreRefused(EnclaveStoreRefusedOther, "an earlier start of this enclave still counts")
	case !named || holder.SidecarId != self.sidecarId || holder.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK:
		return enclaveStoreRefused(EnclaveStoreRefusedOther, "the log names another holder")
	}
	return nil
}

// The sidecar whose disk holds the network's storage, among the starts of enclaveId that state knows, the newest first:
// the one it names as the holder, or whose naming was never retired and no other holds. False where another holds it.
func enclaveStorePrior(state *ConfigState, enclaveId Id) (Id, bool) {
	tag := EnclaveIdTagAtom(enclaveId)
	starts := []Id{}
	for _, key := range state.indexerKeys() {
		if admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(key.sidecarId)); ok && admission.EnclaveTagId == tag && state.keepsStore(key.sidecarId) && !slices.Contains(starts, key.sidecarId) {
			starts = append(starts, key.sidecarId)
		}
	}
	if len(starts) == 0 {
		return Id{}, false
	}
	return slices.MaxFunc(starts, func(a Id, b Id) int {
		return int(min(max(int64(state.SidecarRow(a).GetAdmittedAt())-int64(state.SidecarRow(b).GetAdmittedAt()), -1), 1))
	}), true
}
