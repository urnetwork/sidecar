// What signs a share's links (BRIDGE-M6-04; §17.9's share signers; bridge_share_signer.go's use and resign rows): the
// signer a config head carries for a share, the rule a sidecar signs by, and the newest generation it signed with. The
// sidecar role signs with it (bridge_sign.go), and so does an app's own VPN component, which runs with no sidecar role
// (bridge_forward_sign.go).
//
// A seed is read from the head alone and never leaves the process that read it: a BridgeShareSignerFile is not in
// BridgeState nor in a compile's record, crosses no device RPC and prints as its ids alone. testHookSecret runs where a
// seed is read from a file.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A bridge/share file a sidecar does not sign with: not its path's share, a cert that is no ShareCert of the share at
// the file's generation, a seed the cert does not certify, an expired cert, or a generation below one this sidecar
// already used.
var ErrBridgeShareSignerRefused = errors.New("bridge share signer refused")

// A share's signer as a sidecar role may sign with it (the file's use row). Its seed stays inside: nothing prints
// or exports it.
type BridgeShareSignerFile struct {
	ShareId Id
	// g, the config generation the cert names.
	Generation uint64
	// When the cert stops admitting: a delegation it signs is admitted until the earlier of this and its own.
	NotAfterMs int64
	// The Signed ShareCert as the file carries it, which every delegation the signer signs carries too.
	CertSigned []byte
	// The devices whose word on the share this network takes: what the sharing network's invite named.
	Vouchers []*bridge.BridgeShareVoucher

	seed []byte
}

// The use's ids alone: never the seed (I-7).
func (self BridgeShareSignerFile) String() string {
	return fmt.Sprintf("BridgeShareSignerFile(share %s, generation %d)", self.ShareId, self.Generation)
}

// As String, so %#v prints no seed either.
func (self BridgeShareSignerFile) GoString() string {
	return self.String()
}

// The ids alone, as String: the seed is in no encoding of a use.
func (self BridgeShareSignerFile) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"share_id": self.ShareId.String(), "generation": self.Generation, "not_after_ms": self.NotAfterMs})
}

// Signs body as the share's signer (bridge.ShareSignerSign), for WindowDelegationSigned.
func (self *BridgeShareSignerFile) sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	if purpose != bridge.SignedPurposeWindowDelegation || signedType != bridge.SignedType_SIGNED_WINDOW_DELEGATION {
		return nil, fmt.Errorf("%w: a share signer signs only share-link window delegations", ErrBridgeShareSignerRefused)
	}
	return bridge.ShareSignerSign(self.ShareId.Bytes(), self.seed, body)
}

// Reads a share's signer file from a head as the use row holds it, but the floor and the cert's expiry, which
// BridgeShareSignerUsable judges at a time. Nil and no error for a head with no file for the share.
func ReadBridgeShareSigner(head *ConfigHead, shareId Id) (*BridgeShareSignerFile, error) {
	if head == nil || shareId == (Id{}) {
		return nil, nil
	}
	fileBytes, err := head.fileBytes(ConfigHeadBridgeSharePath(shareId))
	if err != nil || fileBytes == nil {
		return nil, err
	}
	file := &bridge.BridgeShareSigner{}
	if err := proto.Unmarshal(fileBytes, file); err != nil || bridgeLedgerUnknownFields(file) {
		return nil, fmt.Errorf("%w: the file is no BridgeShareSigner", ErrBridgeShareSignerRefused)
	}
	if !bytes.Equal(file.GetShareId(), shareId.Bytes()) {
		return nil, fmt.Errorf("%w: a file of another share than its path's", ErrBridgeShareSignerRefused)
	}
	if len(file.GetSignerSeed()) != bridge.SigningKeySeedSize {
		return nil, fmt.Errorf("%w: a seed of %d bytes", ErrBridgeShareSignerRefused, len(file.GetSignerSeed()))
	}
	// The host verifies the signature under the pinned ShareKey. Here, check the envelope's form and its
	// consistency with the file.
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(file.GetShareCert(), signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_SHARE_CERT) ||
		signed.GetWebauthn() != nil {
		return nil, fmt.Errorf("%w: a cert that is no Signed ShareCert", ErrBridgeShareSignerRefused)
	}
	if len(signed.GetSignature()) != bridge.SigningSignatureSize || len(signed.GetKeyId()) != bridge.SigningKeyHashSize {
		return nil, fmt.Errorf("%w: a cert with an invalid signature or key ID length", ErrBridgeShareSignerRefused)
	}
	if len(signed.GetPublicKey()) != bridge.SigningPublicKeySize {
		return nil, fmt.Errorf("%w: a cert with an invalid public key length", ErrBridgeShareSignerRefused)
	}
	if keyHash := bridge.SigningKeyHash(signed.GetPublicKey()); !bytes.Equal(signed.GetKeyId(), keyHash[:]) {
		return nil, fmt.Errorf("%w: a cert whose key ID and public key differ", ErrBridgeShareSignerRefused)
	}
	cert := &bridge.ShareCert{}
	if err := proto.Unmarshal(signed.GetBody(), cert); err != nil || 0 < len(cert.ProtoReflect().GetUnknown()) {
		return nil, fmt.Errorf("%w: a cert that does not decode", ErrBridgeShareSignerRefused)
	}
	seed := bytes.Clone(file.GetSignerSeed())
	testHookSecret("bridge-share-signer", seed)
	signerPublicKey, err := bridgeShareSigningPublicKey(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeShareSignerRefused, err)
	}
	switch {
	case !bytes.Equal(cert.GetShareId(), shareId.Bytes()) || !bytes.Equal(signed.GetSignerId(), shareId.Bytes()):
		return nil, fmt.Errorf("%w: a cert of another share", ErrBridgeShareSignerRefused)
	case cert.GetConfigGeneration() != file.GetConfigGeneration() || cert.GetConfigGeneration() == 0:
		return nil, fmt.Errorf("%w: a cert of another generation than the file's", ErrBridgeShareSignerRefused)
	case !bytes.Equal(cert.GetSignerPublicKey(), signerPublicKey):
		return nil, fmt.Errorf("%w: a seed the cert does not certify", ErrBridgeShareSignerRefused)
	}
	return &BridgeShareSignerFile{
		ShareId: shareId, Generation: cert.GetConfigGeneration(), NotAfterMs: cert.GetNotAfterMs(),
		CertSigned: bytes.Clone(file.GetShareCert()), Vouchers: file.GetVouchers(), seed: seed,
	}, nil
}

// Whether a sidecar signs with use at nowMs given the newest generation it already used for the share (the file's
// use row): its cert unexpired and its generation no lower than the floor.
func BridgeShareSignerUsable(use *BridgeShareSignerFile, floor uint64, nowMs int64) error {
	switch {
	case use == nil:
		return fmt.Errorf("%w: no signer", ErrBridgeShareSignerRefused)
	case use.NotAfterMs <= nowMs:
		return fmt.Errorf("%w: its cert expired: the share lapsed until its holder renews", ErrBridgeShareSignerRefused)
	case use.Generation < floor:
		return fmt.Errorf("%w: a generation below one this sidecar already used", ErrBridgeShareSignerRefused)
	}
	return nil
}

// The newest generation a sidecar has signed with, a share: the floor of the use row, kept across restarts in the
// store it is given so a restart never signs below it. Safe for concurrent use.
type BridgeShareSignerFloors struct {
	stateLock sync.Mutex
	floors    map[Id]uint64
	// nil keeps the floors in memory alone
	save func(floors map[Id]uint64) error
}

// Floors starting from loaded, saved through save at each rise; a nil save keeps them in memory alone.
func NewBridgeShareSignerFloors(loaded map[Id]uint64, save func(floors map[Id]uint64) error) *BridgeShareSignerFloors {
	floors := map[Id]uint64{}
	for shareId, generation := range loaded {
		floors[shareId] = generation
	}
	return &BridgeShareSignerFloors{floors: floors, save: save}
}

// The newest generation used for a share, 0 for none.
func (self *BridgeShareSignerFloors) Floor(shareId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.floors[shareId]
}

// Notes that a signer of generation is about to sign for the share: the floor rises to it, saved before the caller
// signs, so a kill after the signature leaves the floor at least there. An error leaves the floor as it was.
func (self *BridgeShareSignerFloors) Use(shareId Id, generation uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if generation <= self.floors[shareId] {
		return nil
	}
	if self.save != nil {
		next := map[Id]uint64{}
		for held, floor := range self.floors {
			next[held] = floor
		}
		next[shareId] = generation
		if err := self.save(next); err != nil {
			return err
		}
	}
	self.floors[shareId] = generation
	return nil
}

// A sink that signs a share's links again: the device role, in process or over §18.6's ResignShares.
type BridgeShareResigner interface {
	// The shares whose signer changed. Each live window client of their links is signed again, for its later
	// contracts.
	ResignShares(shareIds []Id) error
}

// The share signers a component or a Forwarder signs with (the file's comment): the ones its newest compiled head
// carries, and the floors. Safe for concurrent use.
type bridgeComponentShares struct {
	stateLock sync.Mutex
	// by share, the signer the newest compiled head carries; a file no sidecar signs with is absent
	signers map[Id]*BridgeShareSignerFile
	// nil until the first use: floors kept in memory alone
	floors *BridgeShareSignerFloors
}

// Takes the head a compile read: every bridge/share/<share_id hex> file a sidecar would sign with. Answers the shares
// whose signer is new or changed, in id order; a share whose file left the head stops signing and is not answered.
func (self *bridgeComponentShares) setHead(head *ConfigHead) []Id {
	signers := map[Id]*BridgeShareSignerFile{}
	if head != nil {
		for _, path := range head.Paths() {
			encoded, ok := strings.CutPrefix(path, ConfigHeadBridgeSharePrefix)
			if !ok {
				continue
			}
			decoded, err := hex.DecodeString(encoded)
			if err != nil {
				continue
			}
			shareId, err := IdFromBytes(decoded)
			if err != nil || ConfigHeadBridgeSharePath(shareId) != path {
				continue
			}
			if use, err := ReadBridgeShareSigner(head, shareId); err == nil && use != nil {
				signers[shareId] = use
			}
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := []Id{}
	for shareId, use := range signers {
		if held := self.signers[shareId]; held == nil || !bytes.Equal(held.CertSigned, use.CertSigned) {
			changed = append(changed, shareId)
		}
	}
	self.signers = signers
	slices.SortFunc(changed, func(a Id, b Id) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	return changed
}

// Sets where the floors are kept, before the first use: loaded now, and saved at each rise.
func (self *bridgeComponentShares) setFloors(floors *BridgeShareSignerFloors) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.floors = floors
}

// The share's signer for a signature at now, its floor raised first (the file's use row).
// ErrBridgeShareSignerRefused where the head carries none this sidecar signs with.
func (self *bridgeComponentShares) use(shareId Id, now time.Time) (*BridgeShareSignerFile, error) {
	use, floors := func() (*BridgeShareSignerFile, *BridgeShareSignerFloors) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.floors == nil {
			self.floors = NewBridgeShareSignerFloors(nil, nil)
		}
		return self.signers[shareId], self.floors
	}()
	if err := BridgeShareSignerUsable(use, floors.Floor(shareId), now.UnixMilli()); err != nil {
		return nil, err
	}
	// saved before the signature, so a kill after it leaves the floor at least here
	if err := floors.Use(shareId, use.Generation); err != nil {
		return nil, fmt.Errorf("%w: its generation was not kept: %w", ErrBridgeShareSignerRefused, err)
	}
	return use, nil
}

// The public key of the double signing key a ShareKey's or ShareSigner's seed holds, 1,984 bytes (protocol/bridge's
// SigningKey).
func bridgeShareSigningPublicKey(seed []byte) ([]byte, error) {
	key, err := bridge.NewSigningKey(seed)
	if err != nil {
		return nil, err
	}
	return key.PublicKey(), nil
}
