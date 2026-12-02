//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.6's beacon nonces (Q-ATTEST-1 (c); R-ATTEST-2, D-ATTEST-3; ATTEST-M15-03): per-device nonces until
// M15, and after it, for inference alone, nonces from drand's quicknet, so the broker fetches each instance's evidence
// once per window and serves that one fetch to every device. Enclaves keep their own nonces: the front door refuses a
// beacon for every scheme but chutes-e2e-v1. Nobody, the broker included, can obtain evidence for a round before the
// round exists, so a beacon pass is as fresh as the round, which the device holds to BeaconMaxAge.
//
//	nonce      SHA-256("urnetwork-sidecar-v1/beacon" ‖ round ‖ signature), the round as 8 bytes big-endian, as drand
//	           signs it, and the signature its 48 bytes (this file's reading of "drand round ‖ its signature")
//	signature  the round's BLS signature under the chain's pinned public key: quicknet's scheme, bls-unchained-g1-rfc9380,
//	           a signature on G1 over SHA-256 of the round's 8 bytes, the key on G2, hashed to G1 under
//	           BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_, which is circl's KeyG2SigG1 (QD-1254's module)
//	age        the round's time, genesis + (round - 1) × period, at most BeaconMaxAge old by this device's clock and at
//	           most BeaconFutureSkew ahead of it: a round from the future or past the bound is refused
//
// The chain is pinned in AttestSettings: quicknet's public key, genesis and period, as its published chain info gives
// them, with the chain hash that info hashes to (BeaconChainHash), which the broker reads rounds from drand by. A build
// whose settings pin no key refuses every round.
//
// Everything here is safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/cloudflare/circl/sign/bls"
)

// The beacon nonce's domain label: an identifier of the format.
const attestBeaconLabel = "urnetwork-sidecar-v1/beacon"

// The sizes of quicknet's compressed G2 public key and G1 signature: identifiers of the curve's encoding.
const (
	attestBeaconPublicKeyByteCount = 96
	attestBeaconSignatureByteCount = 48
)

// What a refused round wraps: a signature that does not verify under the pinned key, a round from the future or past
// BeaconMaxAge, or a chain the settings do not pin.
var ErrAttestBeacon = errors.New("beacon round refused")

// One drand round as relayed, before the device verified it.
type AttestBeaconRound struct {
	// From 1, the chain's first round at its genesis.
	Round uint64
	// The round's BLS signature, 48 bytes.
	Signature []byte
}

// The pinned chain (the file header).
type AttestBeacon struct {
	settings  *AttestSettings
	publicKey *bls.PublicKey[bls.KeyG2SigG1]
}

// The chain settings pin (nil: DefaultAttestSettings): refused where they pin no key, an invalid one, or a period that
// is not positive.
func NewAttestBeacon(settings *AttestSettings) (*AttestBeacon, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	raw, err := hex.DecodeString(settings.BeaconPublicKey)
	if err != nil || len(raw) != attestBeaconPublicKeyByteCount {
		return nil, fmt.Errorf("%w: the settings pin no beacon chain key", ErrAttestBeacon)
	}
	publicKey := &bls.PublicKey[bls.KeyG2SigG1]{}
	if err := publicKey.UnmarshalBinary(raw); err != nil || !publicKey.Validate() {
		return nil, fmt.Errorf("%w: the pinned beacon chain key is no point of G2", ErrAttestBeacon)
	}
	if settings.BeaconPeriod <= 0 {
		return nil, fmt.Errorf("%w: the pinned beacon chain has no period", ErrAttestBeacon)
	}
	return &AttestBeacon{settings: settings, publicKey: publicKey}, nil
}

// The round's BLS signature under the pinned key, whatever its time.
func (self *AttestBeacon) VerifySignature(round *AttestBeaconRound) error {
	if round == nil || round.Round == 0 || len(round.Signature) != attestBeaconSignatureByteCount {
		return fmt.Errorf("%w: no round, round 0, or a signature not %d bytes", ErrAttestBeacon, attestBeaconSignatureByteCount)
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], round.Round)
	digest := sha256.Sum256(message[:])
	if !bls.Verify(self.publicKey, digest[:], round.Signature) {
		return fmt.Errorf("%w: round %d's signature does not verify under the pinned chain key", ErrAttestBeacon, round.Round)
	}
	return nil
}

// When round was produced: genesis + (round - 1) × period. ok is false for round 0 and for a round past what a time
// holds, which no chain reaches.
func (self *AttestBeacon) RoundTime(round uint64) (time.Time, bool) {
	period := uint64(self.settings.BeaconPeriod)
	if round == 0 || uint64(math.MaxInt64)/period < round-1 {
		return time.Time{}, false
	}
	return time.Unix(self.settings.BeaconGenesisUnixSeconds, 0).Add(time.Duration((round - 1) * period)), true
}

// Verifies round at now (the file header): its nonce, or why it is refused.
func (self *AttestBeacon) Verify(round *AttestBeaconRound, now time.Time) ([sha256.Size]byte, error) {
	if err := self.VerifySignature(round); err != nil {
		return [sha256.Size]byte{}, err
	}
	at, ok := self.RoundTime(round.Round)
	if !ok || now.Add(self.settings.BeaconFutureSkew).Before(at) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: round %d is from the future", ErrAttestBeacon, round.Round)
	}
	if self.settings.BeaconMaxAge < now.Sub(at) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: round %d is older than %s", ErrAttestBeacon, round.Round, self.settings.BeaconMaxAge)
	}
	return attestBeaconNonce(round.Round, round.Signature), nil
}

// SHA-256(label ‖ round ‖ signature), the round as 8 bytes big-endian.
func attestBeaconNonce(round uint64, signature []byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(attestBeaconLabel))
	var roundBytes [8]byte
	binary.BigEndian.PutUint64(roundBytes[:], round)
	hash.Write(roundBytes[:])
	hash.Write(signature)
	var out [sha256.Size]byte
	hash.Sum(out[:0])
	return out
}
