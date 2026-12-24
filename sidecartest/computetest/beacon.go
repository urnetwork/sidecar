//go:build !js

// The randomness beacon beside FakeTeeEvidence (DESIGN-COMPUTE §5.6): a drand-like chain of the fake's own, its key from
// the seed, which AttestSettings pins in place of drand's, so a broker and a device under those settings verify its
// rounds as they would drand's and no test asks a relay.

package computetest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/bls"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
)

// The chain, a round every AttestSettings.BeaconPeriod on the fake's clock. Safe for concurrent use.
type FakeBeacon struct {
	key     *bls.PrivateKey[bls.KeyG2SigG1]
	genesis time.Time
	period  time.Duration
	clock   sidecar.Clock
	// the public key as AttestSettings pins it
	publicKey string
	reads     atomic.Int64
}

var _ computeservice.ComputeBeaconRoundSource = (*FakeBeacon)(nil)

// The chain of seed, begun a day before start.
func newFakeBeacon(seed string, period time.Duration, start time.Time, clock sidecar.Clock) (*FakeBeacon, error) {
	if period <= 0 {
		return nil, fmt.Errorf("%w: a beacon with no period", ErrFakeProviderInvalid)
	}
	material := sha256.Sum256([]byte(seed + " beacon chain, not drand's"))
	key, err := bls.KeyGen[bls.KeyG2SigG1](material[:], nil, nil)
	if err != nil {
		return nil, err
	}
	publicKey, err := key.PublicKey().MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &FakeBeacon{
		key: key, genesis: start.Add(-24 * time.Hour).Truncate(time.Second), period: period, clock: clock, publicKey: hex.EncodeToString(publicKey),
	}, nil
}

// See computeservice.ComputeBeaconRoundSource: the chain's newest round at the clock's now.
func (self *FakeBeacon) Latest(ctx context.Context) (*sidecar.AttestBeaconRound, error) {
	self.reads.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return self.Round(uint64(self.clock.Now().Sub(self.genesis)/self.period) + 1), nil
}

// The chain's round, signed.
func (self *FakeBeacon) Round(round uint64) *sidecar.AttestBeaconRound {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], round)
	digest := sha256.Sum256(message[:])
	return &sidecar.AttestBeaconRound{Round: round, Signature: bls.Sign(self.key, digest[:])}
}

// How often Latest was asked.
func (self *FakeBeacon) Reads() int {
	return int(self.reads.Load())
}

// The fake's beacon, for a broker's ComputeEngineDeps.BeaconRounds.
func (self *FakeTeeEvidence) Beacon() *FakeBeacon {
	return self.beacon
}
