// FS-150 at the M1 exit. Exercise both Hello directions through the dispatchers
// and check a visitor grant at its consuming verifier. The other M1 checks in
// gate_m1.go cover session replay, service audiences and revocation objects.
package fault

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	fs150HelloCase  = Register("FS-150", "hello", []Tier{TierT2, TierT3}, Twin(fs150Hello(true), fs150Hello(false)))
	fs150TokensCase = Register("FS-150", "tokens", []Tier{TierT2, TierT3}, Twin(fs150Tokens(true), fs150Tokens(false)))
)

// Keep the real connect sessions and both identity bindings intact. A damaged
// proof must leave both gates closed and the original proof must still work.
func fs150Hello(reject bool) Builder {
	return func(net *Net) *Schedule {
		schedule := &Schedule{Id: "FS-150 hello", Tiers: []Tier{TierT2, TierT3}}
		if reject {
			schedule.Refuses = "each peer's proof with one invalid signature"
		}
		schedule.Steps = []*Step{{Actor: "devices", Action: func(ctx context.Context, net *Net) error {
			return fs150Exchange(ctx, net, reject)
		}}}
		return schedule
	}
}

// Two clients use independent fixture keys. The negative checks damage one
// signature on the wire per direction. A verifier timeout is never a refusal.
func fs150Exchange(ctx context.Context, net *Net, reject bool) error {
	settings := DefaultFs21Settings()
	networkId := sidecar.NewId()
	var peers [2]*sidecar.Subprotocol
	var ids [2]sidecar.Id
	var damage atomic.Bool
	damage.Store(reject)
	for i, name := range []string{"first", "second"} {
		identity := sidecartest.TestSigningKey("fs150 " + name)
		clientSeed := sidecartest.TestSigningKey("fs150 client " + name).Seed()
		client, err := net.OpenClient(name, fs21ClientSettings(clientSeed))
		if err != nil {
			return err
		}
		ids[i] = sidecar.Id(client.ClientId)
		binding, err := sidecar.NewSidecarIdentityBinding(&sidecar.SidecarIdentityBinding{
			NetworkId: networkId, SidecarId: sidecar.NewId(), ClientId: ids[i],
			Generation: 1, IssuedAt: net.Clock().Now(),
		}, identity.Seed(), clientSeed)
		if err != nil {
			return err
		}
		peers[i], err = sidecar.NewSubprotocol(net.Context(), &sidecar.SubprotocolEnv{
			Client: client.Client, Store: sidecartest.NewFakeStore().Root(), Clock: net.Clock(),
			Log: sidecar.NewNoopLogger(), NetworkId: networkId, Binding: binding,
			Settings: settings.Protocol, Budget: sidecar.NewSubprotocolBudget(settings.Protocol, settings.BudgetByteCount),
			Inbound: sidecar.SubprotocolInboundWithoutPolicy,
			SignSessionProof: func(body []byte) ([]byte, error) {
				signature := identity.Sign(sidecar.SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF, body)
				if damage.Load() {
					if i == 0 {
						signature[0] ^= 1
					} else {
						signature[len(signature)-1] ^= 1
					}
				}
				return signature, nil
			},
		})
		if err != nil {
			return err
		}
		defer peers[i].Close()
	}
	// OpenClient gives up the actor's turn itself. Give it up here only while
	// a Hello waits for connect's session and the remote dispatcher.
	hello := func(peer *sidecar.Subprotocol, id sidecar.Id) error {
		waitCtx, cancel := context.WithTimeout(ctx, settings.WaitTimeout)
		defer cancel()
		var result error
		net.Barriers().Blocking(func() {
			result = peer.EnsureHello(waitCtx, id)
		})
		return result
	}
	if reject {
		for i, peer := range peers {
			for range 2 {
				err := hello(peer, ids[1-i])
				if code, ok := sidecar.SubprotocolErrorCode(err); !ok || code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
					return fmt.Errorf("side %d damaged proof: want unauthenticated, got %v", i, err)
				}
			}
			for j, receiver := range peers {
				if _, ok := receiver.PeerIdentity(ids[1-j]); ok {
					return fmt.Errorf("side %d kept a peer after refusal", j)
				}
			}
		}
		damage.Store(false)
	}
	for i, peer := range peers {
		err := hello(peer, ids[1-i])
		if code, ok := sidecar.SubprotocolErrorCode(err); ok && code == protocol.ErrorCode_ERR_UNAUTHENTICATED {
			// connect moves a session to another epoch as its next send sequence opens. A peer that has not seen the move
			// refuses the proof over the new epoch, which this side can't tell from a bad proof, and the next call's
			// Hello finds both ends there. The damaged proofs above were refused however often they were shown
			err = hello(peer, ids[1-i])
		}
		if err != nil {
			return fmt.Errorf("side %d intact proof: %w", i, err)
		}
		if _, ok := peer.PeerIdentity(ids[1-i]); !ok {
			return fmt.Errorf("side %d did not retain the verified peer", i)
		}
	}
	return nil
}

// A disposable issuer signs a visitor grant with the normal service signer.
// The verifier must reject damage to either signature without returning claims.
func fs150Tokens(reject bool) Builder {
	return func(net *Net) *Schedule {
		schedule := &Schedule{Id: "FS-150 tokens", Tiers: []Tier{TierT2, TierT3}}
		if reject {
			schedule.Refuses = "a visitor grant with only one valid signature"
		}
		schedule.Steps = []*Step{{Actor: "edge", Action: func(ctx context.Context, net *Net) error {
			return fs150VisitorGrant(net.Clock().Now(), reject)
		}}}
		return schedule
	}
}

// As in token_pair_test.go, reuse the fixture RSA key across seeds. Every run
// still issues fresh claims and uses a new second key.
var fs150IssuerRsa = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
})

// Use the network clock for both issuance and consumption so expiry cannot
// account for a refusal. The intact grant is the control on the same keys.
func fs150VisitorGrant(now time.Time, reject bool) error {
	const issuer = "https://issuer.example"
	rsaKey, err := fs150IssuerRsa()
	if err != nil {
		return err
	}
	mlDsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	pair := &sidecar.TokenPairPrivateKey{Rsa: rsaKey, MlDsa: mlDsaKey}
	kid, err := sidecar.TlsChargeGrantKid(pair.Public())
	if err != nil {
		return err
	}
	keys, err := sidecar.NewTlsChargeGrantKeys(issuer, map[string]*sidecar.TokenPairPublicKey{kid: pair.Public()})
	if err != nil {
		return err
	}
	claims := &sidecar.TlsChargeGrantClaims{
		Issuer: issuer, GrantId: sidecar.NewId(), NetworkId: sidecar.NewId(), UserId: sidecar.NewId(),
		EndpointNetworkId: sidecar.NewId(), Host: "shop.a1b2c3d4e5.root.example", Port: 443,
		Prefix: "192.0.2.10/32", VisitorPays: sidecar.TlsChargeVisitorPaysAsk,
		IssuedAt: now.Unix(), ExpireAt: now.Add(30 * 24 * time.Hour).Unix(),
	}
	grant, err := sidecar.SignTlsChargeGrant(claims, kid, pair, nil)
	if err != nil {
		return err
	}
	if reject {
		parts := strings.Split(grant, ".")
		if len(parts) != 3 {
			return errors.New("the issuer did not produce a compact grant")
		}
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(signature) != sidecar.TokenPairSignatureByteCount {
			return errors.New("the issuer did not produce both signatures")
		}
		for _, index := range []int{0, len(signature) - 1} {
			damaged := bytes.Clone(signature)
			damaged[index] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(damaged)
			got, err := sidecar.VerifyTlsChargeGrant(strings.Join(parts, "."), keys, now, nil)
			if got != nil || !errors.Is(err, sidecar.ErrTlsChargeGrantRefused) {
				return fmt.Errorf("grant damaged at byte %d returned claims or no refusal", index)
			}
		}
	}
	got, err := sidecar.VerifyTlsChargeGrant(grant, keys, now, nil)
	if err != nil || got == nil || got.GrantId != claims.GrantId {
		return fmt.Errorf("intact visitor grant did not verify: %v", err)
	}
	return nil
}
